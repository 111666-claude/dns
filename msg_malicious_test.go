package dns

// Tests in this file feed the message parser raw, hand-crafted byte streams
// ("fixtures") that mimic malicious or broken peers: compression pointer
// loops, out-of-bounds offsets, overlong labels and names, lying section
// counts, truncated EDNS additional sections and truncated TCP frames.
//
// The contract being pinned down:
//   - pointer loops, pointer chains, label lengths, domain name lengths,
//     message lengths and record counts all have hard, explicit limits;
//   - a truncated message never reads past its end (and never into the
//     next message on a TCP stream);
//   - unknown EDNS options are skipped by length without disturbing the
//     position of the options and records that follow them;
//   - a malformed message fails fast and the returned Msg carries no
//     partially unpacked data.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
)

// wireHdr returns a 12 byte DNS header with the given section counts.
func wireHdr(qd, an, ns, ar uint16) []byte {
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[0:2], 0xBEEF) // ID
	binary.BigEndian.PutUint16(h[2:4], 0x8180) // QR RD RA
	binary.BigEndian.PutUint16(h[4:6], qd)
	binary.BigEndian.PutUint16(h[6:8], an)
	binary.BigEndian.PutUint16(h[8:10], ns)
	binary.BigEndian.PutUint16(h[10:12], ar)
	return h
}

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendUint32(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// appendLabel appends one wire-format label. len(s) must be <= 63.
func appendLabel(b []byte, s string) []byte {
	return append(append(b, byte(len(s))), s...)
}

// appendName appends a wire-format name: labels terminated by the root label.
func appendName(b []byte, labels ...string) []byte {
	for _, l := range labels {
		b = appendLabel(b, l)
	}
	return append(b, 0x00)
}

// appendQuestion appends a question section entry.
func appendQuestion(b []byte, qtype uint16, labels ...string) []byte {
	b = appendName(b, labels...)
	b = appendUint16(b, qtype)
	return appendUint16(b, 1) // Class IN
}

// appendARR appends an A RR for 192.0.2.1 with a root owner name.
func appendARR(b []byte) []byte {
	b = append(b, 0x00)      // root owner name
	b = appendUint16(b, 1)   // Type A
	b = appendUint16(b, 1)   // Class IN
	b = appendUint32(b, 300) // TTL
	b = appendUint16(b, 4)   // Rdlength
	return append(b, 192, 0, 2, 1)
}

func mustUnpackErr(t *testing.T, msg []byte) *Msg {
	t.Helper()
	m := new(Msg)
	if err := m.Unpack(msg); err == nil {
		t.Fatalf("Unpack of %x succeeded, expected error", msg)
	}
	return m
}

// requireEmptyMsg asserts that a Msg carries no partially unpacked data.
func requireEmptyMsg(t *testing.T, m *Msg) {
	t.Helper()
	if len(m.Question) != 0 || len(m.Answer) != 0 || len(m.Ns) != 0 || len(m.Extra) != 0 {
		t.Fatalf("failed unpack left partial data: qd=%d an=%d ns=%d ar=%d",
			len(m.Question), len(m.Answer), len(m.Ns), len(m.Extra))
	}
}

// A name consisting of a pointer to itself, and two names pointing at
// each other, must be rejected by the compression pointer limit instead
// of looping forever.
func TestUnpackCompressionPointerLoop(t *testing.T) {
	// Question name at offset 12 points at offset 12 (itself).
	self := append(wireHdr(1, 0, 0, 0), 0xC0, 0x0C)
	self = appendUint16(self, 1) // qtype
	self = appendUint16(self, 1) // qclass

	// Name at offset 12 points at 14, which points back at 12.
	mutual := append(wireHdr(1, 0, 0, 0), 0xC0, 0x0E, 0xC0, 0x0C)
	mutual = appendUint16(mutual, 1)
	mutual = appendUint16(mutual, 1)

	for name, msg := range map[string][]byte{"self": self, "mutual": mutual} {
		m := mustUnpackErr(t, msg)
		requireEmptyMsg(t, m)
		if _, _, err := UnpackDomainName(msg, 12); err == nil ||
			!strings.Contains(err.Error(), "too many compression pointers") {
			t.Errorf("%s: UnpackDomainName err = %v, want too many compression pointers", name, err)
		}
	}
}

// Compression pointer chains (deep nesting) are bounded by
// maxCompressionPointers: a chain of exactly maxCompressionPointers
// pointers still resolves, one more is rejected.
func TestUnpackCompressionPointerChainBound(t *testing.T) {
	build := func(chainLen int) []byte {
		msg := wireHdr(1, 0, 0, 0)
		msg = append(msg, 0xC0, 0x12) // qname: pointer to the chain at offset 18
		msg = appendUint16(msg, 1)    // qtype
		msg = appendUint16(msg, 1)    // qclass
		for i := 0; i < chainLen; i++ {
			target := 18 + 2*(i+1)
			msg = append(msg, 0xC0|byte(target>>8), byte(target))
		}
		return append(msg, 0x00) // chain ends at the root label
	}

	// 1 (qname) + 125 (chain) = maxCompressionPointers pointers: valid.
	m := new(Msg)
	if err := m.Unpack(build(125)); err != nil {
		t.Fatalf("chain of maxCompressionPointers pointers rejected: %v", err)
	}
	if len(m.Question) != 1 || m.Question[0].Name != "." {
		t.Fatalf("chain resolved to %+v, want a single root question", m.Question)
	}

	// One more pointer exceeds the limit.
	m = mustUnpackErr(t, build(126))
	requireEmptyMsg(t, m)
}

// Pointers with offsets outside the message must not read out of bounds.
func TestUnpackPointerOutOfBounds(t *testing.T) {
	for _, ptr := range []uint16{0x3FFF, 0x0012, 0x00FF} {
		msg := append(wireHdr(1, 0, 0, 0), 0xC0|byte(ptr>>8), byte(ptr))
		msg = appendUint16(msg, 1)
		msg = appendUint16(msg, 1)
		m := new(Msg)
		err := m.Unpack(msg)
		if err == nil {
			t.Fatalf("pointer 0x%04x: Unpack succeeded, expected error", ptr)
		}
		requireEmptyMsg(t, m)
		if !errors.Is(err, ErrBuf) {
			t.Errorf("pointer 0x%04x: err = %v, want ErrBuf", ptr, err)
		}
	}
}

// Label length bytes with the two top bits 01 or 10 are reserved (RFC 1035
// 4.1.4) and must be rejected; a plain length byte can never exceed 63.
func TestUnpackReservedLabelTypes(t *testing.T) {
	for _, b := range []byte{0x40, 0x7F, 0x80, 0xBF} {
		msg := append(wireHdr(1, 0, 0, 0), b, 'a', 'b')
		msg = appendUint16(msg, 1)
		msg = appendUint16(msg, 1)
		m := mustUnpackErr(t, msg)
		requireEmptyMsg(t, m)
	}
}

// A label whose length byte overruns the remaining message is an error;
// a 63 octet label (the maximum) is accepted.
func TestUnpackLabelLengthBound(t *testing.T) {
	// Declares a 63 byte label but only carries 5 bytes.
	msg := append(wireHdr(1, 0, 0, 0), 63)
	msg = append(msg, 'a', 'b', 'c', 'd', 'e')
	m := mustUnpackErr(t, msg)
	requireEmptyMsg(t, m)

	// Maximum-length label, properly terminated: valid.
	msg = appendQuestion(wireHdr(1, 0, 0, 0), 1, strings.Repeat("a", 63))
	if err := new(Msg).Unpack(msg); err != nil {
		t.Fatalf("63 octet label rejected: %v", err)
	}

	// Maximum-length label missing the root terminator runs off the end.
	msg = msg[:len(msg)-5] // cut the root label, qtype and qclass
	mustUnpackErr(t, msg)
}

// Domain names are limited to 255 wire-format octets, also when the name
// is assembled through compression pointers.
func TestUnpackLongDomainName(t *testing.T) {
	l63 := strings.Repeat("a", 63)

	// 64+64+64+62+1 = 255 wire octets: the maximum, valid.
	msg := appendQuestion(wireHdr(1, 0, 0, 0), 1, l63, l63, l63, strings.Repeat("a", 61))
	if err := new(Msg).Unpack(msg); err != nil {
		t.Fatalf("255 octet name rejected: %v", err)
	}

	// One label more exceeds the budget.
	msg = appendQuestion(wireHdr(1, 0, 0, 0), 1, l63, l63, l63, l63)
	m := mustUnpackErr(t, msg)
	requireEmptyMsg(t, m)
	if _, _, err := UnpackDomainName(msg, 12); !errors.Is(err, ErrLongDomain) {
		t.Fatalf("err = %v, want ErrLongDomain", err)
	}

	// Same overlong name assembled through pointers: label, pointer to
	// label, pointer to label, ... The length budget must still trip.
	// Layout: qname = label@12 + ptr@76 -> 82; label@82 + ptr@146 -> 148;
	// label@148 + ptr@212 -> 214; label@214 + root. Four 63-octet labels
	// exceed the 255 wire-octet budget.
	msg = wireHdr(1, 0, 0, 0)
	msg = appendLabel(msg, l63)  // offsets 12..75
	msg = append(msg, 0xC0, 82)  // pointer at 76
	msg = appendUint16(msg, 1)   // qtype at 78
	msg = appendUint16(msg, 1)   // qclass at 80
	msg = appendLabel(msg, l63)  // offsets 82..145
	msg = append(msg, 0xC0, 148) // pointer at 146
	msg = appendLabel(msg, l63)  // offsets 148..211
	msg = append(msg, 0xC0, 214) // pointer at 212
	msg = appendLabel(msg, l63)  // offsets 214..277
	msg = append(msg, 0x00)      // root at 278
	m = mustUnpackErr(t, msg)
	requireEmptyMsg(t, m)
	if _, _, err := UnpackDomainName(msg, 12); !errors.Is(err, ErrLongDomain) {
		t.Fatalf("pointer-assembled overlong name: err = %v, want ErrLongDomain", err)
	}
}

// Section counts in the header are attacker controlled. A count of 0xFFFF
// backed by a single record must terminate quickly with the counts
// corrected, and a count backed by truncated data must fail fast without
// partial data.
func TestUnpackLyingRecordCounts(t *testing.T) {
	// One real answer, count claims 65535: unpacks the one record, stops
	// at the end of the message and corrects the count.
	msg := appendARR(wireHdr(0, 0xFFFF, 0xFFFF, 0xFFFF))
	m := new(Msg)
	if err := m.Unpack(msg); err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	if len(m.Answer) != 1 || len(m.Ns) != 0 || len(m.Extra) != 0 {
		t.Fatalf("got an=%d ns=%d ar=%d, want an=1 ns=0 ar=0",
			len(m.Answer), len(m.Ns), len(m.Extra))
	}

	// One truncated answer, count claims 65535: fast error, no data.
	msg = wireHdr(0, 0xFFFF, 0, 0)
	msg = append(msg, 0x00)      // root owner name
	msg = appendUint16(msg, 1)   // Type A
	msg = appendUint16(msg, 1)   // Class IN
	msg = appendUint32(msg, 300) // TTL
	msg = appendUint16(msg, 4)   // Rdlength claims 4
	msg = append(msg, 192, 0)    // ... but only 2 bytes of rdata
	m = mustUnpackErr(t, msg)
	requireEmptyMsg(t, m)

	// Question count lies as well: one full question, then nothing.
	msg = appendQuestion(wireHdr(0xFFFF, 0, 0, 0), 1, "www", "example", "com")
	m = mustUnpackErr(t, msg)
	requireEmptyMsg(t, m)
}

// Every strict prefix of a valid message must either fail cleanly or be
// one of the explicitly tolerated section-boundary truncations; no prefix
// may panic or read out of bounds. On error the section being unpacked is
// dropped (never half-populated); sections completed before it stay.
func TestUnpackTruncationSweep(t *testing.T) {
	full := appendQuestion(wireHdr(1, 1, 0, 1), 1, "www", "example", "com")
	full = appendARR(full)
	// OPT RR with a single NSID option.
	opt := []byte{0x00}           // root owner name
	opt = appendUint16(opt, 41)   // Type OPT
	opt = appendUint16(opt, 4096) // UDP size
	opt = appendUint32(opt, 0)    // extended rcode/version/flags
	opt = appendUint16(opt, 6)    // Rdlength
	opt = appendUint16(opt, 3)    // NSID option code
	opt = appendUint16(opt, 2)    // option length
	opt = append(opt, 0xAA, 0xBB)
	full = append(full, opt...)

	for i := 0; i < len(full); i++ {
		m := new(Msg)
		_ = m.Unpack(full[:i]) // must never panic
	}

	// Interior cut points must be hard errors.
	for _, i := range []int{
		0, 5, 11, // inside the header
		13, 14, 15, // inside the qname labels
		len(full) - 9, // inside the OPT rdata
		len(full) - 1, // inside the NSID option data
	} {
		if err := new(Msg).Unpack(full[:i]); err == nil {
			t.Errorf("prefix of %d bytes unexpectedly accepted", i)
		}
	}

	// A cut inside the OPT record drops the additional section but keeps
	// the fully unpacked question and answer.
	m := new(Msg)
	if err := m.Unpack(full[:len(full)-1]); err == nil {
		t.Fatal("cut inside OPT accepted")
	} else {
		if len(m.Extra) != 0 {
			t.Errorf("failed section kept %d extra records", len(m.Extra))
		}
		if len(m.Question) != 1 || len(m.Answer) != 1 {
			t.Errorf("complete sections not retained: qd=%d an=%d", len(m.Question), len(m.Answer))
		}
	}

	// The message itself is valid.
	if err := new(Msg).Unpack(full); err != nil {
		t.Fatalf("full message rejected: %v", err)
	}
}

// A UDP datagram with the TC bit set that is truncated mid-answer (as
// happens when a datagram exceeds the receive buffer) must fail, not
// silently return half a message.
func TestUnpackUDPTruncatedDatagram(t *testing.T) {
	msg := appendQuestion(wireHdr(1, 2, 0, 0), 1, "example", "com")
	msg = appendARR(msg)
	fullLen := len(msg)
	msg = appendARR(msg)
	msg[2] |= 0x02 // set TC

	// Cut inside the second answer: the answer section is dropped, the
	// complete question section is retained.
	m := mustUnpackErr(t, msg[:fullLen+5])
	if len(m.Answer) != 0 {
		t.Fatalf("failed section kept %d answers", len(m.Answer))
	}
	if len(m.Question) != 1 {
		t.Fatalf("complete question section not retained: %d", len(m.Question))
	}
}

// An OPT record whose option claims more bytes than the RDLENGTH holds
// (truncated EDNS additional section) is an error and must not leak
// partially unpacked options.
func TestUnpackTruncatedEDNS(t *testing.T) {
	msg := appendQuestion(wireHdr(1, 0, 0, 1), 1, "example", "com")
	msg = append(msg, 0x00)       // root owner name
	msg = appendUint16(msg, 41)   // Type OPT
	msg = appendUint16(msg, 4096) // UDP size
	msg = appendUint32(msg, 0)    // extended rcode/version/flags
	msg = appendUint16(msg, 6)    // Rdlength: 6 bytes of options
	msg = appendUint16(msg, 3)    // NSID
	msg = appendUint16(msg, 10)   // option length claims 10 > 2 remaining
	msg = append(msg, 0xAA, 0xBB)

	m := mustUnpackErr(t, msg)
	if len(m.Extra) != 0 || m.IsEdns0() != nil {
		t.Fatalf("truncated OPT leaked into the message: %+v", m.Extra)
	}
}

// Unknown EDNS option codes are skipped by length: they must neither
// fail nor shift the position of the options and records behind them.
func TestUnpackUnknownEDNSOptionSkipped(t *testing.T) {
	msg := appendQuestion(wireHdr(1, 0, 0, 2), 1, "example", "com")

	// OPT RR: unknown option 0xF001 (3 bytes) followed by NSID (2 bytes).
	opt := []byte{0x00}
	opt = appendUint16(opt, 41)
	opt = appendUint16(opt, 4096)
	opt = appendUint32(opt, 0)
	opt = appendUint16(opt, 13) // Rdlength: 4+3 + 4+2
	opt = appendUint16(opt, 0xF001)
	opt = appendUint16(opt, 3)
	opt = append(opt, 1, 2, 3)
	opt = appendUint16(opt, 3) // NSID
	opt = appendUint16(opt, 2)
	opt = append(opt, 0xAA, 0xBB)
	msg = append(msg, opt...)

	// A TXT RR directly behind the OPT RR proves record positions are
	// undisturbed by the unknown option.
	txt := []byte{0x00}
	txt = appendUint16(txt, 16) // Type TXT
	txt = appendUint16(txt, 1)  // Class IN
	txt = appendUint32(txt, 60)
	txt = appendUint16(txt, 5) // Rdlength
	txt = append(txt, 3, 'f', 'o', 'o', 0)
	msg = append(msg, txt...)

	m := new(Msg)
	if err := m.Unpack(msg); err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	o := m.IsEdns0()
	if o == nil {
		t.Fatal("no OPT record unpacked")
	}
	if len(o.Option) != 2 {
		t.Fatalf("got %d options, want 2", len(o.Option))
	}
	local, ok := o.Option[0].(*EDNS0_LOCAL)
	if !ok || local.Code != 0xF001 || !bytes.Equal(local.Data, []byte{1, 2, 3}) {
		t.Fatalf("option[0] = %#v, want EDNS0_LOCAL 0xF001", o.Option[0])
	}
	nsid, ok := o.Option[1].(*EDNS0_NSID)
	if !ok || nsid.Nsid != "aabb" {
		t.Fatalf("option[1] = %#v, want EDNS0_NSID aabb", o.Option[1])
	}
	tr, ok := m.Extra[1].(*TXT)
	if !ok || len(tr.Txt) != 2 || tr.Txt[0] != "foo" {
		t.Fatalf("record behind OPT = %#v, want TXT foo", m.Extra[1])
	}
}

// On a TCP stream each message is framed by a two byte length prefix.
// A frame must be read at exactly its declared length: never less
// (short read) and never spilling into the next frame.
func TestTCPFramingBoundaries(t *testing.T) {
	one := appendQuestion(wireHdr(1, 0, 0, 0), 1, "one", "example")
	two := appendQuestion(wireHdr(1, 0, 0, 0), 1, "two", "example")
	binary.BigEndian.PutUint16(one[0:2], 1)
	binary.BigEndian.PutUint16(two[0:2], 2)

	frame := func(msg []byte) []byte {
		f := make([]byte, 2+len(msg))
		binary.BigEndian.PutUint16(f, uint16(len(msg)))
		copy(f[2:], msg)
		return f
	}

	// Both frames written as a single burst: the first read must consume
	// exactly the first frame, leaving the second intact.
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		server.Write(append(frame(one), frame(two)...))
	}()
	co := &Conn{Conn: client}
	m1, err := co.ReadMsg()
	if err != nil {
		t.Fatalf("first ReadMsg: %v", err)
	}
	m2, err := co.ReadMsg()
	if err != nil {
		t.Fatalf("second ReadMsg: %v", err)
	}
	if m1.Id != 1 || m2.Id != 2 {
		t.Fatalf("got ids %d,%d want 1,2 (frames bled into each other)", m1.Id, m2.Id)
	}

	// A frame whose declared length exceeds what the peer sends must
	// error on the short read instead of hanging or reading a next message.
	server2, client2 := net.Pipe()
	defer client2.Close()
	go func() {
		f := make([]byte, 2+4)
		binary.BigEndian.PutUint16(f, 100) // declares 100, sends 4
		server2.Write(f)
		server2.Close()
	}()
	if _, err := (&Conn{Conn: client2}).ReadMsg(); err == nil {
		t.Fatal("short TCP frame accepted")
	}

	// Same for the server side read path.
	server3, client3 := net.Pipe()
	defer client3.Close()
	go func() {
		f := make([]byte, 2+4)
		binary.BigEndian.PutUint16(f, 100)
		server3.Write(f)
		server3.Close()
	}()
	srv := &Server{}
	if _, err := srv.readTCP(client3, 0); err == nil {
		t.Fatal("short TCP frame accepted by server read path")
	}
}

// The combined stress fixture from the incident report: a question name
// with a compression pointer loop, an overlong name and a truncated EDNS
// additional section in a single message.
func TestUnpackCombinedMaliciousFixture(t *testing.T) {
	msg := wireHdr(1, 0, 0, 1)
	msg = append(msg, 0xC0, 0x0C) // qname: pointer to itself
	msg = appendUint16(msg, 1)
	msg = appendUint16(msg, 1)
	msg = append(msg, 0x00)     // OPT owner name
	msg = appendUint16(msg, 41) // Type OPT
	msg = appendUint16(msg, 4096)
	msg = appendUint32(msg, 0)
	msg = appendUint16(msg, 8)     // Rdlength
	msg = appendUint16(msg, 65000) // unknown option code
	msg = appendUint16(msg, 100)   // option length far beyond rdlength
	msg = append(msg, 1, 2, 3, 4)

	m := mustUnpackErr(t, msg)
	requireEmptyMsg(t, m)
}

// Parsing is read-only on the input and every Msg is independent:
// hammering Unpack from many goroutines with the malicious fixtures must
// be race-free and must not corrupt shared state.
func TestUnpackMaliciousConcurrent(t *testing.T) {
	loop := append(wireHdr(1, 0, 0, 0), 0xC0, 0x0C, 0, 1, 0, 1)
	long := appendQuestion(wireHdr(1, 0, 0, 0), 1,
		strings.Repeat("a", 63), strings.Repeat("a", 63),
		strings.Repeat("a", 63), strings.Repeat("a", 63))
	lying := appendARR(wireHdr(0, 0xFFFF, 0xFFFF, 0xFFFF))
	valid := appendQuestion(wireHdr(1, 1, 0, 0), 1, "example", "com")
	valid = appendARR(valid)
	fixtures := [][]byte{loop, long, lying, valid}

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				var m Msg
				_ = m.Unpack(fixtures[(g+i)%len(fixtures)])
				// Errors are fine; only panics and races fail this test.
				_, _, _ = UnpackDomainName(fixtures[(g+i+1)%len(fixtures)], 12)
			}
		}(g)
	}
	wg.Wait()
}
