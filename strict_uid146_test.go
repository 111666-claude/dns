package dns

// Tests for the optional strict decoding entry points added for untrusted
// input (UnpackDomainNameStrict / Msg.UnpackStrict). Helper and test names
// carry the uid146 prefix so this file never collides with task-provided
// verification tests.

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

func uid146U16(v uint16) []byte {
	return []byte{byte(v >> 8), byte(v)}
}

func uid146Hdr(qd, an, ns, ar uint16) []byte {
	h := make([]byte, headerSize)
	binary.BigEndian.PutUint16(h[0:2], 0x1461) // id
	binary.BigEndian.PutUint16(h[2:4], 0x8180) // QR RD RA
	binary.BigEndian.PutUint16(h[4:6], qd)
	binary.BigEndian.PutUint16(h[6:8], an)
	binary.BigEndian.PutUint16(h[8:10], ns)
	binary.BigEndian.PutUint16(h[10:12], ar)
	return h
}

// uid146Name appends a wire-format name (counted labels + root).
func uid146Name(t *testing.T, b []byte, labels ...string) []byte {
	t.Helper()
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			t.Fatalf("bad label length %d for %q", len(l), l)
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func uid146Question(t *testing.T, b []byte, name []byte, qtype uint16) []byte {
	b = append(b, name...)
	b = append(b, uid146U16(qtype)...)
	return append(b, uid146U16(ClassINET)...)
}

// The exact byte vectors from the task statement.
func TestUID146MandatedNameVectors(t *testing.T) {
	// c0 02 01 61 00 at offset 0 is a pointer at offset 0 jumping forward
	// to offset 2: strict mode must reject it.
	for _, name := range []string{"UnpackDomainNameStrict", "UnpackStrictDomainName"} {
		var got string
		var off int
		var err error
		switch name {
		case "UnpackDomainNameStrict":
			got, off, err = UnpackDomainNameStrict([]byte{0xc0, 0x02, 0x01, 0x61, 0x00}, 0)
		case "UnpackStrictDomainName":
			got, off, err = UnpackStrictDomainName([]byte{0xc0, 0x02, 0x01, 0x61, 0x00}, 0)
		}
		if err == nil {
			t.Fatalf("%s: forward pointer vector accepted (name=%q off=%d)", name, got, off)
		}
		if !errors.Is(err, ErrInvalidCompressionPointer) {
			t.Fatalf("%s: err = %v, want ErrInvalidCompressionPointer", name, err)
		}
	}

	// 01 61 00 c0 00 at offset 3 is a pointer at offset 3 back to the
	// legal "a" label at offset 0: it must decode to "a." with the offset
	// after the pointer (5).
	msg := []byte{0x01, 0x61, 0x00, 0xc0, 0x00}
	got, off, err := UnpackDomainNameStrict(msg, 3)
	if err != nil {
		t.Fatalf("backward pointer vector failed: %v", err)
	}
	if got != "a." {
		t.Fatalf("name = %q, want %q", got, "a.")
	}
	if off != len(msg) {
		t.Fatalf("offset = %d, want %d (after the pointer)", off, len(msg))
	}
}

func TestUID146StrictPointerRules(t *testing.T) {
	cases := []struct {
		label   string
		msg     []byte
		off     int
		want    string
		wantErr error
	}{
		{"root label", []byte{0x00}, 0, ".", nil},
		{"plain name", []byte{0x03, 'f', 'o', 'o', 0x00}, 0, "foo.", nil},
		{"single backward pointer to label",
			[]byte{0x01, 'a', 0x00, 0xc0, 0x00}, 3, "a.", nil},
		{"legal nested pointer chain",
			// 0: "a" root; 3: ptr -> 0; 5: ptr -> 3
			[]byte{0x01, 'a', 0x00, 0xc0, 0x00, 0xc0, 0x03}, 5, "a.", nil},
		{"backward pointer into earlier full name",
			// \x03foo\x00 at 0..4; pointer at 5 -> 0
			[]byte{0x03, 'f', 'o', 'o', 0x00, 0xc0, 0x00}, 5, "foo.", nil},

		{"self pointer", []byte{0xc0, 0x00}, 0, "", ErrInvalidCompressionPointer},
		{"forward pointer", []byte{0xc0, 0x02, 0x01, 'a', 0x00}, 0, "", ErrInvalidCompressionPointer},
		{"mutual cycle encoded as forward edges",
			[]byte{0xc0, 0x02, 0xc0, 0x00}, 0, "", ErrInvalidCompressionPointer},
		{"pointer target out of bounds", []byte{0xc0, 0xff}, 0, "", ErrBuf},
		{"truncated pointer second octet", []byte{0xc0}, 0, "", ErrBuf},
		{"truncated literal label", []byte{0x07, 'e', 'x'}, 0, "", ErrBuf},
		{"reserved type 0x80", []byte{0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x80}, 0, "", ErrRdata},
		{"reserved type 0x40", []byte{0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x40}, 0, "", ErrRdata},
		{"reserved type 0xBF", []byte{0xbf, 'a', 'b'}, 0, "", ErrRdata},
		{"offset past end", []byte{0x00}, 5, "", ErrBuf},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			got, off, err := UnpackDomainNameStrict(tc.msg, tc.off)
			if tc.wantErr != nil {
				if err == nil {
					t.Fatalf("expected error %v, got name=%q off=%d", tc.wantErr, got, off)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want errors.Is %v", err, tc.wantErr)
				}
				if off != len(tc.msg) {
					t.Fatalf("error offset = %d, want len(msg)=%d", off, len(tc.msg))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("name = %q, want %q", got, tc.want)
			}
		})
	}
}

// The lenient decoder must keep its historical forward-pointer behavior;
// the strict entry is opt-in.
func TestUID146LooseUnpackDomainNameStillLenient(t *testing.T) {
	msg := []byte{0xc0, 0x02, 0x01, 0x61, 0x00}
	name, off, err := UnpackDomainName(msg, 0)
	if err != nil {
		t.Fatalf("loose UnpackDomainName changed behavior: %v", err)
	}
	if name != "a." || off != 2 {
		t.Fatalf("loose decode = (%q, %d), want (a., 2)", name, off)
	}
}

// A legal compressed message built by Pack must strict-unpack identically.
func TestUID146PackSamplesStrictRoundTrip(t *testing.T) {
	sample := &Msg{
		MsgHdr: MsgHdr{
			Id:                 0x1461,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
		},
		Question: []Question{
			{Name: "a.example.org.", Qtype: TypeA, Qclass: ClassINET},
			{Name: "b.example.org.", Qtype: TypeNS, Qclass: ClassINET},
		},
		Answer: []RR{
			&A{
				Hdr: RR_Header{Name: "a.example.org.", Rrtype: TypeA, Class: ClassINET, Ttl: 300},
				A:   net.IPv4(192, 0, 2, 1),
			},
			&NS{
				Hdr: RR_Header{Name: "example.org.", Rrtype: TypeNS, Class: ClassINET, Ttl: 300},
				Ns:  "ns1.example.org.",
			},
			&MX{
				Hdr:        RR_Header{Name: "example.org.", Rrtype: TypeMX, Class: ClassINET, Ttl: 300},
				Preference: 10,
				Mx:         "mail.example.org.",
			},
			&CNAME{
				Hdr:    RR_Header{Name: "www.example.org.", Rrtype: TypeCNAME, Class: ClassINET, Ttl: 60},
				Target: "a.example.org.",
			},
			&PTR{
				Hdr: RR_Header{Name: "1.2.0.192.in-addr.arpa.", Rrtype: TypePTR, Class: ClassINET, Ttl: 300},
				Ptr: "host.example.org.",
			},
			&SOA{
				Hdr:     RR_Header{Name: "example.org.", Rrtype: TypeSOA, Class: ClassINET, Ttl: 3600},
				Ns:      "ns1.example.org.",
				Mbox:    "admin.example.org.",
				Serial:  1,
				Refresh: 7200,
				Retry:   3600,
				Expire:  1209600,
				Minttl:  300,
			},
			&TXT{
				Hdr: RR_Header{Name: "txt.example.org.", Rrtype: TypeTXT, Class: ClassINET, Ttl: 300},
				Txt: []string{"hello", "world"},
			},
		},
		Ns: []RR{
			&NS{
				Hdr: RR_Header{Name: "example.org.", Rrtype: TypeNS, Class: ClassINET, Ttl: 3600},
				Ns:  "ns2.example.org.",
			},
		},
		Extra: []RR{
			&OPT{
				Hdr: RR_Header{Name: ".", Rrtype: TypeOPT, Class: 1232, Ttl: 0},
			},
			&AAAA{
				Hdr:  RR_Header{Name: "a.example.org.", Rrtype: TypeAAAA, Class: ClassINET, Ttl: 300},
				AAAA: net.IPv6loopback,
			},
		},
	}

	for _, compress := range []bool{false, true} {
		sample.Compress = compress
		packed, err := sample.Pack()
		if err != nil {
			t.Fatalf("Compress=%v Pack failed: %v", compress, err)
		}

		strict := new(Msg)
		if err := strict.UnpackStrict(packed); err != nil {
			t.Fatalf("Compress=%v UnpackStrict failed on Pack sample: %v\n%x", compress, err, packed)
		}
		loose := new(Msg)
		if err := loose.Unpack(packed); err != nil {
			t.Fatalf("Compress=%v loose Unpack failed: %v", compress, err)
		}

		if len(strict.Question) != len(loose.Question) {
			t.Fatalf("question count strict=%d loose=%d", len(strict.Question), len(loose.Question))
		}
		for i := range loose.Question {
			if strict.Question[i] != loose.Question[i] {
				t.Fatalf("question %d mismatch: strict=%+v loose=%+v", i, strict.Question[i], loose.Question[i])
			}
		}
		for _, sec := range [][2]string{{"Answer", "Answer"}, {"Ns", "Ns"}, {"Extra", "Extra"}} {
			sr := uid146Section(strict, sec[0])
			lr := uid146Section(loose, sec[1])
			if len(sr) != len(lr) {
				t.Fatalf("%s count strict=%d loose=%d", sec[0], len(sr), len(lr))
			}
			for i := range lr {
				// OPT is a pseudo-section whose isDuplicate always reports
				// false; compare its rendered representation instead.
				if _, ok := lr[i].(*OPT); ok {
					if sr[i].String() != lr[i].String() {
						t.Fatalf("Compress=%v OPT[%d] mismatch:\nstrict: %v\nloose:  %v", compress, i, sr[i], lr[i])
					}
					continue
				}
				if !IsDuplicate(sr[i], lr[i]) {
					t.Fatalf("Compress=%v %s[%d] not equivalent:\nstrict: %v\nloose:  %v", compress, sec[0], i, sr[i], lr[i])
				}
			}
		}

		// The strict result must itself pack and strict-unpack again.
		repacked, err := strict.Pack()
		if err != nil {
			t.Fatalf("repack strict message failed: %v", err)
		}
		again := new(Msg)
		if err := again.UnpackStrict(repacked); err != nil {
			t.Fatalf("second strict unpack failed: %v", err)
		}
	}
}

func TestUID146StrictFramingAndTrailing(t *testing.T) {
	// Minimal valid query: header + "a." + A + IN.
	q := uid146Name(t, nil, "a")
	valid := uid146Hdr(1, 0, 0, 0)
	valid = uid146Question(t, valid, q, TypeA)

	m := new(Msg)
	if err := m.UnpackStrict(valid); err != nil {
		t.Fatalf("valid query rejected: %v", err)
	}
	if len(m.Question) != 1 || m.Question[0].Name != "a." || m.Question[0].Qtype != TypeA {
		t.Fatalf("unexpected question: %+v", m.Question)
	}

	// Trailing byte after the declared sections.
	trailing := append(append([]byte{}, valid...), 0x00)
	err := new(Msg).UnpackStrict(trailing)
	if !errors.Is(err, ErrTrailingData) {
		t.Fatalf("trailing bytes: err = %v, want ErrTrailingData", err)
	}

	// Header claims two questions but only one is present.
	badQd := uid146Hdr(2, 0, 0, 0)
	badQd = uid146Question(t, badQd, q, TypeA)
	if err := new(Msg).UnpackStrict(badQd); err == nil {
		t.Fatal("Qdcount=2 with one question must fail strict")
	}

	// Header claims an answer but the message ends after the question.
	badAn := uid146Hdr(1, 1, 0, 0)
	badAn = uid146Question(t, badAn, q, TypeA)
	if err := new(Msg).UnpackStrict(badAn); err == nil {
		t.Fatal("Ancount=1 without an RR must fail strict")
	}

	// Qdcount=0 but question bytes follow: they become trailing data.
	extraQ := uid146Hdr(0, 0, 0, 0)
	extraQ = uid146Question(t, extraQ, q, TypeA)
	if err := new(Msg).UnpackStrict(extraQ); !errors.Is(err, ErrTrailingData) {
		t.Fatalf("undeclared question bytes: err = %v, want ErrTrailingData", err)
	}

	// Header shorter than 12 bytes.
	if err := new(Msg).UnpackStrict([]byte{0, 1, 2}); err == nil {
		t.Fatal("truncated header must fail")
	}

	// Package-level constructor.
	pm, err := UnpackStrict(valid)
	if err != nil || pm == nil || len(pm.Question) != 1 {
		t.Fatalf("UnpackStrict() = (%v, %v)", pm, err)
	}
}

func TestUID146StrictRdataLengths(t *testing.T) {
	buildARR := func(rdlen uint16, rdata []byte) []byte {
		b := uid146Hdr(0, 1, 0, 0)
		b = append(b, 0x00) // root owner
		b = append(b, uid146U16(TypeA)...)
		b = append(b, uid146U16(ClassINET)...)
		b = append(b, uid146U32(300)...)
		b = append(b, uid146U16(rdlen)...)
		return append(b, rdata...)
	}

	// RDLENGTH claims 4 but only 2 RDATA bytes are present.
	overrun := buildARR(4, []byte{192, 0})
	if err := new(Msg).UnpackStrict(overrun); err == nil {
		t.Fatal("RDLENGTH overrunning message must fail")
	}

	// RDLENGTH claims 6 for an A record whose unpacker consumes exactly 4:
	// the leftover 2 bytes inside RDATA are a length mismatch.
	mismatch := buildARR(6, []byte{192, 0, 2, 1, 0, 0})
	if err := new(Msg).UnpackStrict(mismatch); err == nil {
		t.Fatal("RDLENGTH larger than consumed RDATA must fail")
	}

	// A well-formed A record with RDLENGTH 4 passes.
	good := buildARR(4, []byte{192, 0, 2, 1})
	m := new(Msg)
	if err := m.UnpackStrict(good); err != nil {
		t.Fatalf("well-formed A RR rejected: %v", err)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("Answer len = %d, want 1", len(m.Answer))
	}
	a, ok := m.Answer[0].(*A)
	if !ok || !a.A.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("bad A record: %+v", m.Answer[0])
	}
}

// A forward compression pointer inside RR RDATA must be rejected by the
// strict Msg path as well (the generated unpackers inherit the mode).
func TestUID146StrictRejectsForwardPointerInRdata(t *testing.T) {
	// Header: ANCOUNT=1. RR at offset 12: root owner + NS header (10 bytes),
	// RDLENGTH=5, RDATA at offset 23 = c0 19 01 61 00: pointer at 23 targets
	// offset 25 (the "a" label) which is forward of the pointer position.
	b := uid146Hdr(0, 1, 0, 0)
	b = append(b, 0x00)                        // 12: owner root
	b = append(b, uid146U16(TypeNS)...)        // 13-14
	b = append(b, uid146U16(ClassINET)...)     // 15-16
	b = append(b, uid146U32(300)...)           // 17-20
	b = append(b, uid146U16(5)...)             // 21-22 RDLENGTH
	b = append(b, 0xc0, 0x19, 0x01, 'a', 0x00) // 23-27 RDATA
	if len(b) != 28 {
		t.Fatalf("fixture length = %d, want 28", len(b))
	}
	err := new(Msg).UnpackStrict(b)
	if err == nil {
		t.Fatal("forward pointer inside NS RDATA accepted by UnpackStrict")
	}
	if !errors.Is(err, ErrInvalidCompressionPointer) {
		t.Fatalf("err = %v, want ErrInvalidCompressionPointer", err)
	}

	// The same bytes are still consumable by the lenient entry (it either
	// resolves the forward jump or reports the RDLENGTH mismatch, but the
	// strict-specific pointer rejection must not exist there).
	_ = new(Msg).Unpack(b)
}

// A failed strict decode must leave a reused Msg untouched, including its
// Compress setting and previously held sections.
func TestUID146StrictReuseAtomicity(t *testing.T) {
	old := &Msg{
		Compress: true,
		Question: []Question{{Name: "old.example.", Qtype: TypeA, Qclass: ClassINET}},
		Answer:   []RR{&A{Hdr: RR_Header{Name: "old.example.", Rrtype: TypeA, Class: ClassINET}, A: net.IPv4(1, 2, 3, 4)}},
	}
	oldQ := old.Question[0]
	oldAns := old.Answer[0]

	bad := uid146Hdr(1, 0, 0, 0)
	bad = uid146Question(t, bad, []byte{0xc0, 0x02, 0x01, 0x61, 0x00}, TypeA)

	if err := old.UnpackStrict(bad); err == nil {
		t.Fatal("expected strict failure on malformed reused message input")
	}
	if !old.Compress {
		t.Fatal("Compress setting was clobbered by failed strict decode")
	}
	if len(old.Question) != 1 || old.Question[0] != oldQ {
		t.Fatalf("Question polluted after failed decode: %+v", old.Question)
	}
	if len(old.Answer) != 1 || old.Answer[0] != oldAns {
		t.Fatalf("Answer polluted after failed decode: %+v", old.Answer)
	}
	if old.Question[0].Name != "old.example." {
		t.Fatalf("old question name changed to %q", old.Question[0].Name)
	}

	// A later valid decode into the same reused Msg replaces everything and
	// preserves Compress.
	goodQ := uid146Name(t, nil, "fresh", "example")
	good := uid146Hdr(1, 0, 0, 0)
	good = uid146Question(t, good, goodQ, TypeAAAA)
	if err := old.UnpackStrict(good); err != nil {
		t.Fatalf("valid decode into reused Msg failed: %v", err)
	}
	if !old.Compress {
		t.Fatal("Compress setting lost after successful decode")
	}
	if len(old.Question) != 1 || old.Question[0].Name != "fresh.example." || old.Question[0].Qtype != TypeAAAA {
		t.Fatalf("reused Msg not replaced correctly: %+v", old.Question)
	}
	if len(old.Answer) != 0 {
		t.Fatalf("old Answer section should be gone, got %d", len(old.Answer))
	}
}

// Strict decoding must be safe for concurrent use of independent messages:
// the mode lives on per-record headers, not in package globals.
func TestUID146StrictConcurrent(t *testing.T) {
	q := uid146Name(t, nil, "concurrent", "example")
	msg := uid146Hdr(1, 0, 0, 0)
	msg = uid146Question(t, msg, q, TypeA)
	done := make(chan struct{})
	selfPtr := []byte{0xc0, 0x00}
	for i := 0; i < 16; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 50; j++ {
				m := new(Msg)
				if err := m.UnpackStrict(msg); err != nil {
					t.Errorf("valid msg strict unpack failed: %v", err)
					return
				}
				if _, _, err := UnpackDomainNameStrict(selfPtr, 0); !errors.Is(err, ErrInvalidCompressionPointer) {
					t.Errorf("self-pointer err = %v", err)
					return
				}
				if _, _, err := UnpackDomainNameStrict(msg[12:], 0); err != nil {
					// msg[12:] starts with the well-formed question name and
					// the name itself terminates before the qtype/class.
					t.Errorf("question name slice failed: %v", err)
					return
				}
			}
		}(i)
	}
	for i := 0; i < 16; i++ {
		<-done
	}
}

// Exercises every generated name-dispatch path under strict decoding:
// plain domain fields, the []domain-name HIP rendezvous servers and the
// IPSECKEY/AMTRELAY host gateway helper. All pointers come from Pack and are
// backward-legal, so strict and loose decoding must agree.
func TestUID146StrictSpecialNamePaths(t *testing.T) {
	sample := &Msg{
		MsgHdr: MsgHdr{Id: 0x1462, Response: true},
		Answer: []RR{
			&HIP{
				Hdr:                RR_Header{Name: "hip.example.org.", Rrtype: TypeHIP, Class: ClassINET, Ttl: 300},
				PublicKeyAlgorithm: 1,
				RendezvousServers:  []string{"rv1.example.org.", "rv2.example.org."},
			},
			&IPSECKEY{
				Hdr:         RR_Header{Name: "ipsec.example.org.", Rrtype: TypeIPSECKEY, Class: ClassINET, Ttl: 300},
				Precedence:  10,
				GatewayType: IPSECGatewayHost,
				Algorithm:   1,
				GatewayHost: "gw.example.org.",
			},
			&AMTRELAY{
				Hdr:         RR_Header{Name: "amt.example.org.", Rrtype: TypeAMTRELAY, Class: ClassINET, Ttl: 300},
				Precedence:  5,
				GatewayType: AMTRELAYHost,
				GatewayHost: "relay.example.org.",
			},
			&RRSIG{
				Hdr:         RR_Header{Name: "signed.example.org.", Rrtype: TypeRRSIG, Class: ClassINET, Ttl: 300},
				TypeCovered: TypeA,
				Algorithm:   RSASHA256,
				Labels:      2,
				SignerName:  "signer.example.org.",
			},
			&NSEC{
				Hdr:        RR_Header{Name: "nsec.example.org.", Rrtype: TypeNSEC, Class: ClassINET, Ttl: 300},
				NextDomain: "next.example.org.",
				TypeBitMap: []uint16{TypeA, TypeNS},
			},
		},
	}
	sample.Compress = true
	packed, err := sample.Pack()
	if err != nil {
		t.Fatalf("Pack failed: %v", err)
	}

	strict := new(Msg)
	if err := strict.UnpackStrict(packed); err != nil {
		t.Fatalf("UnpackStrict failed on special name records: %v\n%x", err, packed)
	}
	loose := new(Msg)
	if err := loose.Unpack(packed); err != nil {
		t.Fatalf("loose Unpack failed: %v", err)
	}
	if len(strict.Answer) != len(loose.Answer) {
		t.Fatalf("answer count strict=%d loose=%d", len(strict.Answer), len(loose.Answer))
	}
	for i := range loose.Answer {
		if !IsDuplicate(strict.Answer[i], loose.Answer[i]) {
			t.Fatalf("record %d differs:\nstrict: %v\nloose:  %v", i, strict.Answer[i], loose.Answer[i])
		}
	}

	hip := strict.Answer[0].(*HIP)
	if len(hip.RendezvousServers) != 2 || hip.RendezvousServers[0] != "rv1.example.org." || hip.RendezvousServers[1] != "rv2.example.org." {
		t.Fatalf("HIP rendezvous servers wrong: %+v", hip.RendezvousServers)
	}
	ipsec := strict.Answer[1].(*IPSECKEY)
	if ipsec.GatewayHost != "gw.example.org." {
		t.Fatalf("IPSECKEY gateway = %q", ipsec.GatewayHost)
	}
	amt := strict.Answer[2].(*AMTRELAY)
	if amt.GatewayHost != "relay.example.org." {
		t.Fatalf("AMTRELAY gateway = %q", amt.GatewayHost)
	}
	rrsig := strict.Answer[3].(*RRSIG)
	if rrsig.SignerName != "signer.example.org." {
		t.Fatalf("RRSIG signer = %q", rrsig.SignerName)
	}
	nsec := strict.Answer[4].(*NSEC)
	if nsec.NextDomain != "next.example.org." || len(nsec.TypeBitMap) != 2 {
		t.Fatalf("NSEC decoded wrong: %+v", nsec)
	}
}

func uid146Section(m *Msg, name string) []RR {
	switch name {
	case "Answer":
		return m.Answer
	case "Ns":
		return m.Ns
	case "Extra":
		return m.Extra
	}
	return nil
}

func uid146U32(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}
