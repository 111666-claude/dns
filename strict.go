package dns

// Strict decoding entry points for untrusted input.
//
// The historical Unpack/UnpackDomainName path is intentionally lenient: it
// follows compression pointers that jump forward in the packet and keeps
// decoding after some malformed constructs. The strict entry points in this
// file enforce the RFC 1035 compression rules (pointers only reference
// earlier labels), hard bounds and label-type checks, exact section and
// RDLENGTH consumption, and absence of trailing bytes. Msg.UnpackStrict
// decodes into a temporary Msg and commits the result only after the whole
// message is accepted, so a failed strict decode never pollutes a reused
// Msg. The original Unpack behavior is unchanged.

import (
	"fmt"
	"net"
)

// ErrTrailingData is returned by Msg.UnpackStrict when the wire message
// contains bytes after the end of the four sections declared by the header
// counts. The lenient Msg.Unpack ignores such trailing bytes.
var ErrTrailingData error = &Error{err: "trailing data after message"}

// ErrInvalidCompressionPointer is returned by the strict domain name decoder
// when a compression pointer does not reference an earlier, in-bounds label
// sequence: a forward or self reference, a pointer chain cycle, an
// out-of-bounds target, or a reserved label type.
var ErrInvalidCompressionPointer error = &Error{err: "invalid compression pointer"}

// UnpackDomainNameStrict unpacks a domain name from msg at offset using the
// strict rules for untrusted input.
//
// In addition to the counted-label decoding of UnpackDomainName it requires
// every compression pointer to point at a label at a strictly earlier offset
// in msg. Pointer chains therefore move monotonically backwards and cannot
// cycle; forward jumps (including a pointer at offset 0 targeting a later
// label), self pointers and cycles are rejected deterministically. Out of
// bounds reads and the reserved label types with top two bits 01 or 10 are
// rejected as well. Legal nested pointer chains and ordinary (uncompressed)
// names decode to the same presentation string as with UnpackDomainName.
//
// The returned offset follows the UnpackDomainName convention: it is the
// offset immediately after the first compression pointer found, or after the
// root label when the name contains no pointer. On error the returned name
// is empty and the offset is len(msg).
func UnpackDomainNameStrict(msg []byte, off int) (string, int, error) {
	if off < 0 || off > len(msg) {
		return "", len(msg), ErrBuf
	}

	s := make([]byte, 0, maxDomainNamePresentationLength)
	off1 := 0
	lenmsg := len(msg)
	budget := maxDomainNameWireOctets
	ptr := 0 // number of pointers followed
Loop:
	for {
		if off >= lenmsg {
			return "", lenmsg, ErrBuf
		}
		c := int(msg[off])
		ptrPos := off // offset of this length/pointer octet
		off++
		switch c & 0xC0 {
		case 0x00:
			if c == 0x00 {
				// end of name
				break Loop
			}
			// literal string
			if off+c > lenmsg {
				return "", lenmsg, ErrBuf
			}
			budget -= c + 1 // +1 for the label separator
			if budget <= 0 {
				return "", lenmsg, ErrLongDomain
			}
			for _, b := range msg[off : off+c] {
				if isDomainNameLabelSpecial(b) {
					s = append(s, '\\', b)
				} else if b < ' ' || b > '~' {
					s = append(s, escapeByte(b)...)
				} else {
					s = append(s, b)
				}
			}
			s = append(s, '.')
			off += c
		case 0xC0:
			// compression pointer
			if off >= lenmsg {
				return "", lenmsg, ErrBuf
			}
			c1 := msg[off]
			off++
			if ptr == 0 {
				// Location after the first pointer, i.e. where the next
				// record in the enclosing message continues.
				off1 = off
			}
			ptr++
			if ptr > maxCompressionPointers {
				return "", lenmsg, &Error{err: "too many compression pointers"}
			}
			target := (c^0xC0)<<8 | int(c1)
			if target >= lenmsg {
				return "", lenmsg, ErrBuf
			}
			// Strict rule: a pointer must reference an earlier position in
			// the packet. This rejects forward jumps and self pointers and
			// makes every followed chain strictly decrease its offset, so
			// cycles are impossible rather than merely bounded.
			if target >= ptrPos {
				return "", lenmsg, fmt.Errorf("%w: pointer at offset %d references offset %d",
					ErrInvalidCompressionPointer, ptrPos, target)
			}
			off = target
		default:
			// 0x80 and 0x40 are reserved label types.
			return "", lenmsg, ErrRdata
		}
	}
	if ptr == 0 {
		off1 = off
	}
	if len(s) == 0 {
		return ".", off1, nil
	}
	return string(s), off1, nil
}

// UnpackStrictDomainName is an alias for UnpackDomainNameStrict.
func UnpackStrictDomainName(msg []byte, off int) (string, int, error) {
	return UnpackDomainNameStrict(msg, off)
}

// unpackDomainName dispatches generated RR unpack code to the strict or the
// lenient domain name decoder according to the header's decode mode. The
// zero value of strictNames preserves the historical UnpackDomainName
// behavior for every existing call path.
func (h *RR_Header) unpackDomainName(msg []byte, off int) (string, int, error) {
	if h != nil && h.strictNames {
		return UnpackDomainNameStrict(msg, off)
	}
	return UnpackDomainName(msg, off)
}

// unpackDataDomainNames is the strict/lenient dispatch for the
// []domain-name RDATA fields emitted by the generator.
func (h *RR_Header) unpackDataDomainNames(msg []byte, off, end int) ([]string, int, error) {
	if h == nil || !h.strictNames {
		return unpackDataDomainNames(msg, off, end)
	}
	if end > len(msg) {
		return nil, len(msg), &Error{err: "overflow unpacking domain names"}
	}
	var servers []string
	for off < end {
		s, next, err := UnpackDomainNameStrict(msg, off)
		if err != nil {
			return servers, len(msg), err
		}
		servers = append(servers, s)
		off = next
	}
	return servers, off, nil
}

// unpackIPSECGateway is the strict/lenient dispatch for the gateway field of
// IPSECKEY and AMTRELAY records.
func (h *RR_Header) unpackIPSECGateway(msg []byte, off int, gatewayType uint8) (net.IP, string, int, error) {
	if h == nil || !h.strictNames {
		return unpackIPSECGateway(msg, off, gatewayType)
	}

	var retAddr net.IP
	var retString string
	var err error
	switch gatewayType {
	case IPSECGatewayNone: // do nothing
	case IPSECGatewayIPv4:
		retAddr, off, err = unpackDataA(msg, off)
	case IPSECGatewayIPv6:
		retAddr, off, err = unpackDataAAAA(msg, off)
	case IPSECGatewayHost:
		retString, off, err = UnpackDomainNameStrict(msg, off)
	}
	return retAddr, retString, off, err
}

// unpackHeaderStrict unpacks an RR header like unpackHeader, but resolves the
// owner name with the strict decoder and marks the header so that the
// generated RDATA unpackers use strict name decoding as well.
func unpackHeaderStrict(msg []byte, off int) (hdr RR_Header, off1 int, truncmsg []byte, err error) {
	hdr = RR_Header{strictNames: true}

	hdr.Name, off, err = UnpackDomainNameStrict(msg, off)
	if err != nil {
		return hdr, len(msg), msg, err
	}
	hdr.Rrtype, off, err = unpackUint16(msg, off)
	if err != nil {
		return hdr, len(msg), msg, err
	}
	hdr.Class, off, err = unpackUint16(msg, off)
	if err != nil {
		return hdr, len(msg), msg, err
	}
	hdr.Ttl, off, err = unpackUint32(msg, off)
	if err != nil {
		return hdr, len(msg), msg, err
	}
	hdr.Rdlength, off, err = unpackUint16(msg, off)
	if err != nil {
		return hdr, len(msg), msg, err
	}
	msg, err = truncateMsgFromRdlength(msg, off, hdr.Rdlength)
	return hdr, off, msg, err
}

// unpackQuestionStrict unpacks a question with the strict domain name decoder
// and requires the full QTYPE and QCLASS fields (the lenient question
// unpacker tolerates a truncated tail).
func unpackQuestionStrict(msg []byte, off int) (Question, int, error) {
	var q Question
	name, off, err := UnpackDomainNameStrict(msg, off)
	if err != nil {
		return q, off, fmt.Errorf("bad question name: %w", err)
	}
	q.Name = name
	q.Qtype, off, err = unpackUint16(msg, off)
	if err != nil {
		return q, off, fmt.Errorf("bad question qtype: %w", err)
	}
	q.Qclass, off, err = unpackUint16(msg, off)
	if err != nil {
		return q, off, fmt.Errorf("bad question qclass: %w", err)
	}
	return q, off, nil
}

// unpackRRStrict unpacks one RR with a strictly decoded owner name and RDATA
// names. RDLENGTH and the exact consumed RDATA length are enforced by
// UnpackRRWithHeader.
func unpackRRStrict(msg []byte, off int) (RR, int, error) {
	h, off, truncmsg, err := unpackHeaderStrict(msg, off)
	if err != nil {
		return nil, len(msg), err
	}
	return UnpackRRWithHeader(h, truncmsg, off)
}

// unpackRRsliceStrict unpacks exactly l RRs, unlike the lenient slice helper
// which tolerates a lying count and stops early.
func unpackRRsliceStrict(l int, msg []byte, off int) ([]RR, int, error) {
	var dst []RR
	// Do not pre-allocate from l: the count is attacker controlled.
	for i := 0; i < l; i++ {
		start := off
		r, next, err := unpackRRStrict(msg, off)
		if err != nil {
			return nil, len(msg), err
		}
		if next == start {
			// Offset does not advance: the declared count is a lie.
			return nil, len(msg), &Error{err: "strict unpack: record offset did not advance"}
		}
		dst = append(dst, r)
		off = next
	}
	return dst, off, nil
}

// unpackStrict is the strict counterpart of Msg.unpack. It decodes into the
// receiver and is only called on a temporary Msg by Msg.UnpackStrict.
func (dns *Msg) unpackStrict(msg []byte) error {
	dh, off, err := unpackMsgHdr(msg, 0)
	if err != nil {
		return err
	}
	dns.setHdr(dh)

	// The header counts are attacker controlled; parse exactly the declared
	// number of entries and let any truncation or length mismatch fail.
	dns.Question = nil
	for i := 0; i < int(dh.Qdcount); i++ {
		q, next, err := unpackQuestionStrict(msg, off)
		if err != nil {
			return err
		}
		if next == off {
			return &Error{err: "strict unpack: question offset did not advance"}
		}
		dns.Question = append(dns.Question, q)
		off = next
	}

	dns.Answer, off, err = unpackRRsliceStrict(int(dh.Ancount), msg, off)
	if err != nil {
		return err
	}
	dns.Ns, off, err = unpackRRsliceStrict(int(dh.Nscount), msg, off)
	if err != nil {
		return err
	}
	dns.Extra, off, err = unpackRRsliceStrict(int(dh.Arcount), msg, off)
	if err != nil {
		return err
	}

	// Every byte of the message must belong to one of the declared sections.
	if off != len(msg) {
		return ErrTrailingData
	}

	// Set extended Rcode when an OPT record is present, mirroring Unpack.
	if opt := dns.IsEdns0(); opt != nil {
		dns.Rcode |= opt.ExtendedRcode()
	}
	return nil
}

// UnpackStrict unpacks a binary message into dns using strict validation for
// input from untrusted peers.
//
// Compared with Unpack it additionally:
//   - resolves every domain name (question names, RR owner names and names
//     inside RDATA) with UnpackDomainNameStrict, so compression pointers may
//     only reference earlier labels; loops, out-of-bounds targets and
//     reserved label types are errors;
//   - parses exactly the QDCOUNT, ANCOUNT, NSCOUNT and ARCOUNT records
//     declared in the header and verifies each RDATA field against its
//     RDLENGTH;
//   - rejects bytes left after the final section with ErrTrailingData.
//
// The decode happens into a temporary Msg and is committed to dns only after
// the whole message is accepted. On error dns is left exactly as it was
// before the call, so a reused Msg never carries partial results or polluted
// state. The lenient Unpack behavior is unchanged.
func (dns *Msg) UnpackStrict(msg []byte) error {
	tmp := new(Msg)
	if err := tmp.unpackStrict(msg); err != nil {
		return err
	}
	// Commit the decoded message while preserving the caller's Compress
	// setting, which Unpack also leaves untouched.
	compress := dns.Compress
	*dns = *tmp
	dns.Compress = compress
	return nil
}

// UnpackStrict decodes msg into a new Msg using the strict rules of
// Msg.UnpackStrict. On failure it returns nil and the error.
func UnpackStrict(msg []byte) (*Msg, error) {
	m := new(Msg)
	if err := m.UnpackStrict(msg); err != nil {
		return nil, err
	}
	return m, nil
}
