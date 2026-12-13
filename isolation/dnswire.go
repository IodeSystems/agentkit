package isolation

// The DNS wire format (RFC 1035 §4), as much of it as the box's filtering
// resolver needs (dnsguard.go), on the standard library: the module takes
// no third-party dependency, so no miekg/dns.
//
// What it reads is from the BOX: every query is hostile input. So the
// parser is bounded everywhere it could be made to loop or allocate:
// a message is at most dnsMaxMsg bytes, a compression pointer must point
// strictly BACKWARD of the name it is in (a loop is impossible, not
// merely counted), a name is at most 255 bytes and 127 labels, a message
// at most dnsMaxRRs records. Anything else is an error and the packet is
// dropped (FuzzDNSParse holds it to that: no panic, no hang, whatever the
// bytes).
//
// What it writes is only what the resolver answers with: a header, the
// question as asked, and answer records with their names written out in
// full (never compressed: a record copied from an upstream answer would
// carry pointers into THAT message). A CNAME's target is decoded and
// written out the same way; other rdata is copied as it came.

import (
	"encoding/binary"
	"errors"
	"strings"
)

const (
	dnsMaxMsg  = 65535
	dnsMaxRRs  = 512
	dnsMaxName = 255

	dnsTypeA     = 1
	dnsTypeNS    = 2
	dnsTypeCNAME = 5
	dnsTypeSOA   = 6
	dnsTypePTR   = 12
	dnsTypeMX    = 15
	dnsTypeTXT   = 16
	dnsTypeAAAA  = 28
	dnsTypeOPT   = 41
	dnsTypeIXFR  = 251
	dnsTypeAXFR  = 252
	dnsTypeANY   = 255

	dnsClassIN = 1

	dnsRcodeOK       = 0
	dnsRcodeFormErr  = 1
	dnsRcodeServFail = 2
	dnsRcodeNXDomain = 3
	dnsRcodeNotImp   = 4
	dnsRcodeRefused  = 5
)

var errDNSMalformed = errors.New("isolation: malformed DNS message")

// dnsHeader is a message's fixed 12 bytes.
type dnsHeader struct {
	ID             uint16
	Flags          uint16
	QD, AN, NS, AR uint16
}

func (h dnsHeader) qr() bool    { return h.Flags&0x8000 != 0 }
func (h dnsHeader) opcode() int { return int(h.Flags>>11) & 0xf }
func (h dnsHeader) tc() bool    { return h.Flags&0x0200 != 0 }
func (h dnsHeader) rd() bool    { return h.Flags&0x0100 != 0 }
func (h dnsHeader) rcode() int  { return int(h.Flags & 0xf) }

// dnsQuestion is one question: the name lowercased, no trailing dot ("" is
// the root).
type dnsQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

// dnsRR is one resource record. Data is the rdata as it came, except that a
// CNAME's Target is decoded (its rdata may hold pointers).
type dnsRR struct {
	Name   string
	Type   uint16
	Class  uint16
	TTL    uint32
	Data   []byte
	Target string // CNAME only
}

// dnsMsg is a parsed message: the header, its one question, and the answer
// section. Authority and additional records are parsed (so a malformed
// tail is caught) and kept only as a count.
type dnsMsg struct {
	Header   dnsHeader
	Question dnsQuestion
	Answers  []dnsRR
	// UDPSize is the requester's EDNS0 payload size (an OPT record in the
	// additional section), 0 when it sent none.
	UDPSize int
}

// parseDNS parses a message with exactly one question.
func parseDNS(b []byte) (*dnsMsg, error) {
	if len(b) < 12 || len(b) > dnsMaxMsg {
		return nil, errDNSMalformed
	}
	h := dnsHeader{
		ID: binary.BigEndian.Uint16(b[0:]), Flags: binary.BigEndian.Uint16(b[2:]),
		QD: binary.BigEndian.Uint16(b[4:]), AN: binary.BigEndian.Uint16(b[6:]),
		NS: binary.BigEndian.Uint16(b[8:]), AR: binary.BigEndian.Uint16(b[10:]),
	}
	if h.QD != 1 || int(h.AN)+int(h.NS)+int(h.AR) > dnsMaxRRs {
		return nil, errDNSMalformed
	}
	m := &dnsMsg{Header: h}
	off := 12
	name, off, err := readName(b, off)
	if err != nil {
		return nil, err
	}
	if off+4 > len(b) {
		return nil, errDNSMalformed
	}
	m.Question = dnsQuestion{Name: name, Type: binary.BigEndian.Uint16(b[off:]), Class: binary.BigEndian.Uint16(b[off+2:])}
	off += 4
	for i := 0; i < int(h.AN)+int(h.NS)+int(h.AR); i++ {
		var rr dnsRR
		if rr, off, err = readRR(b, off); err != nil {
			return nil, err
		}
		switch {
		case i < int(h.AN):
			m.Answers = append(m.Answers, rr)
		case i >= int(h.AN)+int(h.NS) && rr.Type == dnsTypeOPT:
			m.UDPSize = int(rr.Class)
		}
	}
	return m, nil
}

func readRR(b []byte, off int) (dnsRR, int, error) {
	var rr dnsRR
	var err error
	if rr.Name, off, err = readName(b, off); err != nil {
		return rr, 0, err
	}
	if off+10 > len(b) {
		return rr, 0, errDNSMalformed
	}
	rr.Type = binary.BigEndian.Uint16(b[off:])
	rr.Class = binary.BigEndian.Uint16(b[off+2:])
	rr.TTL = binary.BigEndian.Uint32(b[off+4:])
	n := int(binary.BigEndian.Uint16(b[off+8:]))
	off += 10
	if off+n > len(b) {
		return rr, 0, errDNSMalformed
	}
	rr.Data = b[off : off+n]
	if rr.Type == dnsTypeCNAME && rr.Class == dnsClassIN {
		t, end, err := readName(b, off)
		if err != nil || end != off+n {
			return rr, 0, errDNSMalformed
		}
		rr.Target = t
	}
	return rr, off + n, nil
}

// readName reads the name at off and returns it (lowercase, dotted, no
// trailing dot) and the offset just after it in the message (after the
// first pointer, when it has one). A pointer must point before the start
// of the label run it ends, so each jump moves strictly backward: the
// walk ends in at most len(b) steps whatever the bytes.
func readName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	end := -1
	labels := 0
	start := off // the lowest offset a pointer may NOT reach
	for {
		if off >= len(b) {
			return "", 0, errDNSMalformed
		}
		c := int(b[off])
		switch c & 0xc0 {
		case 0x00:
			if c == 0 {
				if end < 0 {
					end = off + 1
				}
				return sb.String(), end, nil
			}
			if off+1+c > len(b) {
				return "", 0, errDNSMalformed
			}
			labels++
			if labels > 127 || sb.Len()+c+1 > dnsMaxName {
				return "", 0, errDNSMalformed
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			for _, ch := range b[off+1 : off+1+c] {
				if ch >= 'A' && ch <= 'Z' {
					ch += 'a' - 'A'
				}
				// A dot or a control byte inside a label would make two
				// names read the same: refused.
				if ch == '.' || ch < 0x21 || ch > 0x7e {
					return "", 0, errDNSMalformed
				}
				sb.WriteByte(ch)
			}
			off += 1 + c
		case 0xc0:
			if off+1 >= len(b) {
				return "", 0, errDNSMalformed
			}
			ptr := int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
			if ptr >= start {
				return "", 0, errDNSMalformed
			}
			if end < 0 {
				end = off + 2
			}
			off, start = ptr, ptr
		default:
			return "", 0, errDNSMalformed // 0x40, 0x80: extended label types
		}
	}
}

// appendName writes name in full (no compression).
func appendName(b []byte, name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if len(name) > dnsMaxName-2 {
		return nil, errDNSMalformed
	}
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			if l == "" || len(l) > 63 {
				return nil, errDNSMalformed
			}
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
	}
	return append(b, 0), nil
}

// buildDNS writes a response to q: id and RD from it, QR and RA set, the
// rcode, q's question, and answers. tc sets the truncation bit.
func buildDNS(q *dnsMsg, rcode int, answers []dnsRR, tc bool) ([]byte, error) {
	flags := uint16(0x8000) | uint16(0x0080) | uint16(rcode&0xf) // QR, RA
	if q.Header.rd() {
		flags |= 0x0100
	}
	if tc {
		flags |= 0x0200
	}
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:], q.Header.ID)
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint16(b[4:], 1)
	binary.BigEndian.PutUint16(b[6:], uint16(len(answers)))
	var err error
	if b, err = appendName(b, q.Question.Name); err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, q.Question.Type)
	b = binary.BigEndian.AppendUint16(b, q.Question.Class)
	for _, rr := range answers {
		if b, err = appendRR(b, rr); err != nil {
			return nil, err
		}
	}
	if len(b) > dnsMaxMsg {
		return nil, errDNSMalformed
	}
	return b, nil
}

func appendRR(b []byte, rr dnsRR) ([]byte, error) {
	var err error
	if b, err = appendName(b, rr.Name); err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, rr.Type)
	b = binary.BigEndian.AppendUint16(b, rr.Class)
	b = binary.BigEndian.AppendUint32(b, rr.TTL)
	data := rr.Data
	if rr.Type == dnsTypeCNAME && rr.Class == dnsClassIN {
		if data, err = appendName(nil, rr.Target); err != nil {
			return nil, err
		}
	}
	if len(data) > 0xffff {
		return nil, errDNSMalformed
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...), nil
}

// dnsTypeName is a qtype as an event names it.
func dnsTypeName(t uint16) string {
	switch t {
	case dnsTypeA:
		return "A"
	case dnsTypeNS:
		return "NS"
	case dnsTypeCNAME:
		return "CNAME"
	case dnsTypeSOA:
		return "SOA"
	case dnsTypePTR:
		return "PTR"
	case dnsTypeMX:
		return "MX"
	case dnsTypeTXT:
		return "TXT"
	case dnsTypeAAAA:
		return "AAAA"
	case 33:
		return "SRV"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	case dnsTypeIXFR:
		return "IXFR"
	case dnsTypeAXFR:
		return "AXFR"
	case dnsTypeANY:
		return "ANY"
	}
	return "TYPE" + itoa(int(t))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d [20]byte
	i := len(d)
	for n > 0 {
		i--
		d[i] = byte('0' + n%10)
		n /= 10
	}
	return string(d[i:])
}
