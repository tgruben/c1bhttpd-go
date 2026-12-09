package c1b

import "encoding/binary"

// IPv4 and TCP headers: parsing with full validation, and building.

const (
	FIN byte = 0x01
	SYN byte = 0x02
	RST byte = 0x04
	PSH byte = 0x08
	ACK byte = 0x10
)

const protoTCP = 6

// Segment is a TCP segment, with the addresses from its IPv4 header. The
// payload aliases the packet it was parsed from.
type Segment struct {
	Src     uint32
	Dst     uint32
	Sport   uint16
	Dport   uint16
	Seq     uint32
	Ack     uint32
	Flags   byte
	Window  uint16
	Payload []byte
}

// Has reports whether the segment carries flag.
func (s *Segment) Has(flag byte) bool { return s.Flags&flag != 0 }

// SeqLen is the sequence space the segment occupies: payload, plus one each
// for SYN and FIN.
func (s *Segment) SeqLen() uint32 {
	n := uint32(len(s.Payload))
	if s.Has(SYN) {
		n++
	}
	if s.Has(FIN) {
		n++
	}
	return n
}

// checksum is the internet checksum over the concatenation of parts. Every
// part except the last must have even length.
func checksum(parts ...[]byte) uint16 {
	var sum uint32
	for _, p := range parts {
		for i := 0; i+1 < len(p); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(p[i:]))
		}
		if len(p)%2 == 1 {
			sum += uint32(p[len(p)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func pseudoHeader(src, dst uint32, tcpLen int) [12]byte {
	var p [12]byte
	binary.BigEndian.PutUint32(p[0:4], src)
	binary.BigEndian.PutUint32(p[4:8], dst)
	p[9] = protoTCP
	binary.BigEndian.PutUint16(p[10:12], uint16(tcpLen))
	return p
}

// ParseWire parses an IPv4 packet carrying TCP. It returns nil for anything
// that is malformed, fragmented, not TCP, or fails either checksum.
func ParseWire(buf []byte) *Segment {
	if len(buf) < 20 || buf[0]>>4 != 4 {
		return nil
	}
	ihl := int(buf[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(buf[2:4]))
	if ihl < 20 || total < ihl+20 || total > len(buf) {
		return nil
	}
	fragment := binary.BigEndian.Uint16(buf[6:8]) & 0x3fff
	if fragment != 0 || buf[9] != protoTCP || checksum(buf[:ihl]) != 0 {
		return nil
	}
	src := binary.BigEndian.Uint32(buf[12:16])
	dst := binary.BigEndian.Uint32(buf[16:20])
	tcp := buf[ihl:total]
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || dataOff > len(tcp) {
		return nil
	}
	ph := pseudoHeader(src, dst, len(tcp))
	if checksum(ph[:], tcp) != 0 {
		return nil
	}
	return &Segment{
		Src:     src,
		Dst:     dst,
		Sport:   binary.BigEndian.Uint16(tcp[0:2]),
		Dport:   binary.BigEndian.Uint16(tcp[2:4]),
		Seq:     binary.BigEndian.Uint32(tcp[4:8]),
		Ack:     binary.BigEndian.Uint32(tcp[8:12]),
		Flags:   tcp[13] & 0x1f,
		Window:  binary.BigEndian.Uint16(tcp[14:16]),
		Payload: tcp[dataOff:],
	}
}

// BuildWire builds an IPv4 packet for seg. mss, if nonzero, is sent as a TCP
// option and is only meaningful on a SYN.
func BuildWire(seg *Segment, mss uint16) []byte {
	tcpHdr := 20
	if mss != 0 {
		tcpHdr = 24
	}
	total := 20 + tcpHdr + len(seg.Payload)
	if total > 0xffff {
		panic("packet too large for IPv4")
	}
	p := make([]byte, total)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(total))
	p[6] = 0x40 // don't fragment
	p[8] = 64   // time to live
	p[9] = protoTCP
	binary.BigEndian.PutUint32(p[12:16], seg.Src)
	binary.BigEndian.PutUint32(p[16:20], seg.Dst)
	binary.BigEndian.PutUint16(p[10:12], checksum(p[:20]))

	t := p[20:]
	binary.BigEndian.PutUint16(t[0:2], seg.Sport)
	binary.BigEndian.PutUint16(t[2:4], seg.Dport)
	binary.BigEndian.PutUint32(t[4:8], seg.Seq)
	binary.BigEndian.PutUint32(t[8:12], seg.Ack)
	t[12] = byte(tcpHdr / 4 << 4)
	t[13] = seg.Flags
	binary.BigEndian.PutUint16(t[14:16], seg.Window)
	if mss != 0 {
		t[20] = 2
		t[21] = 4
		binary.BigEndian.PutUint16(t[22:24], mss)
	}
	copy(t[tcpHdr:], seg.Payload)
	ph := pseudoHeader(seg.Src, seg.Dst, len(t))
	binary.BigEndian.PutUint16(t[16:18], checksum(ph[:], t))
	return p
}
