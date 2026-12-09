package c1b

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func sample(t *testing.T, payload []byte) *Segment {
	t.Helper()
	return &Segment{
		Src:     0x0a000001,
		Dst:     0xc0a80102,
		Sport:   40000,
		Dport:   80,
		Seq:     0xdeadbeef,
		Ack:     0x01020304,
		Flags:   ACK | PSH,
		Window:  8192,
		Payload: payload,
	}
}

func segmentsEqual(a *Segment, b *Segment) bool {
	return a.Src == b.Src && a.Dst == b.Dst && a.Sport == b.Sport && a.Dport == b.Dport &&
		a.Seq == b.Seq && a.Ack == b.Ack && a.Flags == b.Flags && a.Window == b.Window &&
		bytes.Equal(a.Payload, b.Payload)
}

func TestChecksumMatchesRFC1071Example(t *testing.T) {
	data := []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}
	if got := checksum(data); got != 0xddf2^0xffff {
		t.Fatalf("got %04x", got)
	}
}

func TestBuildThenParseRoundTrips(t *testing.T) {
	for _, payload := range [][]byte{{}, []byte("x"), []byte("GET /alerts/OKC109 HTTP/1.1\r\n\r\n")} {
		seg := sample(t, payload)
		for _, mss := range []uint16{0, 1460} {
			got := ParseWire(BuildWire(seg, mss))
			if got == nil || !segmentsEqual(got, seg) {
				t.Fatalf("round trip failed for %q mss=%d: %+v", payload, mss, got)
			}
		}
	}
}

func TestRejectsCorruptionTruncationAndFragments(t *testing.T) {
	good := BuildWire(sample(t, []byte("hello")), 0)
	for i := range good {
		bad := append([]byte(nil), good...)
		bad[i] ^= 0x04
		if ParseWire(bad) != nil {
			t.Fatalf("flipped a bit in byte %d", i)
		}
	}
	for n := 0; n < len(good); n++ {
		if ParseWire(good[:n]) != nil {
			t.Fatalf("accepted a truncation to %d", n)
		}
	}
	frag := append([]byte(nil), good...)
	frag[6] = 0x20 // more fragments
	frag[10] = 0
	frag[11] = 0
	binary.BigEndian.PutUint16(frag[10:12], checksum(frag[:20]))
	if ParseWire(frag) != nil {
		t.Fatal("accepted a fragment")
	}
}
