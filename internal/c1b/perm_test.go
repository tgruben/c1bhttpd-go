package c1b

import "testing"

func TestPermRoundTripsAndIsAPermutation(t *testing.T) {
	p := NewPerm(16, [4]uint64{1, 2, 3, 4})
	seen := make([]bool, 1<<16)
	for x := range uint64(1 << 16) {
		y := p.Apply(x)
		if p.Invert(y) != x {
			t.Fatalf("invert(apply(%d)) != %d", x, x)
		}
		if seen[y] {
			t.Fatalf("%d is a duplicate image", y)
		}
		seen[y] = true
	}
	p = NewPerm(48, [4]uint64{9, 8, 7, 6})
	for i := range uint64(100_000) {
		x := i * 0x9e3779b97f4a7c15 >> 16
		if p.Invert(p.Apply(x)) != x {
			t.Fatalf("invert(apply(%d)) != %d", x, x)
		}
	}
}

func TestSipHash24ReferenceVector(t *testing.T) {
	// From the SipHash paper: key 00..0f, message 00..0e.
	key := [2]uint64{0x0706050403020100, 0x0f0e0d0c0b0a0908}
	msg := make([]byte, 15)
	for i := range msg {
		msg[i] = byte(i)
	}
	if got := SipHash24(key, msg); got != 0xa129ca6149be45e5 {
		t.Fatalf("got %016x", got)
	}
}
