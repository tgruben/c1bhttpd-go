package c1b

// Keyed, reversible scrambling of a client address.
//
// A four-round Feistel network over an even number of bits. The table uses
// it to spread addresses evenly over buckets while still being able to
// recover the address from a bucket position and a tag.

// Perm is a keyed permutation of a fixed-width integer.
type Perm struct {
	keys [4]uint64
	half uint32
}

func round(x, key uint64) uint64 {
	x += key
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// NewPerm builds a permutation over `bits` bits, which must be even and at
// most 62.
func NewPerm(bits uint32, keys [4]uint64) Perm {
	if bits%2 != 0 || bits < 2 || bits > 62 {
		panic("NewPerm: bits must be even and in 2..62")
	}
	return Perm{keys: keys, half: bits / 2}
}

func (p Perm) mask() uint64 {
	return (1 << p.half) - 1
}

// Apply permutes x.
func (p Perm) Apply(x uint64) uint64 {
	m := p.mask()
	l, r := x>>p.half, x&m
	for _, k := range p.keys {
		l, r = r, l^(round(r, k)&m)
	}
	return l<<p.half | r
}

// Invert undoes Apply.
func (p Perm) Invert(y uint64) uint64 {
	m := p.mask()
	l, r := y>>p.half, y&m
	for i := len(p.keys) - 1; i >= 0; i-- {
		l, r = r^(round(l, p.keys[i])&m), l
	}
	return l<<p.half | r
}
