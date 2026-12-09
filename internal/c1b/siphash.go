package c1b

// SipHash-2-4, the keyed hash behind SYN cookies.

func rotl(x uint64, b uint) uint64 {
	return x<<b | x>>(64-b)
}

func sipround(v *[4]uint64) {
	v[0] += v[1]
	v[1] = rotl(v[1], 13) ^ v[0]
	v[0] = rotl(v[0], 32)
	v[2] += v[3]
	v[3] = rotl(v[3], 16) ^ v[2]
	v[0] += v[3]
	v[3] = rotl(v[3], 21) ^ v[0]
	v[2] += v[1]
	v[1] = rotl(v[1], 17) ^ v[2]
	v[2] = rotl(v[2], 32)
}

// SipHash24 hashes data under the given 128-bit key.
func SipHash24(key [2]uint64, data []byte) uint64 {
	var v [4]uint64
	v = [4]uint64{
		key[0] ^ 0x736f6d6570736575,
		key[1] ^ 0x646f72616e646f6d,
		key[0] ^ 0x6c7967656e657261,
		key[1] ^ 0x7465646279746573,
	}
	n := len(data)
	for len(data) >= 8 {
		m := le64(data)
		data = data[8:]
		v[3] ^= m
		sipround(&v)
		sipround(&v)
		v[0] ^= m
	}
	var last [8]byte
	copy(last[:], data)
	last[7] = uint8(n)
	m := le64(last[:])
	v[3] ^= m
	sipround(&v)
	sipround(&v)
	v[0] ^= m
	v[2] ^= 0xff
	for range 4 {
		sipround(&v)
	}
	return v[0] ^ v[1] ^ v[2] ^ v[3]
}

func le64(b []byte) uint64 {
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}
