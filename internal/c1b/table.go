package c1b

import (
	"math/bits"
)

// The connection table: ARCHITECTURE.md section 4.
//
// Each 128-byte bucket holds up to ten records. A record's client address
// is not stored whole: the address is scrambled, the high part of the
// result picks the bucket, and only the remainder (the tag) is kept.
//
// Bucket layout, as 1024 bits:
//
//   - front: one field per slot, packed from bit 0:
//     `county + 1` (12 bits, 0 means empty), age (2), which-bucket (1), tag.
//   - back: one 64-bit word per slot, at the end of the bucket:
//     our send position in the low half, the client's position in the high.
//
// The table grows by doubling (Grow). For now that is done in one go
// rather than in bursts between packets.

const (
	bucketBits = 1024
	words      = bucketBits / 64
	maxSlots   = 10
	countyBits = 12
	ageBits    = 2
	fixedFront = countyBits + ageBits + 1
	maxKicks   = 500
)

// MaxCounty is the largest county index that can be stored.
const MaxCounty uint16 = (1 << countyBits) - 2

// bucket is exactly two cache lines.
type bucket [words]uint64

// Record is one connection, unpacked.
type Record struct {
	// Addr is the client address: IPv4 in the high 32 bits, port in the low 16.
	Addr   uint64
	County uint16
	Age    uint8
	SndNxt uint32
	RcvNxt uint32
}

// InsertError reports why an insert failed. Exists means the address was
// already stored; Full means no room was found, in which case the new
// record is in the table and Victim is the record displaced out of it.
type InsertError struct {
	Exists bool
	Victim Record
}

func (e *InsertError) Error() string {
	if e.Exists {
		return "address already in the table"
	}
	return "table full"
}

// Layout describes how a table of a given size packs its buckets.
type Layout struct {
	Buckets uint64
	KeyBits uint32
	TagBits uint32
	Slots   int
}

// mulShift returns floor(h*m / 2^kb), for h, m < 2^kb and 2 <= kb <= 64.
func mulShift(h, m uint64, kb uint32) uint64 {
	hi, lo := bits.Mul64(h, m)
	return hi<<(64-kb) | lo>>kb
}

// ceilDiv returns ceil(a/b) for a = hi:lo and b > 0, with hi < b.
func ceilDiv(hi, lo, b uint64) uint64 {
	q, r := bits.Div64(hi, lo, b)
	if r != 0 {
		q++
	}
	return q
}

// NewLayout packs a table with the given bucket count over keyBits-wide
// scrambled addresses.
func NewLayout(buckets uint64, keyBits uint32) Layout {
	if buckets == 0 || buckets > 1<<keyBits {
		panic("NewLayout: bucket count out of range")
	}
	// Scrambled values per bucket, rounded up. KeyBits <= 62, so 2^keyBits
	// fits in 64 bits.
	rng := ceilDiv(0, 1<<keyBits, buckets)
	tagBits := uint32(64 - bits.LeadingZeros64(rng-1))
	if tagBits == 0 {
		tagBits = 1
	}
	slotBits := int(tagBits) + fixedFront + 64
	slots := bucketBits / slotBits
	if slots > maxSlots {
		slots = maxSlots
	}
	if slots < 1 {
		panic("NewLayout: table too small for this key width")
	}
	return Layout{Buckets: buckets, KeyBits: keyBits, TagBits: tagBits, Slots: slots}
}

func (l Layout) frontBits() int { return int(l.TagBits) + fixedFront }

// locate returns the bucket and tag for a scrambled address.
func (l Layout) locate(h uint64) (uint64, uint64) {
	b := mulShift(h, l.Buckets, l.KeyBits)
	return b, h - l.start(b)
}

// start is the smallest scrambled value that maps to bucket b. With b <
// buckets and keyBits <= 62, the dividend's high word stays below buckets.
func (l Layout) start(b uint64) uint64 {
	hi, lo := bits.Mul64(b, 1<<l.KeyBits)
	return ceilDiv(hi, lo, l.Buckets)
}

// Capacity is how many records the table can hold.
func (l Layout) Capacity() uint64 { return l.Buckets * uint64(l.Slots) }

// Move is a record that an insert displaced from one bucket to another.
type Move struct {
	Addr   uint64
	County uint16
	From   uint64
	To     uint64
}

// Table is the connection table.
type Table struct {
	layout  Layout
	buckets []bucket
	perms   [2]Perm
	rng     uint64
	length  uint64
	moves   []Move
}

func getBits(w *bucket, off, width int) uint64 {
	i, s := off/64, off%64
	v := w[i] >> s
	if s+width > 64 {
		v |= w[i+1] << (64 - s)
	}
	if width == 64 {
		return v
	}
	return v & (1<<width - 1)
}

func setBits(w *bucket, off, width int, val uint64) {
	i, s := off/64, off%64
	mask := ^uint64(0)
	if width != 64 {
		mask = 1<<width - 1
	}
	if val&^mask != 0 {
		panic("setBits: value wider than field")
	}
	w[i] = w[i]&^(mask<<s) | val<<s
	if s+width > 64 {
		hi := 64 - s
		w[i+1] = w[i+1]&^(mask>>hi) | val>>hi
	}
}

func splitmix(state *uint64) uint64 {
	*state += 0x9e3779b97f4a7c15
	z := *state
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// front is the front field of one slot, unpacked.
type front struct {
	countyPlus1 uint64
	age         uint64
	alt         int
	tag         uint64
}

// NewTable builds a table for 48-bit addresses. seed keys the address
// scrambling and must be secret in production.
func NewTable(buckets uint64, seed uint64) *Table {
	return NewTableKeyBits(buckets, 48, seed)
}

// NewTableKeyBits is NewTable with a smaller address space. It lets tests
// exercise the full-size bucket layout without a full-size table.
func NewTableKeyBits(buckets uint64, keyBits uint32, seed uint64) *Table {
	layout := NewLayout(buckets, keyBits)
	s := seed
	key := func() [4]uint64 {
		return [4]uint64{splitmix(&s), splitmix(&s), splitmix(&s), splitmix(&s)}
	}
	perms := [2]Perm{NewPerm(keyBits, key()), NewPerm(keyBits, key())}
	return &Table{
		layout:  layout,
		buckets: mmapBuckets(buckets),
		perms:   perms,
		rng:     splitmix(&s),
	}
}

// Reserve reserves the address space for the table to grow to buckets
// without moving. The memory is not committed until the table actually
// grows into it.
func (t *Table) Reserve(buckets uint64) {
	if buckets > mmapMaxBuckets || uint64(cap(t.buckets)) >= buckets {
		return
	}
	nb := mmapBuckets(buckets)[:len(t.buckets)]
	copy(nb, t.buckets)
	t.buckets = nb
}

// Touch writes to every page of the table so the operating system backs it
// with real memory now, not at the first packet that lands on each page.
// Worth doing when the table starts large.
func (t *Table) Touch() {
	// 16 buckets = 2 KiB = one page per store.
	for i := 0; i < len(t.buckets); i += 16 {
		t.buckets[i][0] ^= 0
	}
}

// Layout reports how the table is packed.
func (t *Table) Layout() Layout { return t.layout }

// Len is the number of records stored.
func (t *Table) Len() uint64 { return t.length }

// IsEmpty reports whether the table holds nothing.
func (t *Table) IsEmpty() bool { return t.length == 0 }

func (t *Table) getFront(b uint64, slot int) front {
	fw := t.layout.frontBits()
	f := getBits(&t.buckets[b], slot*fw, fw)
	return front{
		countyPlus1: f & (1<<countyBits - 1),
		age:         (f >> countyBits) & (1<<ageBits - 1),
		alt:         int(f >> (countyBits + ageBits) & 1),
		tag:         f >> fixedFront,
	}
}

func (t *Table) setFront(b uint64, slot int, f front) {
	fw := t.layout.frontBits()
	v := f.countyPlus1 |
		f.age<<countyBits |
		uint64(f.alt)<<(countyBits+ageBits) |
		f.tag<<fixedFront
	setBits(&t.buckets[b], slot*fw, fw, v)
}

func (t *Table) backIndex(slot int) int { return words - t.layout.Slots + slot }

func (t *Table) find(addr uint64) (uint64, int, bool) {
	for alt := range 2 {
		b, tag := t.layout.locate(t.perms[alt].Apply(addr))
		for slot := range t.layout.Slots {
			f := t.getFront(b, slot)
			if f.countyPlus1 != 0 && f.alt == alt && f.tag == tag {
				return b, slot, true
			}
		}
	}
	return 0, 0, false
}

// RecordAt is the record stored at a bucket position, if any. It recovers
// the client address from the position and tag; this is what the sweep uses.
func (t *Table) RecordAt(bucket uint64, slot int) (Record, bool) {
	f := t.getFront(bucket, slot)
	if f.countyPlus1 == 0 {
		return Record{}, false
	}
	h := t.layout.start(bucket) + f.tag
	back := t.buckets[bucket][t.backIndex(slot)]
	return Record{
		Addr:   t.perms[f.alt].Invert(h),
		County: uint16(f.countyPlus1 - 1),
		Age:    uint8(f.age),
		SndNxt: uint32(back),
		RcvNxt: uint32(back >> 32),
	}, true
}

func (t *Table) write(b uint64, slot, alt int, tag uint64, r Record) {
	t.setFront(b, slot, front{
		countyPlus1: uint64(r.County) + 1,
		age:         uint64(r.Age),
		alt:         alt,
		tag:         tag,
	})
	i := t.backIndex(slot)
	t.buckets[b][i] = uint64(r.SndNxt) | uint64(r.RcvNxt)<<32
}

func (t *Table) freeSlot(b uint64) (int, bool) {
	for s := range t.layout.Slots {
		if t.getFront(b, s).countyPlus1 == 0 {
			return s, true
		}
	}
	return 0, false
}

// WantsGrowth is true once the table is full enough that it should grow.
func (t *Table) WantsGrowth() bool {
	return t.length*10 > t.layout.Capacity()*9
}

// Grow doubles the number of buckets. Bucket b splits into 2b and 2b+1, so
// the order of records along the table is preserved and a cursor at bucket
// p continues from bucket 2p.
func (t *Table) Grow() {
	old := t.layout
	newL := NewLayout(old.Buckets*2, old.KeyBits)
	if newL.Slots < old.Slots {
		panic("a split bucket must fit in its halves")
	}
	if n := newL.Buckets; n > mmapMaxBuckets {
		panic("Grow: table would exceed the full billion-connection size")
	} else if uint64(cap(t.buckets)) >= n {
		// Reuse the reserved mapping: the old half sits at the bottom.
		t.buckets = t.buckets[:n]
	} else {
		nb := mmapBuckets(n)
		copy(nb, t.buckets)
		t.buckets = nb
	}
	// Work from the top down so that no unsplit bucket is overwritten.
	type moved struct {
		alt int
		rec Record
	}
	var moving [maxSlots]moved
	for b := int64(old.Buckets) - 1; b >= 0; b-- {
		n := 0
		for slot := range old.Slots {
			t.layout = old
			alt := t.getFront(uint64(b), slot).alt
			if rec, ok := t.RecordAt(uint64(b), slot); ok {
				moving[n] = moved{alt, rec}
				n++
			}
		}
		t.buckets[b] = bucket{}
		t.layout = newL
		for _, m := range moving[:n] {
			nb, tag := newL.locate(t.perms[m.alt].Apply(m.rec.Addr))
			if nb != 2*uint64(b) && nb != 2*uint64(b)+1 {
				panic("split moved a record outside its halves")
			}
			slot, ok := t.freeSlot(nb)
			if !ok {
				panic("half of a split bucket has room")
			}
			t.write(nb, slot, m.alt, tag, m.rec)
		}
	}
	t.layout = newL
}

// Get returns the record for an address.
func (t *Table) Get(addr uint64) (Record, bool) {
	b, slot, ok := t.find(addr)
	if !ok {
		return Record{}, false
	}
	return t.RecordAt(b, slot)
}

// LastMoves lists existing records that the most recent insert moved to a
// different bucket. Anything walking the table by position needs to know.
func (t *Table) LastMoves() []Move { return t.moves }

// Insert stores a record. It returns nil, or an *InsertError (Exists, or
// Full with the displaced record).
func (t *Table) Insert(rec Record) error {
	if rec.Addr>>t.layout.KeyBits != 0 {
		panic("address does not fit the key width")
	}
	if rec.County > MaxCounty || rec.Age >= 1<<ageBits {
		panic("record fields out of range")
	}
	t.moves = t.moves[:0]
	if _, _, ok := t.find(rec.Addr); ok {
		return &InsertError{Exists: true}
	}
	t.length++
	cur := rec
	// The bucket cur was displaced from; -1 for the new record.
	curFrom := int64(-1)
	for range maxKicks {
		var homes [2][2]uint64
		for alt := range 2 {
			b, tag := t.layout.locate(t.perms[alt].Apply(cur.Addr))
			homes[alt] = [2]uint64{b, tag}
			if slot, ok := t.freeSlot(b); ok {
				t.write(b, slot, alt, tag, cur)
				if curFrom >= 0 && cur.Addr != rec.Addr {
					t.recordMove(cur, uint64(curFrom), b)
				}
				return nil
			}
		}
		// Both buckets are full: take a random slot and rehome its owner.
		r := splitmix(&t.rng)
		alt := int(r & 1)
		slot := int(r>>1) % t.layout.Slots
		b, tag := homes[alt][0], homes[alt][1]
		victim, ok := t.RecordAt(b, slot)
		if !ok {
			panic("full bucket has no empty slot")
		}
		t.write(b, slot, alt, tag, cur)
		// The new record can itself be displaced again; only moves of
		// records that were already in the table are reported.
		if curFrom >= 0 && cur.Addr != rec.Addr {
			t.recordMove(cur, uint64(curFrom), b)
		}
		cur = victim
		curFrom = int64(b)
	}
	t.length--
	return &InsertError{Victim: cur}
}

func (t *Table) recordMove(rec Record, from, to uint64) {
	if from != to {
		t.moves = append(t.moves, Move{Addr: rec.Addr, County: rec.County, From: from, To: to})
	}
}

// Remove deletes the record for an address.
func (t *Table) Remove(addr uint64) (Record, bool) {
	b, slot, ok := t.find(addr)
	if !ok {
		return Record{}, false
	}
	rec, _ := t.RecordAt(b, slot)
	t.setFront(b, slot, front{})
	t.length--
	return rec, true
}

// CountyAt is the county of the record at a position, without recovering
// its address. It reads only the front of the bucket.
func (t *Table) CountyAt(bucket uint64, slot int) (uint16, bool) {
	f := t.getFront(bucket, slot)
	if f.countyPlus1 == 0 {
		return 0, false
	}
	return uint16(f.countyPlus1 - 1), true
}

// SetAgeAt sets the age of the record at a position, which must be occupied.
func (t *Table) SetAgeAt(bucket uint64, slot int, age uint8) {
	if age >= 1<<ageBits {
		panic("age out of range")
	}
	f := t.getFront(bucket, slot)
	if f.countyPlus1 == 0 {
		panic("SetAgeAt on an empty slot")
	}
	f.age = uint64(age)
	t.setFront(bucket, slot, f)
}

// SetSeq stores new sequence numbers for a connection. False if it is unknown.
func (t *Table) SetSeq(addr, sndNxt, rcvNxt uint64) bool {
	b, slot, ok := t.find(addr)
	if !ok {
		return false
	}
	i := t.backIndex(slot)
	t.buckets[b][i] = sndNxt | rcvNxt<<32
	return true
}

// SetAge sets a connection's age. False if it is unknown.
func (t *Table) SetAge(addr uint64, age uint8) bool {
	if age >= 1<<ageBits {
		panic("age out of range")
	}
	b, slot, ok := t.find(addr)
	if !ok {
		return false
	}
	f := t.getFront(b, slot)
	f.age = uint64(age)
	t.setFront(b, slot, f)
	return true
}
