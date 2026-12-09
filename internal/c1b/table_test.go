package c1b

import (
	"cmp"
	"slices"
	"testing"
)

func testRecord(addr, n uint64) Record {
	return Record{
		Addr:   addr,
		County: uint16(n % (uint64(MaxCounty) + 1)),
		Age:    uint8(n % 4),
		SndNxt: uint32(n * 0x12345677),
		RcvNxt: uint32(n * 0x0badcafd),
	}
}

func TestBucketIsTwoCacheLines(t *testing.T) {
	if sz := int(unsafeSizeof[bucket]()); sz != 128 {
		t.Fatalf("bucket is %d bytes, want 128", sz)
	}
}

func TestLayoutsMatchTheArchitectureDoc(t *testing.T) {
	full := uint64(104_857_600)
	cases := []struct {
		buckets uint64
		tagBits uint32
		slots   int
	}{
		{full, 22, 10},
		{full / 2, 23, 10},
		{full / 4, 24, 9},
		{full / 8, 25, 9},
		{full / 256, 30, 9},
	}
	for _, c := range cases {
		l := NewLayout(c.buckets, 48)
		if l.TagBits != c.tagBits || l.Slots != c.slots {
			t.Fatalf("%d buckets: got (tag %d, slots %d), want (tag %d, slots %d)",
				c.buckets, l.TagBits, l.Slots, c.tagBits, c.slots)
		}
		// The front must leave the back words alone.
		if l.Slots*l.frontBits() > (words-l.Slots)*64 {
			t.Fatalf("%d buckets: front overlaps the back", c.buckets)
		}
	}
}

func TestLocateIsABijection(t *testing.T) {
	for _, buckets := range []uint64{1, 37, 1000, 4097} {
		l := NewLayout(buckets, 16)
		seen := make(map[uint64]bool, 1<<16)
		for h := range uint64(1 << 16) {
			b, tag := l.locate(h)
			if b >= buckets || tag >= 1<<l.TagBits {
				t.Fatalf("h=%d out of range: bucket %d tag %d", h, b, tag)
			}
			if l.start(b)+tag != h {
				t.Fatalf("h=%d: start(%d)+%d != h", h, b, tag)
			}
			if seen[b<<l.TagBits|tag] {
				t.Fatalf("h=%d is a duplicate", h)
			}
			seen[b<<l.TagBits|tag] = true
		}
	}
}

func randomOps(t *testing.T, tab *Table, ops uint64) {
	t.Helper()
	keyMask := uint64(1)<<tab.Layout().KeyBits - 1
	limit := tab.Layout().Capacity() * 8 / 10
	model := make(map[uint64]Record)
	s := uint64(42)
	for n := range ops {
		// Draw from a small pool so that hits are common.
		state := splitmix(&s) % (limit * 2)
		addr := splitmix(&state) & keyMask
		switch splitmix(&s) % 4 {
		case 0, 1:
			if uint64(len(model)) >= limit {
				continue
			}
			r := testRecord(addr, n)
			err := tab.Insert(r)
			if _, exists := model[addr]; exists {
				if ie, ok := err.(*InsertError); !ok || !ie.Exists {
					t.Fatalf("expected Exists, got %v", err)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected insert error %v", err)
				}
				model[addr] = r
			}
		case 2:
			rec, ok := tab.Remove(addr)
			m, mok := model[addr]
			if ok != mok || ok && rec != m {
				t.Fatalf("remove(%d) mismatch", addr)
			}
			delete(model, addr)
		default:
			known := tab.SetSeq(addr, n, ^n)
			if known != (model[addr] != Record{}) {
				t.Fatalf("SetSeq known=%v, model has %v", known, model[addr] != Record{})
			}
			if tab.SetAge(addr, uint8(n%4)) != known {
				t.Fatal("SetAge disagrees with SetSeq")
			}
			if m, ok := model[addr]; ok {
				m.SndNxt, m.RcvNxt, m.Age = uint32(n), uint32(^n), uint8(n%4)
				model[addr] = m
			}
		}
		if tab.Len() != uint64(len(model)) {
			t.Fatalf("len %d, model %d", tab.Len(), len(model))
		}
	}
	for addr, r := range model {
		got, ok := tab.Get(addr)
		if !ok || got != r {
			t.Fatalf("get(%d) = %+v, want %+v", addr, got, r)
		}
	}
	// Walking every position must find exactly the stored records.
	walked := uint64(0)
	for b := range tab.Layout().Buckets {
		for slot := range tab.Layout().Slots {
			if r, ok := tab.RecordAt(b, slot); ok {
				if model[r.Addr] != r {
					t.Fatalf("record_at(%d, %d) = %+v, not in model", b, slot, r)
				}
				walked++
			}
		}
	}
	if walked != uint64(len(model)) {
		t.Fatalf("walked %d records, model has %d", walked, len(model))
	}
}

func TestMatchesAMapWithTenSlotBuckets(t *testing.T) {
	tab := NewTableKeyBits(4096, 34, 7)
	if tab.Layout().TagBits != 22 || tab.Layout().Slots != 10 {
		t.Fatalf("layout %+v", tab.Layout())
	}
	randomOps(t, tab, 300_000)
}

func TestMatchesAMapWithNineSlotBuckets(t *testing.T) {
	tab := NewTable(1<<14, 7)
	if tab.Layout().TagBits != 34 || tab.Layout().Slots != 9 {
		t.Fatalf("layout %+v", tab.Layout())
	}
	randomOps(t, tab, 300_000)
}

func positions(t *testing.T, tab *Table) map[uint64]uint64 {
	t.Helper()
	m := make(map[uint64]uint64)
	for b := range tab.Layout().Buckets {
		for slot := range tab.Layout().Slots {
			if r, ok := tab.RecordAt(b, slot); ok {
				if _, dup := m[r.Addr]; dup {
					t.Fatal("record stored twice")
				}
				m[r.Addr] = b
			}
		}
	}
	return m
}

func TestGrowingKeepsEveryRecordAndItsOrder(t *testing.T) {
	// Start with one-slot-short buckets and grow through the change from
	// nine slots to ten.
	for _, c := range []struct {
		start   uint64
		keyBits uint32
		rounds  int
	}{
		{64, 48, 9},
		{1 << 11, 34, 3},
	} {
		tab := NewTableKeyBits(c.start, c.keyBits, 5)
		keyMask := uint64(1)<<c.keyBits - 1
		model := make(map[uint64]Record)
		s := uint64(9)
		for round := range c.rounds {
			for !tab.WantsGrowth() {
				addr := splitmix(&s) & keyMask
				r := testRecord(addr, addr>>3)
				if tab.Insert(r) == nil {
					model[addr] = r
				}
			}
			// Where each record sits, as a fraction of the table, must not
			// change: bucket b becomes 2b or 2b+1.
			before := positions(t, tab)
			slotsBefore := tab.Layout().Slots
			tab.Grow()
			if tab.Layout().Buckets != c.start<<(round+1) {
				t.Fatalf("buckets %d, want %d", tab.Layout().Buckets, c.start<<(round+1))
			}
			if tab.Layout().Slots < slotsBefore {
				t.Fatal("slots shrank")
			}
			if tab.Len() != uint64(len(model)) {
				t.Fatalf("len %d, model %d", tab.Len(), len(model))
			}
			for addr, b := range positions(t, tab) {
				if b/2 != before[addr] {
					t.Fatalf("record %d moved from %d/2 to %d", addr, before[addr], b)
				}
			}
			for addr, r := range model {
				if got, ok := tab.Get(addr); !ok || got != r {
					t.Fatalf("get(%d) = %+v, want %+v", addr, got, r)
				}
			}
			if tab.WantsGrowth() {
				t.Fatal("still wants growth after doubling")
			}
		}
		if c.keyBits == 34 && tab.Layout().Slots != 10 {
			t.Fatal("expected 10 slots at the end")
		}
	}
}

func TestInsertReportsEveryRecordItMoves(t *testing.T) {
	tab := NewTable(1<<10, 4)
	s := uint64(77)
	moved := 0
	for !tab.WantsGrowth() || moved < 100 {
		before := positions(t, tab)
		addr := splitmix(&s) >> 16
		switch err := tab.Insert(testRecord(addr, addr)).(type) {
		case nil:
		case *InsertError:
			if err.Exists {
				continue
			}
			goto done
		}
		after := positions(t, tab)
		var expected []Move3
		for a, b := range before {
			if after[a] != b {
				expected = append(expected, Move3{a, b, after[a]})
			}
		}
		// A record displaced more than once is reported per hop; follow the
		// hops to its first and last bucket.
		reported := make(map[uint64][2]uint64)
		for _, m := range tab.LastMoves() {
			if got, ok := tab.Get(m.Addr); !ok || got.County != m.County {
				t.Fatalf("move of a phantom record: %+v", m)
			}
			if e, ok := reported[m.Addr]; ok {
				e[1] = m.To
				reported[m.Addr] = e
			} else {
				reported[m.Addr] = [2]uint64{m.From, m.To}
			}
		}
		var got []Move3
		for a, e := range reported {
			if e[0] != e[1] {
				got = append(got, Move3{a, e[0], e[1]})
			}
		}
		slices.SortFunc(expected, compareMove3)
		slices.SortFunc(got, compareMove3)
		if !slices.Equal(expected, got) {
			t.Fatalf("moves mismatch:\nexpected %v\nreported %v", expected, got)
		}
		moved += len(expected)
	}
done:
	if moved < 100 {
		t.Fatalf("the test must actually exercise displacement, moved %d", moved)
	}
}

type Move3 struct{ addr, from, to uint64 }

func compareMove3(a, b Move3) int {
	switch {
	case a.addr != b.addr:
		return cmp.Compare(a.addr, b.addr)
	case a.from != b.from:
		return cmp.Compare(a.from, b.from)
	default:
		return cmp.Compare(a.to, b.to)
	}
}

// fill fills until the first failed insert and reports how full the table
// got.
func fill(t *testing.T, tab *Table) float64 {
	t.Helper()
	keyMask := uint64(1)<<tab.Layout().KeyBits - 1
	s := uint64(1)
	for {
		addr := splitmix(&s) & keyMask
		err := tab.Insert(testRecord(addr, addr))
		if err == nil {
			continue
		}
		if ie := err.(*InsertError); ie.Exists {
			continue
		}
		return float64(tab.Len()) / float64(tab.Layout().Capacity())
	}
}

func TestTenSlotBucketsFillPast97Percent(t *testing.T) {
	tab := NewTableKeyBits(1<<15, 38, 3)
	if tab.Layout().TagBits != 23 || tab.Layout().Slots != 10 {
		t.Fatalf("layout %+v", tab.Layout())
	}
	load := fill(t, tab)
	t.Logf("10-slot buckets: first failed insert at %.2f%% full", load*100)
	if load <= 0.97 {
		t.Fatalf("filled only %.3f", load)
	}
}

func TestNineSlotBucketsFillPast97Percent(t *testing.T) {
	tab := NewTable(1<<15, 3)
	if tab.Layout().Slots != 9 {
		t.Fatalf("layout %+v", tab.Layout())
	}
	load := fill(t, tab)
	t.Logf("9-slot buckets: first failed insert at %.2f%% full", load*100)
	if load <= 0.97 {
		t.Fatalf("filled only %.3f", load)
	}
}
