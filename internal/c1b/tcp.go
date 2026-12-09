package c1b

import (
	"container/heap"
	"encoding/binary"
	"sync/atomic"
)

// TCP logic: ARCHITECTURE.md sections 5 to 7.
//
// The server does no I/O. Handle takes one incoming IPv4 packet, and
// Poll, SweepKeepalive and AdvanceAlerts are driven by the clock; all of
// them append outgoing packets to out. Times are in milliseconds.
//
// Not yet implemented: reply rate limits, and urgent alerts jumping the
// queue.

// MaxPayload is the largest payload sent in one segment.
const MaxPayload = 536

// Counties is the number of distinct counties an alert can address.
const Counties = 4096

// A SYN cookie stays valid for at least this long, and at most twice it.
const cookieEpochMs = 64_000

// rtoMs is the first retransmission delay; it doubles on each attempt.
const rtoMs = 1_000

// maxTries is the transmissions of one message before the connection is
// given up on.
const maxTries = 5

// deadAge: a record that reaches this age without answering is deleted.
const deadAge = 8

// 2-bit age encoding: 0..2 are the stored ages, 3 marks dead.
const (
	age0 = 0
	age1 = 1
	age2 = 2
	dead = 3
)

var notFound = []byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

// App is what the server is serving.
type App interface {
	// Subscribe maps the first request segment to a county index, or -1 to
	// refuse.
	Subscribe(request []byte) int16
	// Hello appends the response for a new subscriber. The total must not
	// exceed MaxPayload bytes.
	Hello(county uint16, out *[]byte)
}

// Config configures a Server.
type Config struct {
	IP   uint32
	Port uint16
	// Window is the receive window we advertise.
	Window uint16
	// MSS is the largest segment we tell clients they may send.
	MSS uint16
	// KeepalivePassMs is the time for the keepalive cursor to cross the
	// whole table. An idle client is probed every second pass.
	KeepalivePassMs uint64
	// MaxBusy is the most messages allowed in flight at once.
	MaxBusy int
	// MaxBuckets caps how far the table may grow (each bucket is 128 bytes
	// and holds about 9.7 connections).
	MaxBuckets uint64
}

// Stats is the server's counters.
type Stats struct {
	Accepted    uint64
	Refused     uint64
	Closed      uint64
	ResetByPeer uint64
	// Evicted: connections lost because the table had no room.
	Evicted uint64
	// Expired: connections deleted after unanswered keepalives.
	Expired uint64
	// TimedOut: connections deleted after a message went unacknowledged.
	TimedOut       uint64
	KeepalivesSent uint64
	Retransmits    uint64
	// Delivered: messages acknowledged by the client.
	Delivered uint64
	// Grown: times the table has doubled.
	Grown uint64
	// BareAcks: corrective acknowledgments sent for segments that did not
	// match.
	BareAcks   uint64
	ResetsSent uint64
}

// payload is one shared, immutable message, reference-counted because a
// fanout hands it to many connections at once. Callers must not mutate b
// after constructing a payload.
type payload struct {
	b     []byte
	alive int32 // atomic reference count
}

// payloadFrom takes ownership of b and returns a shared handle with one
// reference, belonging to the caller.
func payloadFrom(b []byte) *payload {
	p := &payload{b: b}
	p.alive = 1
	return p
}

// incr adds one reference.
func (p *payload) incr() {
	if p != nil {
		atomic.AddInt32(&p.alive, 1)
	}
}

// dec drops one reference. The buffer becomes garbage at zero.
func (p *payload) dec() {
	if p != nil {
		atomic.AddInt32(&p.alive, -1)
	}
}

// busy is a connection with a message in flight: ARCHITECTURE.md section 7.
// The table record keeps the last acknowledged positions until the client
// acknowledges the message at the front of the queue.
type busy struct {
	// Sends still owed, in order. queue[0] is in flight; the rest wait.
	queue []*payload
	// Retransmissions of queue[0] so far.
	tries uint8
	// Deadline (ms) of the next retransmission of queue[0].
	deadline uint64
}

// fanout is an alert being delivered to every subscriber of a set of counties.
type fanout struct {
	counties [Counties / 64]uint64
	p        *payload
	// pos is the next bucket to scan.
	pos uint64
	// sentAhead lists subscribers already sent to whose records have since
	// moved ahead of the cursor; each is skipped once when the cursor
	// reaches it.
	sentAhead map[uint64]struct{}
}

// Server is the userspace TCP server.
type Server struct {
	Cfg          Config
	Stats        Stats
	table        *Table
	cookieKey    [2]uint64
	app          App
	busy         map[uint64]*busy
	timers       timerHeap
	fanouts      []fanout
	keepalivePos uint64
	// keepaliveCredit is the table positions the cursor owes, in units of
	// 1/KeepalivePassMs of a bucket.
	keepaliveCredit uint64
	keepaliveLastMs uint64
	clockStarted    bool
}

// NewServer builds a Server over the given table.
func NewServer(cfg Config, table *Table, cookieKey [2]uint64, app App) *Server {
	return &Server{
		Cfg:       cfg,
		table:     table,
		cookieKey: cookieKey,
		app:       app,
		busy:      make(map[uint64]*busy),
		fanouts:   nil,
	}
}

// Table exposes the connection table.
func (s *Server) Table() *Table { return s.table }

// BusyCount is the number of messages currently in flight.
func (s *Server) BusyCount() int { return len(s.busy) }

// AlertsPending is the number of alerts still being fanned out.
func (s *Server) AlertsPending() int { return len(s.fanouts) }

// NextDeadline is when Poll next has work to do, if ever.
func (s *Server) NextDeadline() (uint64, bool) {
	if len(s.timers) == 0 {
		return 0, false
	}
	return s.timers[0].t, true
}

// timerHeap is a min-heap of (deadline, address).
type timer struct {
	t    uint64
	addr uint64
	// p is the payload the timer's retransmission would send; the timer
	// entry holds its own reference.
	p *payload
}

type timerHeap []timer

func (h timerHeap) Len() int { return len(h) }
func (h timerHeap) Less(i, j int) bool {
	return h[i].t < h[j].t || (h[i].t == h[j].t && h[i].addr < h[j].addr)
}
func (h timerHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *timerHeap) Push(x any)   { *h = append(*h, x.(timer)) }
func (h *timerHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

func (s *Server) cookie(addr uint64, clientIsn uint32, epoch uint64) uint32 {
	var m [20]byte
	binary.LittleEndian.PutUint64(m[0:8], addr)
	binary.LittleEndian.PutUint32(m[8:12], clientIsn)
	binary.LittleEndian.PutUint64(m[12:20], epoch)
	return uint32(SipHash24(s.cookieKey, m[:]))
}

func (s *Server) packet(addr, seq, ack uint64, flags byte, pay []byte, mss uint16) []byte {
	seg := Segment{
		Src:     s.Cfg.IP,
		Dst:     uint32(addr >> 16),
		Sport:   s.Cfg.Port,
		Dport:   uint16(addr),
		Seq:     uint32(seq),
		Ack:     uint32(ack),
		Flags:   flags,
		Window:  s.Cfg.Window,
		Payload: pay,
	}
	return BuildWire(&seg, mss)
}

func addrOf(s *Segment) uint64 {
	return uint64(s.Src)<<16 | uint64(s.Sport)
}

func (s *Server) dropConn(addr uint64) {
	s.table.Remove(addr)
	if b := s.busy[addr]; b != nil {
		for _, p := range b.queue {
			p.dec()
		}
		delete(s.busy, addr)
	}
}

// transmit sends the message at the front of a busy connection's queue and
// arms its retransmission timer.
func (s *Server) transmit(addr uint64, now uint64, out *[][]byte) {
	rec, ok := s.table.Get(addr)
	if !ok {
		panic("busy connection is in the table")
	}
	b := s.busy[addr]
	if b == nil || len(b.queue) == 0 {
		panic("connection is busy")
	}
	b.deadline = now + rtoMs<<b.tries
	p := b.queue[0]
	p.incr() // the timer entry holds its own reference
	heap.Push(&s.timers, timer{b.deadline, addr, p})
	*out = append(*out, s.packet(addr, uint64(rec.SndNxt), uint64(rec.RcvNxt), ACK|PSH, p.b, 0))
}

// Push sends payload to a connection, retransmitting until acknowledged.
// If a message is already in flight, this one follows it. It returns false
// if the connection is unknown. Push takes ownership of payload.
func (s *Server) Push(addr uint64, p *payload, now uint64, out *[][]byte) bool {
	if len(p.b) == 0 || len(p.b) > MaxPayload {
		panic("payload must be 1..MaxPayload bytes")
	}
	if _, ok := s.table.Get(addr); !ok {
		p.dec()
		return false
	}
	if b := s.busy[addr]; b != nil {
		b.queue = append(b.queue, p)
	} else {
		b := &busy{queue: []*payload{p}}
		s.busy[addr] = b
		s.transmit(addr, now, out)
	}
	return true
}

// Payload wraps b as a shared push payload.
func Payload(b []byte) *payload { return payloadFrom(b) }

// Bytes returns the payload's bytes.
func (p *payload) Bytes() []byte { return p.b }

// Poll retransmits anything whose timer has run out.
func (s *Server) Poll(now uint64, out *[][]byte) {
	for len(s.timers) > 0 && s.timers[0].t <= now {
		e := heap.Pop(&s.timers).(timer)
		e.p.dec()
		b := s.busy[e.addr]
		if b == nil || b.deadline != e.t {
			continue
		}
		b.tries++
		if b.tries >= maxTries {
			s.dropConn(e.addr)
			s.Stats.TimedOut++
		} else {
			s.Stats.Retransmits++
			s.transmit(e.addr, now, out)
		}
	}
}

// Handle processes one incoming packet.
func (s *Server) Handle(packet []byte, now uint64, out *[][]byte) {
	seg := ParseWire(packet)
	if seg == nil {
		return
	}
	if seg.Dst != s.Cfg.IP || seg.Dport != s.Cfg.Port {
		return
	}
	addr := addrOf(seg)
	if rec, ok := s.table.Get(addr); ok {
		s.known(seg, rec, now, out)
	} else {
		s.unknown(seg, addr, now, out)
	}
}

// known handles a segment for a connection in the table.
func (s *Server) known(seg *Segment, rec Record, now uint64, out *[][]byte) {
	addr := rec.Addr
	if seg.Has(RST) {
		if seg.Seq == rec.RcvNxt {
			s.dropConn(addr)
			s.Stats.ResetByPeer++
		} else {
			*out = append(*out, s.packet(addr, uint64(rec.SndNxt), uint64(rec.RcvNxt), ACK, nil, 0))
		}
		return
	}
	if seg.Has(SYN) {
		*out = append(*out, s.packet(addr, uint64(rec.SndNxt), uint64(rec.RcvNxt), ACK, nil, 0))
		return
	}
	if !seg.Has(ACK) {
		return
	}

	// Does this acknowledge the message in flight?
	sendNext := false
	if b := s.busy[addr]; b != nil {
		length := uint32(len(b.queue[0].b))
		if seg.Seq == rec.RcvNxt && seg.Ack == rec.SndNxt+length {
			rec.SndNxt = seg.Ack
			s.table.SetSeq(addr, uint64(rec.SndNxt), uint64(rec.RcvNxt))
			s.Stats.Delivered++
			b.queue[0].dec()
			b.queue = b.queue[1:]
			b.tries = 0
			if len(b.queue) == 0 {
				delete(s.busy, addr)
			} else {
				sendNext = true
			}
		}
	}

	// Anything acknowledging exactly what the client has received proves
	// it is alive, including its own keepalive probes.
	if seg.Ack == rec.SndNxt && rec.Age != 0 {
		s.table.SetAge(addr, 0)
	}
	if seg.Seq != rec.RcvNxt || seg.Ack != rec.SndNxt {
		*out = append(*out, s.packet(addr, uint64(rec.SndNxt), uint64(rec.RcvNxt), ACK, nil, 0))
		s.Stats.BareAcks++
		return
	}
	if seg.Has(FIN) {
		ack := uint64(rec.RcvNxt + seg.SeqLen())
		*out = append(*out, s.packet(addr, uint64(rec.SndNxt), ack, FIN|ACK, nil, 0))
		s.dropConn(addr)
		s.Stats.Closed++
		return
	}
	if len(seg.Payload) > 0 {
		// Subscribers have nothing more to say; accept and discard.
		rec.RcvNxt += seg.SeqLen()
		s.table.SetSeq(addr, uint64(rec.SndNxt), uint64(rec.RcvNxt))
		*out = append(*out, s.packet(addr, uint64(rec.SndNxt), uint64(rec.RcvNxt), ACK, nil, 0))
	}
	if sendNext {
		s.transmit(addr, now, out)
	}
}

// unknown handles a segment for a connection not in the table.
func (s *Server) unknown(seg *Segment, addr uint64, now uint64, out *[][]byte) {
	if seg.Has(RST) {
		return
	}
	epoch := now / cookieEpochMs
	if seg.Has(SYN) {
		if !seg.Has(ACK) {
			iss := s.cookie(addr, seg.Seq, epoch)
			*out = append(*out, s.packet(addr, uint64(iss), uint64(seg.Seq+1), SYN|ACK, nil, s.Cfg.MSS))
		}
		return
	}
	if !seg.Has(ACK) {
		ack := uint64(seg.Seq + seg.SeqLen())
		*out = append(*out, s.packet(addr, 0, ack, RST|ACK, nil, 0))
		return
	}
	clientIsn := seg.Seq - 1
	iss := seg.Ack - 1
	valid := iss == s.cookie(addr, clientIsn, epoch) ||
		iss == s.cookie(addr, clientIsn, epoch-1)
	if !valid {
		*out = append(*out, s.packet(addr, uint64(seg.Ack), 0, RST, nil, 0))
		s.Stats.ResetsSent++
		return
	}
	if len(seg.Payload) == 0 {
		// The handshake's final ACK. Nothing is stored until the request.
		return
	}
	rcvNxt := uint64(seg.Seq + seg.SeqLen())
	county := int16(-1)
	if !seg.Has(FIN) {
		county = s.app.Subscribe(seg.Payload)
	}
	if county < 0 {
		*out = append(*out, s.packet(addr, uint64(seg.Ack), rcvNxt, FIN|ACK|PSH, notFound, 0))
		s.Stats.Refused++
		return
	}
	hello := make([]byte, 0, 128)
	s.app.Hello(uint16(county), &hello)
	rec := Record{
		Addr:   addr,
		County: uint16(county),
		Age:    0,
		SndNxt: seg.Ack,
		RcvNxt: uint32(rcvNxt),
	}
	if err := s.table.Insert(rec); err != nil {
		full := err.(*InsertError)
		if s.busy[full.Victim.Addr] != nil {
			s.dropConn(full.Victim.Addr)
		}
		s.Stats.Evicted++
		if full.Victim.Addr == addr {
			return
		}
	}
	s.Stats.Accepted++
	s.followMoves(now, out)
	s.Push(addr, payloadFrom(hello), now, out)
	if s.table.WantsGrowth() && s.table.Layout().Buckets*2 <= s.Cfg.MaxBuckets {
		s.table.Grow()
		// Bucket b became 2b and 2b+1, so cursors keep their place.
		s.keepalivePos *= 2
		for i := range s.fanouts {
			s.fanouts[i].pos *= 2
		}
		s.Stats.Grown++
	}
}

// followMoves: the insert just done may have moved existing records across
// a cursor. Keep every cursor's promise: each record is visited exactly
// once per pass.
func (s *Server) followMoves(now uint64, out *[][]byte) {
	for _, m := range s.table.LastMoves() {
		// Moved back ahead of the keepalive cursor: it will be aged a
		// second time this pass, so take one back.
		if m.From < s.keepalivePos && m.To >= s.keepalivePos {
			if rec, ok := s.table.Get(m.Addr); ok {
				var back uint8
				switch rec.Age {
				case age1:
					back = age0
				case age2, dead:
					back = rec.Age - 1
				}
				s.table.SetAge(m.Addr, back)
			}
		}
		var owed []*payload
		for i := range s.fanouts {
			f := &s.fanouts[i]
			if f.counties[m.County/64]>>(m.County%64)&1 == 0 {
				continue
			}
			if m.From >= f.pos && m.To < f.pos {
				// Jumped over the cursor unvisited: deliver now. If it
				// had already hopped ahead once, that visit is settled.
				if _, sent := f.sentAhead[m.Addr]; sent {
					delete(f.sentAhead, m.Addr)
				} else {
					f.p.incr()
					owed = append(owed, f.p)
				}
			} else if m.From < f.pos && m.To >= f.pos {
				if f.sentAhead == nil {
					f.sentAhead = make(map[uint64]struct{})
				}
				f.sentAhead[m.Addr] = struct{}{}
			}
		}
		for _, p := range owed {
			s.Push(m.Addr, p, now, out)
		}
	}
}

// SweepKeepalive moves the keepalive cursor as far as the clock says it
// should have gone: ARCHITECTURE.md section 6.
func (s *Server) SweepKeepalive(now uint64, out *[][]byte) {
	last := now
	if s.clockStarted {
		last = s.keepaliveLastMs
	}
	s.clockStarted = true
	s.keepaliveLastMs = now
	buckets := s.table.Layout().Buckets
	s.keepaliveCredit += (now - last) * buckets
	due := s.keepaliveCredit / s.Cfg.KeepalivePassMs
	if due > buckets {
		due = buckets
	}
	s.keepaliveCredit -= due * s.Cfg.KeepalivePassMs
	for range due {
		b := s.keepalivePos
		s.keepalivePos = (b + 1) % buckets
		for slot := range s.table.Layout().Slots {
			rec, ok := s.table.RecordAt(b, slot)
			if !ok {
				continue
			}
			if _, busy := s.busy[rec.Addr]; busy {
				// The retransmission timer is already watching it.
				continue
			}
			switch rec.Age {
			case dead:
				s.dropConn(rec.Addr)
				s.Stats.Expired++
				continue
			case age0:
				s.table.SetAgeAt(b, slot, age1)
			default:
				seq := uint64(rec.SndNxt - 1)
				*out = append(*out, s.packet(rec.Addr, seq, uint64(rec.RcvNxt), ACK, nil, 0))
				s.Stats.KeepalivesSent++
				s.table.SetAgeAt(b, slot, rec.Age+1)
			}
		}
	}
}

// Publish queues payload for every subscriber of the given counties.
// Publish takes ownership of payload.
func (s *Server) Publish(counties []uint16, p *payload) {
	if len(p.b) == 0 || len(p.b) > MaxPayload {
		panic("payload must be 1..MaxPayload bytes")
	}
	var f fanout
	for _, c := range counties {
		f.counties[c/64] |= 1 << (c % 64)
	}
	f.p = p
	s.fanouts = append(s.fanouts, f)
}

// AdvanceAlerts moves the alert cursor, sending at most maxSends messages
// and scanning at most maxBuckets buckets. It stops early while the busy
// pool is full.
func (s *Server) AdvanceAlerts(now uint64, maxSends int, maxBuckets uint64, out *[][]byte) {
	buckets := uint64(s.table.Layout().Buckets)
	slots := s.table.Layout().Slots
	sends, scanned := 0, uint64(0)
	for len(s.fanouts) > 0 {
		f := &s.fanouts[0]
		if f.pos == buckets {
			f.p.dec()
			f.sentAhead = nil
			s.fanouts = s.fanouts[1:]
			continue
		}
		if sends >= maxSends || scanned >= maxBuckets || len(s.busy) >= s.Cfg.MaxBusy {
			return
		}
		b := f.pos
		var targets [16]uint64
		n := 0
		for slot := range slots {
			c, ok := s.table.CountyAt(b, slot)
			if !ok {
				continue
			}
			if f.counties[c/64]>>(c%64)&1 == 1 {
				rec, ok := s.table.RecordAt(b, slot)
				if !ok {
					panic("slot is occupied")
				}
				targets[n] = rec.Addr
				n++
			}
		}
		f.pos++
		scanned++
		var fresh [16]uint64
		k := 0
		for _, addr := range targets[:n] {
			if _, sent := f.sentAhead[addr]; sent {
				delete(f.sentAhead, addr)
			} else {
				fresh[k] = addr
				k++
			}
		}
		for _, addr := range fresh[:k] {
			f.p.incr()
			s.Push(addr, f.p, now, out)
			sends++
		}
	}
}
