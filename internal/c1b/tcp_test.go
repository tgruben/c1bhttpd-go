package c1b

import (
	"fmt"
	"testing"
)

const (
	testServerIP uint32 = 0x0a040002
	testClientIP uint32 = 0x0a040001
	testT0              = uint64(100_000)
	okc109              = uint16(1234)
	cac037              = uint16(77)
)

var testHello = []byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")

type testApp struct{}

func (testApp) Subscribe(request []byte) int16 {
	if hasPrefix(request, "GET /alerts/OKC109 ") {
		return int16(okc109)
	}
	if hasPrefix(request, "GET /alerts/CAC037 ") {
		return int16(cac037)
	}
	return -1
}

func (testApp) Hello(_ uint16, out *[]byte) { *out = append(*out, testHello...) }

func hasPrefix(b []byte, s string) bool {
	return len(b) >= len(s) && string(b[:len(s)]) == s
}

func testServer() *Server {
	cfg := Config{
		IP:              testServerIP,
		Port:            80,
		Window:          8192,
		MSS:             1460,
		KeepalivePassMs: 10_000,
		MaxBusy:         1000,
		MaxBuckets:      1 << 14,
	}
	return NewServer(cfg, NewTable(1<<14, 1), [2]uint64{11, 22}, testApp{})
}

// reply is one parsed outgoing packet.
type reply struct {
	port    uint16
	seq     uint32
	ack     uint32
	flags   byte
	payload []byte
}

func parseReply(t *testing.T, p []byte) reply {
	t.Helper()
	r := ParseWire(p)
	if r == nil {
		t.Fatal("server sent a valid packet")
	}
	if r.Src != testServerIP || r.Dst != testClientIP || r.Sport != 80 {
		t.Fatalf("packet is not from the server: %+v", r)
	}
	return reply{port: r.Dport, seq: r.Seq, ack: r.Ack, flags: r.Flags, payload: r.Payload}
}

func parseAll(t *testing.T, out [][]byte) []reply {
	t.Helper()
	replies := make([]reply, 0, len(out))
	for _, p := range out {
		replies = append(replies, parseReply(t, p))
	}
	return replies
}

// toOthers collects packets the server sent to clients other than the one
// it was answering.
var toOthers []reply

// client is a scripted client. seq and ack are what a real client would
// send next once everything so far has been acknowledged.
type client struct {
	port uint16
	seq  uint32
	ack  uint32
}

func (c *client) send(t *testing.T, srv *Server, now, seq, ack uint64, flags byte, payload []byte) []reply {
	seg := Segment{
		Src:     testClientIP,
		Dst:     testServerIP,
		Sport:   c.port,
		Dport:   80,
		Seq:     uint32(seq),
		Ack:     uint32(ack),
		Flags:   flags,
		Window:  65535,
		Payload: payload,
	}
	var out [][]byte
	srv.Handle(BuildWire(&seg, 0), now, &out)
	// Handling one client's packet can send to others, when an insert
	// moves their records across an alert cursor.
	var mine []reply
	for _, r := range parseAll(t, out) {
		if r.port == c.port {
			mine = append(mine, r)
		} else {
			toOthers = append(toOthers, r)
		}
	}
	return mine
}

// ackAll acknowledges everything received so far.
func (c *client) ackAll(t *testing.T, srv *Server, now uint64) []reply {
	return c.send(t, srv, now, uint64(c.seq), uint64(c.ack), ACK, nil)
}

func (c *client) addr() uint64 {
	return uint64(testClientIP)<<16 | uint64(c.port)
}

// request performs the handshake and sends the request. The hello is
// received but not yet acknowledged.
func clientRequest(t *testing.T, srv *Server, port uint16, isn uint32, county string) *client {
	t.Helper()
	c := &client{port: port, seq: isn, ack: 0}
	r := c.send(t, srv, testT0, uint64(isn), 0, SYN, nil)
	if len(r) != 1 || r[0].flags != SYN|ACK || r[0].ack != isn+1 {
		t.Fatalf("SYN-ACK: %+v", r)
	}
	c.seq = isn + 1
	c.ack = r[0].seq + 1
	if got := c.ackAll(t, srv, testT0); len(got) != 0 {
		t.Fatalf("handshake ack got replies: %+v", got)
	}

	req := []byte(fmt.Sprintf("GET /alerts/%s HTTP/1.1\r\nHost: x\r\n\r\n", county))
	r = c.send(t, srv, testT0, uint64(c.seq), uint64(c.ack), ACK|PSH, req)
	c.seq += uint32(len(req))
	if len(r) != 1 {
		t.Fatalf("hello: %+v", r)
	}
	if r[0].flags != ACK|PSH || r[0].seq != c.ack || r[0].ack != c.seq {
		t.Fatalf("hello numbers: %+v", r[0])
	}
	if string(r[0].payload) != string(testHello) {
		t.Fatalf("hello payload: %q", r[0].payload)
	}
	c.ack += uint32(len(testHello))
	return c
}

// connect is request, then acknowledge the hello, leaving the connection
// idle.
func clientConnect(t *testing.T, srv *Server, port uint16, isn uint32) *client {
	t.Helper()
	c := clientRequest(t, srv, port, isn, "OKC109")
	if got := c.ackAll(t, srv, testT0); len(got) != 0 {
		t.Fatalf("idle: %+v", got)
	}
	if srv.BusyCount() != 0 {
		t.Fatal("connection is not idle")
	}
	return c
}

// receive checks one pushed message and advances past it.
func (c *client) receive(t *testing.T, r reply, payload []byte) {
	t.Helper()
	if r.port != c.port || r.flags != ACK|PSH || r.seq != c.ack || r.ack != c.seq {
		t.Fatalf("push numbers: port %d flags %02x seq %d ack %d, want port %d seq %d ack %d",
			r.port, r.flags, r.seq, r.ack, c.port, c.ack, c.seq)
	}
	if string(r.payload) != string(payload) {
		t.Fatalf("push payload %q, want %q", r.payload, payload)
	}
	c.ack += uint32(len(payload))
}

func pollServer(t *testing.T, srv *Server, now uint64) []reply {
	t.Helper()
	var out [][]byte
	srv.Poll(now, &out)
	return parseAll(t, out)
}

func sweep(t *testing.T, srv *Server, now uint64) []reply {
	t.Helper()
	var out [][]byte
	srv.SweepKeepalive(now, &out)
	return parseAll(t, out)
}

func TestNothingIsStoredBeforeTheRequest(t *testing.T) {
	srv := testServer()
	c := &client{port: 40000}
	r := c.send(t, srv, testT0, 7, 0, SYN, nil)
	c.send(t, srv, testT0, 8, uint64(r[0].seq+1), ACK, nil)
	if !srv.Table().IsEmpty() {
		t.Fatal("handshake stored a record")
	}
}

func TestConnectStoresOneRecordWithIdlePositions(t *testing.T) {
	srv := testServer()
	// An initial sequence number near the top exercises wrap-around.
	c := clientConnect(t, srv, 40000, 0xfffffff0)
	want := Record{Addr: c.addr(), County: okc109, Age: 0, SndNxt: c.ack, RcvNxt: c.seq}
	if got, ok := srv.Table().Get(c.addr()); !ok || got != want {
		t.Fatalf("record %+v, want %+v", got, want)
	}
	if srv.Stats.Accepted != 1 || srv.Stats.Delivered != 1 {
		t.Fatalf("stats %+v", srv.Stats)
	}
}

func TestCookieSurvivesOneEpochChangeButNotTwo(t *testing.T) {
	for _, c := range []struct {
		later        uint64
		expectAccept bool
	}{
		{64_000, true},
		{128_000, false},
	} {
		srv := testServer()
		cl := &client{port: 40001}
		r := cl.send(t, srv, testT0, 7, 0, SYN, nil)
		ack := uint64(r[0].seq + 1)
		req := []byte("GET /alerts/OKC109 HTTP/1.1\r\n\r\n")
		r = cl.send(t, srv, testT0+c.later, 8, ack, ACK|PSH, req)
		if len(r) != 1 {
			t.Fatalf("one reply, got %+v", r)
		}
		if (r[0].flags == ACK|PSH) != c.expectAccept {
			t.Fatalf("accepted=%v, want %v (flags %02x)", r[0].flags == ACK|PSH, c.expectAccept, r[0].flags)
		}
		if (r[0].flags == RST) == c.expectAccept {
			t.Fatalf("got RST while expecting accept")
		}
		if (srv.Table().Len() != 0) != c.expectAccept {
			t.Fatalf("table len %d", srv.Table().Len())
		}
	}
}

func TestForgedAcknowledgmentGetsAResetAndNoState(t *testing.T) {
	srv := testServer()
	c := &client{port: 40002}
	r := c.send(t, srv, testT0, 500, 0x12345678, ACK|PSH, []byte("GET /alerts/OKC109 "))
	if len(r) != 1 || r[0].flags != RST || r[0].seq != 0x12345678 {
		t.Fatalf("forged ack: %+v", r)
	}
	if !srv.Table().IsEmpty() {
		t.Fatal("forged ack stored a record")
	}
	// A reset is never answered.
	if got := c.send(t, srv, testT0, 500, 0, RST, nil); len(got) != 0 {
		t.Fatalf("reset was answered: %+v", got)
	}
}

func TestUnknownCountyIsRefusedWithoutState(t *testing.T) {
	srv := testServer()
	c := &client{port: 40003}
	r := c.send(t, srv, testT0, 7, 0, SYN, nil)
	ack := uint64(r[0].seq + 1)
	r = c.send(t, srv, testT0, 8, ack, ACK|PSH, []byte("GET /nope HTTP/1.1\r\n\r\n"))
	if len(r) != 1 || r[0].flags != FIN|ACK|PSH {
		t.Fatalf("refusal: %+v", r)
	}
	if !hasPrefix(r[0].payload, "HTTP/1.1 404") {
		t.Fatalf("refusal payload %q", r[0].payload)
	}
	if !srv.Table().IsEmpty() || srv.Stats.Refused != 1 {
		t.Fatalf("refused left state: len %d refused %d", srv.Table().Len(), srv.Stats.Refused)
	}
}

func TestInexactSegmentsGetTheCorrectNumbersBack(t *testing.T) {
	srv := testServer()
	c := clientConnect(t, srv, 40004, 1000)
	cases := []struct {
		seq     uint32
		ack     uint32
		flags   byte
		payload []byte
	}{
		{c.seq - 1, c.ack, ACK, nil},               // client keepalive
		{c.seq + 1, c.ack, ACK | PSH, []byte("x")}, // ahead of position
		{c.seq, c.ack + 1, ACK | PSH, []byte("x")}, // acknowledges unsent data
		{c.seq, c.ack - 9, ACK | PSH, []byte("x")}, // stale acknowledgment
		{c.seq + 77, 0, RST, nil},                  // blind reset
		{5, 0, SYN, nil},                           // port reused
	}
	for _, c2 := range cases {
		r := c.send(t, srv, testT0, uint64(c2.seq), uint64(c2.ack), c2.flags, c2.payload)
		if len(r) != 1 {
			t.Fatalf("inexact segment: %+v", r)
		}
		if r[0].flags != ACK || r[0].seq != c.ack || r[0].ack != c.seq || len(r[0].payload) != 0 {
			t.Fatalf("correction: %+v", r[0])
		}
	}
	rec, _ := srv.Table().Get(c.addr())
	if rec.SndNxt != c.ack || rec.RcvNxt != c.seq {
		t.Fatal("nothing moved")
	}
}

func TestExtraClientDataIsAcknowledgedAndDiscarded(t *testing.T) {
	srv := testServer()
	c := clientConnect(t, srv, 40006, 1000)
	r := c.send(t, srv, testT0, uint64(c.seq), uint64(c.ack), ACK|PSH, []byte("hello?"))
	if r[0].flags != ACK || r[0].seq != c.ack || r[0].ack != c.seq+6 {
		t.Fatalf("extra data: %+v", r[0])
	}
	// The same bytes again are now a duplicate.
	r = c.send(t, srv, testT0, uint64(c.seq), uint64(c.ack), ACK|PSH, []byte("hello?"))
	if r[0].ack != c.seq+6 {
		t.Fatalf("duplicate data: %+v", r[0])
	}
	rec, _ := srv.Table().Get(c.addr())
	if rec.RcvNxt != c.seq+6 {
		t.Fatalf("rcv_nxt %d, want %d", rec.RcvNxt, c.seq+6)
	}
}

func TestFinClosesAndExactResetDeletes(t *testing.T) {
	srv := testServer()
	c := clientConnect(t, srv, 40007, 1000)
	r := c.send(t, srv, testT0, uint64(c.seq), uint64(c.ack), FIN|ACK, nil)
	if r[0].flags != FIN|ACK || r[0].seq != c.ack || r[0].ack != c.seq+1 {
		t.Fatalf("FIN: %+v", r[0])
	}
	if !srv.Table().IsEmpty() {
		t.Fatal("FIN left a record")
	}
	// The client's final ACK finds no connection and is reset.
	r = c.send(t, srv, testT0, uint64(c.seq+1), uint64(c.ack+1), ACK, nil)
	if r[0].flags != RST {
		t.Fatalf("final ACK: %+v", r[0])
	}

	c = clientConnect(t, srv, 40008, 1000)
	if got := c.send(t, srv, testT0, uint64(c.seq), 0, RST, nil); len(got) != 0 {
		t.Fatalf("reset was answered: %+v", got)
	}
	if !srv.Table().IsEmpty() {
		t.Fatal("reset left a record")
	}
	if srv.Stats.Closed != 1 || srv.Stats.ResetByPeer != 1 {
		t.Fatalf("stats %+v", srv.Stats)
	}
}

func TestPacketsForOtherDestinationsAreIgnored(t *testing.T) {
	srv := testServer()
	seg := Segment{
		Src:     testClientIP,
		Dst:     testServerIP,
		Sport:   1,
		Dport:   8080,
		Seq:     0,
		Ack:     0,
		Flags:   SYN,
		Window:  0,
		Payload: nil,
	}
	var out [][]byte
	srv.Handle(BuildWire(&seg, 0), 0, &out)
	srv.Handle([]byte("not a packet"), 0, &out)
	if len(out) != 0 {
		t.Fatalf("junk was answered: %d packets", len(out))
	}
}

func TestLostHelloIsRetransmittedWithBackoff(t *testing.T) {
	srv := testServer()
	// The client never saw the hello, so it has not advanced past it.
	c := clientRequest(t, srv, 40010, 1000, "OKC109")
	c.ack -= uint32(len(testHello))
	if d, ok := srv.NextDeadline(); !ok || d != testT0+1000 {
		t.Fatalf("deadline %v", d)
	}
	if got := pollServer(t, srv, testT0+999); len(got) != 0 {
		t.Fatalf("early retransmit: %+v", got)
	}

	// A retried request must not disturb anything.
	r := c.send(t, srv, testT0+500, uint64(c.seq-5), uint64(c.ack), ACK|PSH, []byte("\r\n\r\n\n"))
	if r[0].flags != ACK || r[0].seq != c.ack || r[0].ack != c.seq {
		t.Fatalf("retried request: %+v", r[0])
	}

	r = pollServer(t, srv, testT0+1000)
	if len(r) != 1 {
		t.Fatalf("retransmit: %+v", r)
	}
	if d, ok := srv.NextDeadline(); !ok || d != testT0+3000 {
		t.Fatalf("second wait is doubled: %v", d)
	}
	c.receive(t, r[0], testHello)
	if got := c.ackAll(t, srv, testT0+1100); len(got) != 0 {
		t.Fatalf("ack got replies: %+v", got)
	}
	if srv.BusyCount() != 0 || srv.Stats.Retransmits != 1 || srv.Stats.Delivered != 1 {
		t.Fatalf("stats %+v busy %d", srv.Stats, srv.BusyCount())
	}
	if got := pollServer(t, srv, testT0+60_000); len(got) != 0 {
		t.Fatal("stale timer does nothing")
	}
	rec, _ := srv.Table().Get(c.addr())
	if rec.SndNxt != c.ack {
		t.Fatal("send position did not advance")
	}
}

func TestUnacknowledgedMessageTimesTheConnectionOut(t *testing.T) {
	srv := testServer()
	clientRequest(t, srv, 40011, 1000, "OKC109")
	sent := 1
	for tMs := testT0; tMs < testT0+60_000; tMs += 100 {
		sent += len(pollServer(t, srv, tMs))
	}
	if sent != maxTries {
		t.Fatalf("sent %d, want %d", sent, maxTries)
	}
	if !srv.Table().IsEmpty() {
		t.Fatal("connection outlived its message")
	}
	if srv.BusyCount() != 0 || srv.Stats.TimedOut != 1 {
		t.Fatalf("stats %+v", srv.Stats)
	}
}

func TestPushesAreDeliveredInOrderOneAtATime(t *testing.T) {
	srv := testServer()
	c := clientConnect(t, srv, 40012, 1000)
	var out [][]byte
	if !srv.Push(c.addr(), Payload([]byte("first\n\n")), testT0, &out) {
		t.Fatal("push to a known connection")
	}
	if !srv.Push(c.addr(), Payload([]byte("second\n\n")), testT0, &out) {
		t.Fatal("push to a known connection")
	}
	if srv.Push(12345, Payload([]byte("x")), testT0, &out) {
		t.Fatal("push to an unknown address")
	}
	r := parseAll(t, out)
	if len(r) != 1 {
		t.Fatalf("only one message in flight: %d", len(r))
	}
	c.receive(t, r[0], []byte("first\n\n"))
	// The table still holds the old position until the acknowledgment.
	rec, _ := srv.Table().Get(c.addr())
	if rec.SndNxt == c.ack {
		t.Fatal("position advanced before the acknowledgment")
	}

	r = c.ackAll(t, srv, testT0)
	if len(r) != 1 {
		t.Fatalf("second push: %+v", r)
	}
	c.receive(t, r[0], []byte("second\n\n"))
	if got := c.ackAll(t, srv, testT0); len(got) != 0 {
		t.Fatalf("idle after pushes: %+v", got)
	}
	if srv.BusyCount() != 0 {
		t.Fatal("still busy")
	}
	rec, _ = srv.Table().Get(c.addr())
	if rec.SndNxt != c.ack {
		t.Fatal("position did not advance")
	}
}

func TestClosingMidPushForgetsThePush(t *testing.T) {
	srv := testServer()
	c := clientConnect(t, srv, 40013, 1000)
	var out [][]byte
	srv.Push(c.addr(), Payload([]byte("alert\n\n")), testT0, &out)
	r := c.send(t, srv, testT0, uint64(c.seq), uint64(c.ack), FIN|ACK, nil)
	if len(r) != 1 || r[0].flags != FIN|ACK {
		t.Fatalf("FIN mid-push: %+v", r)
	}
	if srv.BusyCount() != 0 || srv.Table().Len() != 0 {
		t.Fatal("connection outlived the FIN")
	}
	if got := pollServer(t, srv, testT0+60_000); len(got) != 0 {
		t.Fatal("push outlived the connection")
	}
}

func TestKeepaliveProbesTheQuietAndDeletesTheDead(t *testing.T) {
	srv := testServer()
	alive := clientConnect(t, srv, 40020, 1000)
	dead := clientConnect(t, srv, 40021, 2000)
	if got := sweep(t, srv, testT0); len(got) != 0 {
		t.Fatal("the first call only starts the clock")
	}

	probes := [2]int{}
	// Six passes of ten seconds each, in uneven steps.
	for tMs := testT0; tMs <= testT0+60_000; tMs += 700 {
		for _, r := range sweep(t, srv, tMs) {
			i := 1
			c := dead
			if r.port == alive.port {
				i, c = 0, alive
			}
			if r.flags != ACK || r.seq != c.ack-1 || r.ack != c.seq || len(r.payload) != 0 {
				t.Fatalf("keepalive numbers: %+v", r)
			}
			probes[i]++
			if i == 0 {
				// A real client answers a keepalive with its positions.
				if got := c.ackAll(t, srv, tMs); len(got) != 0 {
					t.Fatalf("keepalive answer got replies: %+v", got)
				}
			}
		}
	}
	if probes != [2]int{3, 2} {
		t.Fatalf("alive: every second pass; dead: twice, then gone. got %v", probes)
	}
	if _, ok := srv.Table().Get(alive.addr()); !ok {
		t.Fatal("alive connection was deleted")
	}
	if _, ok := srv.Table().Get(dead.addr()); ok {
		t.Fatal("dead connection survived")
	}
	if srv.Stats.Expired != 1 || srv.Stats.KeepalivesSent != 5 {
		t.Fatalf("stats %+v", srv.Stats)
	}
}

func TestAlertReachesOnlyItsCounties(t *testing.T) {
	srv := testServer()
	var okClients []*client
	for i := range 50 {
		c := clientRequest(t, srv, uint16(41000+i), uint32(5000+i), "OKC109")
		c.ackAll(t, srv, testT0)
		okClients = append(okClients, c)
	}
	var caClients []*client
	for i := range 50 {
		c := clientRequest(t, srv, uint16(42000+i), uint32(9000+i), "CAC037")
		c.ackAll(t, srv, testT0)
		caClients = append(caClients, c)
	}
	if srv.Table().Len() != 100 || srv.BusyCount() != 0 {
		t.Fatalf("table %d busy %d", srv.Table().Len(), srv.BusyCount())
	}

	alert := []byte("event: alert\ndata: Tornado Warning\n\n")
	srv.Publish([]uint16{okc109}, Payload(alert))
	var got []reply
	// Small steps, to exercise resuming the cursor.
	for srv.AlertsPending() > 0 {
		var out [][]byte
		srv.AdvanceAlerts(testT0, 7, 1000, &out)
		got = append(got, parseAll(t, out)...)
	}
	if len(got) != 50 {
		t.Fatalf("%d pushes, want 50", len(got))
	}
	for _, r := range got {
		var c *client
		for _, cand := range okClients {
			if cand.port == r.port {
				c = cand
			}
		}
		if c == nil {
			t.Fatalf("push to port %d, not an Oklahoma subscriber", r.port)
		}
		c.receive(t, r, alert)
		if got := c.ackAll(t, srv, testT0); len(got) != 0 {
			t.Fatalf("ack got replies: %+v", got)
		}
	}
	if srv.BusyCount() != 0 || srv.Stats.Delivered != 150 {
		t.Fatalf("stats %+v busy %d", srv.Stats, srv.BusyCount())
	}
	for _, c := range append(okClients, caClients...) {
		rec, _ := srv.Table().Get(c.addr())
		if rec.SndNxt != c.ack {
			t.Fatalf("port %d: snd_nxt %d, ack %d", c.port, rec.SndNxt, c.ack)
		}
	}
}

func TestTableGrowsUnderLoadWithoutDisturbingAnAlert(t *testing.T) {
	cfg := Config{
		IP:              testServerIP,
		Port:            80,
		Window:          8192,
		MSS:             1460,
		KeepalivePassMs: 10_000,
		MaxBusy:         100_000,
		MaxBuckets:      1 << 10,
	}
	// Eight buckets of eight slots: growth starts at the 58th connection.
	srv := NewServer(cfg, NewTable(8, 1), [2]uint64{11, 22}, testApp{})
	connect := func(i uint16) *client {
		c := clientRequest(t, srv, 20000+i, 77*uint32(i), "OKC109")
		c.ackAll(t, srv, testT0)
		return c
	}
	clients := make([]*client, 0, 50)
	for i := range uint16(50) {
		clients = append(clients, connect(i))
	}
	if srv.Stats.Grown != 0 {
		t.Fatal("grew too early")
	}

	// Start an alert, deliver part of it, then grow the table under it.
	alert := []byte("event: alert\ndata: x\n\n")
	srv.Publish([]uint16{okc109}, Payload(alert))
	var out [][]byte
	srv.AdvanceAlerts(testT0, 1<<30, 4, &out)
	early := len(out)
	if early == 0 || early >= 50 {
		t.Fatalf("early sends %d", early)
	}
	lateJoiners := make([]*client, 0, 1950)
	for i := uint16(50); i < 2000; i++ {
		lateJoiners = append(lateJoiners, connect(i))
	}
	if srv.Stats.Grown < 4 {
		t.Fatalf("grew only %d times", srv.Stats.Grown)
	}
	if srv.Stats.Evicted != 0 || srv.Table().Len() != 2000 {
		t.Fatalf("evicted %d, len %d", srv.Stats.Evicted, srv.Table().Len())
	}
	for srv.AlertsPending() > 0 {
		srv.AdvanceAlerts(testT0, 1<<30, ^uint64(0), &out)
	}

	// Every original subscriber gets the alert exactly once, whether from
	// the cursor or at the moment an insert moved it.
	replies := parseAll(t, out)
	moved := toOthers
	toOthers = nil
	if len(moved) == 0 {
		t.Fatal("the test must exercise records crossing the cursor")
	}
	replies = append(replies, moved...)
	for _, c := range clients {
		var mine []reply
		for _, r := range replies {
			if r.port == c.port && string(r.payload) == string(alert) {
				mine = append(mine, r)
			}
		}
		if len(mine) != 1 {
			t.Fatalf("port %d got %d alerts", c.port, len(mine))
		}
		c.receive(t, mine[0], alert)
	}
	// Later arrivals ahead of the cursor may get it too, but never twice.
	for _, c := range lateJoiners {
		n := 0
		for _, r := range replies {
			if r.port == c.port && string(r.payload) == string(alert) {
				n++
			}
		}
		if n > 1 {
			t.Fatalf("late joiner port %d got %d alerts", c.port, n)
		}
	}
}

func TestAlertCursorWaitsWhileTheBusyPoolIsFull(t *testing.T) {
	srv := testServer()
	srv.Cfg.MaxBusy = 10
	clients := make([]*client, 0, 30)
	for i := range 30 {
		c := clientRequest(t, srv, uint16(43000+i), uint32(100+i), "OKC109")
		c.ackAll(t, srv, testT0)
		clients = append(clients, c)
	}
	srv.Publish([]uint16{okc109}, Payload([]byte("x\n\n")))
	var out [][]byte
	srv.AdvanceAlerts(testT0, 1<<30, ^uint64(0), &out)
	if srv.BusyCount() < 10 || srv.BusyCount() >= 30 || srv.AlertsPending() != 1 {
		t.Fatalf("busy %d pending %d", srv.BusyCount(), srv.AlertsPending())
	}
	// Once clients acknowledge, the cursor can finish.
	delivered := 0
	for srv.AlertsPending() > 0 || len(out) > 0 {
		for _, r := range parseAll(t, out) {
			var c *client
			for _, cand := range clients {
				if cand.port == r.port {
					c = cand
				}
			}
			if c == nil {
				t.Fatalf("push to unknown port %d", r.port)
			}
			c.send(t, srv, testT0, uint64(c.seq), uint64(c.ack+3), ACK, nil)
			delivered++
		}
		out = out[:0]
		srv.AdvanceAlerts(testT0, 1<<30, ^uint64(0), &out)
	}
	if delivered != 30 || srv.BusyCount() != 0 {
		t.Fatalf("delivered %d busy %d", delivered, srv.BusyCount())
	}
}
