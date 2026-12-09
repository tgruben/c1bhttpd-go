// In-memory scale test. No network: a stateless fake client builds real
// packets, hands them to the server, and computes each reply from the
// packet the server sent back.
//
// Usage: scale <connections> [counties]
//
// Simulated time advances as if connections arrived at the rate one 1 GbE
// link allows, so timers behave as they would in a real ramp.
package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"c1bhttpd/internal/c1b"
)

const (
	serverIP    uint32 = 0x0a040002
	fullBuckets uint64 = 104_857_600
	startBuck          = fullBuckets >> 8
	// New connections per simulated millisecond (about the 1 GbE limit).
	connsPerMs = 338
)

type benchApp struct{}

func (benchApp) Subscribe(request []byte) int16 {
	s, ok := cutPrefix(string(request), "GET /alerts/")
	if !ok {
		return -1
	}
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n, err := strconv.ParseUint(s[:i], 10, 16)
			if err != nil {
				return -1
			}
			return int16(n)
		}
	}
	return -1
}

func (benchApp) Hello(_ uint16, out *[]byte) {
	*out = append(*out, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n: subscribed\n\n"...)
}

func cutPrefix(s, pre string) (string, bool) {
	if len(s) >= len(pre) && s[:len(pre)] == pre {
		return s[len(pre):], true
	}
	return s, false
}

func mix(i uint64) uint64 {
	z := i + 0x9e3779b97f4a7c15
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// client i: 64 ports on each address of 11.0.0.0/8 and upward.
func client(i uint64) (uint32, uint16) {
	return 0x0b000000 + uint32(i>>6), uint16(1024 + i&63)
}

func addr(i uint64) uint64 {
	ip, port := client(i)
	return uint64(ip)<<16 | uint64(port)
}

func packet(src uint32, sport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	seg := c1b.Segment{
		Src:     src,
		Dst:     serverIP,
		Sport:   sport,
		Dport:   80,
		Seq:     seq,
		Ack:     ack,
		Flags:   flags,
		Window:  65535,
		Payload: payload,
	}
	return c1b.BuildWire(&seg, 0)
}

// mirror computes what a client's TCP sends on receiving p: an
// acknowledgment of the data, or the answer to a keepalive probe. Nothing
// is remembered.
func mirror(p []byte) ([]byte, bool) {
	s := c1b.ParseWire(p)
	if s == nil {
		panic("server sent a valid packet")
	}
	if s.Flags&c1b.ACK == 0 || s.Flags&(c1b.SYN|c1b.RST|c1b.FIN) != 0 {
		return nil, false
	}
	ack := s.Seq + 1
	if len(s.Payload) > 0 {
		ack = s.Seq + uint32(len(s.Payload))
	}
	return packet(s.Dst, s.Dport, s.Ack, ack, c1b.ACK, nil), true
}

func rssBytes() uint64 {
	text, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	// The second field is resident pages.
	parts := strings.SplitN(strings.TrimSpace(string(text)), " ", 3)
	if len(parts) < 2 {
		return 0
	}
	n, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return 0
	}
	return n * 4096
}

func gib(b uint64) float64 { return float64(b) / float64(uint64(1)<<30) }

// metrics serves one waiting metrics request, if any, in Prometheus text
// format.
func serveMetrics(l *net.TCPListener, srv *c1b.Server, rss *atomic.Uint64) {
	if l == nil {
		return
	}
	conn, err := l.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Millisecond))
	var scratch [1024]byte
	_, _ = conn.Read(scratch[:])
	st := &srv.Stats
	lay := srv.Table().Layout()
	rows := []string{
		fmt.Sprintf("# TYPE c1b_connections gauge\nc1b_connections %d\n", srv.Table().Len()),
		fmt.Sprintf("# TYPE c1b_table_bytes gauge\nc1b_table_bytes %d\n", lay.Buckets*128),
		fmt.Sprintf("# TYPE c1b_table_capacity gauge\nc1b_table_capacity %d\n", lay.Capacity()),
		fmt.Sprintf("# TYPE c1b_resident_bytes gauge\nc1b_resident_bytes %d\n", rss.Load()),
		fmt.Sprintf("# TYPE c1b_in_flight gauge\nc1b_in_flight %d\n", srv.BusyCount()),
		fmt.Sprintf("# TYPE c1b_accepted_total counter\nc1b_accepted_total %d\n", st.Accepted),
		fmt.Sprintf("# TYPE c1b_delivered_total counter\nc1b_delivered_total %d\n", st.Delivered),
		fmt.Sprintf("# TYPE c1b_evicted_total counter\nc1b_evicted_total %d\n", st.Evicted),
		fmt.Sprintf("# TYPE c1b_expired_total counter\nc1b_expired_total %d\n", st.Expired),
		fmt.Sprintf("# TYPE c1b_timed_out_total counter\nc1b_timed_out_total %d\n", st.TimedOut),
		fmt.Sprintf("# TYPE c1b_keepalives_sent_total counter\nc1b_keepalives_sent_total %d\n", st.KeepalivesSent),
		fmt.Sprintf("# TYPE c1b_table_doublings_total counter\nc1b_table_doublings_total %d\n", st.Grown),
	}
	body := ""
	for _, r := range rows {
		body += r
	}
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func nonblockingListener(addr string) *net.TCPListener {
	if addr == "" {
		return nil
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	tl := l.(*net.TCPListener)
	if f, err := tl.File(); err == nil {
		setNonblock(int(f.Fd()))
	}
	return tl
}

func main() {
	args := os.Args[1:]
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: scale <connections> [counties]")
		os.Exit(1)
	}
	target, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil {
		panic(err)
	}
	counties := uint64(3200)
	if len(args) > 1 {
		counties, err = strconv.ParseUint(args[1], 10, 64)
		if err != nil {
			panic(err)
		}
	}
	if counties > 4000 {
		panic("at most 4000 counties")
	}

	cfg := c1b.Config{
		IP:              serverIP,
		Port:            80,
		Window:          8192,
		MSS:             1460,
		KeepalivePassMs: 900_000,
		MaxBusy:         1 << 20,
		MaxBuckets:      fullBuckets,
	}
	table := c1b.NewTable(startBuck, 0x5eed)
	table.Reserve(fullBuckets)
	srv := c1b.NewServer(cfg, table, [2]uint64{0x1234, 0x5678}, benchApp{})
	var out [][]byte
	requests := make([][]byte, counties)
	for c := range counties {
		requests[c] = []byte(fmt.Sprintf("GET /alerts/%d HTTP/1.1\r\nHost: x\r\n\r\n", c))
	}

	// Optional metrics, so a run can be watched: C1B_METRICS_ADDR=0.0.0.0:9102
	metrics := nonblockingListener(os.Getenv("C1B_METRICS_ADDR"))
	holdSecs := uint64(0)
	if v, err := strconv.ParseUint(os.Getenv("C1B_HOLD_SECS"), 10, 64); err == nil {
		holdSecs = v
	}
	var rss atomic.Uint64

	fmt.Printf("target %d connections, %d counties\n", target, counties)
	fmt.Println("== ramp ==")
	tStart := time.Now()
	now := uint64(1_000_000)
	reportAt := uint64(1_000_000)
	last := struct {
		t time.Time
		n uint64
	}{time.Now(), 0}
	for i := range target {
		ip, port := client(i)
		isn := uint32(mix(i))

		srv.Handle(packet(ip, port, isn, 0, c1b.SYN, nil), now, &out)
		synack := c1b.ParseWire(out[0])
		if synack == nil {
			panic("SYN-ACK")
		}
		iss := synack.Seq
		out = out[:0]

		// Like a real client's first data segment; the bare handshake ACK
		// carries no information the server uses.
		req := requests[i%counties]
		beforeGrown := srv.Stats.Grown
		t := time.Now()
		srv.Handle(packet(ip, port, isn+1, iss+1, c1b.ACK|c1b.PSH, req), now, &out)
		if srv.Stats.Grown != beforeGrown {
			l := srv.Table().Layout()
			fmt.Printf("  table doubled to %.2f GiB (%d slots/bucket) at %d connections: paused %.2f s\n",
				gib(l.Buckets*128), l.Slots, i+1, time.Since(t).Seconds())
		}
		for _, p := range out {
			out = out[:0]
			if reply, ok := mirror(p); ok {
				var none [][]byte
				srv.Handle(reply, now, &none)
				if len(none) != 0 {
					panic("an acknowledgment needs no answer")
				}
			}
		}
		out = out[:0]

		if i%4096 == 0 {
			rss.Store(rssBytes())
			serveMetrics(metrics, srv, &rss)
		}
		if i%connsPerMs == 0 {
			now++
			srv.Poll(now, &out)
			if len(out) != 0 {
				panic("nothing should need retransmitting")
			}
		}
		if i+1 == reportAt || i+1 == target {
			dt := time.Since(last.t).Seconds()
			fmt.Printf("  %13d held  %7.0f conn/s  resident %.2f GiB  (%.1f bytes/conn)  elapsed %.0f s\n",
				srv.Table().Len(), float64(i+1-last.n)/dt, gib(rssBytes()),
				float64(rssBytes())/float64(i+1), time.Since(tStart).Seconds())
			last.t, last.n = time.Now(), i+1
			reportAt *= 2
		}
	}
	st := &srv.Stats
	fmt.Printf("  accepted %d  delivered %d  evicted %d  retransmits %d  in flight %d\n",
		st.Accepted, st.Delivered, st.Evicted, st.Retransmits, srv.BusyCount())
	if srv.Table().Len() != target || st.Evicted != 0 || srv.BusyCount() != 0 {
		panic("ramp ended in an unexpected state")
	}
	l := srv.Table().Layout()
	fmt.Printf("  table %.2f GiB, %.1f%% full, %.2f bytes per connection (table only)\n",
		gib(l.Buckets*128), 100*float64(target)/float64(l.Capacity()),
		float64(l.Buckets*128)/float64(target))

	if holdSecs > 0 {
		fmt.Printf("== holding for %d s ==\n", holdSecs)
		t := time.Now()
		for time.Since(t).Seconds() < float64(holdSecs) {
			rss.Store(rssBytes())
			serveMetrics(metrics, srv, &rss)
			time.Sleep(100 * time.Millisecond)
		}
	}

	fmt.Println("== spot check: 1,000,000 random connections ==")
	t := time.Now()
	for k := range uint64(1_000_000) {
		i := mix(k^0xabcdef) % target
		rec, ok := srv.Table().Get(addr(i))
		if !ok {
			panic("connection is in the table")
		}
		if uint64(rec.County) != i%counties {
			panic("wrong county")
		}
	}
	fmt.Printf("  all present with the right county; %.0f ns per lookup\n",
		float64(time.Since(t).Nanoseconds())/1e6)

	fmt.Println("== alert scan with no subscribers (pure scan) ==")
	t = time.Now()
	srv.Publish([]uint16{4001}, c1b.Payload([]byte("x")))
	for srv.AlertsPending() > 0 {
		srv.AdvanceAlerts(now, 1<<30, 1<<20, &out)
	}
	if len(out) != 0 {
		panic("no subscribers, no sends")
	}
	out = out[:0]
	secs := time.Since(t).Seconds()
	fmt.Printf("  %.2f s for %d buckets (%.2f GiB of fronts per second)\n",
		secs, l.Buckets, gib(l.Buckets*64)/secs)

	fmt.Println("== alert to one county ==")
	alert := c1b.Payload([]byte("id: urn:oid:2.49.0.1.840.0.0000000000000000000000000000000000000000.001.1\nevent: alert\ndata: {\"event\":\"Tornado Warning\",\"severity\":\"Extreme\",\"expires\":\"2026-11-25T18:15:00-06:00\",\"headline\":\"Tornado Warning issued November 25 at 5:31PM CST until November 25 at 6:15PM CST by NWS Norman OK\"}\n\n"))
	deliveredBefore := st.Delivered
	t = time.Now()
	srv.Publish([]uint16{7}, alert)
	pushes := uint64(0)
	for srv.AlertsPending() > 0 || srv.BusyCount() > 0 {
		srv.AdvanceAlerts(now, 100_000, 1<<20, &out)
		for _, p := range out {
			out = out[:0]
			pushes++
			reply, ok := mirror(p)
			if !ok {
				panic("a push is acknowledged")
			}
			var none [][]byte
			srv.Handle(reply, now, &none)
			if len(none) != 0 {
				panic("ack answer")
			}
		}
		out = out[:0]
		now++
	}
	secs = time.Since(t).Seconds()
	expected := target/counties + b2u(7 < target%counties)
	fmt.Printf("  %d pushes of %d bytes, %d acknowledged, in %.2f s (expected %d subscribers)\n",
		pushes, len(alert.Bytes()), st.Delivered-deliveredBefore, secs, expected)
	if pushes != expected || st.Delivered-deliveredBefore != expected {
		panic("the alert did not reach exactly its subscribers")
	}

	fmt.Println("== keepalive: first pass (ages every record, sends nothing) ==")
	t = time.Now()
	srv.SweepKeepalive(now, &out)
	now += 900_000
	srv.SweepKeepalive(now, &out)
	if len(out) != 0 {
		panic("first pass sends nothing")
	}
	out = out[:0]
	fmt.Printf("  %.2f s for the whole table\n", time.Since(t).Seconds())

	fmt.Println("== keepalive: 1/64 of the second pass (probes, client answers) ==")
	t = time.Now()
	now += 900_000 / 64
	srv.SweepKeepalive(now, &out)
	probes := uint64(len(out))
	for _, p := range out {
		out = out[:0]
		reply, ok := mirror(p)
		if !ok {
			panic("a keepalive is answered")
		}
		var none [][]byte
		srv.Handle(reply, now, &none)
		if len(none) != 0 {
			panic("keepalive answer needs no reply")
		}
	}
	out = out[:0]
	secs = time.Since(t).Seconds()
	fmt.Printf("  %d probes sent and answered in %.2f s (%.0f per second); expired %d\n",
		probes, secs, float64(probes)/secs, st.Expired)
	if st.Expired != 0 || srv.Table().Len() != target {
		panic("keepalives lost live connections")
	}
	fmt.Printf("resident at end %.2f GiB; total wall time %.0f s\n",
		gib(rssBytes()), time.Since(tStart).Seconds())
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}
