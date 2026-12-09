// Load generator: plays many clients over a real network interface.
//
// Usage: loadgen <interface> <server hardware address> <server address>
//
//	<connections> <new connections per second> [counties]
//
// It remembers nothing about any connection. Each client's address is a
// function of its index, and every reply is computed from the packet the
// server sent: a SYN-ACK is answered with the request, data with an
// acknowledgment, a keepalive probe with the usual answer. It never
// retransmits, so a lost packet during the handshake means that client
// simply never connects.
//
// Client i is port 1024 + (i mod 64) on address 11.0.0.0 + i/64, and
// subscribes to county LGC<i mod counties>. C1B_BASE_IP changes the first
// address, so that several generators can run at once on separate ranges.
//
// C1B_WORKERS (default 1) runs that many goroutines. Because nothing is
// remembered, any worker can answer any packet: each opens its own socket,
// the kernel deals incoming frames out among them, and each opens its own
// share of the new connections.
//
// Needs root. Runs until killed, printing totals once a second. The same
// totals are served as Prometheus text on C1B_METRICS_ADDR (default
// 0.0.0.0:9101; empty to disable).
package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"c1bhttpd/internal/c1b"
)

func mix(i uint64) uint64 {
	z := i + 0x9e3779b97f4a7c15
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// totals is the counters across all workers.
type totals struct {
	syns, synAcks, hellos, alerts, keepalives, resets, fins atomic.Uint64
	framesIn, framesOut, txFull, queued                     atomic.Uint64
}

// plan is what every worker follows.
type plan struct {
	ifname    string
	serverMac [6]byte
	serverIP  uint32
	baseIP    uint32
	lastIP    uint32
	target    uint64
	rate      float64
	counties  uint64
	workers   uint64
	fanoutGid uint16
}

type reply struct {
	src     uint32
	sport   uint16
	seq     uint32
	ack     uint32
	flags   byte
	request int // index into requests, or -1
}

func worker(k uint64, p *plan, t *totals, start time.Time) error {
	sock, err := c1b.OpenRawSocket(p.ifname)
	if err != nil {
		return err
	}
	defer sock.Close()
	if p.workers > 1 {
		if err := sock.JoinFanout(p.fanoutGid); err != nil {
			return err
		}
	}
	myMac, err := macOf(p.ifname)
	if err != nil {
		return err
	}
	requests := make([][]byte, p.counties)
	for c := range p.counties {
		requests[c] = []byte(fmt.Sprintf("GET /alerts/LGC%03d HTTP/1.1\r\nHost: c1b\r\n\r\n", c))
	}
	send := func(src uint32, sport uint16, seq, ack uint32, flags byte, payload []byte) {
		seg := c1b.Segment{
			Src:     src,
			Dst:     p.serverIP,
			Sport:   sport,
			Dport:   80,
			Seq:     seq,
			Ack:     ack,
			Flags:   flags,
			Window:  65535,
			Payload: payload,
		}
		sock.Queue(c1b.Frame(p.serverMac, myMac, c1b.BuildWire(&seg, 0)))
	}

	// This worker opens clients k, k + workers, k + 2 * workers, ...
	mine := (p.target + p.workers - 1 - k) / p.workers
	myRate := p.rate / float64(p.workers)
	opened := uint64(0)
	var seen [4]uint64
	backlog := false
	for {
		timeout := 1
		if backlog {
			timeout = 0
		}
		if _, err := c1b.Poll([]int{sock.Fd()}, timeout); err != nil {
			return err
		}
		if sock.Queued() > 0 && !backlog {
			// The interface was full a moment ago; give it time to drain.
			time.Sleep(100 * time.Microsecond)
		}

		// Answer the server.
		var replies []reply
		synAcks, hellos, alerts, keepalives, resets, fins := 0, 0, 0, 0, 0, 0
		backlog = false
		for range 16 {
			n, err := sock.RecvBatch(func(frame []byte) {
				_, ipPacket, ok := c1b.Unframe(frame)
				if !ok {
					return
				}
				s := c1b.ParseWire(ipPacket)
				if s == nil {
					return
				}
				if s.Src != p.serverIP || s.Sport != 80 || s.Dst < p.baseIP || s.Dst > p.lastIP {
					return
				}
				if s.Has(c1b.RST) {
					resets++
				} else if s.Has(c1b.SYN) {
					synAcks++
					i := uint64(s.Dst-p.baseIP)<<6 | uint64(s.Dport-1024)&63
					replies = append(replies, reply{
						src:     s.Dst,
						sport:   s.Dport,
						seq:     s.Ack,
						ack:     s.Seq + 1,
						flags:   c1b.ACK | c1b.PSH,
						request: int(i % p.counties),
					})
				} else if s.Has(c1b.FIN) {
					fins++
				} else if len(s.Payload) > 0 {
					if len(s.Payload) >= 12 && string(s.Payload[:12]) == "HTTP/1.1 200" {
						hellos++
					} else {
						alerts++
					}
					replies = append(replies, reply{
						src:   s.Dst,
						sport: s.Dport,
						seq:   s.Ack,
						ack:   s.Seq + uint32(len(s.Payload)),
						flags: c1b.ACK,
					})
				} else {
					keepalives++
					replies = append(replies, reply{src: s.Dst, sport: s.Dport, seq: s.Ack, ack: s.Seq + 1, flags: c1b.ACK})
				}
			})
			if err != nil {
				return err
			}
			backlog = n == 64
			if !backlog {
				break
			}
		}
		for _, r := range replies {
			payload := []byte(nil)
			if r.request >= 0 {
				payload = requests[r.request]
			}
			send(r.src, r.sport, r.seq, r.ack, r.flags, payload)
		}

		// Open new connections at this worker's share of the rate, holding
		// back while earlier packets are still queued.
		due := uint64(startElapsedSecs(start) * myRate)
		if due > mine {
			due = mine
		}
		burst := 0
		for opened < due && burst < 4096 && sock.Queued() < 1024 {
			i := k + opened*p.workers
			send(p.baseIP+uint32(i>>6), uint16(1024+i&63), uint32(mix(i)), 0, c1b.SYN, nil)
			opened++
			burst++
		}
		if err := sock.Flush(); err != nil {
			return err
		}

		t.syns.Add(uint64(burst))
		t.synAcks.Add(uint64(synAcks))
		t.hellos.Add(uint64(hellos))
		t.alerts.Add(uint64(alerts))
		t.keepalives.Add(uint64(keepalives))
		t.resets.Add(uint64(resets))
		t.fins.Add(uint64(fins))
		t.framesIn.Add(sock.FramesIn.Load() - seen[0])
		t.framesOut.Add(sock.FramesOut.Load() - seen[1])
		t.txFull.Add(sock.TxWaits.Load() - seen[2])
		t.queued.Add(wrapSub(uint64(sock.Queued()), seen[3]))
		seen = [4]uint64{sock.FramesIn.Load(), sock.FramesOut.Load(), sock.TxWaits.Load(), uint64(sock.Queued())}
	}
}

func startElapsedSecs(start time.Time) float64 { return time.Since(start).Seconds() }

func wrapSub(a, b uint64) uint64 { return a - b }

func macOf(ifname string) ([6]byte, error) {
	text, err := os.ReadFile("/sys/class/net/" + ifname + "/address")
	if err != nil {
		return [6]byte{}, err
	}
	return c1b.ParseMAC(trimSpace(string(text)))
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == ' ' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

func main() {
	args := os.Args[1:]
	if len(args) < 5 {
		fmt.Fprintln(os.Stderr, "usage: loadgen <interface> <server mac> <server ip> <connections> <per second> [counties]")
		os.Exit(1)
	}
	target, err := strconv.ParseUint(args[3], 10, 64)
	if err != nil {
		panic(err)
	}
	counties := uint64(1000)
	if len(args) > 5 {
		counties, err = strconv.ParseUint(args[5], 10, 64)
		if err != nil {
			panic(err)
		}
	}
	if counties < 1 || counties > 1000 {
		panic("counties must be in 1..1000")
	}
	baseIPStr, ok := os.LookupEnv("C1B_BASE_IP")
	if !ok {
		baseIPStr = "11.0.0.0"
	}
	baseIP := ipToU32(baseIPStr)
	workers := uint64(1)
	if v, ok := os.LookupEnv("C1B_WORKERS"); ok {
		workers, err = strconv.ParseUint(v, 10, 64)
		if err != nil {
			panic(err)
		}
	}
	if workers < 1 || workers > 64 {
		panic("workers must be in 1..64")
	}
	serverMac, err := c1b.ParseMAC(args[1])
	if err != nil {
		panic("bad hardware address")
	}
	rate, err := strconv.ParseFloat(args[4], 64)
	if err != nil {
		panic(err)
	}
	p := &plan{
		ifname:    args[0],
		serverMac: serverMac,
		serverIP:  ipToU32(args[2]),
		baseIP:    baseIP,
		// This generator's clients occupy [baseIP, lastIP].
		lastIP:    baseIP + uint32((max(target, 1)-1)>>6),
		target:    target,
		rate:      rate,
		counties:  counties,
		workers:   workers,
		fanoutGid: uint16(os.Getpid()),
	}

	metricsAddr, ok := os.LookupEnv("C1B_METRICS_ADDR")
	if !ok {
		metricsAddr = "0.0.0.0:9101"
	}
	var listener *net.TCPListener
	if metricsAddr != "" {
		l, err := net.Listen("tcp", metricsAddr)
		if err != nil {
			panic(err)
		}
		listener = l.(*net.TCPListener)
		if f, err := listener.File(); err == nil {
			setNonblock(int(f.Fd()))
		}
	}

	t := &totals{}
	start := time.Now()
	for k := range workers {
		go func(k uint64) {
			if err := worker(k, p, t, start); err != nil {
				fmt.Fprintf(os.Stderr, "worker %d stopped: %v\n", k, err)
				os.Exit(1)
			}
		}(k)
	}

	nextReport := 1.0
	last := [2]uint64{}
	for {
		time.Sleep(20 * time.Millisecond)
		if listener != nil {
			if conn, err := listener.Accept(); err == nil {
				answerMetrics(conn, t)
			}
		}
		elapsed := time.Since(start).Seconds()
		if elapsed >= nextReport {
			fin, fout := t.framesIn.Load(), t.framesOut.Load()
			fmt.Printf("%5.0fs  SYNs %d  SYN-ACKs %d  hellos %d  alerts %d  keepalives %d  resets %d  FINs %d  | in %d pps  out %d pps  | queue full %d\n",
				elapsed, t.syns.Load(), t.synAcks.Load(), t.hellos.Load(), t.alerts.Load(),
				t.keepalives.Load(), t.resets.Load(), t.fins.Load(), fin-last[0], fout-last[1], t.txFull.Load())
			last = [2]uint64{fin, fout}
			nextReport += 1.0
		}
	}
}

func answerMetrics(conn net.Conn, t *totals) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Millisecond))
	var scratch [1024]byte
	_, _ = conn.Read(scratch[:])
	body := ""
	for _, r := range []struct {
		name  string
		kind  string
		value uint64
	}{
		{"c1b_client_syns_sent_total", "counter", t.syns.Load()},
		{"c1b_client_syn_acks_total", "counter", t.synAcks.Load()},
		{"c1b_client_hellos_total", "counter", t.hellos.Load()},
		{"c1b_client_alerts_total", "counter", t.alerts.Load()},
		{"c1b_client_keepalives_answered_total", "counter", t.keepalives.Load()},
		{"c1b_client_resets_total", "counter", t.resets.Load()},
		{"c1b_client_fins_total", "counter", t.fins.Load()},
		{"c1b_client_frames_received_total", "counter", t.framesIn.Load()},
		{"c1b_client_frames_sent_total", "counter", t.framesOut.Load()},
		{"c1b_client_transmit_queue_full_total", "counter", t.txFull.Load()},
		{"c1b_client_frames_queued", "gauge", t.queued.Load()},
	} {
		body += fmt.Sprintf("# TYPE %s %s\n%s %d\n", r.name, r.kind, r.name, r.value)
	}
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func ipToU32(s string) uint32 {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		panic("bad IPv4 address " + s)
	}
	b := ip.To4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
