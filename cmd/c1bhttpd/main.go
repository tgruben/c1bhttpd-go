// The server.
//
// Usage: c1bhttpd                          TUN interface c1b0, address 10.4.0.2
//
//	c1bhttpd tun <interface> <address>
//	c1bhttpd raw <interface> <address>
//
// `tun` is the development backend (see scripts/tun-up.sh). `raw` uses a
// raw socket on a real interface and needs root; the address must be one
// the machine's own kernel ignores.
//
// Alerts are read from standard input, one per line:
//
//	OKC109 Tornado Warning until 6:15 PM
//	OKC109,CAC037 Test for two counties
//
// Metrics in Prometheus text format are served over the kernel's ordinary
// network stack on C1B_METRICS_ADDR (default 0.0.0.0:9100; empty to
// disable): curl http://<host>:9100/metrics.
//
// C1B_NEXT_HOPS (raw backend) sends replies for given client ranges to
// given hardware addresses, for example
// 11.0.0.0/8=90:09:d0:33:30:2f,12.0.0.0/8=64:4b:f0:10:25:76. Without it,
// every reply goes to whoever sent the most recent packet, which is right
// when all clients arrive through one router.
//
// C1B_START_BUCKETS sets the table's starting size (default 52 MB,
// doubling as it fills). C1B_MAX_BUCKETS caps how far the table may grow
// (each bucket is 128 bytes and holds about 9.7 connections).
//
// C1B_KEEPALIVE_PASS_SECS sets how long the keepalive cursor takes to
// cross the table (default 900).
package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"c1bhttpd/internal/c1b"
)

// Table size for a billion connections: 12.5 GiB.
const fullBuckets uint64 = 104_857_600

// Starting size: 52 MB, doubling as it fills.
const startBuckets = fullBuckets >> 8

// demoApp is a placeholder until the real NWS county list is wired in: it
// accepts any well-formed county code and derives an index from it.
type demoApp struct{}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// countyIndex accepts any well-formed county code and derives an index.
func countyIndex(code []byte) (uint16, bool) {
	if len(code) != 6 {
		return 0, false
	}
	upper := func(b byte) bool { return b >= 'A' && b <= 'Z' }
	if !upper(code[0]) || !upper(code[1]) || code[2] != 'C' {
		return 0, false
	}
	for _, b := range code[3:] {
		if !isDigit(b) {
			return 0, false
		}
	}
	var n uint32
	for _, b := range code {
		n = n*31 + uint32(b)
	}
	return uint16(n % 4095), true
}

func (demoApp) Subscribe(request []byte) int16 {
	path, ok := strings.CutPrefix(string(request), "GET /alerts/")
	if !ok || len(path) < 7 || path[6] != ' ' {
		return -1
	}
	if c, ok := countyIndex([]byte(path[:6])); ok {
		return int16(c)
	}
	return -1
}

func (demoApp) Hello(_ uint16, out *[]byte) {
	*out = append(*out, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n\r\n: subscribed\n\n"...)
}

// parseAlert turns one line of standard input into counties and an event.
func parseAlert(line string) ([]uint16, []byte, error) {
	codes, text, ok := strings.Cut(line, " ")
	if !ok {
		return nil, nil, fmt.Errorf("expected: <county codes> <text>")
	}
	var counties []uint16
	for _, c := range strings.Split(codes, ",") {
		idx, ok := countyIndex([]byte(c))
		if !ok {
			return nil, nil, fmt.Errorf("bad county code %q", c)
		}
		counties = append(counties, idx)
	}
	event := []byte("event: alert\ndata: " + strings.TrimSpace(text) + "\n\n")
	if len(event) > c1b.MaxPayload {
		return nil, nil, fmt.Errorf("alert is %d bytes; the limit is %d", len(event), c1b.MaxPayload)
	}
	return counties, event, nil
}

func randomU64s(n int) ([]uint64, error) {
	b := make([]byte, 8*n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	out := make([]uint64, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
	return out, nil
}

func nowMs() uint64 {
	return uint64(time.Since(startTime).Milliseconds())
}

var startTime = time.Now()

// nextHop is one C1B_NEXT_HOPS entry: (network, mask, hardware address).
type nextHop struct {
	net  uint32
	mask uint32
	mac  [6]byte
}

func envU64(name string, def uint64) (uint64, error) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return def, nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err
}

// backend is either the TUN or the raw-socket backend.
type backend struct {
	tun  *c1b.Tun
	raw  *c1b.RawSocket
	mac  [6]byte
	peer *[6]byte
}

func (b *backend) fd() int {
	if b.tun != nil {
		return b.tun.Fd()
	}
	return b.raw.Fd()
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "c1bhttpd:", err)
		os.Exit(1)
	}
}

func run() error {
	args := os.Args[1:]
	kind, ifname, ipStr := "tun", "c1b0", "10.4.0.2"
	switch len(args) {
	case 0:
	case 3:
		kind, ifname, ipStr = args[0], args[1], args[2]
	default:
		return fmt.Errorf("usage: c1bhttpd [tun|raw <interface> <address>]")
	}
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("bad address %q", ipStr)
	}
	ipBytes := [4]byte(ip.To4())
	ipU32 := binary.BigEndian.Uint32(ipBytes[:])

	passSecs, err := envU64("C1B_KEEPALIVE_PASS_SECS", 900)
	if err != nil {
		return err
	}
	// Cap the table on machines without room for the full 12.5 GiB.
	maxBuckets, err := envU64("C1B_MAX_BUCKETS", fullBuckets)
	if err != nil {
		return err
	}
	startB, err := envU64("C1B_START_BUCKETS", startBuckets)
	if err != nil {
		return err
	}
	var hops []nextHop
	for _, entry := range strings.Split(os.Getenv("C1B_NEXT_HOPS"), ",") {
		if entry == "" {
			continue
		}
		netStr, macStr, ok := strings.Cut(entry, "=")
		if !ok {
			return fmt.Errorf("bad next hop %q", entry)
		}
		addrStr, bitsStr, ok := strings.Cut(netStr, "/")
		if !ok {
			return fmt.Errorf("bad next hop %q", entry)
		}
		bits, err := strconv.ParseUint(bitsStr, 10, 5)
		if err != nil {
			return fmt.Errorf("bad next hop %q: %w", entry, err)
		}
		mask := uint32(0)
		if bits > 0 {
			mask = ^uint32(0) << (32 - min(bits, 32))
		}
		addr := net.ParseIP(addrStr)
		if addr == nil || addr.To4() == nil {
			return fmt.Errorf("bad next hop %q: bad network", entry)
		}
		mac, err := c1b.ParseMAC(macStr)
		if err != nil {
			return fmt.Errorf("bad next hop %q: %w", entry, err)
		}
		a := binary.BigEndian.Uint32(addr.To4())
		hops = append(hops, nextHop{net: a & mask, mask: mask, mac: mac})
	}

	var be backend
	switch kind {
	case "tun":
		t, err := c1b.OpenTun(ifname)
		if err != nil {
			return fmt.Errorf("cannot open TUN interface %s: %w (run scripts/tun-up.sh?)", ifname, err)
		}
		be.tun = t
	case "raw":
		s, err := c1b.OpenRawSocket(ifname)
		if err != nil {
			return fmt.Errorf("cannot open raw socket on %s: %w", ifname, err)
		}
		be.raw = s
		mac, err := macOf(ifname)
		if err != nil {
			return fmt.Errorf("cannot read hardware address of %s: %w", ifname, err)
		}
		be.mac = mac
	default:
		return fmt.Errorf("unknown backend %q", kind)
	}
	defer func() {
		if be.tun != nil {
			be.tun.Close()
		} else {
			be.raw.Close()
		}
	}()

	keys, err := randomU64s(3)
	if err != nil {
		return err
	}
	tableSeed, k0, k1 := keys[0], keys[1], keys[2]
	cfg := c1b.Config{
		IP:              ipU32,
		Port:            80,
		Window:          8192,
		MSS:             1460,
		KeepalivePassMs: passSecs * 1000,
		MaxBusy:         1 << 20,
		MaxBuckets:      maxBuckets,
	}
	table := c1b.NewTable(min(startB, maxBuckets), tableSeed)
	table.Reserve(maxBuckets)
	if startB > startBuckets {
		table.Touch()
	}
	server := c1b.NewServer(cfg, table, [2]uint64{k0, k1}, demoApp{})
	fmt.Fprintf(os.Stderr, "c1bhttpd listening on %s:80 via %s %s\n", ipStr, kind, ifname)

	metricsAddr, ok := os.LookupEnv("C1B_METRICS_ADDR")
	if !ok {
		metricsAddr = "0.0.0.0:9100"
	}
	var metrics *metricsServer
	if metricsAddr != "" {
		m, err := newMetricsServer(metricsAddr)
		if err != nil {
			return fmt.Errorf("cannot serve metrics on %s: %w", metricsAddr, err)
		}
		metrics = m
		fmt.Fprintf(os.Stderr, "metrics on http://%s/metrics\n", metricsAddr)
	}

	// Poll on: the network backend, standard input (fd 0), metrics.
	fds := []int{be.fd(), 0, -1}
	if metrics != nil {
		fds[2] = metrics.fd
	}

	var buf [65536]byte
	var stdinBuf []byte
	var out [][]byte
	shown := ""
	var shownAt uint64
	backlog := false
	for {
		now := nowMs()
		wait := 100
		unsent := be.raw != nil && be.raw.Queued() > 0
		switch {
		case unsent:
			wait = 1
		case backlog:
			wait = 0
		case server.AlertsPending() > 0:
			wait = 1
		default:
			if t, ok := server.NextDeadline(); ok {
				wait = min(wait, int(saturatingSub(t, now)))
			}
		}
		revents, err := c1b.Poll(fds, wait)
		if err != nil {
			return err
		}

		now = nowMs()
		backlog = false
		if be.tun != nil {
			if revents[0] != 0 {
				n, err := be.tun.Recv(buf[:])
				if err != nil {
					return err
				}
				server.Handle(buf[:n], now, &out)
			}
		} else {
			// Take a bounded amount of input, so that timers and sending
			// still get their turn under load.
			for range 16 {
				var peerMAC [6]byte
				n, err := be.raw.RecvBatch(func(frame []byte) {
					src, ipPacket, ok := c1b.Unframe(frame)
					if !ok {
						return
					}
					if len(ipPacket) < 20 || string(ipPacket[16:20]) != string(ipBytes[:]) {
						return
					}
					// Every client is reached through whoever last sent to
					// us: the router, or the load generator.
					peerMAC = src
					server.Handle(ipPacket, now, &out)
				})
				if err != nil {
					return err
				}
				if peerMAC != ([6]byte{}) {
					be.peer = &peerMAC
				}
				backlog = n == 64
				if !backlog {
					break
				}
			}
		}
		if revents[1] != 0 {
			var chunk [4096]byte
			n, err := os.Stdin.Read(chunk[:])
			if err != nil || n <= 0 {
				fds[1] = -1 // input closed; keep serving
			} else {
				stdinBuf = append(stdinBuf, chunk[:n]...)
				for {
					end := bytesIndexByte(stdinBuf, '\n')
					if end < 0 {
						break
					}
					line := string(stdinBuf[:end])
					stdinBuf = stdinBuf[end+1:]
					counties, event, err := parseAlert(strings.TrimSpace(line))
					if err != nil {
						fmt.Fprintf(os.Stderr, "ignored input: %v\n", err)
						continue
					}
					server.Publish(counties, c1b.Payload(event))
				}
			}
		}
		if metrics != nil && revents[2] != 0 {
			metrics.Answer(server, &be)
		}
		server.Poll(now, &out)
		server.SweepKeepalive(now, &out)
		server.AdvanceAlerts(now, 2000, 100_000, &out)
		if be.tun != nil {
			for _, p := range out {
				if err := be.tun.Send(p); err != nil {
					return err
				}
			}
			out = out[:0]
		} else {
			for _, p := range out {
				dst := binary.BigEndian.Uint32(p[16:20])
				var hop *[6]byte
				for i := range hops {
					if dst&hops[i].mask == hops[i].net {
						hop = &hops[i].mac
						break
					}
				}
				if hop == nil {
					hop = be.peer
				}
				if hop != nil {
					be.raw.Queue(c1b.Frame(*hop, be.mac, p))
				}
			}
			out = out[:0]
			if err := be.raw.Flush(); err != nil {
				return err
			}
		}

		st := &server.Stats
		l := fmt.Sprintf("held %d  table %d MB  accepted %d  closed %d  reset %d  expired %d  timed out %d  delivered %d  retransmits %d  keepalives %d  in flight %d  corrections %d  resets sent %d",
			server.Table().Len(), server.Table().Layout().Buckets*128>>20, st.Accepted, st.Closed,
			st.ResetByPeer, st.Expired, st.TimedOut, st.Delivered, st.Retransmits, st.KeepalivesSent,
			server.BusyCount(), st.BareAcks, st.ResetsSent)
		if l != shown && (kind == "tun" || now-shownAt >= 1000) {
			fmt.Fprintln(os.Stderr, l)
			shown = l
			shownAt = now
		}
	}
}

func saturatingSub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

func bytesIndexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func macOf(ifname string) ([6]byte, error) {
	text, err := os.ReadFile("/sys/class/net/" + ifname + "/address")
	if err != nil {
		return [6]byte{}, err
	}
	mac, err := c1b.ParseMAC(strings.TrimSpace(string(text)))
	if err != nil {
		return [6]byte{}, err
	}
	return mac, nil
}
