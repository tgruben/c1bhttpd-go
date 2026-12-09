package main

import (
	"fmt"
	"net"
	"syscall"
	"time"

	"c1bhttpd/internal/c1b"
)

// row is one line of the metrics page.
type row struct {
	name  string
	kind  string
	value uint64
}

// metricsRows collects the counters, in Prometheus text order.
func metricsRows(server *c1b.Server, be *backend) []row {
	st := &server.Stats
	layout := server.Table().Layout()
	rows := []row{
		{"c1b_connections", "gauge", server.Table().Len()},
		{"c1b_table_bytes", "gauge", layout.Buckets * 128},
		{"c1b_table_capacity", "gauge", layout.Capacity()},
		{"c1b_in_flight", "gauge", uint64(server.BusyCount())},
		{"c1b_alerts_pending", "gauge", uint64(server.AlertsPending())},
		{"c1b_uptime_seconds", "gauge", uint64(time.Since(startTime) / time.Second)},
		{"c1b_accepted_total", "counter", st.Accepted},
		{"c1b_refused_total", "counter", st.Refused},
		{"c1b_closed_total", "counter", st.Closed},
		{"c1b_reset_by_peer_total", "counter", st.ResetByPeer},
		{"c1b_expired_total", "counter", st.Expired},
		{"c1b_timed_out_total", "counter", st.TimedOut},
		{"c1b_evicted_total", "counter", st.Evicted},
		{"c1b_delivered_total", "counter", st.Delivered},
		{"c1b_retransmits_total", "counter", st.Retransmits},
		{"c1b_keepalives_sent_total", "counter", st.KeepalivesSent},
		{"c1b_corrections_sent_total", "counter", st.BareAcks},
		{"c1b_resets_sent_total", "counter", st.ResetsSent},
		{"c1b_table_doublings_total", "counter", st.Grown},
	}
	if be != nil && be.raw != nil {
		rows = append(rows,
			row{"c1b_frames_received_total", "counter", be.raw.FramesIn.Load()},
			row{"c1b_frames_sent_total", "counter", be.raw.FramesOut.Load()},
			row{"c1b_transmit_queue_full_total", "counter", be.raw.TxWaits.Load()},
			row{"c1b_frames_queued", "gauge", uint64(be.raw.Queued())},
		)
	}
	return rows
}

// metricsText renders the counters, as Prometheus text.
func metricsText(server *c1b.Server, be *backend) string {
	body := ""
	for _, r := range metricsRows(server, be) {
		body += fmt.Sprintf("# TYPE %s %s\n%s %d\n", r.name, r.kind, r.name, r.value)
	}
	return body
}

// metricsServer serves one metrics request at a time, when the main loop
// notices the listener is readable. The listener's descriptor is kept
// non-blocking so an accept never stalls the loop.
type metricsServer struct {
	l  *net.TCPListener
	fd int
}

// newMetricsServer binds addr and returns a server whose fd is pollable.
func newMetricsServer(addr string) (*metricsServer, error) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	tl := l.(*net.TCPListener)
	f, err := tl.File()
	if err != nil {
		l.Close()
		return nil, err
	}
	// File() and Fd() both force blocking mode; undo it on the shared
	// open-file description so the main loop's poll can watch this fd.
	fd := int(f.Fd())
	if err := syscall.SetNonblock(fd, true); err != nil {
		f.Close()
		l.Close()
		return nil, err
	}
	return &metricsServer{l: tl, fd: fd}, nil
}

// Answer answers one waiting metrics request, if there is one. Any request
// gets the metrics; the path is not examined.
func (m *metricsServer) Answer(server *c1b.Server, be *backend) {
	conn, err := m.l.Accept() // readable, so this does not block
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(50 * time.Millisecond))
	var scratch [1024]byte
	_, _ = conn.Read(scratch[:])
	body := metricsText(server, be)
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}
