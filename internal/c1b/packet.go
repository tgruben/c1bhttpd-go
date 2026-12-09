package c1b

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// A raw packet socket on a real network interface (Linux AF_PACKET).
const (
	// Every protocol. A socket for one protocol sees nothing on an
	// interface that belongs to a software switch, as on a Synology.
	ethHeader                   = 14
	batch                       = 64
	frameMax                    = 2048
	ethPAll                     = 0x0003
	solPacket                   = 0x107
	packetIgnoreOutgoing        = 23
	packetFanout                = 18
	packetFanoutLB       uint32 = 1
	packetOutgoing              = 4
	enoBufs                     = 105
	msgDontwait                 = 0x40

	// linux/amd64; the syscall package lacks this constant.
	sysSendmmsg = 328
)

// On linux/amd64 the mmsghdr layout is {msghdr, u32 len, u32 pad}.
type mmsghdr struct {
	hdr syscall.Msghdr
	len uint32
	_   [4]byte
}

// RawSocket is an AF_PACKET socket bound to one interface.
type RawSocket struct {
	fd int
	rx [batch][frameMax]byte
	tx [][]byte
	// Counters, updated atomically so loadgen workers can total them.
	FramesIn      atomic.Uint64
	FramesOut     atomic.Uint64
	EchoesSkipped atomic.Uint64
	// TxWaits: times the interface's transmit queue was full.
	TxWaits atomic.Uint64
}

// macOf returns the hardware address of a network interface.
func macOf(ifname string) ([6]byte, error) {
	text, err := os.ReadFile("/sys/class/net/" + ifname + "/address")
	var mac [6]byte
	if err != nil {
		return mac, err
	}
	return ParseMAC(strings.TrimSpace(string(text)))
}

// ParseMAC parses a colon-separated hardware address.
func ParseMAC(text string) ([6]byte, error) {
	var out [6]byte
	parts := strings.Split(text, ":")
	if len(parts) != 6 {
		return out, fmt.Errorf("bad hardware address %q", text)
	}
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return out, fmt.Errorf("bad hardware address %q", text)
		}
		out[i] = byte(v)
	}
	return out, nil
}

// OpenRawSocket opens a raw socket bound to ifname. It needs root or
// CAP_NET_RAW.
func OpenRawSocket(ifname string) (*RawSocket, error) {
	ifindex, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htobe16(ethPAll)))
	if err != nil {
		return nil, err
	}
	s := &RawSocket{fd: fd}
	sa := &syscall.SockaddrLinklayer{
		Protocol: htobe16(ethPAll),
		Ifindex:  ifindex.Index,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	// Ask not to be handed back our own transmissions. Kernels before 4.20
	// cannot do this; those echoes are skipped on receive.
	on := 1
	_ = syscall.SetsockoptInt(fd, solPacket, packetIgnoreOutgoing, on)
	// Large buffers ride out bursts. Failure only costs performance.
	size := 64 << 20
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, size)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUFFORCE, size)
	return s, nil
}

func htobe16(v uint16) uint16 { return v>>8 | v<<8 }

// Fd is the socket's descriptor.
func (s *RawSocket) Fd() int { return s.fd }

// JoinFanout shares incoming frames with every other socket in fan-out
// group group: the kernel hands each frame to exactly one member, in
// turn. Without this, every socket on the interface gets its own copy.
func (s *RawSocket) JoinFanout(group uint16) error {
	value := uint32(group) | packetFanoutLB<<16
	return syscall.SetsockoptInt(s.fd, solPacket, packetFanout, int(value))
}

// RecvBatch receives up to one batch of frames without blocking, calling
// f for each. Frames this socket itself sent are skipped. It returns how
// many frames the kernel handed over; a full batch means more may wait.
func (s *RawSocket) RecvBatch(f func(frame []byte)) (int, error) {
	var addrs [batch]syscall.RawSockaddrLinklayer
	var iovs [batch]syscall.Iovec
	var msgs [batch]mmsghdr
	for i := range batch {
		iovs[i] = syscall.Iovec{
			Base: &s.rx[i][0],
			Len:  frameMax,
		}
		msgs[i].hdr.Name = (*byte)(unsafe.Pointer(&addrs[i]))
		msgs[i].hdr.Namelen = uint32(syscall.SizeofSockaddrLinklayer)
		msgs[i].hdr.Iov = &iovs[i]
		msgs[i].hdr.Iovlen = 1
	}
	n, _, errno := syscall.Syscall6(
		syscall.SYS_RECVMMSG,
		uintptr(s.fd),
		uintptr(unsafe.Pointer(&msgs[0])),
		batch,
		msgDontwait,
		0, 0,
	)
	if errno != 0 {
		if errno == syscall.EAGAIN {
			return 0, nil
		}
		return 0, errno
	}
	for i := range int(n) {
		if addrs[i].Pkttype == packetOutgoing {
			s.EchoesSkipped.Add(1)
			continue
		}
		length := int(msgs[i].len)
		if length > frameMax {
			length = frameMax
		}
		s.FramesIn.Add(1)
		f(s.rx[i][:length])
	}
	return int(n), nil
}

// Queue appends a frame; nothing is sent until Flush.
func (s *RawSocket) Queue(frame []byte) { s.tx = append(s.tx, frame) }

// Queued is the number of frames waiting to be sent.
func (s *RawSocket) Queued() int { return len(s.tx) }

// Flush sends as many queued frames as the interface will take right now.
// Anything left stays queued for the next call, so a full transmit queue
// never stops the caller from receiving.
func (s *RawSocket) Flush() error {
	done := 0
	result := error(nil)
	for done < len(s.tx) {
		chunk := s.tx[done:]
		n := min(len(chunk), batch)
		var iovs [batch]syscall.Iovec
		var msgs [batch]mmsghdr
		for i := range n {
			iovs[i] = syscall.Iovec{Base: &chunk[i][0], Len: uint64(len(chunk[i]))}
			msgs[i].hdr.Iov = &iovs[i]
			msgs[i].hdr.Iovlen = 1
		}
		sent, _, errno := syscall.Syscall6(
			uintptr(sysSendmmsg),
			uintptr(s.fd),
			uintptr(unsafe.Pointer(&msgs[0])),
			uintptr(n),
			msgDontwait,
			0, 0,
		)
		if errno != 0 {
			if errno == syscall.EINTR {
				continue
			}
			if errno == enoBufs || errno == syscall.EAGAIN {
				s.TxWaits.Add(1)
			} else {
				result = errno
			}
			break
		}
		done += int(sent)
		s.FramesOut.Add(uint64(sent))
	}
	s.tx = s.tx[done:]
	return result
}

// Close closes the socket.
func (s *RawSocket) Close() error { return syscall.Close(s.fd) }

// Frame wraps an IPv4 packet in an Ethernet header.
func Frame(dst, src [6]byte, ipPacket []byte) []byte {
	f := make([]byte, 0, ethHeader+len(ipPacket))
	f = append(f, dst[:]...)
	f = append(f, src[:]...)
	f = append(f, 0x08, 0x00)
	f = append(f, ipPacket...)
	return f
}

// Unframe returns the IPv4 packet inside an Ethernet frame, and the
// sender's hardware address, if the frame carries IPv4.
func Unframe(frame []byte) (src [6]byte, ip []byte, ok bool) {
	if len(frame) < ethHeader || frame[12] != 0x08 || frame[13] != 0x00 {
		return [6]byte{}, nil, false
	}
	copy(src[:], frame[6:12])
	return src, frame[ethHeader:], true
}
