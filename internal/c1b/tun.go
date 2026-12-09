package c1b

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// A Linux TUN device: a virtual network interface whose far end is this
// process. Reads and writes are whole IPv4 packets.
//
// This is the development backend. The kernel's own TCP stack plays the
// client, so curl on the same machine can talk to the server.

const (
	tunSetiff = 0x400454ca
	iffTun    = 0x0001
	iffNoPi   = 0x1000
)

// Tun is an open TUN interface.
type Tun struct {
	file *os.File
}

// ifReq is the kernel's struct ifreq, as far as TUNSETIFF uses it.
type ifReq struct {
	name  [16]byte
	flags int16
	_     [22]byte
}

// OpenTun attaches to the TUN interface name. The interface must either
// exist and belong to this user, or the process must be allowed to create
// it.
func OpenTun(name string) (*Tun, error) {
	if len(name) > 15 {
		return nil, fmt.Errorf("interface name too long")
	}
	file, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	var req ifReq
	req.flags = iffTun | iffNoPi
	copy(req.name[:], name)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, file.Fd(), tunSetiff, uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		file.Close()
		return nil, errno
	}
	return &Tun{file: file}, nil
}

// Fd is the descriptor to poll for readable packets.
func (t *Tun) Fd() int { return int(t.file.Fd()) }

// Recv blocks until a packet arrives and returns it whole.
func (t *Tun) Recv(buf []byte) (int, error) { return t.file.Read(buf) }

// Send writes one whole packet.
func (t *Tun) Send(packet []byte) error {
	_, err := t.file.Write(packet)
	return err
}

// Close closes the device.
func (t *Tun) Close() error { return t.file.Close() }
