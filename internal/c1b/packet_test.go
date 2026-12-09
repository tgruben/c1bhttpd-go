package c1b

import (
	"bytes"
	"syscall"
	"testing"
	"unsafe"
)

func TestKernelStructuresHaveExpectedSizes(t *testing.T) {
	var ll syscall.RawSockaddrLinklayer
	if unsafe.Sizeof(ll) != 20 {
		t.Fatalf("sockaddr_ll must be 20 bytes, is %d", unsafe.Sizeof(ll))
	}
	if unsafe.Sizeof(mmsghdr{}) != 64 {
		t.Fatalf("mmsghdr must be 64 bytes, is %d", unsafe.Sizeof(mmsghdr{}))
	}
}

func TestFramesRoundTrip(t *testing.T) {
	f := Frame([6]byte{1, 1, 1, 1, 1, 1}, [6]byte{2, 2, 2, 2, 2, 2}, []byte("payload"))
	src, ip, ok := Unframe(f)
	if !ok || src != ([6]byte{2, 2, 2, 2, 2, 2}) || !bytes.Equal(ip, []byte("payload")) {
		t.Fatal("frame did not round trip")
	}
	if _, _, ok := Unframe(f[:10]); ok {
		t.Fatal("accepted a short frame")
	}
	mac, err := ParseMAC("90:09:d0:33:30:2f")
	if err != nil || mac != ([6]byte{0x90, 0x09, 0xd0, 0x33, 0x30, 0x2f}) {
		t.Fatalf("bad mac parse: %v %v", mac, err)
	}
	if _, err := ParseMAC("90:09:d0"); err == nil {
		t.Fatal("accepted a short mac")
	}
}
