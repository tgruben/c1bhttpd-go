package c1b

import (
	"syscall"
	"unsafe"
)

// mmapMaxBuckets is where the mmap-backed bucket store stops growing; the
// fixed full-table size (12.5 GiB) is also the address space reservation.
const mmapMaxBuckets uint64 = 104_857_600

// mmapRound pages rounds a byte length up to whole pages.
func mmapRound(n uint64) uint64 {
	const page = 4096
	return (n + page - 1) / page * page
}

// mmapBuckets allocates n buckets (128 bytes each) as one anonymous
// MAP_NORESERVE mapping. Address space is reserved but pages become
// resident only when written, so a table grown into the mapping follows
// the record count the way a doubling Vec does in the original.
//
// n must be at most mmapMaxBuckets.
func mmapBuckets(n uint64) []bucket {
	if n > mmapMaxBuckets {
		panic("mmapBuckets: full table is 104857600 buckets")
	}
	size := mmapRound(n * 128)
	b, err := syscall.Mmap(-1, 0, int(size), syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS|syscall.MAP_NORESERVE)
	if err != nil {
		panic("mmapBuckets: " + err.Error())
	}
	return unsafe.Slice((*bucket)(unsafe.Pointer(&b[0])), int(n))
}
