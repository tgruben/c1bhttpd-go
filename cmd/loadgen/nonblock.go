package main

import "syscall"

// setNonblock puts a descriptor into non-blocking mode.
func setNonblock(fd int) {
	_ = syscall.SetNonblock(fd, true)
}
