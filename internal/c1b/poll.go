package c1b

import "golang.org/x/sys/unix"

// Poll waits for readable data on fds, or until timeoutMs passes. It
// returns each fd's revents bitmask, or nil on error other than EINTR.
func Poll(fds []int, timeoutMs int) ([]int16, error) {
	p := make([]unix.PollFd, len(fds))
	for i, fd := range fds {
		p[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
	}
	if _, err := unix.Poll(p, timeoutMs); err != nil && err != unix.EINTR {
		return nil, err
	}
	revents := make([]int16, len(fds))
	for i := range p {
		revents[i] = p[i].Revents
	}
	return revents, nil
}
