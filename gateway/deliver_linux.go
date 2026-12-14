//go:build linux

package gateway

import (
	"errors"
	"net"
	"syscall"
	"time"
	"unsafe"
)

// unacknowledged is how many bytes the kernel still holds for the peer: unsent, or sent and not acknowledged.
func unacknowledged(c *net.TCPConn) int {
	// SyscallConn fails only for a nil conn
	raw, _ := c.SyscallConn()
	var n int32
	raw.Control(func(fd uintptr) {
		syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCOUTQ, uintptr(unsafe.Pointer(&n)))
	})
	return int(n)
}

func socketError(c *net.TCPConn) bool {
	raw, _ := c.SyscallConn()
	var soerr int
	raw.Control(func(fd uintptr) {
		soerr, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR)
	})
	return soerr != 0
}

var errPeer = errors.New("peer error")

// deliver writes data under one deadline, then waits until the client has acknowledged all of it. It returns
// how many bytes the client acknowledged and why that fell short. A queue still held at the deadline or after
// an error is reset when the socket closes, so no closed socket keeps it.
func (c *conn) deliver(data []byte, deadline time.Time) (int, string) {
	c.TCPConn.SetWriteDeadline(deadline)
	sent, err := c.TCPConn.Write(data)
	pause := firstPoll
	for err == nil && unacknowledged(c.TCPConn) > 0 {
		if socketError(c.TCPConn) {
			err = errPeer
			break
		}
		wait := time.Until(deadline)
		if wait <= 0 {
			err = errTimeout
			break
		}
		time.Sleep(min(pause, wait))
		pause = min(2*pause, maxPoll)
	}
	reason := ""
	var ne net.Error
	if errors.Is(err, errTimeout) || errors.As(err, &ne) && ne.Timeout() {
		reason = "client_write_timeout"
	} else if err != nil {
		reason = "client_write_error"
	}
	left := unacknowledged(c.TCPConn)
	if left == 0 {
		if sent < len(data) {
			return sent, reason
		}
		return sent, ""
	}
	c.TCPConn.SetLinger(0)
	c.reset = true
	return sent - left, reason
}

var errTimeout = errors.New("write deadline")
