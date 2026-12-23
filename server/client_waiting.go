package server

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// ClientWaiting reports whether conn is open and the client has sent nothing more on it, so
// it is waiting for the server. It is false for a connection the client has closed or reset,
// and when that cannot be told: a client that has only closed its sending side may still
// read, and data not read yet, such as another command or a TLS alert, may hide a close.
// It never blocks and leaves the data in the socket.
func ClientWaiting(conn net.Conn) bool {
	socket, ok := RawConn(conn).(syscall.Conn)
	if !ok {
		return false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return false
	}
	waiting := false
	// Control, not Read, which would wait for a concurrent reader.
	err = raw.Control(func(fd uintptr) {
		var b [1]byte
		_, _, err := unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
		waiting = err == unix.EAGAIN || err == unix.EWOULDBLOCK
	})
	return err == nil && waiting
}
