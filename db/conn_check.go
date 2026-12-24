package db

import (
	"errors"
	"net"
	"syscall"
)

// hasUnreadInput reports whether an idle database connection has something to read: a
// FATAL message, the end of the stream or an error. PostgreSQL sends an idle client
// almost nothing else, so the connection is most likely dead, and the pool pings it
// before handing it out.
//
// By default pgxpool pings only connections idle for more than a second. When PostgreSQL
// or PgBouncer restarts faster than that, a busy pool is full of dead connections that it
// hands out unchecked, and as many statements fail. This check needs no round trip, so
// it can be made every time.
//
// It takes nothing from the socket (MSG_PEEK), so TLS is not disturbed, and it uses
// Control and not Read, which would wait for a read that pgx may have left running in
// the background.
func hasUnreadInput(conn net.Conn) bool {
	if tlsConn, ok := conn.(interface{ NetConn() net.Conn }); ok {
		conn = tlsConn.NetConn()
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return true
	}
	unread := true
	if err := raw.Control(func(fd uintptr) {
		var b [1]byte
		_, _, err := syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		// EAGAIN: open, with nothing to read.
		unread = !errors.Is(err, syscall.EAGAIN)
	}); err != nil {
		return true
	}
	return unread
}
