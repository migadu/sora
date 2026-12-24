package resilient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// deadConnErr is what a statement on a pooled connection the database side already
// closed returns: io.ErrUnexpectedEOF wrapped by the db layer.
var deadConnErr = fmt.Errorf("database error getting primary email for account ID 1: %w", io.ErrUnexpectedEOF)

// A read whose first connections turn out dead is answered from the next live one,
// and the circuit breaker sees one successful read, not a failure per dead connection:
// after a PostgreSQL or PgBouncer restart, counting those opened the breaker.
func TestReadRepeatsOnDeadPooledConnection(t *testing.T) {
	rd := newMessageStreamTestDatabase("1s")
	calls := 0
	res, err := rd.executeReadWithRetry(context.Background(), fastTestRetryConfig, timeoutRead, func(context.Context) (any, error) {
		calls++
		if calls <= 2 {
			return nil, deadConnErr
		}
		return "row", nil
	})
	if err != nil || res != "row" {
		t.Fatalf("read = %v, %v; want row, nil", res, err)
	}
	if calls != 3 {
		t.Errorf("read ran %d times, want 3 (two dead connections, then a live one)", calls)
	}
	if c := rd.queryBreaker.Counts(); c.TotalFailures != 0 || c.Requests != 1 {
		t.Errorf("breaker counted %d requests, %d failures; want 1 request, 0 failures", c.Requests, c.TotalFailures)
	}
}

// shutdownErr is what a statement on a pooled connection returns when PostgreSQL was
// shut down in an orderly way, or an administrator ended the session.
var shutdownErr = &pgconn.PgError{Severity: "FATAL", Code: "57P01", Message: "terminating connection due to administrator command"}

// socketErr is a read or write that the socket refused, as pgx returns it.
func socketErr(op string, errno syscall.Errno) error {
	return fmt.Errorf("%s failed: %w", op, &net.OpError{Op: op, Net: "tcp", Err: os.NewSyscallError(op, errno)})
}

// A write is never sent twice on these errors: the connection may have gone after the
// server applied it.
func TestAutocommitWriteDoesNotRepeatOnDeadConnection(t *testing.T) {
	for _, dead := range []error{deadConnErr, shutdownErr, socketErr("read", syscall.ECONNRESET), socketErr("write", syscall.EPIPE)} {
		t.Run(dead.Error(), func(t *testing.T) {
			rd := newMessageStreamTestDatabase("1s")
			calls := 0
			_, err := rd.executeAutocommitWriteWithRetry(context.Background(), fastTestRetryConfig, timeoutWrite, func(context.Context) (any, error) {
				calls++
				return nil, dead
			})
			if !errors.Is(err, dead) {
				t.Fatalf("write error = %v, want the dead connection's", err)
			}
			if calls != 1 {
				t.Errorf("write ran %d times, want 1", calls)
			}
		})
	}
}

func TestAgainOnDeadConn(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		wantCalls int
	}{
		{"first statement on a closed connection", deadConnErr, deadConnAttempts},
		{"later statement on a closed connection", fmt.Errorf("q: %w", pgconn.ErrConnClosed), deadConnAttempts},
		{"connection ended by a shutdown", fmt.Errorf("q: %w", shutdownErr), deadConnAttempts},
		{"connection reset on read", socketErr("read", syscall.ECONNRESET), deadConnAttempts},
		{"connection reset on write", socketErr("write", syscall.EPIPE), deadConnAttempts},
		// The database being down: the next connection would fail the same way.
		{"failed connection attempt", &pgconn.ConnectError{Config: &pgconn.Config{}}, 1},
		{"statement error", &pgconn.PgError{Code: "23505"}, 1},
		{"context canceled", context.Canceled, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			_, err := againOnDeadConn(func() (any, error) { calls++; return nil, tc.err })
			if !errors.Is(err, tc.err) {
				t.Errorf("error = %v, want %v", err, tc.err)
			}
			if calls != tc.wantCalls {
				t.Errorf("ran %d times, want %d", calls, tc.wantCalls)
			}
		})
	}
}

// A connection attempt that is reset is the database being down, not a dead connection.
func TestAgainOnDeadConnNotForAResetConnectionAttempt(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 1))
			_ = c.(*net.TCPConn).SetLinger(0)
			c.Close()
		}
	}()
	calls := 0
	_, err = againOnDeadConn(func() (*pgconn.PgConn, error) {
		calls++
		return pgconn.Connect(context.Background(), "postgres://u@"+ln.Addr().String()+"/d?sslmode=disable&connect_timeout=5")
	})
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("precondition: connect = %v, want a reset", err)
	}
	if calls != 1 {
		t.Errorf("ran %d times, want 1", calls)
	}
}

// A query that an administrator ends while it runs gets the same error as one that finds
// its connection ended, but must not start again.
func TestQueryEndedByAdministratorDoesNotRepeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		_, err := againOnDeadConn(func() (any, error) {
			calls++
			time.Sleep(deadConnFoundWithin)
			return nil, shutdownErr
		})
		if !errors.Is(err, shutdownErr) {
			t.Errorf("error = %v, want %v", err, shutdownErr)
		}
		if calls != 1 {
			t.Errorf("ran %d times, want 1", calls)
		}
	})
}
