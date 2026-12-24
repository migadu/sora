package db

import (
	"errors"
	"io"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5/pgconn"
)

// Sentinel errors for database operations
var (
	// ErrAccountNotFound indicates that an account was not found in the database
	ErrAccountNotFound = errors.New("account not found")

	// ErrMailboxNotFound indicates that a mailbox was not found in the database
	ErrMailboxNotFound = errors.New("mailbox not found")

	// ErrMessageNotFound indicates that a message was not found in the database
	ErrMessageNotFound = errors.New("message not found")

	// ErrInvalidCredentials is what VerifyPassword returns (possibly wrapped) when the
	// password does not match the stored hash, whatever its scheme. A hash that cannot
	// be checked at all is ErrUnverifiableHash.
	ErrInvalidCredentials = errors.New("invalid credentials")

	// ErrUnverifiableHash is what VerifyPassword and ValidatePasswordHash return
	// (wrapped, with the reason) for a stored password value sora cannot check: no or
	// an unsupported scheme, data that does not decode or has the wrong length. No
	// password matches it, so it is not a wrong password. The error text never quotes
	// the value, which may be a password pasted into the hash field.
	ErrUnverifiableHash = errors.New("password hash cannot be verified")

	// ErrDuplicateAccount indicates that an account with the given email already exists
	ErrDuplicateAccount = errors.New("account already exists")

	// ErrDuplicateMailbox indicates that a mailbox with the given name already exists
	ErrDuplicateMailbox = errors.New("mailbox already exists")

	// Connection pool errors
	ErrNoConnections     = errors.New("database connection pool exhausted")
	ErrConnectionRefused = errors.New("database connection refused")
	ErrTooManyClients    = errors.New("database has too many clients")
	ErrMaxClientConn     = errors.New("database max_client_conn exceeded")

	// Connection errors
	ErrFailedToConnect = errors.New("failed to connect to database")

	// ErrConnectionClosed indicates the database ended the session a statement ran
	// on: PostgreSQL shutting down under it, a pooler in front of it (PgBouncer)
	// dropping the client because the server connection under it failed, or a
	// pooled connection that the database side (or a relay in front of it) closed,
	// which pgx then reports as closed.
	ErrConnectionClosed = errors.New("database connection closed")

	// ErrDBLockTimeout indicates a statement was canceled because it waited longer
	// than lock_timeout for a row lock (PostgreSQL SQLSTATE 55P03). This is a
	// transient contention condition, not a fault: the caller should back off and
	// retry rather than treat it as a server bug.
	ErrDBLockTimeout = errors.New("database lock wait timeout")
)

// ClassifyDBError inspects a raw database/pgx error and, if it matches a known
// transient connection pattern, wraps it with the appropriate sentinel so that
// errors.Is() works throughout the call chain. If the error doesn't match any
// known pattern, it is returned unchanged.
//
// This bridges the gap between pgx (which returns plain errors with descriptive
// messages) and our sentinel-based error handling.
func ClassifyDBError(err error) error {
	if err == nil {
		return nil
	}

	// Prefer the structured fields when the server sent the error: the SQLSTATE code
	// and the unlocalized severity are language/version independent, unlike the
	// human-readable message text.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch {
		case endsSession(pgErr):
			return errors.Join(ErrConnectionClosed, err)
		case pgErr.Code == "55P03": // lock_not_available — lock_timeout elapsed
			return errors.Join(ErrDBLockTimeout, err)
		}
	}

	// pgx closes a connection once its socket fails or the server ends the session,
	// and a statement on it then fails with pgconn.ErrConnClosed ("conn closed"). The
	// statement that finds the socket closed fails with io.ErrUnexpectedEOF instead
	// (pgproto3 reports every EOF as that): the first one on a pooled connection that
	// the database side, PgBouncer, or a relay in front of them dropped after the pool
	// checked it (hasUnreadInput). When the other end no longer knows the connection it
	// answers with a reset, and the statement fails with ECONNRESET or EPIPE. Either way
	// the database side had closed it, and the request gets a temporary failure
	// ([UNAVAILABLE], [SYS/TEMP]), not a server bug. A connection attempt that ends like
	// this is no such connection but a failure to connect (pgconn.ConnectError),
	// classified below.
	var connectErr *pgconn.ConnectError
	if errors.Is(err, pgconn.ErrConnClosed) || (!errors.As(err, &connectErr) &&
		(errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE))) {
		return errors.Join(ErrConnectionClosed, err)
	}

	msg := err.Error()
	lower := strings.ToLower(msg)

	switch {
	case strings.Contains(lower, "no more connections") ||
		strings.Contains(lower, "connection pool exhausted"):
		return errors.Join(ErrNoConnections, err)

	case strings.Contains(lower, "connection refused"):
		return errors.Join(ErrConnectionRefused, err)

	case strings.Contains(lower, "too many clients"):
		return errors.Join(ErrTooManyClients, err)

	case strings.Contains(lower, "max_client_conn"):
		return errors.Join(ErrMaxClientConn, err)

	case strings.Contains(lower, "failed to connect"):
		return errors.Join(ErrFailedToConnect, err)
	}

	return err
}

// endsSession reports whether a server error ended the session it arrived on. The
// severity decides: FATAL "Reports an error that caused the current session to abort"
// and PANIC "Reports an error that caused all database sessions to abort" (PostgreSQL
// documentation, "Message Severity Levels"), and pgx closes the connection on a FATAL
// (pgconn's default OnPgError). That is PostgreSQL shutting down under the statement
// or terminating its backend (57P01), and PgBouncer ending its client's session when
// the server connection under it fails or cannot be made, which it reports as FATAL
// 08P01. The code cannot decide: PostgreSQL also sends 08P01 at ERROR for a malformed
// protocol message, after which the session goes on.
func endsSession(pgErr *pgconn.PgError) bool {
	// V is the S field never localized (PostgreSQL 9.6 and later); PgBouncer sends
	// only S.
	severity := pgErr.SeverityUnlocalized
	if severity == "" {
		severity = pgErr.Severity
	}
	return severity == "FATAL" || severity == "PANIC"
}
