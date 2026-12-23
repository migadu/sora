package pop3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/storage"

	"github.com/migadu/go-pop3/pop3"
	"github.com/migadu/go-pop3/pop3server"
)

const Pop3MaxErrorsAllowed = 4                  // Disconnect when the error count reaches this; pre-migration parity (old code closed on the 4th error)
const Pop3ErrorDelay = 3 * time.Second          // Wait for this many seconds before allowing another command
const Pop3DefaultIdleTimeout = 10 * time.Minute // RFC 1939 §3: auto-logout timer MUST be at least 10 minutes
const Pop3MaxLineLength = 1024                  // RFC 1939 §3: commands and responses limited to 512 octets (use 1024 for safety)

// Compile-time checks: the library discovers optional capabilities (SASL, LANG,
// UTF8) via type assertions, so a signature drift would silently drop the
// capability instead of failing the build.
var (
	_ pop3server.Session     = (*POP3Session)(nil)
	_ pop3server.SessionSASL = (*POP3Session)(nil)
	_ pop3server.SessionLang = (*POP3Session)(nil)
	_ pop3server.SessionUTF8 = (*POP3Session)(nil)
)

type POP3Session struct {
	authSessionGeneration uint64 // captured before each credential verdict
	server.Session
	server           *POP3Server
	conn             net.Conn     // Connection to the client
	mutex            sync.RWMutex // Mutex for protecting session state
	mutexHelper      *server.MutexTimeoutHelper
	authenticated    atomic.Bool        // Flag to indicate if the user has been authenticated
	messages         []db.POP3Message   // Lean message list for the mailbox, cached for the session (RFC 1939 stable numbering)
	messagesMemBytes int64              // Bytes charged to memTracker for the cached messages slice (guarded by mutex)
	deleted          map[int]bool       // Map of message IDs marked for deletion
	inboxMailboxID   int64              // POP3 suppots only INBOX
	ctx              context.Context    // Context for this session
	cancel           context.CancelFunc // Function to cancel the session's context
	language         string             // Current language for responses (default "en")
	utf8Enabled      atomic.Bool        // The client issued UTF8 (RFC 6856); read by refuseUTF8Content
	xclientApplied   bool               // Whether a trusted XCLIENT has already been accepted (pre-auth, at most once)
	releaseConn      func()             // Function to release connection from limiter
	useMasterDB      atomic.Bool        // Pin session to master DB after a write to ensure consistency
	startTime        time.Time
	memTracker       *server.SessionMemoryTracker // Memory usage tracker for this session

	// tracked is set while the session holds a slot in the connection
	// tracker, registered under trackedClientAddr, so the slot is released
	// under that key, once. A session the tracker refused never holds one.
	tracked           bool
	trackedClientAddr string

	// Session statistics for summary logging
	messagesRetrieved int // Messages retrieved with RETR
	messagesDeleted   int // Messages marked for deletion with DELE
	messagesExpunged  int // Messages actually expunged on QUIT
}

// Wire errors returned to clients. Using *pop3server.Error keeps the POP3
// response code explicit and guarantees no internal error text (DB drivers,
// S3 keys) reaches the wire; StrictSessionErrors masks anything else.
var (
	errNoSuchMessage = &pop3server.Error{Message: "No such message"}
	// A second DELE on the same message must be -ERR (a pre-migration bug
	// replied +OK) and the wording must keep the phrase "already deleted" —
	// RFC 1939's canonical DELE example replies "-ERR message 2 already
	// deleted" and clients/scripts match on it. Pinned by
	// integration_tests/pop3/tdd_top_retr_test.go.
	errMessageDeleted  = &pop3server.Error{Message: "Message already deleted"}
	errMsgNotAvailable = &pop3server.Error{Message: "Message not available"}
	errEmptyBody       = &pop3server.Error{Message: "Message body is empty"}
	// errUTF8Content refuses a message with UTF-8 headers to a session that has
	// not issued UTF8, under strict_utf8_content (RFC 6856 sections 2.1 and 5).
	errUTF8Content = &pop3server.Error{Code: "UTF8", Message: "Message has UTF-8 headers, issue UTF8 to retrieve it"}
	// errAuthFailed is the single reply for EVERY authentication rejection —
	// wrong password, unknown user, AND rate-limited attempts (see the
	// authLimiter check in authenticate). Keeping them byte-identical is
	// deliberate: a distinguishable throttle reply ([LOGIN-DELAY], "too many
	// attempts") is an oracle that lets credential-stuffers detect when the
	// limiter engages, pace just under it, and separate "throttled, untested"
	// from "tested and wrong". RFC 3206 [AUTH] is the code for rejected
	// authentication; [LOGIN-DELAY] would imply the credentials were valid.
	errAuthFailed      = &pop3server.Error{Code: "AUTH", Message: "Authentication failed"}
	errTempUnavailable = &pop3server.Error{Code: "SYS/TEMP", Message: "Service temporarily unavailable, please try again later"}
	errBodyRetryLater  = &pop3server.Error{Code: "SYS/TEMP", Message: "Message temporarily unavailable, please try again later"}
	errServerBusy      = &pop3server.Error{Code: "SYS/TEMP", Message: "Server busy, please try again"}
	errInMaintenance   = &pop3server.Error{Code: "SYS/TEMP", Message: "Server in maintenance, please try again later"}
	errMailboxTooBig   = &pop3server.Error{Code: "SYS/TEMP", Message: "Mailbox too large to open in this session"}

	// errBodyTooBig and errBodyMemoryBusy refuse a body the session memory budget
	// cannot hold (bodyOverBudget).
	errBodyTooBig     = &pop3server.Error{Code: "SYS/PERM", Message: "Message too large for the session memory limit"}
	errBodyMemoryBusy = &pop3server.Error{Code: "SYS/TEMP", Message: "Session memory limit reached, please try again later"}

	// errTooManyConnections refuses a login over max_connections_per_user or
	// max_connections_per_user_per_ip, with the reply pop3_proxy sends.
	errTooManyConnections = &pop3server.Error{Code: "SYS/TEMP", Message: "Too many connections"}
)

// pop3AuthError builds an [AUTH]-coded response error (RFC 3206).
func pop3AuthError(msg string) *pop3server.Error {
	return &pop3server.Error{Code: "AUTH", Message: msg}
}

// errPOP3MailboxTooLarge indicates the INBOX listing would exceed the session
// memory limit. POP3 has no pagination (RFC 1939), so rather than silently
// truncate the mailbox the server refuses the listing; the operator can raise
// [limits] session_memory_limit (or set it to 0 for unlimited) to allow very
// large mailboxes.
var errPOP3MailboxTooLarge = errors.New("mailbox too large for session memory limit")

// setMessagesLocked stores the freshly loaded list as the session's cached
// messages and charges it against the per-session memory tracker, so the cached
// slice counts toward the same [limits] session_memory_limit as fetched message
// bodies. It must be called with the write lock held. It releases any prior
// charge first (idempotent across reloads) and returns errPOP3MailboxTooLarge
// without storing anything if the listing would exceed the limit.
func (s *POP3Session) setMessagesLocked(messages []db.POP3Message) error {
	var charged int64
	for i := range messages {
		charged += messages[i].ApproxMemSize()
	}
	if s.memTracker != nil {
		if s.messagesMemBytes > 0 {
			s.memTracker.Free(s.messagesMemBytes)
			s.messagesMemBytes = 0
		}
		if err := s.memTracker.Allocate(charged); err != nil {
			metrics.SessionMemoryLimitExceeded.WithLabelValues("pop3", s.server.name, s.server.hostname).Inc()
			s.WarnLog("INBOX listing exceeds session memory limit",
				"messages", len(messages), "bytes", charged, "limit", s.memTracker.MaxAllowed())
			return errPOP3MailboxTooLarge
		}
		s.messagesMemBytes = charged
	}
	s.messages = messages
	return nil
}

// pop3LoadLimit returns the maximum number of message rows to fetch when loading
// the mailbox, so the transient slice is bounded by the session memory budget
// BEFORE setMessagesLocked charges it. Using the per-message floor
// (db.POP3MessageMinMemSize) means a mailbox with more rows than this cannot fit
// even in the best case, so fetching only this many (setMessagesLocked then
// rejects) avoids materializing a multi-GB slice for a huge mailbox. Returns 0
// (unlimited) when no memory limit is configured. The +1 ensures a mailbox sitting
// exactly at the boundary is still fetched and rejected rather than silently
// truncated.
func (s *POP3Session) pop3LoadLimit() int {
	if s.memTracker == nil {
		return 0
	}
	max := s.memTracker.MaxAllowed()
	if max <= 0 {
		return 0 // unlimited
	}
	return int(max/db.POP3MessageMinMemSize) + 1
}

func (s *POP3Session) loadMessagesIfNeeded(ctx context.Context) error {
	s.mutex.RLock()
	needsLoading := (s.messages == nil)
	mailboxID := s.inboxMailboxID
	s.mutex.RUnlock()

	if !needsLoading {
		return nil
	}

	readCtx := ctx
	if s.useMasterDB.Load() {
		readCtx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	}

	messages, err := s.server.rdb.ListMessagesForPOP3WithRetry(readCtx, mailboxID, s.pop3LoadLimit())
	if err != nil {
		s.WarnLog("failed to load INBOX listing", "mailbox_id", mailboxID, "error", err)
		return errTempUnavailable
	}

	acquired, release := s.mutexHelper.AcquireWriteLockWithTimeout(ctx)
	if !acquired {
		return errServerBusy
	}
	defer release()

	// Double check under write lock
	if s.messages != nil {
		return nil
	}

	if err := s.setMessagesLocked(messages); err != nil {
		if errors.Is(err, errPOP3MailboxTooLarge) {
			return errMailboxTooBig
		}
		return errTempUnavailable
	}
	return nil
}

func (s *POP3Session) authenticateUser(ctx context.Context, identity, username, password string, isSASL bool) (int64, error) {
	s.authSessionGeneration = s.server.connTracker.SessionGeneration()
	start := time.Now()
	defer func() {
		metrics.CriticalOperationDuration.WithLabelValues("pop3_authentication").Observe(time.Since(start).Seconds())
	}()

	// Legacy compatibility (pre-migration parity): USER/PASS arguments wrapped
	// in double quotes are unquoted. SASL fields come from base64 and were
	// never unquoted.
	if !isSASL {
		username = server.UnquoteString(username)
		password = server.UnquoteString(password)
	}

	// Apply progressive authentication delay BEFORE any other checks
	remoteAddr := &server.StringAddr{Addr: s.RemoteIP}
	if err := server.ApplyAuthenticationDelay(ctx, s.server.authLimiter, remoteAddr, "pop3"); err != nil {
		if errors.Is(err, server.ErrDelayQueueFull) {
			// Refused before the credentials are checked: a temporary failure
			// (RFC 3206 section 4), never [IN-USE], which says the authentication
			// succeeded (RFC 2449 section 8.1.2).
			s.InfoLog("delay queue full, rejecting connection", "username", username)
			return 0, &pop3server.Error{Code: "SYS/TEMP", Message: "Too many concurrent authentication attempts. Please try again later."}
		}
		return 0, err
	}

	netConn := s.conn
	var proxyInfo *server.ProxyProtocolInfo
	if s.ProxyIP != "" {
		proxyInfo = &server.ProxyProtocolInfo{
			SrcIP: s.RemoteIP,
		}
	}

	// Rate-limit key for this attempt. Canonicalised from the submitted username so
	// that the check below and every RecordAuthAttempt* call in this function use
	// the SAME key: a master SASL username is an opaque credential that need not be
	// an email address, and it keeps a stable key of its own. A suffixed name such
	// as the master form "user@domain.com@MASTERUSER" is counted under its base
	// address and its suffix (AuthRateLimitKeys), whatever the suffix is, so guesses
	// at the master password are metered across targets and the grouping does not
	// reveal whether the suffix is the master username.
	authKeys := server.AuthRateLimitKeys(username)

	// Check authentication rate limiting after delay.
	if s.server.authLimiter != nil {
		if err := server.CanAttemptAuthKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys); err != nil {
			var rateLimitErr *server.RateLimitError
			if errors.As(err, &rateLimitErr) {
				s.InfoLog("rate limit exceeded",
					"username", username,
					"reason", rateLimitErr.Reason,
					"failure_count", rateLimitErr.FailureCount,
					"blocked_until", rateLimitErr.BlockedUntil.Format(time.RFC3339))
			} else {
				s.DebugLog("rate limited", "error", err)
			}
			metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "rate_limited").Inc()
			// Reply exactly like a bad password (see errAuthFailed): a
			// distinguishable throttle reply would be a brute-force oracle.
			return 0, errAuthFailed
		}
	}

	// Credentials no account can have: an empty password, or a user name or password
	// that is not valid UTF-8 (RFC 6856 section 2.2: "The server MUST reject UTF-8
	// usernames or passwords that fail to comply with the formal syntax in UTF-8"),
	// or an AUTH PLAIN authorization identity that is not (RFC 4616 section 2 makes
	// every field of the message UTF-8). Refused without a lookup, but, like a user name that does not parse (below), as
	// a failed login: recorded and counted, so a client sending garbage is slowed and
	// blocked like one guessing passwords. Valid UTF-8 is compared as sent, without
	// SASLprep. None of them can be the master SASL password, so this answers
	// nothing about it.
	if password == "" || !utf8.ValidString(identity) || !utf8.ValidString(username) || !utf8.ValidString(password) {
		s.InfoLog("login refused: empty password, or credentials not valid UTF-8")
		if s.server.authLimiter != nil {
			server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
		}
		metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "failure").Inc()
		return 0, errAuthFailed
	}

	authSuccess := false
	var method string   // how the credentials were checked: "master", or as Authenticate says
	masterForm := false // the username is user@domain.com@MASTER_USERNAME
	var accountID int64
	var userAddress *server.Address

	// One copy of the master SASL settings for the whole login, however a config
	// reload replaces them meanwhile.
	settings := s.server.settings.Load()

	// Master SASL password authentication. Checked on the RAW username before any
	// address parsing: the master SASL username (e.g. "proxyuser") is not
	// necessarily an email address; only the impersonation target must parse.
	// Only ever a master login when the client asked to act as somebody: the
	// authorization identity IS the impersonation target. USER/PASS carries none
	// at all, and a SASL submission without one cannot be a master login either —
	// see the no-authorization-identity note below.
	// Any other password falls through to regular authentication, which verifies
	// the credentials like any other username's (RFC 4616 section 2: the
	// authentication identity and password first, the authorization identity
	// second) and answers and records their failure under the same authKeys. A reply
	// or accounting of its own for a wrong master SASL password, beside the
	// authorization refusal any other username got, confirmed the master SASL
	// username to anyone who could reach the port.
	// A self-login falls through too if its peer is not allowed to use the master
	// credential, or if the account does not exist (below). This keeps its cost
	// and cache behavior identical to a self-login using any other password.
	// The preliminary network check is logged but leaves failure accounting to
	// regular authentication, so the attempt is gated and recorded only once.
	selfLogin := identity == username
	if identity != "" && len(settings.masterSASLUsername) > 0 && len(settings.masterSASLPassword) > 0 &&
		server.CheckMasterCredential(username, settings.masterSASLUsername) &&
		server.CheckMasterCredential(password, settings.masterSASLPassword) &&
		(!selfLogin || s.AdmitMasterLogin(ctx, settings.masterSASLGate, nil, netConn, proxyInfo, authKeys, "master SASL self-login")) {
		if !s.AdmitMasterLogin(ctx, settings.masterSASLGate, nil, netConn, proxyInfo, authKeys, "master SASL") {
			return 0, s.refuseLikeWrongPassword(ctx, username, password, netConn, proxyInfo, authKeys)
		}
		s.DebugLog("master sasl password authentication successful", "base_address", identity)

		targetAddr, err := server.NewAddress(identity)
		if err != nil {
			// A rejected impersonation target is answered with the same reply,
			// accounting, and password-verification work as a bad credential (#846).
			// Never recorded under the target's key: that charges an account for
			// merely having been named. The real reason stays in the log.
			s.WarnLog("impersonation target rejected (address not in the correct format)", "target_user", identity, "error", err)
			return 0, s.refuseLikeWrongPassword(ctx, username, password, netConn, proxyInfo, authKeys)
		}

		accountID, err = s.server.rdb.GetMasterLoginTargetWithRetry(ctx, targetAddr.BaseAddress())
		if err != nil {
			// The database could not be asked, so nothing is known about the target:
			// [SYS/TEMP] (RFC 3206 section 4), not a failed login charged to the master
			// credential. Checked before the context errors, as on the regular login
			// path below: a lookup that timed out because the database hangs carries
			// DeadlineExceeded too, and is not a shutdown.
			if server.IsTemporaryAuthFailure(err) {
				s.WarnLog("impersonation target lookup unavailable", "target_user", targetAddr.BaseAddress(), "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "unavailable").Inc()
				return 0, errTempUnavailable
			}
			// The lookup was cut short (server shutdown, command_timeout,
			// absolute_session_timeout, or the database read timeout), so nothing
			// is known about the target: a temporary failure, not counted as a
			// failed login, as on the regular login path below.
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				s.InfoLog("master SASL authentication cancelled during the impersonation target lookup", "target_user", targetAddr.BaseAddress(), "error", err)
				return 0, errTempUnavailable
			}
			s.WarnLog("impersonation target rejected (account not found)", "target_user", targetAddr.BaseAddress(), "error", err)
			if !selfLogin {
				// Same reply, accounting, and password-verification work as a bad credential (#846).
				return 0, s.refuseLikeWrongPassword(ctx, username, password, netConn, proxyInfo, authKeys)
			}
			// A self-login: answered by regular authentication below (see above).
		} else {
			authSuccess = true
			method = "master"
			// The session belongs to the impersonated account, not the master credential.
			userAddress = &targetAddr
		}
	} else if identity != "" && identity != username && len(settings.masterSASLUsername) > 0 && len(settings.masterSASLPassword) > 0 &&
		server.CheckMasterCredential(username, settings.masterSASLUsername) {
		// The master SASL username asking to act as somebody else, with a wrong
		// password: answered by regular authentication (see above). Logged for the
		// operator debugging a proxy with the wrong master SASL password.
		s.WarnLog("master SASL authentication failed (invalid password)", "peer", server.GetAddrString(netConn.RemoteAddr()))
	} else if identity == "" && len(settings.masterSASLUsername) > 0 && len(settings.masterSASLPassword) > 0 &&
		server.CheckMasterCredential(username, settings.masterSASLUsername) &&
		server.CheckMasterCredential(password, settings.masterSASLPassword) {
		// Master SASL credentials submitted WITHOUT an authorization identity.
		// There is nothing to impersonate, so this is not a master login and must
		// not be answered differently from any other login by that username: the
		// old "requires an authorization identity" reply was reachable only with
		// the CORRECT master password, so anyone who could reach the port could
		// confirm a guessed tenant-wide password without completing an
		// authentication. It falls through to regular authentication instead —
		// same reply, same rate-limit accounting, whatever the password — which
		// also lets an account whose address happens to be the master SASL
		// username log in with its own password (USER/PASS never carries an
		// authorization identity). Logged for the operator debugging a proxy that
		// forgot to send the target user.
		s.WarnLog("master SASL password presented without an authorization identity; not a master login, falling through to regular authentication", "peer", server.GetAddrString(netConn.RemoteAddr()))
	}

	if !authSuccess {
		newUserAddress, err := server.NewAddress(username)
		if err != nil {
			s.DebugLog("invalid username format", "error", err)
			// A failed login like any other: recorded, counted and answered exactly
			// like a wrong password. A master SASL self-login (authorization
			// identity = authentication identity = a non-address master SASL
			// username) falls through to here with any password but the master
			// SASL one, which the master SASL block above answers with
			// errAuthFailed, so a different reply or count here confirms a guessed
			// master SASL password. It holds for every username, or the reply
			// would single out the master SASL one.
			if s.server.authLimiter != nil {
				server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
			}
			metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "failure").Inc()
			return 0, errAuthFailed
		}
		userAddress = &newUserAddress

		// Master username authentication: user@domain.com@MASTER_USERNAME, with the master
		// password. Any other password in that form is the base address's own login,
		// checked by regular authentication below exactly as under any other suffix: a
		// distinct reply, a quicker one (#801), or a refusal of the account's own password
		// (#949) confirms the master username. Its failure is recorded under authKeys, the
		// suffix's key among them; its success clears only the account's key.
		masterForm = len(s.server.masterUsername) > 0 && userAddress.HasSuffix() && server.CheckMasterCredential(userAddress.Suffix(), s.server.masterUsername)
		if masterForm && len(s.server.masterPassword) > 0 && server.CheckMasterCredential(password, s.server.masterPassword) {
			// Every refusal of the correct master password below costs what a wrong one
			// costs (refuseLikeWrongPassword), or its response time confirms the guessed
			// password, here to a peer the gate keeps out. No limiter: the helper records
			// the failure, once.
			if !s.AdmitMasterLogin(ctx, settings.masterSASLGate, nil, netConn, proxyInfo, authKeys, "master username") {
				return 0, s.refuseLikeWrongPassword(ctx, username, password, netConn, proxyInfo, authKeys)
			}
			s.DebugLog("master username authentication successful", "base_address", userAddress.BaseAddress(), "master_username", userAddress.Suffix())

			targetUser := identity
			if targetUser == "" {
				targetUser = userAddress.BaseAddress()
			}
			targetAddr, err := server.NewAddress(targetUser)
			if err != nil {
				// Same reply, accounting and password-verification work as a bad
				// credential: see the master SASL path above.
				s.WarnLog("impersonation target rejected (address not in the correct format)", "target_user", targetUser, "error", err)
				return 0, s.refuseLikeWrongPassword(ctx, username, password, netConn, proxyInfo, authKeys)
			}

			accountID, err = s.server.rdb.GetMasterLoginTargetWithRetry(ctx, targetAddr.BaseAddress())
			if err != nil {
				// Database unavailable (a hang included): see the master SASL path above.
				if server.IsTemporaryAuthFailure(err) {
					s.WarnLog("impersonation target lookup unavailable", "target_user", targetAddr.BaseAddress(), "error", err)
					metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "unavailable").Inc()
					return 0, errTempUnavailable
				}
				// Cut short: a temporary failure, see the master SASL path above.
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					s.InfoLog("master username authentication cancelled during the impersonation target lookup", "target_user", targetAddr.BaseAddress(), "error", err)
					return 0, errTempUnavailable
				}
				// Same reply, accounting and password-verification work as a bad
				// credential (see above).
				s.WarnLog("impersonation target rejected (account not found)", "target_user", targetAddr.BaseAddress(), "error", err)
				return 0, s.refuseLikeWrongPassword(ctx, username, password, netConn, proxyInfo, authKeys)
			}
			authSuccess = true
			method = "master"
			userAddress = &targetAddr
		}
	}

	// Regular authentication. Its result is logged here, once, with the session's fields.
	if !authSuccess {
		var reason string
		var err error
		accountID, method, reason, err = s.server.Authenticate(ctx, userAddress.BaseAddress(), password)
		if err != nil {
			// The database could not be asked, or the stored hash cannot be checked, so
			// nothing is known about the credentials: [SYS/TEMP] (RFC 3206 section 4), not
			// [AUTH], and not counted as a failed login. Checked before the context errors
			// below: a lookup that ran into its timeout because the database hangs carries
			// DeadlineExceeded too, and is not a shutdown.
			if server.IsTemporaryAuthFailure(err) {
				s.WarnLog("authentication unavailable", "address", userAddress.BaseAddress(), "reason", reason, "method", method, "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "unavailable").Inc()
				return 0, errTempUnavailable
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				s.InfoLog("authentication cancelled due to server shutdown")
				return 0, errTempUnavailable
			}

			s.InfoLog("authentication failed", "address", userAddress.BaseAddress(), "reason", reason, "cached", false, "method", method)
			if masterForm {
				// Kept for the operator debugging a client with the wrong master password.
				s.WarnLog("master username authentication failed (invalid master password)")
			}
			if s.server.authLimiter != nil {
				server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
			}
			metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "failure").Inc()
			return 0, errAuthFailed
		}

		// The credentials checked out; now the authorization (RFC 4616 section 2).
		// Acting as somebody else is the master SASL credentials' privilege, so this
		// account may act only as itself. Refused here, not before the password, so
		// only a client that proved its credentials learns it is not permitted:
		// refusing it earlier answered every username but the master SASL one without
		// a password check, which confirmed the master SASL username. Not recorded as
		// a failure: the credentials were right.
		if identity != "" && identity != username {
			s.InfoLog("authorization failed", "address", userAddress.BaseAddress(), "authzid", identity, "method", method)
			return 0, pop3AuthError("Proxy authentication requires master credentials")
		}
		authSuccess = true
	}

	// Record successful attempt. Only a master login clears the suffix's key; the master
	// form with the account's own password (#949) is the account's login and clears only
	// its key, or it would clear the failed guesses at the master password.
	server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo,
		server.AuthSuccessRateLimitKeys(username, server.IsMasterUsernameLogin(username, password, s.server.masterUsername, s.server.masterPassword)), true)

	// Ensure default mailboxes exist
	// The credentials checked out, so a failure from here on is the login's result: logged
	// with the address, which the session's user field does not name yet.
	if err := s.server.rdb.CreateDefaultMailboxesWithRetry(ctx, accountID); err != nil {
		s.WarnLog("error creating default mailboxes", "address", userAddress.BaseAddress(), "method", method, "error", err)
		return 0, errTempUnavailable
	}

	// Get INBOX mailbox ID
	readCtx := context.WithValue(ctx, consts.UseMasterDBKey, true)
	inboxMailboxID, err := s.server.rdb.GetMailboxByNameWithRetry(readCtx, accountID, consts.MailboxInbox)
	if err != nil {
		s.WarnLog("error getting inbox", "address", userAddress.BaseAddress(), "method", method, "error", err)
		return 0, errTempUnavailable
	}

	// Counted (and let in) before the session takes the user: a login the maintenance gate
	// refuses leaves the session as it was, not logged in.
	if !s.server.maintenanceGate.Admit(&s.server.authenticatedConnections, "pop3") {
		s.InfoLog("login refused: this backend is in maintenance", "address", userAddress.BaseAddress())
		return 0, errInMaintenance
	}

	// The connection limits, also before the session takes the user: a login the tracker
	// refuses is not logged in, so its close releases neither a count nor a tracker slot.
	if err := s.registerConnection(accountID, userAddress.FullAddress()); err != nil {
		s.server.authenticatedConnections.Add(-1)
		s.InfoLog("login refused: connection limit reached", "address", userAddress.BaseAddress(), "reason", err)
		return 0, errTooManyConnections
	}

	// Setup session state
	s.mutex.Lock()
	s.inboxMailboxID = inboxMailboxID.ID
	s.User = server.NewUser(*userAddress, accountID)
	s.deleted = make(map[int]bool)
	s.useMasterDB.Store(true)
	s.mutex.Unlock()

	s.InfoLog("authentication successful", "address", userAddress.BaseAddress(), "cached", method == "cache", "method", method, "duration", fmt.Sprintf("%.3fs", time.Since(start).Seconds()))

	metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "success").Inc()
	metrics.AuthenticatedConnectionsCurrent.WithLabelValues("pop3", s.server.name, s.server.hostname).Inc()
	s.authenticated.Store(true)

	// Track domain and user connection activity
	metrics.TrackDomainConnection("pop3", s.Domain())
	metrics.TrackUserActivity("pop3", s.FullAddress(), "connection", 1)

	s.startTerminationPoller()

	return accountID, nil
}

// refuseLikeWrongPassword refuses a login that must not succeed with what regular
// authentication gives username with a wrong password: the credential check of its
// base address (password verification and lookup-cache update), whose verdict is
// discarded, then the same rate-limit accounting and reply. A refusal that skipped the
// check would be answered one verification sooner and confirm what made it one. Used
// for a refused master SASL impersonation (#846), which must not answer with the
// proxy-auth error when username names an account whose own password is the master
// SASL password, and for every refusal of the correct password in the master username
// form (gate, target), which must cost what a wrong one costs (#801).
// The caller logs why the login is refused; only a check that could not be made is
// logged here, because it changes the reply.
func (s *POP3Session) refuseLikeWrongPassword(ctx context.Context, username, password string, netConn net.Conn, proxyInfo *server.ProxyProtocolInfo, authKeys []string) error {
	if authnAddr, err := server.NewAddress(username); err == nil {
		if _, method, reason, authErr := s.server.Authenticate(ctx, authnAddr.BaseAddress(), password); authErr != nil {
			// In the regular login's order (authenticateUser).
			if server.IsTemporaryAuthFailure(authErr) {
				s.WarnLog("authentication unavailable", "address", authnAddr.BaseAddress(), "reason", reason, "method", method, "error", authErr)
				metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "unavailable").Inc()
				return errTempUnavailable
			}
			if errors.Is(authErr, context.Canceled) || errors.Is(authErr, context.DeadlineExceeded) {
				s.InfoLog("authentication cancelled due to server shutdown")
				return errTempUnavailable
			}
		}
	}
	if s.server.authLimiter != nil {
		server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
	}
	metrics.AuthenticationAttempts.WithLabelValues("pop3", s.server.name, s.server.hostname, "failure").Inc()
	return errAuthFailed
}

func (s *POP3Session) Login(ctx context.Context, username, password string) error {
	_, err := s.authenticateUser(ctx, "", username, password, false)
	return err
}

func (s *POP3Session) AuthenticatePlain(ctx context.Context, identity, username, password string) error {
	_, err := s.authenticateUser(ctx, identity, username, password, true)
	return err
}

func (s *POP3Session) AuthenticateMechanisms() []string {
	return []string{"PLAIN"}
}

func (s *POP3Session) Stat(ctx context.Context) (int, int64, error) {
	ctx, cancel := applyCommandTimeout(ctx, "STAT", s.server.commandTimeouts)
	defer cancel()
	if err := s.loadMessagesIfNeeded(ctx); err != nil {
		return 0, 0, err
	}

	s.mutex.RLock()
	defer s.mutex.RUnlock()

	count, size := computeMaildropStats(s.messages, s.deleted)
	return count, size, nil
}

func (s *POP3Session) List(ctx context.Context, msg int) ([]pop3.MessageInfo, error) {
	ctx, cancel := applyCommandTimeout(ctx, "LIST", s.server.commandTimeouts)
	defer cancel()
	if err := s.loadMessagesIfNeeded(ctx); err != nil {
		return nil, err
	}

	s.mutex.RLock()
	defer s.mutex.RUnlock()

	if msg > 0 {
		if msg > len(s.messages) || s.deleted[msg-1] {
			return nil, errNoSuchMessage
		}
		return []pop3.MessageInfo{
			{Num: msg, Size: int64(s.messages[msg-1].Size)},
		}, nil
	}

	var infos []pop3.MessageInfo
	for i, m := range s.messages {
		if !s.deleted[i] {
			infos = append(infos, pop3.MessageInfo{
				Num:  i + 1,
				Size: int64(m.Size),
			})
		}
	}
	return infos, nil
}

func (s *POP3Session) Uidl(ctx context.Context, msg int) ([]pop3.MessageUidl, error) {
	ctx, cancel := applyCommandTimeout(ctx, "UIDL", s.server.commandTimeouts)
	defer cancel()
	if err := s.loadMessagesIfNeeded(ctx); err != nil {
		return nil, err
	}

	s.mutex.RLock()
	defer s.mutex.RUnlock()

	if msg > 0 {
		if msg > len(s.messages) || s.deleted[msg-1] {
			return nil, errNoSuchMessage
		}
		return []pop3.MessageUidl{
			{Num: msg, UniqueID: strconv.FormatInt(int64(s.messages[msg-1].UID), 10)},
		}, nil
	}

	var uids []pop3.MessageUidl
	for i, m := range s.messages {
		if !s.deleted[i] {
			uids = append(uids, pop3.MessageUidl{
				Num:      i + 1,
				UniqueID: strconv.FormatInt(int64(m.UID), 10),
			})
		}
	}
	return uids, nil
}

func (s *POP3Session) Retr(ctx context.Context, msgNum int) (io.ReadCloser, error) {
	// The timeout covers only the server-side body load (cache/S3/DB): the
	// returned reader is over an in-memory buffer, so streaming to a slow
	// client is never on this clock.
	ctx, cancel := applyCommandTimeout(ctx, "RETR", s.server.commandTimeouts)
	defer cancel()
	if err := s.loadMessagesIfNeeded(ctx); err != nil {
		return nil, err
	}

	s.mutex.RLock()
	if msgNum > len(s.messages) || s.deleted[msgNum-1] {
		s.mutex.RUnlock()
		return nil, errNoSuchMessage
	}
	msg := s.messages[msgNum-1]
	s.mutex.RUnlock()

	if msg.UID == 0 {
		return nil, errNoSuchMessage
	}

	s.DebugLog("fetching message body", "uid", msg.UID)
	retrieveStart := time.Now()
	bodyData, err := s.getMessageBody(ctx, &msg)
	if err != nil {
		if err == consts.ErrMessageNotAvailable {
			return nil, errMsgNotAvailable
		} else if errors.Is(err, errBodyTransientlyUnavailable) {
			return nil, errBodyRetryLater
		}
		var perr *pop3server.Error
		if errors.As(err, &perr) {
			return nil, perr
		}
		return nil, errTempUnavailable
	}

	s.DebugLog("retrieved message body", "uid", msg.UID)
	if len(bodyData) == 0 {
		s.freeBodyMem(int64(len(bodyData)))
		return nil, errEmptyBody
	}
	if err := s.refuseUTF8Content(msg.UID, bodyData); err != nil {
		return nil, err
	}

	// Byte metrics use the announced (CRLF-normalized) octet count — the bytes
	// the client reconstructs — rather than the stored msg.Size, which
	// undercounts for bare-LF bodies. Dot-stuffing bytes and the .CRLF
	// terminator (added by the library) are deliberately excluded.
	announcedOctets := crlfNormalizedLen(bodyData)
	metrics.MessageThroughput.WithLabelValues("pop3", "retrieved", "success").Inc()
	metrics.BytesThroughput.WithLabelValues("pop3", "out").Add(float64(announcedOctets))
	metrics.CriticalOperationDuration.WithLabelValues("pop3_retrieve").Observe(time.Since(retrieveStart).Seconds())
	if s.User != nil {
		metrics.TrackDomainCommand("pop3", s.Domain(), "RETR")
		metrics.TrackUserActivity("pop3", s.FullAddress(), "command", 1)
		metrics.TrackDomainBytes("pop3", s.Domain(), "out", int64(announcedOctets))
		metrics.TrackDomainMessage("pop3", s.Domain(), "fetched")
	}

	s.messagesRetrieved++
	body := &freeOnCloseBody{
		Reader: bytes.NewReader(bodyData),
		free:   func() { s.freeBodyMem(int64(len(bodyData))) },
	}
	return pop3server.SizedBody(body, int64(announcedOctets)), nil
}

// freeOnCloseBody releases the session memory charged for a fetched body once
// the library has finished streaming it to the client. Without this, every
// RETR/TOP would accumulate against the session memory budget until QUIT.
type freeOnCloseBody struct {
	io.Reader
	free func()
	once sync.Once
}

func (b *freeOnCloseBody) Close() error {
	b.once.Do(b.free)
	return nil
}

// freeBodyMem returns a body-sized allocation to the session memory tracker.
func (s *POP3Session) freeBodyMem(n int64) {
	if s.memTracker != nil && n > 0 {
		s.memTracker.Free(n)
	}
}

func (s *POP3Session) Top(ctx context.Context, msgNum int, lines int) (io.ReadCloser, error) {
	ctx, cancel := applyCommandTimeout(ctx, "TOP", s.server.commandTimeouts)
	defer cancel()
	if err := s.loadMessagesIfNeeded(ctx); err != nil {
		return nil, err
	}

	s.mutex.RLock()
	if msgNum > len(s.messages) || s.deleted[msgNum-1] {
		s.mutex.RUnlock()
		return nil, errNoSuchMessage
	}
	msg := s.messages[msgNum-1]
	s.mutex.RUnlock()

	if msg.UID == 0 {
		return nil, errNoSuchMessage
	}

	bodyData, err := s.getMessageBody(ctx, &msg)
	if err != nil {
		if err == consts.ErrMessageNotAvailable {
			return nil, errMsgNotAvailable
		} else if errors.Is(err, errBodyTransientlyUnavailable) {
			return nil, errBodyRetryLater
		}
		var perr *pop3server.Error
		if errors.As(err, &perr) {
			return nil, perr
		}
		return nil, errTempUnavailable
	}

	if err := s.refuseUTF8Content(msg.UID, bodyData); err != nil {
		return nil, err
	}

	truncated := truncateToTop(bodyData, lines)
	// The memory tracker charge covers the full body fetched by getMessageBody,
	// so the release on Close must match it, not the truncated slice.
	return &freeOnCloseBody{
		Reader: bytes.NewReader(truncated),
		free:   func() { s.freeBodyMem(int64(len(bodyData))) },
	}, nil
}

func truncateToTop(bodyData []byte, lines int) []byte {
	messageStr := string(bodyData)
	messageStr = strings.ReplaceAll(messageStr, "\r\n", "\n")

	headerEndIndex := strings.Index(messageStr, "\n\n")
	if headerEndIndex == -1 {
		return []byte(messageStr)
	}

	headers := messageStr[:headerEndIndex]
	if lines == 0 {
		return []byte(headers + "\n\n")
	}

	bodyStart := headerEndIndex + 2
	if bodyStart >= len(messageStr) {
		return []byte(headers + "\n\n")
	}

	bodyPart := messageStr[bodyStart:]
	bodyLines := strings.Split(bodyPart, "\n")

	numLines := lines
	if numLines > len(bodyLines) {
		numLines = len(bodyLines)
	}

	selectedLines := bodyLines[:numLines]
	bodySnippet := strings.Join(selectedLines, "\n")

	return []byte(headers + "\n\n" + bodySnippet)
}

func (s *POP3Session) Dele(ctx context.Context, msg int) error {
	ctx, cancel := applyCommandTimeout(ctx, "DELE", s.server.commandTimeouts)
	defer cancel()
	if err := s.loadMessagesIfNeeded(ctx); err != nil {
		return err
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	if msg < 1 || msg > len(s.messages) {
		return errNoSuchMessage
	}
	if s.deleted[msg-1] {
		return errMessageDeleted
	}
	// A zero UID is a placeholder row that must never reach ExpungeMessageUIDs
	// (it would expunge nothing or the wrong message).
	if s.messages[msg-1].UID == 0 {
		return errNoSuchMessage
	}

	s.deleted[msg-1] = true
	s.messagesDeleted++
	metrics.MessageThroughput.WithLabelValues("pop3", "deleted", "success").Inc()
	return nil
}

func (s *POP3Session) Rset(ctx context.Context) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	for k := range s.deleted {
		delete(s.deleted, k)
	}
	s.messagesDeleted = 0
	return nil
}

func (s *POP3Session) Noop(ctx context.Context) error {
	return nil
}

func (s *POP3Session) Quit(ctx context.Context) (int, error) {
	ctx, cancel := applyCommandTimeout(ctx, "QUIT", s.server.commandTimeouts)
	defer cancel()
	commitOK := true

	s.mutex.RLock()
	mailboxID := s.inboxMailboxID
	var messagesToExpunge []db.POP3Message
	for i, deleted := range s.deleted {
		if deleted && i < len(s.messages) {
			messagesToExpunge = append(messagesToExpunge, s.messages[i])
		}
	}
	s.mutex.RUnlock()

	var expungeUIDs []imap.UID
	for _, msg := range messagesToExpunge {
		s.DebugLog("will expunge message", "uid", msg.UID)
		expungeUIDs = append(expungeUIDs, msg.UID)
	}

	if len(expungeUIDs) > 0 {
		s.DebugLog("expunging messages", "count", len(expungeUIDs), "mailbox_id", mailboxID, "uids", expungeUIDs)
		_, err := s.server.rdb.ExpungeMessageUIDsWithRetry(ctx, mailboxID, expungeUIDs...)
		if err != nil {
			commitOK = false
			s.WarnLog("error expunging messages at QUIT", "mailbox_id", mailboxID, "error", err)
		} else {
			s.DebugLog("successfully expunged messages", "count", len(expungeUIDs), "mailbox_id", mailboxID)
			s.messagesExpunged = len(expungeUIDs)
		}
	}

	if !commitOK {
		return 0, &pop3server.Error{Code: "SYS/TEMP", Message: "some messages could not be removed; maildrop unchanged"}
	}

	return s.messagesExpunged, nil
}

func (s *POP3Session) SetLanguage(ctx context.Context, lang string) (string, error) {
	// A language range is ASCII (RFC 4647 section 2.1), matched case-insensitively.
	isDefault := server.EqualFoldASCII(lang, "i-default")
	if !isDefault && lang != "*" && !server.EqualFoldASCII(lang, "en") {
		return "", &pop3server.Error{Message: "Unsupported language"}
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	if isDefault {
		s.language = "i-default"
	} else {
		s.language = "en"
	}
	return s.language, nil
}

func (s *POP3Session) ListLanguages(ctx context.Context) ([]pop3server.LanguageInfo, error) {
	return []pop3server.LanguageInfo{
		{Tag: "en", Description: "English"},
		{Tag: "i-default", Description: "Default"},
	}, nil
}

// EnableUTF8 accepts the UTF8 command (RFC 6856) and records it. Only
// strict_utf8_content reads the mode; DELIBERATE, pinned by
// integration_tests/pop3/utf8_mode_test.go:
//
//   - USER and PASS take UTF-8 in either mode. RFC 6856 section 2.2 ties
//     UTF-8 credentials to the capability, not to the command, and lets a
//     client use them before UTF8.
//   - Reply texts are ASCII, so they are valid in either mode.
//   - By default RETR and TOP send the stored message as it is in either
//     mode. Section 2.1 says a client that did not send UTF8 must get a
//     surrogate or -ERR [UTF8] for a message with UTF-8 in it. The POP3 proxy
//     hides UTF8 from CAPA by default (remote_use_utf8, because classic
//     Outlook sends UTF8 after login when it is advertised), so most clients
//     can never enable it: a refusal would make those messages impossible to
//     download, and classic Outlook aborts the whole download on an -ERR.
//     strict_utf8_content opts in to the refusal (refuseUTF8Content).
//
// The library also routes a UTF8 sent after login here and answers +OK, for
// classic Outlook, although section 2 allows the command only before login;
// it lifts the refusal like a UTF8 before login (section 5: the client may
// reissue the command after entering UTF-8 mode).
func (s *POP3Session) EnableUTF8(ctx context.Context) error {
	s.utf8Enabled.Store(true)
	s.DebugLog("utf8 command accepted")
	return nil
}

// refuseUTF8Content returns -ERR [UTF8] for a message with raw UTF-8 in its
// header section when strict_utf8_content is set and the session has not
// issued UTF8 (RFC 6856 sections 2.1 and 5), and frees the body's memory
// charge; otherwise nil. The check is only fair to a client that could have
// issued UTF8: this server advertises UTF8 in every CAPA, and behind a
// pop3_proxy the client sees it, and the proxy passes it on, only with
// remote_use_utf8 on the proxy and on the route, which the setting's
// documentation requires. 8bit bodies (RFC 6152) predate RFC
// 6856 and are sent in either mode; no surrogate is built.
func (s *POP3Session) refuseUTF8Content(uid imap.UID, body []byte) error {
	if !s.server.strictUTF8 || s.utf8Enabled.Load() || !headerHasNonASCII(body) {
		return nil
	}
	s.freeBodyMem(int64(len(body)))
	s.InfoLog("refused message with UTF-8 headers to a session without UTF8", "uid", uid)
	return errUTF8Content
}

// headerHasNonASCII reports whether msg's header section, the lines before the
// first empty line (or all of msg without one), has an octet above 0x7F.
func headerHasNonASCII(msg []byte) bool {
	lineStart := true
	for i, c := range msg {
		if lineStart && (c == '\n' || c == '\r' && i+1 < len(msg) && msg[i+1] == '\n') {
			return false
		}
		if c >= utf8.RuneSelf {
			return true
		}
		lineStart = c == '\n'
	}
	return false
}

func (s *POP3Session) closeWithoutLock() error {
	duration := time.Since(s.startTime)
	metrics.ConnectionDuration.WithLabelValues("pop3", s.server.name, s.server.hostname).Observe(duration.Seconds())

	// Log and record peak memory usage
	if s.memTracker != nil {
		peak := s.memTracker.Peak()
		metrics.SessionMemoryPeakBytes.WithLabelValues("pop3", s.server.name, s.server.hostname).Observe(float64(peak))
		if peak > 0 {
			s.DebugLog("session memory peak", "peak", server.FormatBytes(peak))
		}
	}

	// Log session summary with statistics (similar to Dovecot)
	if s.messagesRetrieved > 0 || s.messagesDeleted > 0 || s.messagesExpunged > 0 {
		s.InfoLog("session summary",
			"duration", fmt.Sprintf("%.1fs", duration.Seconds()),
			"retrieved", s.messagesRetrieved,
			"deleted", s.messagesDeleted,
			"expunged", s.messagesExpunged)
	}

	totalCount := s.server.totalConnections.Add(-1)
	var authCount int64 = 0

	// Prometheus metrics - connection closed
	metrics.ConnectionsCurrent.WithLabelValues("pop3", s.server.name, s.server.hostname).Dec()

	if s.conn != nil {
		s.conn.Close()
	}

	// Remove session from active tracking
	s.server.removeSession(s)

	// Release connection from limiter
	if s.releaseConn != nil {
		s.releaseConn()
		s.releaseConn = nil // Prevent double release
	}

	if s.User != nil {
		if s.authenticated.Load() {
			authCount = s.server.authenticatedConnections.Add(-1)
			metrics.AuthenticatedConnectionsCurrent.WithLabelValues("pop3", s.server.name, s.server.hostname).Dec()

			// Unregister connection from tracker
			s.unregisterConnection()
		} else {
			authCount = s.server.authenticatedConnections.Load()
		}
		s.InfoLog("closed", "total_connections", totalCount, "authenticated_connections", authCount)

		// Clean up session state. Release the memory charged for the cached message
		// list back to the session tracker before dropping the slice.
		s.User = nil
		s.Id = ""
		if s.memTracker != nil && s.messagesMemBytes > 0 {
			s.memTracker.Free(s.messagesMemBytes)
		}
		s.messagesMemBytes = 0
		s.messages = nil
		s.deleted = nil
		s.authenticated.Store(false)

		if s.cancel != nil { // Ensure session cancel is called if not already
			s.cancel()
		}
	} else {
		authCount = s.server.authenticatedConnections.Load()
		s.DebugLog("closed unauthenticated connection", "total_connections", totalCount, "authenticated_connections", authCount)
	}

	return nil
}

func (s *POP3Session) Close() error {
	// Not on s.ctx: Server.Close cancels it before the library closes the sessions.
	acquired, release := s.mutexHelper.AcquireWriteLockForClose()
	if !acquired {
		s.WarnLog("failed to acquire write lock within timeout")
		// Still close the connection even if we can't acquire the lock
		return s.closeWithoutLock()
	}
	defer release()
	return s.closeWithoutLock()
}

// errBodyTransientlyUnavailable marks a message body that exists (or will shortly) but
// cannot be retrieved from this node right now. Two causes feed it, both transient:
//   - not yet uploaded: staged for upload, not on local disk here and not in S3 yet
//     (the upload worker will land it shortly); see bodyUploadStillPending.
//   - S3 unavailable: the message is uploaded but S3 is unreachable (network/timeout/
//     5xx/circuit-open) — distinct from a 404/NoSuchKey, which is permanent loss.
//
// RETR/TOP answer it with -ERR [SYS/TEMP] ... please try again later so the client
// retries (and does not DELE), rather than -ERR Message not available which reads as a
// permanent failure. The wrapping error text carries the specific cause for logging.
var errBodyTransientlyUnavailable = errors.New("message body temporarily unavailable")

// pop3BodyFetchRetry* tune the bounded retry of the S3 read on the not-yet-uploaded path.
// They absorb the read-before-write race where the background S3 PUT lands shortly after
// the fetch (e.g. a cross-node delivery still uploading). The wait is only ever spent
// when an upload is still pending (loadMessageBody gates on bodyUploadStillPending), so a
// body that is never coming is not waited on; and because a transient result aborts the
// connection/session command, at most one message per command pays it. The window is generous:
// ~(pop3BodyFetchRetryAttempts-1) * pop3BodyFetchRetryDelay ≈ 1s.
const (
	pop3BodyFetchRetryAttempts = 3
	pop3BodyFetchRetryDelay    = 500 * time.Millisecond
)

func (s *POP3Session) getMessageBody(ctx context.Context, msg *db.POP3Message) ([]byte, error) {
	if ctx.Err() != nil {
		s.DebugLog("request aborted, aborting message body fetch")
		return nil, fmt.Errorf("request aborted")
	}

	// Pre-read guard: refuse a body that can't fit the session budget BEFORE pulling it
	// into memory. The post-read Allocate() below can only detect the overrun once the
	// body is already resident — too late to prevent the OOM. msg.Size is the stored
	// metadata size, so this bounds the single allocation. (security-audit M13)
	if s.memTracker != nil && msg.Size > 0 && !s.memTracker.CanAllocate(int64(msg.Size)) {
		return nil, s.bodyOverBudget(msg.UID, msg.Size)
	}

	data, err := s.loadMessageBody(ctx, msg)
	if err != nil {
		return nil, err
	}

	// Single accounting point for every source in loadMessageBody (cache, S3, disk).
	if s.memTracker != nil {
		if allocErr := s.memTracker.Allocate(int64(len(data))); allocErr != nil {
			return nil, s.bodyOverBudget(msg.UID, len(data))
		}
	}
	return data, nil
}

// bodyOverBudget answers RETR or TOP of a body of size bytes the session memory budget
// refused. The body is held beside the session's message list, so a body that does not
// fit beside it can never be retrieved until an operator raises session_memory_limit:
// RFC 3206 section 4 SYS/PERM, "problems which are unlikely to be resolved without
// intervention", such as "system configuration errors". One that fits is refused only
// because other data of the session holds the budget now: SYS/TEMP, "a problem which is
// likely to be temporary in nature", such as "insufficient free disk or memory".
func (s *POP3Session) bodyOverBudget(uid imap.UID, size int) *pop3server.Error {
	s.mutex.RLock()
	need := int64(size) + s.messagesMemBytes
	s.mutex.RUnlock()
	limit := s.memTracker.MaxAllowed()
	perr := errBodyMemoryBusy
	if limit > 0 && need > limit {
		perr = errBodyTooBig
	}
	metrics.SessionMemoryLimitExceeded.WithLabelValues("pop3", s.server.name, s.server.hostname).Inc()
	s.WarnLog("session memory limit exceeded", "uid", uid, "size", size, "bytes", need, "limit", limit, "code", perr.Code)
	return perr
}

// loadMessageBody returns the raw message body from the fastest available source.
// Preference order:
//   - uploaded messages:     local cache → S3 → local staging disk (S3 outage)
//   - not-yet-uploaded msgs: local staging disk → S3 (cross-node / late-upload race)
func (s *POP3Session) loadMessageBody(ctx context.Context, msg *db.POP3Message) ([]byte, error) {
	if msg.IsUploaded {
		// Try cache first (nil-safe: cache is optional and not configured in tests).
		if s.server.cache != nil {
			if cacheData, cacheErr := s.server.cache.Get(msg.ContentHash); cacheErr == nil && cacheData != nil {
				// Validate cached data is not empty
				if !bodySizeMatches(cacheData, msg.Size) {
					// A 0-byte or truncated cache file must not be served: S3 is the authority.
					s.WarnLog("cache body size disagrees with the message, falling through to S3",
						"uid", msg.UID, "content_hash", msg.ContentHash, "cached", len(cacheData), "expected", msg.Size)
					s.server.cache.Delete(msg.ContentHash)
				} else {
					s.DebugLog("cache hit", "uid", msg.UID)
					return cacheData, nil
				}
			}
		}

		// Fallback to S3
		s.DebugLog("cache miss - fetching from S3", "uid", msg.UID, "hash", msg.ContentHash)
		data, err := s.fetchBodyFromS3(ctx, msg)
		if err != nil {
			// S3 is unavailable — fall back to the local staging file if the uploader
			// still has it. This covers test environments (where S3 is a no-op stub)
			// and transient S3 outages where the upload worker has not yet run.
			if s.server.uploader != nil {
				filePath := s.server.uploader.FilePath(msg.ContentHash, msg.AccountID)
				if diskData, diskErr := os.ReadFile(filePath); diskErr == nil && bodySizeMatches(diskData, msg.Size) {
					s.DebugLog("S3 unavailable, served from local disk", "uid", msg.UID)
					return diskData, nil
				}
			}
			// The message is marked uploaded but S3 could not serve it and the local
			// staging copy is gone. Distinguish a transient S3 outage (network/timeout/
			// 5xx/circuit-open) from a genuinely missing object (404/NoSuchKey): on a
			// transient failure ask the client to retry (RETR/TOP -> -ERR [SYS/TEMP])
			// instead of reporting the message permanently gone. A NoSuchKey maps to
			// -ERR Message not available (the object is permanently lost).
			// Only a genuine S3-reachability failure is transient. fetchBodyFromS3 wraps
			// such failures (network/timeout/5xx/circuit-open, and a body read that
			// fails partway) in ErrRetrieveFailed; it also wraps NoSuchKey there, which
			// IsNotFoundError excludes. Permanent conditions (empty/0-byte object,
			// missing S3 key, corrupt object or checksum mismatch) are NOT reported
			// transient, or the client would retry forever instead of getting -ERR
			// Message not available.
			if errors.Is(err, storage.ErrRetrieveFailed) && !resilient.IsNotFoundError(err) && !errors.Is(err, storage.ErrCorruptObject) {
				return nil, fmt.Errorf("message UID %d: %w (S3 unavailable): %v", msg.UID, errBodyTransientlyUnavailable, err)
			}
			// Permanent. A NoSuchKey on an uploaded message is genuine content loss worth
			// alerting on — logged only here, where the message is marked uploaded (a 404
			// during the not-yet-uploaded race is expected and not logged). RETR/TOP map
			// ErrMessageNotAvailable to -ERR Message not available.
			if resilient.IsNotFoundError(err) {
				s.WarnLog("message marked uploaded but missing from S3 (NoSuchKey)", "uid", msg.UID, "content_hash", msg.ContentHash, "s3_domain", msg.S3Domain, "s3_localpart", msg.S3Localpart)
				s.recordMissingBody(ctx, msg)
			}
			return nil, consts.ErrMessageNotAvailable
		}
		return data, nil
	}

	// Not yet uploaded to S3: the body should be in this node's local staging dir.
	if s.server.uploader == nil {
		s.DebugLog("no uploader configured, message not available", "uid", msg.UID)
		return nil, consts.ErrMessageNotAvailable
	}
	s.DebugLog("fetching not yet uploaded message from disk", "uid", msg.UID)
	filePath := s.server.uploader.FilePath(msg.ContentHash, msg.AccountID)
	if data, diskErr := os.ReadFile(filePath); diskErr == nil && bodySizeMatches(data, msg.Size) {
		return data, nil
	}

	// Local staging file is missing or empty. In a multi-backend cluster the body may
	// have been delivered/staged on another node and already uploaded to S3, while this
	// node's in-memory message still reads uploaded=false. Try S3 with the stored key —
	// with a short bounded retry to absorb the read-before-write race where the S3 PUT
	// lands within the same second as this fetch. NoSuchKey fails fast, so each miss is cheap.
	//
	// Decide up front whether the body is still expected to arrive. We only wait-and-retry
	// S3 when it is: there is no point sleeping for a body that is never coming.
	pending := s.bodyUploadStillPending(ctx, msg)

	if msg.S3Domain != "" && msg.S3Localpart != "" {
		attempts := 1
		if pending {
			attempts = pop3BodyFetchRetryAttempts
		}
		for attempt := 0; attempt < attempts; attempt++ {
			s3Data, s3Err := s.fetchBodyFromS3(ctx, msg)
			if s3Err == nil {
				s.DebugLog("local staging file missing, served from S3", "uid", msg.UID, "attempt", attempt)
				return s3Data, nil
			}
			// Only NoSuchKey ("object hasn't landed yet") benefits from waiting and
			// retrying. Any other error is either a transient outage that GetWithRetry
			// already exhausted its own backoff on (looping would just multiply that
			// latency) or a permanent condition — stop and let classification decide.
			if !resilient.IsNotFoundError(s3Err) {
				break
			}
			if attempt < attempts-1 {
				select {
				case <-time.After(pop3BodyFetchRetryDelay):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
	}

	// Body still unavailable. Distinguish transient from permanent: if the upload is still
	// pending (or the message has since been marked uploaded), the body is in flight — tell
	// the client to retry (errBodyTransientlyUnavailable -> -ERR [SYS/TEMP] ... try again later, and
	// the client must not DELE). Otherwise the content is genuinely gone, which RETR/TOP map
	// to -ERR Message not available.
	if pending {
		return nil, errBodyTransientlyUnavailable
	}
	s.DebugLog("message body not on disk and not in S3, content unavailable", "uid", msg.UID, "hash", msg.ContentHash)
	return nil, consts.ErrMessageNotAvailable
}

// missingBodyRecordTimeout bounds the write that records a body missing from S3, which
// RETR/TOP waits for. It is not cancelled with the command (see the IMAP twin).
const missingBodyRecordTimeout = 5 * time.Second

// recordMissingBody records msg's body, marked uploaded but missing from S3, in
// missing_bodies, for sora-admin verify missing-bodies to clean up. RETR/TOP go on
// answering -ERR Message not available whether or not the record is written.
func (s *POP3Session) recordMissingBody(ctx context.Context, msg *db.POP3Message) {
	if s.server.rdb == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), missingBodyRecordTimeout)
	defer cancel()
	obj := db.ContentObject{S3Domain: msg.S3Domain, S3Localpart: msg.S3Localpart, ContentHash: msg.ContentHash}
	metrics.MissingBodiesRecorded.WithLabelValues("pop3").Inc()
	if err := s.server.rdb.RecordMissingBodyWithRetry(ctx, msg.AccountID, obj); err != nil {
		s.WarnLog("failed to record missing body", "uid", msg.UID, "content_hash", msg.ContentHash, "error", err)
	}
}

// bodyUploadStillPending reports whether the system still intends to make this body
// available — i.e. a pending_upload record exists that the upload worker will still
// lease (attempts below max_attempts), or the message has since been marked uploaded (so
// a retry should find it in S3). It distinguishes the transient read-before-upload race
// from genuine, permanent content loss. On a DB error it returns true (conservative: a
// client retry is safer than reporting the message permanently gone). A row the worker
// has given up on is not pending: it is never leased again, so "try again later" would
// never come true (see the IMAP twin in server/imap/fetch.go).
func (s *POP3Session) bodyUploadStillPending(ctx context.Context, msg *db.POP3Message) bool {
	// Read the master (see the IMAP twin): a lagging replica must not turn "retry later"
	// into "-ERR Message not available".
	ctx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	pending, err := s.server.rdb.PendingUploadRetryableWithRetry(ctx, msg.ContentHash, msg.AccountID, s.server.uploader.MaxAttempts())
	if err != nil {
		s.WarnLog("could not check pending-upload status; treating body as transiently unavailable", "uid", msg.UID, "error", err)
		return true
	}
	if pending {
		return true
	}
	uploaded, err := s.server.rdb.IsContentHashUploadedWithRetry(ctx, msg.ContentHash, msg.AccountID, msg.S3Domain, msg.S3Localpart)
	if err != nil {
		s.WarnLog("could not check uploaded status; treating body as transiently unavailable", "uid", msg.UID, "error", err)
		return true
	}
	return uploaded
}

// fetchBodyFromS3 retrieves a message body from S3 using the key components
// stored on the message record. It validates the payload is non-empty and warms
// the local cache on success. ctx bounds the S3 fetch: it carries the RETR/TOP
// per-command deadline and is cancelled on client disconnect, so a wedged S3
// endpoint cannot hold the session goroutine past the cap.
func (s *POP3Session) fetchBodyFromS3(ctx context.Context, msg *db.POP3Message) ([]byte, error) {
	if msg.S3Domain == "" || msg.S3Localpart == "" {
		return nil, fmt.Errorf("message UID %d is missing S3 key information", msg.UID)
	}
	s3Key := helpers.NewS3Key(msg.S3Domain, msg.S3Localpart, msg.ContentHash)

	// One body fetch gets one operation timeout, retries and body read included. The
	// resilient layer retries a GET up to four times with backoff and each attempt may
	// run to the S3 timeout, so an unbounded read against a hanging provider held a
	// FETCH for minutes — long past the point where Apple Mail reports the server as
	// not responding. The bound turns that into a prompt NO [UNAVAILABLE] the client
	// can act on, and honoring ctx means a client that hangs up ends the read at once.
	ctx, cancel := context.WithTimeout(ctx, s.server.s3.OperationTimeout())
	defer cancel()

	// Guard against a nil-client panic (e.g. test stubs using &storage.S3Storage{})
	// so it becomes an error rather than killing the connection goroutine.
	var reader io.ReadCloser
	var s3GetErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				s3GetErr = fmt.Errorf("S3 get panicked: %v", r)
			}
		}()
		reader, s3GetErr = s.server.s3.GetWithRetry(ctx, s3Key)
	}()
	if s3GetErr != nil {
		s.DebugLog("S3 GetWithRetry failed", "uid", msg.UID, "s3_key", s3Key, "error", s3GetErr)
		return nil, fmt.Errorf("message UID %d: %w: %w", msg.UID, storage.ErrRetrieveFailed, s3GetErr)
	}
	defer reader.Close()

	data, err := io.ReadAll(reader)
	if err != nil {
		s.DebugLog("failed to read S3 response", "uid", msg.UID, "error", err)
		// A read that fails partway is transient (-ERR [SYS/TEMP]), not a missing
		// body: see storage.BodyReadError.
		return nil, fmt.Errorf("message UID %d: %w", msg.UID, storage.BodyReadError(err))
	}
	if len(data) == 0 {
		s.WarnLog("retrieved empty body from S3", "uid", msg.UID, "hash", msg.ContentHash, "s3_key", s3Key)
		return nil, fmt.Errorf("message UID %d (hash: %s): %w", msg.UID, msg.ContentHash, storage.ErrEmptyData)
	}

	s.DebugLog("successfully fetched from S3", "uid", msg.UID, "size", len(data))
	if !bodySizeMatches(data, msg.Size) {
		// S3 is the authority and there is no better copy, so the client gets what is
		// there. It is not cached: the next read would only evict it again.
		s.WarnLog("S3 body size disagrees with the message, not caching it",
			"uid", msg.UID, "s3_key", s3Key, "fetched", len(data), "expected", msg.Size)
		return data, nil
	}
	if s.server.cache != nil {
		_ = s.server.cache.Put(msg.ContentHash, data)
	}
	return data, nil
}

// registerConnection takes a slot for the logging-in account in the connection
// tracker. The error is the tracker's refusal: the account is at
// max_connections_per_user or max_connections_per_user_per_ip.
func (s *POP3Session) registerConnection(accountID int64, email string) error {
	if s.server.connTracker == nil {
		return nil
	}
	// Use configured database query timeout for connection tracking (database INSERT)
	queryTimeout := s.server.rdb.GetQueryTimeout()
	ctx, cancel := context.WithTimeout(s.ctx, queryTimeout)
	defer cancel()

	// The client's address, not the TCP peer: behind a proxy the peer is
	// the proxy for every client. RemoteIP already holds the address from
	// the PROXY header or a trusted proxy's XCLIENT (refused after login).
	clientAddr := s.RemoteIP

	if err := s.server.connTracker.RegisterConnection(ctx, accountID, email, "POP3", clientAddr); err != nil {
		return err
	}
	s.tracked = true
	s.trackedClientAddr = clientAddr
	return nil
}

// unregisterConnection releases the session's slot in the connection tracker,
// if it holds one.
func (s *POP3Session) unregisterConnection() {
	if !s.tracked {
		return
	}
	s.tracked = false

	// Use configured database query timeout for connection tracking (database DELETE)
	queryTimeout := s.server.rdb.GetQueryTimeout()
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()

	if err := s.server.connTracker.UnregisterConnection(ctx, s.AccountID(), "POP3", s.trackedClientAddr); err != nil {
		s.DebugLog("failed to unregister connection", "error", err)
	}
}

// startTerminationPoller starts a goroutine that waits for kick notifications
func (s *POP3Session) startTerminationPoller() {
	if s.server.connTracker == nil || !s.authenticated.Load() {
		return
	}

	// Capture everything the poller goroutine needs up front: the session
	// teardown nils s.User (which AccountID/InfoLog read) unsynchronized
	// with this goroutine. s.conn is set once at construction, so the
	// captured conn is safe to close from here.
	accountID := s.AccountID()
	user := s.FullAddress()
	sessionID := s.Id
	conn := s.conn

	// Register session for kick notifications and get a channel that closes on kick
	kickChan := s.server.connTracker.RegisterSessionIfGeneration(accountID, s.authSessionGeneration)

	go func() {
		// Unregister when done
		defer s.server.connTracker.UnregisterSession(accountID, kickChan)

		select {
		case <-kickChan:
			// Kick notification received - close connection. Log with the
			// captured identity; s.InfoLog would re-read session fields that
			// a concurrent teardown may be nilling.
			logger.Info("connection kicked, disconnecting user",
				"protocol", s.Protocol, "user", user, "account_id", accountID, "session", sessionID)
			conn.Close()
		case <-s.ctx.Done():
			// Session ended normally
		}
	}()
}

// crlfNormalizedLen returns the byte length the body would have once every line
// ending is normalized to CRLF, without allocating. This is the octet count RETR
// announces (RFC 1939 §5) — the exact number of body octets a client reconstructs
// after un-stuffing. It is len(body) plus one for each bare LF (an LF not preceded
// by CR); lone CR bytes are not line terminators in POP3 and are left unchanged.
func crlfNormalizedLen(body []byte) int {
	n := len(body)
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' && (i == 0 || body[i-1] != '\r') {
			n++
		}
	}
	return n
}
