package managesieve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
	"unicode/utf8"

	msieve "github.com/migadu/go-managesieve/managesieve"
	"github.com/migadu/go-managesieve/managesieveserver"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/sieveengine"
)

const ManageSieveMaxLineLength = 8192 // ManageSieve commands can be longer than POP3

// ManageSieveSession implements the go-managesieve Session interfaces: the
// library owns the RFC 5804 wire protocol (parsing, literals, SASL framing,
// STARTTLS, state machine), while this adapter supplies sora's business
// logic — authentication (incl. master credentials), script storage in
// PostgreSQL, go-sieve validation, quotas, rate limiting, and metrics.
type ManageSieveSession struct {
	authSessionGeneration uint64 // captured before each credential verdict
	server.Session
	mutex         sync.RWMutex
	mutexHelper   *server.MutexTimeoutHelper
	server        *ManageSieveServer
	conn          net.Conn // Connection to the client (pre-STARTTLS conn; used for peer identity and teardown)
	authenticated bool     // Flag to indicate if the user has been authenticated
	ctx           context.Context
	cancel        context.CancelFunc

	useMasterDB bool   // Pin session to master DB after a write to ensure consistency
	releaseConn func() // Function to release connection from limiter
	startTime   time.Time

	// tracked is set while the session holds a slot in the connection
	// tracker, registered under trackedClientAddr, so the slot is released
	// under that key, once. A session the tracker refused never holds one.
	tracked           bool
	trackedClientAddr string
}

var (
	_ managesieveserver.Session      = (*ManageSieveSession)(nil)
	_ managesieveserver.SessionLogin = (*ManageSieveSession)(nil)
)

// Shared wire responses. go-managesieve emits an uncoded *Error message verbatim
// after "NO ", so it is pre-quoted: RFC 5804 section 4 allows only a string
// (quoted or literal) as the text of a NO response. A coded message is quoted by
// the library.
var (
	errAuthFailed      = &managesieveserver.Error{Message: msieve.Quote("Authentication failed")}
	errAuthFailedClose = &managesieveserver.Error{Message: msieve.Quote("Authentication failed"), Close: true}
	errTryLater        = &managesieveserver.Error{Code: "TRYLATER", Message: "Service temporarily unavailable"}
	errNonExistent     = &managesieveserver.Error{Code: "NONEXISTENT", Message: "Script does not exist"}
	errServerBusy      = &managesieveserver.Error{Message: msieve.Quote("Server busy, try again later")}
	errSessionClosed   = &managesieveserver.Error{Message: msieve.Quote("Session closed"), Close: true}
	errDelayQueueFul   = &managesieveserver.Error{Message: msieve.Quote("Too many concurrent authentication attempts. Please try again later.")}

	// errTooManyConnections refuses a login over max_connections_per_user or
	// max_connections_per_user_per_ip, with the reply managesieve_proxy sends.
	errTooManyConnections = &managesieveserver.Error{Code: "TRYLATER", Message: "Too many connections"}

	// errInMaintenance refuses a login the maintenance gate turned away, after the
	// credentials checked out.
	errInMaintenance = &managesieveserver.Error{Code: "TRYLATER", Message: "Server in maintenance, please try again later"}
)

// authUnavailable reports whether a failed Authenticate says nothing about the
// credentials: the database could not be asked, the stored hash cannot be checked, or
// the command was cut short. Such a login is answered TRYLATER (RFC 5804 section 1.3)
// and not counted as a failed one, or clients retrying a saved password through a
// database outage stay blocked after it.
func authUnavailable(err error) bool {
	return server.IsTemporaryAuthFailure(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// --- Authentication ---

// AuthenticatePlain implements the SASL PLAIN authentication business logic.
// The library has already handled the wire exchange (literal/continuation
// framing, base64, NUL splitting) and the
// transport-security and re-authentication gates. ctx is the library's
// per-command context: it aborts delay waits and DB calls promptly when the
// connection or server goes away mid-command.
func (s *ManageSieveSession) AuthenticatePlain(ctx context.Context, authzID, authnID, password string) error {
	s.authSessionGeneration = s.server.connTracker.SessionGeneration()
	start := time.Now()
	success := false
	outcome := "failure"
	defer func() {
		if !success && outcome != "" {
			// Track failed or unavailable credential check if not already successful
			metrics.AuthenticationAttempts.WithLabelValues("managesieve", s.server.name, s.server.hostname, outcome).Inc()
			metrics.CriticalOperationDuration.WithLabelValues("managesieve_authentication").Observe(time.Since(start).Seconds())
		}
	}()

	s.DebugLog("sasl plain authentication", "authz_id", authzID, "authn_id", authnID)

	// Parse authentication-identity to check for suffix (master username)
	authnParsed, parseErr := server.NewAddress(authnID)

	var accountID int64
	var impersonating bool
	var method string // how the credentials were checked: "master", or as Authenticate says
	var targetAddress *server.Address
	// gated: the progressive delay and the rate-limit check have already run for this
	// login under the key regular authentication uses (a master SASL self-login, or the
	// master username form without the master password, handed on to it), so they do
	// not run a second time there.
	var gated bool

	// One copy of the master SASL settings for the whole login, however a config
	// reload replaces them meanwhile.
	settings := s.server.settings.Load()

	// 1. Check for Master Username Authentication (user@domain.com@MASTER_USERNAME)
	masterForm := parseErr == nil && len(s.server.masterUsername) > 0 && authnParsed.HasSuffix() && server.CheckMasterCredential(authnParsed.Suffix(), s.server.masterUsername)
	if masterForm {
		// Rate-limit the master-password check. The master password is a
		// tenant-wide credential, so it must not be brute-forceable
		// unthrottled.
		netConn := s.conn
		proxyInfo := s.proxyInfo()
		// The master form "user@domain.com@MASTERUSER" carries the impersonation
		// target INSIDE the authentication identity. It is counted under the target's
		// base address and the suffix (AuthRateLimitKeys), like any suffixed name and
		// like regular authentication below: the suffix's key meters guesses at the
		// master password across targets, whatever target each one names.
		authKeys := server.AuthRateLimitKeys(authnID)
		remoteAddr := &server.StringAddr{Addr: s.RemoteIP}
		if err := server.ApplyAuthenticationDelay(ctx, s.server.authLimiter, remoteAddr, "managesieve"); err != nil {
			outcome = ""
			if errors.Is(err, server.ErrDelayQueueFull) {
				return errDelayQueueFul
			}
			// Context cancelled or other error - close connection
			return errAuthFailedClose
		}
		if s.server.authLimiter != nil {
			if err := server.CanAttemptAuthKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys); err != nil {
				outcome = ""
				s.DebugLog("rate limited", "error", err)
				// Same response as bad credentials so rate-limit state isn't an oracle.
				return errAuthFailed
			}
		}

		// Suffix matches MasterUsername, authenticate with MasterPassword
		if len(s.server.masterPassword) > 0 && server.CheckMasterCredential(password, s.server.masterPassword) {
			// Every refusal of the correct master password below costs what a wrong one
			// costs (refuseLikeWrongPassword), or its response time confirms the guessed
			// password, here to a peer the gate keeps out. No limiter: the helper records
			// the failure, once.
			if !s.AdmitMasterLogin(ctx, settings.masterSASLGate, nil, netConn, proxyInfo, authKeys, "master username") {
				refusalErr, out := s.refuseLikeWrongPassword(ctx, authnParsed, nil, password, netConn, proxyInfo, authKeys)
				outcome = out
				return refusalErr
			}
			// The success is NOT recorded here. A success clears this key's Tier-1 count
			// and, via clearFailureTracking, the source IP's Tier-2 count and any active
			// block. Recording it before the impersonation target is resolved would mean a
			// correct master password plus a target that does not exist writes
			// success-then-failure on every attempt: the count returns to 1 each time and
			// never reaches the block threshold, and the IP block resets on demand. It is
			// recorded once the impersonation actually succeeds, which is also what the
			// wrong-password path below is symmetric with.
			// Determine target user to impersonate
			targetUserToImpersonate := authzID
			if targetUserToImpersonate == "" {
				// No authorization identity provided, use base address from authnID
				targetUserToImpersonate = authnParsed.BaseAddress()
			}

			s.DebugLog("master username authenticated, attempting impersonation", "master_username", authnParsed.Suffix(), "target_user", targetUserToImpersonate)

			address, err := server.NewAddress(targetUserToImpersonate)
			if err != nil {
				// A rejected impersonation target is answered exactly like a bad
				// credential, recorded exactly like one under authKeys, and after the
				// same password-verification work. This site is reachable ONLY with the
				// correct master password, so a distinguishable reply, a failure the
				// master credential is not charged for (which diverges from a wrong
				// password at the block threshold), or a quicker one confirms a guessed
				// tenant-wide password without completing an authentication. The real
				// reason stays in the log.
				s.WarnLog("impersonation target rejected (address not in the correct format)", "target_user", targetUserToImpersonate, "error", err)
				refusalErr, out := s.refuseLikeWrongPassword(ctx, authnParsed, nil, password, netConn, proxyInfo, authKeys)
				outcome = out
				return refusalErr
			}

			accountID, err = s.server.rdb.GetMasterLoginTargetWithRetry(ctx, address.BaseAddress())
			if err != nil {
				// The database could not be asked, or the command was cut short, so
				// nothing is known about the target: TRYLATER (RFC 5804 section 1.3),
				// not a failed login charged to the master credential.
				if authUnavailable(err) {
					outcome = "unavailable"
					s.WarnLog("impersonation target lookup unavailable", "target_user", targetUserToImpersonate, "error", err)
					return errTryLater
				}
				// Same reply, accounting and password-verification work as a bad
				// credential (see above).
				s.WarnLog("impersonation target rejected (account not found)", "target_user", targetUserToImpersonate, "error", err)
				refusalErr, out := s.refuseLikeWrongPassword(ctx, authnParsed, nil, password, netConn, proxyInfo, authKeys)
				outcome = out
				return refusalErr
			}

			// The impersonation is complete, so this attempt really did succeed: a
			// master login, which clears the master username's key too.
			server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, server.AuthSuccessRateLimitKeys(authnID, true), true)

			targetAddress = &address
			impersonating = true
			method = "master"
		} else {
			// Any other password is the base address's own login, checked by regular
			// authentication below exactly as under any other suffix: a distinct reply, a
			// quicker one (#801), or a refusal of the account's own password (#949)
			// confirms the configured master username. Already delayed and checked here
			// under authKeys, the same keys regular authentication records its failure
			// under, the master username's among them, so the tenant-wide master password
			// cannot be brute-forced across targets; its success clears only the
			// account's key.
			gated = true
		}
	}

	// 2. Check for Master SASL Authentication (traditional)
	// Only ever a master login when the client asked to act as somebody: the
	// authorization identity IS the impersonation target. A submission without one
	// cannot be a master login, so it is not answered from here at all — see the
	// no-authorization-identity note below.
	// Any other password falls through to regular authentication, which verifies the
	// credentials like any other authentication identity's (RFC 4616 section 2: the
	// authentication identity and password first, the authorization identity second)
	// and delays, checks, answers and records their failure under the same key. A
	// reply or accounting of its own for a wrong master SASL password, beside the
	// authorization refusal any other authentication identity got, confirmed the
	// master SASL username to anyone who could reach the port.
	// A self-login falls through too if its peer is not allowed to use the master
	// credential, or if the account does not exist (below). This keeps its cost
	// and cache behavior identical to a self-login using any other password.
	// The preliminary network check is logged but leaves failure accounting to
	// regular authentication, so the attempt is gated and recorded only once.
	selfLogin := authzID == authnID
	if !impersonating && authzID != "" && len(settings.masterSASLUsername) > 0 && len(settings.masterSASLPassword) > 0 &&
		server.CheckMasterCredential(authnID, settings.masterSASLUsername) &&
		server.CheckMasterCredential(password, settings.masterSASLPassword) &&
		(!selfLogin || s.AdmitMasterLogin(ctx, settings.masterSASLGate, nil, s.conn, s.proxyInfo(), server.AuthRateLimitKeys(authnID), "master SASL self-login")) {
		netConn := s.conn
		proxyInfo := s.proxyInfo()
		// The master SASL username is not an address, so it keeps a stable
		// rate-limiting key of its own — never the impersonation target's, which
		// would let failed master credentials lock the victim out.
		authKeys := server.AuthRateLimitKeys(authnID)

		// Apply progressive authentication delay BEFORE any other checks
		remoteAddr := &server.StringAddr{Addr: s.RemoteIP}
		if err := server.ApplyAuthenticationDelay(ctx, s.server.authLimiter, remoteAddr, "managesieve"); err != nil {
			outcome = ""
			if errors.Is(err, server.ErrDelayQueueFull) {
				return errDelayQueueFul
			}
			// Context cancelled or other error - close connection
			return errAuthFailedClose
		}
		if s.server.authLimiter != nil {
			if err := server.CanAttemptAuthKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys); err != nil {
				outcome = ""
				s.DebugLog("rate limited", "error", err)
				// Same response as bad credentials so rate-limit state isn't an oracle.
				return errAuthFailed
			}
		}

		if !s.AdmitMasterLogin(ctx, settings.masterSASLGate, nil, netConn, proxyInfo, authKeys, "master SASL") {
			err, out := s.refuseLikeWrongPassword(ctx, authnParsed, parseErr, password, netConn, proxyInfo, authKeys)
			outcome = out
			return err
		}
		s.DebugLog("master sasl user authenticated, attempting impersonation", "authn_id", authnID, "authz_id", authzID)

		// Log in as the authzID without a password check
		address, err := server.NewAddress(authzID)
		if err != nil {
			// Same reply, accounting, and password-verification work as a bad credential (#846).
			s.WarnLog("impersonation target rejected (address not in the correct format)", "target_user", authzID, "error", err)
			refusalErr, out := s.refuseLikeWrongPassword(ctx, authnParsed, parseErr, password, netConn, proxyInfo, authKeys)
			outcome = out
			return refusalErr
		}

		// Resolve the account by the base address (stripping any +detail
		// or @suffix), consistent with the master-username path above and
		// the IMAP/POP3 backends.
		accountID, err = s.server.rdb.GetMasterLoginTargetWithRetry(ctx, address.BaseAddress())
		if err != nil {
			// Unavailable: see the master-username path above.
			if authUnavailable(err) {
				outcome = "unavailable"
				s.WarnLog("impersonation target lookup unavailable", "target_user", authzID, "error", err)
				return errTryLater
			}
			s.WarnLog("impersonation target rejected (account not found)", "target_user", authzID, "error", err)
			if !selfLogin {
				// Same reply, accounting, and password-verification work as a bad credential (#846).
				refusalErr, out := s.refuseLikeWrongPassword(ctx, authnParsed, parseErr, password, netConn, proxyInfo, authKeys)
				outcome = out
				return refusalErr
			}
			// A self-login: answered by regular authentication below (see above),
			// already gated here.
			gated = true
		} else {
			targetAddress = &address
			impersonating = true
			method = "master"
		}
	} else if !impersonating && authzID != "" && authzID != authnID && len(settings.masterSASLUsername) > 0 && len(settings.masterSASLPassword) > 0 &&
		server.CheckMasterCredential(authnID, settings.masterSASLUsername) {
		// The master SASL username asking to act as somebody else, with a wrong
		// password: answered by regular authentication (see above). Logged for the
		// operator debugging a proxy with the wrong master SASL password.
		s.WarnLog("master SASL authentication failed (invalid password)", "peer", server.GetAddrString(s.conn.RemoteAddr()))
	}

	// Master SASL credentials submitted WITHOUT an authorization identity. There is
	// nothing to impersonate, so this is not a master login and must not be
	// answered differently from any other login by that authentication identity:
	// the old "requires an authorization identity" reply was reachable only with
	// the CORRECT master password, so anyone who could reach the port could confirm
	// a guessed tenant-wide password without completing an authentication. It falls
	// through to regular authentication instead — same reply, same rate-limit
	// accounting, whatever the password — which also lets an account whose address
	// happens to be the master SASL username log in with its own password. Logged
	// for the operator debugging a proxy that forgot to send the target user.
	if !impersonating && authzID == "" && len(settings.masterSASLUsername) > 0 && len(settings.masterSASLPassword) > 0 &&
		server.CheckMasterCredential(authnID, settings.masterSASLUsername) &&
		server.CheckMasterCredential(password, settings.masterSASLPassword) {
		s.WarnLog("master SASL password presented without an authorization identity; not a master login, falling through to regular authentication", "peer", server.GetAddrString(s.conn.RemoteAddr()))
	}

	// If not using master SASL, perform regular authentication
	if !impersonating {
		netConn := s.conn
		proxyInfo := s.proxyInfo()
		// Rate-limit key for this attempt. Canonicalised so the check and the failure
		// records below use the SAME key: keying on FullAddress() kept the "+detail", so
		// a different +tag per attempt gave every attempt its own bucket and Tier 1
		// never engaged. A suffixed name, the master username form handed on from above
		// among them, is counted under its base address and its suffix
		// (AuthRateLimitKeys), the keys it was checked under above.
		authKeys := server.AuthRateLimitKeys(authnID)

		// Apply progressive authentication delay BEFORE any other checks - including
		// before the identity is parsed. An unparseable identity is recorded as a failed
		// attempt below, and a site that records without first passing the delay and the
		// block check is metered but never gated: the source could drive its own Tier-2
		// (IP-wide) counter up at full connection rate and hold it there, with the block
		// it earns never applied to it. IMAP and POP3 order these the same way.
		remoteAddr := &server.StringAddr{Addr: s.RemoteIP}
		if !gated {
			if err := server.ApplyAuthenticationDelay(ctx, s.server.authLimiter, remoteAddr, "managesieve"); err != nil {
				outcome = ""
				if errors.Is(err, server.ErrDelayQueueFull) {
					// Delay queue full - reject immediately to prevent goroutine exhaustion
					s.InfoLog("delay queue full, rejecting connection")
					return errDelayQueueFul
				}
				// Context cancelled or other error - close connection
				return errAuthFailedClose
			}
		}

		// Check authentication rate limiting after delay
		if s.server.authLimiter != nil && !gated {
			if err := server.CanAttemptAuthKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys); err != nil {
				outcome = ""
				s.DebugLog("rate limited", "error", err)
				// Same response as a bad-credential failure so the rate-limit
				// state isn't an observable oracle. (security-audit M14)
				return errAuthFailed
			}
		}

		// Credentials no account can have: an empty password, or a SASL PLAIN field
		// that is not UTF-8 (RFC 4616 section 2: "SAFE = ... any UTF-8 encoded Unicode
		// character except NUL"). Refused before anything is looked up, but as a
		// failed login, recorded and counted like a name that does not parse (below).
		if password == "" || !utf8.ValidString(authzID) || !utf8.ValidString(authnID) || !utf8.ValidString(password) {
			s.InfoLog("authentication refused: empty password, or SASL PLAIN field not valid UTF-8")
			if s.server.authLimiter != nil {
				server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
			}
			return errAuthFailed
		}

		address, err := server.NewAddress(authnID)
		if err != nil {
			s.WarnLog("invalid address format", "error", err)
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
			return errAuthFailed
		}

		s.DebugLog("authentication attempt", "address", address.FullAddress())

		// Its result is logged here, once, with the session's fields.
		var reason string
		accountID, method, reason, err = s.server.Authenticate(ctx, address.BaseAddress(), password)
		if err != nil {
			if authUnavailable(err) {
				outcome = "unavailable"
				s.WarnLog("authentication unavailable", "address", address.BaseAddress(), "reason", reason, "method", method, "error", err)
				return errTryLater
			}
			s.InfoLog("authentication failed", "address", address.BaseAddress(), "reason", reason, "cached", false, "method", method)
			if masterForm {
				// Kept for the operator debugging a client with the wrong master password.
				s.WarnLog("master username authentication failed (invalid master password)")
			}
			if s.server.authLimiter != nil {
				server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
			}
			return errAuthFailed
		}

		// The credentials checked out; now the authorization (RFC 4616 section 2).
		// Acting as somebody else is the master SASL credentials' privilege, so this
		// account may act only as itself. Refused here, not before the password, so
		// only a client that proved its credentials learns it is not permitted:
		// refusing it earlier answered every authentication identity but the master
		// SASL username without a password check, which confirmed the master SASL
		// username. Not recorded as a failure: the credentials were right.
		if authzID != "" && authzID != authnID {
			outcome = ""
			s.InfoLog("authorization failed", "address", address.BaseAddress(), "authzid", authzID, "method", method)
			return &managesieveserver.Error{Message: msieve.Quote("Proxy authentication requires master credentials")}
		}

		// Record successful attempt under the account's key only, the master username
		// form with the account's own password too (#949): clearing the suffix's key it
		// would clear the failed guesses at the master password.
		server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, server.AuthSuccessRateLimitKeys(authnID, false), true)

		targetAddress = &address
	}

	if err := s.completeAuthentication(ctx, *targetAddress, accountID, method, start); err != nil {
		outcome = ""
		return err
	}
	success = true
	return nil
}

// refuseLikeWrongPassword refuses a login that must not succeed with what regular
// authentication gives authnParsed with a wrong password: the credential check of its
// base address (password verification and lookup-cache update), whose verdict is
// discarded, then the same rate-limit accounting and reply; it also returns the
// outcome to count. A refusal that skipped the check would be answered one
// verification sooner and confirm what made it one. Used for a refused master SASL
// impersonation (#846), which must not answer with the proxy-auth error when
// authnParsed names an account whose own password is the master SASL password, and for
// every refusal of the correct password in the master username form (gate, target),
// which must cost what a wrong one costs (#801).
// The caller logs why the login is refused; only a check that could not be made is
// logged here, because it changes the reply.
func (s *ManageSieveSession) refuseLikeWrongPassword(ctx context.Context, authnParsed server.Address, parseErr error, password string, netConn net.Conn, proxyInfo *server.ProxyProtocolInfo, authKeys []string) (error, string) {
	if parseErr == nil {
		if _, method, reason, authErr := s.server.Authenticate(ctx, authnParsed.BaseAddress(), password); authErr != nil {
			if authUnavailable(authErr) {
				s.WarnLog("authentication unavailable", "address", authnParsed.BaseAddress(), "reason", reason, "method", method, "error", authErr)
				return errTryLater, "unavailable"
			}
		}
	}
	if s.server.authLimiter != nil {
		server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
	}
	return errAuthFailed, "failure"
}

// Login implements the non-standard LOGIN verb the backend has historically
// accepted. The library has already handled unquoting and the TLS and
// re-authentication gates. ctx is the library's per-command context.
func (s *ManageSieveSession) Login(ctx context.Context, username, password string) error {
	s.authSessionGeneration = s.server.connTracker.SessionGeneration()
	start := time.Now()

	netConn := s.conn
	proxyInfo := s.proxyInfo()
	// Rate-limit key for this attempt. Canonicalised so the check and every
	// RecordAuthAttempt* call below use the SAME key: keying on FullAddress()
	// kept the "+detail", so a different +tag per attempt gave every attempt its
	// own bucket and Tier 1 never engaged. A suffixed name such as the master form
	// "user@domain.com@MASTERUSER" is counted under its base address and its suffix
	// (AuthRateLimitKeys), whatever the suffix is, so guesses at the master password
	// are metered across targets and the grouping does not reveal whether the suffix
	// is the master username.
	authKeys := server.AuthRateLimitKeys(username)

	// Apply progressive authentication delay BEFORE any other checks - including
	// before the username is parsed, as in AuthenticatePlain: an unparseable username
	// is recorded as a failed attempt below, and a site that records without first
	// passing the delay and the block check is metered but never gated.
	remoteAddr := &server.StringAddr{Addr: s.RemoteIP}
	if err := server.ApplyAuthenticationDelay(ctx, s.server.authLimiter, remoteAddr, "managesieve"); err != nil {
		if errors.Is(err, server.ErrDelayQueueFull) {
			// Delay queue full - reject immediately to prevent goroutine exhaustion
			s.InfoLog("delay queue full, rejecting connection", "username", username)
			return errDelayQueueFul
		}
		// Context cancelled or other error - close connection
		return errAuthFailedClose
	}

	// Check authentication rate limiting after delay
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
			// Same response as a bad-credential failure so the rate-limit
			// state isn't an observable oracle. (security-audit M14)
			return errAuthFailed
		}
	}

	// An empty password is a credential no account can have: refused without a
	// lookup, but as a failed login, recorded and counted like an address that does
	// not parse (below). No master password is empty.
	if password == "" {
		s.InfoLog("login refused: empty password")
		if s.server.authLimiter != nil {
			server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
		}
		metrics.AuthenticationAttempts.WithLabelValues("managesieve", s.server.name, s.server.hostname, "failure").Inc()
		return errAuthFailed
	}

	address, err := server.NewAddress(username)
	if err != nil {
		s.DebugLog("invalid address", "error", err)
		// A failed login like any other: recorded, counted and answered exactly
		// like a wrong password, as in AuthenticatePlain.
		if s.server.authLimiter != nil {
			server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
		}
		metrics.AuthenticationAttempts.WithLabelValues("managesieve", s.server.name, s.server.hostname, "failure").Inc()
		return errAuthFailed
	}

	authSuccess := false
	var method string // how the credentials were checked: "master", or as Authenticate says
	var accountID int64
	// Master username authentication: user@domain.com@MASTER_USERNAME, with the master
	// password. Any other password in that form is the base address's own login, checked
	// by regular authentication below exactly as under any other suffix (see
	// AuthenticatePlain, #801, #949). Its failure is recorded under authKeys, the
	// suffix's key among them; its success clears only the account's key.
	masterForm := len(s.server.masterUsername) > 0 && address.HasSuffix() && server.CheckMasterCredential(address.Suffix(), s.server.masterUsername)
	if masterForm && len(s.server.masterPassword) > 0 && server.CheckMasterCredential(password, s.server.masterPassword) {
		// Every refusal of the correct master password below costs what a wrong one
		// costs (refuseLikeWrongPassword, see AuthenticatePlain). No limiter: the helper
		// records the failure, once.
		if !s.AdmitMasterLogin(ctx, s.server.settings.Load().masterSASLGate, nil, netConn, proxyInfo, authKeys, "master username") {
			refusalErr, out := s.refuseLikeWrongPassword(ctx, address, nil, password, netConn, proxyInfo, authKeys)
			metrics.AuthenticationAttempts.WithLabelValues("managesieve", s.server.name, s.server.hostname, out).Inc()
			return refusalErr
		}
		s.DebugLog("master username authentication successful", "address", address.BaseAddress(), "master_username", address.Suffix())
		authSuccess = true
		method = "master"
		// Use base address (without suffix) to get account
		accountID, err = s.server.rdb.GetMasterLoginTargetWithRetry(ctx, address.BaseAddress())
		if err != nil {
			// Unavailable: a temporary failure, see AuthenticatePlain.
			if authUnavailable(err) {
				s.WarnLog("impersonation target lookup unavailable", "target_user", address.BaseAddress(), "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("managesieve", s.server.name, s.server.hostname, "unavailable").Inc()
				return errTryLater
			}
			// Same reply, accounting and password-verification work as a bad
			// credential, see AuthenticatePlain.
			s.WarnLog("failed to get account id", "address", address.BaseAddress(), "error", err)
			refusalErr, out := s.refuseLikeWrongPassword(ctx, address, nil, password, netConn, proxyInfo, authKeys)
			metrics.AuthenticationAttempts.WithLabelValues("managesieve", s.server.name, s.server.hostname, out).Inc()
			return refusalErr
		}
	}

	// NOTE: the LOGIN verb intentionally does NOT accept master SASL credentials. Master
	// SASL is the AUTHENTICATE-verb capability, where the authorization identity names the
	// impersonation target; LOGIN carries no authorization identity, so a bare
	// LOGIN "<master_sasl_username>" "<master_sasl_password>" names no target. Accepting it
	// authenticated as the account whose address equals the master SASL username, using the
	// master password rather than that account's own - a shape IMAP and POP3 both reject
	// after the RFC 4616 fix, where a master submission with no distinct target falls through
	// to regular authentication. The fall-through below does the same here: if the submitted
	// password is the account's own it logs in as itself, otherwise it fails. The
	// master-USERNAME suffix form above (user@domain@MASTER) remains the way to impersonate
	// via LOGIN, and it names the target explicitly.

	// If master password didn't work, try regular authentication. Its result is logged
	// here, once, with the session's fields.
	if !authSuccess {
		var reason string
		accountID, method, reason, err = s.server.Authenticate(ctx, address.BaseAddress(), password)
		if err != nil {
			if authUnavailable(err) {
				s.WarnLog("authentication unavailable", "address", address.BaseAddress(), "reason", reason, "method", method, "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("managesieve", s.server.name, s.server.hostname, "unavailable").Inc()
				return errTryLater
			}
			s.InfoLog("authentication failed", "address", address.BaseAddress(), "reason", reason, "cached", false, "method", method)
			if masterForm {
				// Kept for the operator debugging a client with the wrong master password.
				s.WarnLog("master username authentication failed (invalid master password)")
			}
			if s.server.authLimiter != nil {
				server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
			}
			metrics.AuthenticationAttempts.WithLabelValues("managesieve", s.server.name, s.server.hostname, "failure").Inc()
			return errAuthFailed
		}
	}

	// Record successful attempt. Only a master login clears the suffix's key; the master
	// form with the account's own password (#949) is the account's login and clears only
	// its key, or it would clear the failed guesses at the master password.
	server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo,
		server.AuthSuccessRateLimitKeys(username, server.IsMasterUsernameLogin(username, password, s.server.masterUsername, s.server.masterPassword)), true)

	return s.completeAuthentication(ctx, address, accountID, method, start)
}

// completeAuthentication updates session state, counters, metrics, and
// connection tracking after a successful credential check, and logs the login's
// success; method says how the credentials were checked. Shared by
// AuthenticatePlain and Login. ctx is the per-command context; state that
// outlives the command (the termination poller) stays on the session context.
func (s *ManageSieveSession) completeAuthentication(ctx context.Context, address server.Address, accountID int64, method string, start time.Time) error {
	// Check if the command or session was cancelled during authentication logic
	if ctx.Err() != nil || s.ctx.Err() != nil {
		s.DebugLog("request aborted, aborting session update")
		return errSessionClosed
	}

	// Acquire write lock for updating session authentication state
	acquired, release := s.mutexHelper.AcquireWriteLockWithTimeout(ctx)
	if !acquired {
		s.WarnLog("failed to acquire write lock", "operation", "authenticate", "address", address.BaseAddress(), "method", method)
		return errServerBusy
	}
	defer release()

	// Counted (and let in) before the session takes the user: a login the maintenance
	// gate refuses leaves the session as it was, not logged in.
	if !s.server.maintenanceGate.Admit(&s.server.authenticatedConnections, "managesieve") {
		s.InfoLog("login refused: this backend is in maintenance", "address", address.BaseAddress())
		return errInMaintenance
	}

	// The connection limits also come before the session takes the user: a login the
	// tracker refuses is not logged in, so its close releases neither a count
	// nor a tracker slot, and it must not count as a successful login (#864).
	if err := s.registerConnection(ctx, accountID, address.FullAddress()); err != nil {
		s.server.authenticatedConnections.Add(-1)
		s.InfoLog("login refused: connection limit reached", "address", address.BaseAddress(), "reason", err)
		return errTooManyConnections
	}

	metrics.AuthenticationAttempts.WithLabelValues("managesieve", s.server.name, s.server.hostname, "success").Inc()

	s.User = server.NewUser(address, accountID)

	// Log authentication success, now that the session's user and account_id
	// fields name the account.
	s.InfoLog("authentication successful", "address", address.BaseAddress(), "cached", method == "cache", "method", method, "duration", fmt.Sprintf("%.3fs", time.Since(start).Seconds()))

	// Track successful authentication
	metrics.AuthenticatedConnectionsCurrent.WithLabelValues("managesieve", s.server.name, s.server.hostname).Inc()
	metrics.CriticalOperationDuration.WithLabelValues("managesieve_authentication").Observe(time.Since(start).Seconds())

	// IMPORTANT: Set authenticated flag AFTER incrementing both counters to
	// prevent a race: if the session closes between counter increments and
	// flag setting, cleanup won't decrement.
	s.authenticated = true

	// Start termination poller to check for kick commands
	s.startTerminationPoller()

	// Track domain and user connection activity
	if s.User != nil {
		metrics.TrackDomainConnection("managesieve", s.Domain())
		metrics.TrackUserActivity("managesieve", s.FullAddress(), "connection", 1)
	}

	return nil
}

// proxyInfo returns the PROXY-protocol peer info for rate limiting, when the
// connection arrived through a PROXY header.
func (s *ManageSieveSession) proxyInfo() *server.ProxyProtocolInfo {
	if s.ProxyIP != "" {
		return &server.ProxyProtocolInfo{SrcIP: s.RemoteIP}
	}
	return nil
}

// --- Script operations ---

// sessionState snapshots the account and master-DB pin under the read lock,
// deriving from the library's per-command ctx a context that respects the
// session's master-DB pinning. Basing everything on the command context means
// blocked lock waits and DB calls abort promptly when the connection or
// server goes away mid-command (the mutex helper additionally merges in the
// session context).
func (s *ManageSieveSession) sessionState(ctx context.Context, command string) (accountID int64, readCtx context.Context, err error) {
	if ctx.Err() != nil || s.ctx.Err() != nil {
		s.DebugLog("request aborted", "command", command)
		return 0, nil, errSessionClosed
	}
	acquired, release := s.mutexHelper.AcquireReadLockWithTimeout(ctx)
	if !acquired {
		s.WarnLog("failed to acquire read lock", "command", command)
		return 0, nil, errServerBusy
	}
	accountID = s.AccountID()
	useMaster := s.useMasterDB
	release()

	readCtx = ctx
	if useMaster {
		readCtx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	}
	return accountID, readCtx, nil
}

// pinToMasterDB pins the session to the master DB after a write so subsequent
// reads in this session observe it (read replicas may lag). It deliberately
// uses the session context, NOT the per-command context: a write that commits
// just under the command deadline must still pin, or the command replies OK
// while the next read silently hits a lagging replica (read-your-writes lost).
// The flag set is a microsecond operation; the lock helper merges the session
// context so teardown still aborts the wait.
func (s *ManageSieveSession) pinToMasterDB(command string) {
	acquired, release := s.mutexHelper.AcquireWriteLockWithTimeout(s.ctx)
	if !acquired {
		s.WarnLog("failed to acquire write lock", "command", command, "purpose", "pin_session")
		return
	}
	s.useMasterDB = true
	release()
}

// validateSieveScript compiles content as delivery will, rendering failures as
// a quoted error string (safe against response splitting even though the error
// echoes script tokens).
func (s *ManageSieveSession) validateSieveScript(content string) error {
	if err := sieveengine.ValidateScript(content, s.server.supportedExtensions); err != nil {
		return &managesieveserver.Error{Message: msieve.Quote("Script validation failed: " + msieve.SanitizeText(err.Error()))}
	}
	return nil
}

// ListScripts implements managesieveserver.Session.
func (s *ManageSieveSession) ListScripts(ctx context.Context) ([]msieve.ScriptInfo, error) {
	ctx, cancel := applyCommandTimeout(ctx, "LISTSCRIPTS", s.server.commandTimeouts)
	defer cancel()
	accountID, readCtx, err := s.sessionState(ctx, "LISTSCRIPTS")
	if err != nil {
		return nil, err
	}

	scripts, dbErr := s.server.rdb.GetUserScriptsWithRetry(readCtx, accountID)
	if dbErr != nil {
		return nil, errTryLater
	}

	infos := make([]msieve.ScriptInfo, 0, len(scripts))
	for _, script := range scripts {
		infos = append(infos, msieve.ScriptInfo{Name: script.Name, Active: script.Active})
	}
	return infos, nil
}

// GetScript implements managesieveserver.Session.
func (s *ManageSieveSession) GetScript(ctx context.Context, name string) (string, error) {
	ctx, cancel := applyCommandTimeout(ctx, "GETSCRIPT", s.server.commandTimeouts)
	defer cancel()
	accountID, readCtx, err := s.sessionState(ctx, "GETSCRIPT")
	if err != nil {
		return "", err
	}

	script, dbErr := s.server.rdb.GetScriptByNameWithRetry(readCtx, name, accountID)
	if dbErr != nil {
		if dbErr == consts.ErrDBNotFound {
			return "", errNonExistent
		}
		return "", errTryLater
	}
	return script.Script, nil
}

// PutScript implements managesieveserver.Session. The library has validated
// the name and enforced the size bound; this validates the Sieve content and
// stores it.
func (s *ManageSieveSession) PutScript(ctx context.Context, name, content string) (bool, error) {
	start := time.Now()
	ctx, cancel := applyCommandTimeout(ctx, "PUTSCRIPT", s.server.commandTimeouts)
	defer cancel()
	accountID, _, err := s.sessionState(ctx, "PUTSCRIPT")
	if err != nil {
		return false, err
	}

	if err := s.validateSieveScript(content); err != nil {
		return false, err
	}

	// Update or create is decided in the write transaction: a lookup before it
	// (on a lagging replica, or racing another create of the name) can miss the
	// script, and the create then fails on the unique name.
	_, updated, err := s.server.rdb.CreateOrUpdateScriptWithRetry(ctx, accountID, name, content)
	if err != nil {
		if errors.Is(err, db.ErrSieveScriptLimitReached) {
			return false, &managesieveserver.Error{Code: "QUOTA/MAXSCRIPTS", Message: "Too many scripts for this account"}
		}
		if errors.Is(err, db.ErrSieveScriptNotStorable) {
			return false, &managesieveserver.Error{Message: msieve.Quote("Script validation failed: " + msieve.SanitizeText(err.Error()))}
		}
		return false, errTryLater
	}

	s.pinToMasterDB("PUTSCRIPT")

	// Track script upload
	metrics.ManageSieveScriptsUploaded.Inc()
	metrics.CriticalOperationDuration.WithLabelValues("managesieve_putscript").Observe(time.Since(start).Seconds())

	// Track domain and user activity - PUTSCRIPT is script processing intensive!
	if s.User != nil {
		metrics.TrackDomainCommand("managesieve", s.Domain(), "PUTSCRIPT")
		metrics.TrackUserActivity("managesieve", s.FullAddress(), "command", 1)
	}
	return updated, nil
}

// CheckScript implements managesieveserver.Session. Validation only; sora
// emits no warnings.
func (s *ManageSieveSession) CheckScript(ctx context.Context, content string) (string, error) {
	ctx, cancel := applyCommandTimeout(ctx, "CHECKSCRIPT", s.server.commandTimeouts)
	defer cancel()
	if ctx.Err() != nil || s.ctx.Err() != nil {
		s.DebugLog("request aborted", "command", "CHECKSCRIPT")
		return "", errSessionClosed
	}
	if err := s.validateSieveScript(content); err != nil {
		return "", err
	}
	return "", nil
}

// SetActive implements managesieveserver.Session. An empty name deactivates
// all scripts (RFC 5804 §2.8); activation re-validates the stored script.
func (s *ManageSieveSession) SetActive(ctx context.Context, name string) error {
	start := time.Now()
	ctx, cancel := applyCommandTimeout(ctx, "SETACTIVE", s.server.commandTimeouts)
	defer cancel()
	accountID, _, err := s.sessionState(ctx, "SETACTIVE")
	if err != nil {
		return err
	}

	if name == "" {
		if err := s.server.rdb.DeactivateAllScriptsWithRetry(ctx, accountID); err != nil {
			return errTryLater
		}
		s.pinToMasterDB("SETACTIVE")
		metrics.CriticalOperationDuration.WithLabelValues("managesieve_setactive").Observe(time.Since(start).Seconds())
		return nil
	}

	// Read from the master: a replica may still hold a script deleted since, or
	// content replaced since, which is not what the activation below activates.
	script, dbErr := s.server.rdb.GetScriptByNameWithRetry(context.WithValue(ctx, consts.UseMasterDBKey, true), name, accountID)
	if dbErr != nil {
		if dbErr == consts.ErrDBNotFound {
			return errNonExistent
		}
		return errTryLater
	}

	// Validate the script before activating it
	if err := s.validateSieveScript(script.Script); err != nil {
		return err
	}

	// Activate the row that was validated, by ID. The script may have been
	// deleted since the lookup; nothing is changed then.
	if err := s.server.rdb.SetScriptActiveWithRetry(ctx, script.ID, accountID, true); err != nil {
		if errors.Is(err, consts.ErrDBNotFound) {
			return errNonExistent
		}
		return errTryLater
	}

	s.pinToMasterDB("SETACTIVE")

	// Track script activation
	metrics.ManageSieveScriptsActivated.Inc()
	metrics.CriticalOperationDuration.WithLabelValues("managesieve_setactive").Observe(time.Since(start).Seconds())
	return nil
}

// DeleteScript implements managesieveserver.Session. The active script is
// protected (RFC 5804 §2.10).
func (s *ManageSieveSession) DeleteScript(ctx context.Context, name string) error {
	ctx, cancel := applyCommandTimeout(ctx, "DELETESCRIPT", s.server.commandTimeouts)
	defer cancel()
	accountID, _, err := s.sessionState(ctx, "DELETESCRIPT")
	if err != nil {
		return err
	}

	// RFC 5804 §2.10: the active script MUST NOT be deleted; the client must
	// first deactivate it via SETACTIVE "". The script is looked up and checked
	// in the delete's transaction: a lookup before it (on a lagging replica, or
	// racing another session's SETACTIVE) can see an inactive script that is
	// active by the time it is deleted.
	switch err := s.server.rdb.DeleteInactiveScriptWithRetry(ctx, name, accountID); {
	case err == nil:
		s.pinToMasterDB("DELETESCRIPT")
		return nil
	case errors.Is(err, consts.ErrDBNotFound):
		return errNonExistent
	case errors.Is(err, db.ErrSieveScriptActive):
		return &managesieveserver.Error{Code: "ACTIVE", Message: "Cannot delete the active script; deactivate it first"}
	default:
		return errTryLater
	}
}

// RenameScript implements managesieveserver.Session. The rename is a single
// atomic UPDATE: the UNIQUE (account_id, name) constraint resolves new-name
// collisions, so there is no read-then-write (TOCTOU) window and no exposure
// to read-replica lag. The script's active state is preserved.
func (s *ManageSieveSession) RenameScript(ctx context.Context, oldName, newName string) error {
	ctx, cancel := applyCommandTimeout(ctx, "RENAMESCRIPT", s.server.commandTimeouts)
	defer cancel()
	accountID, _, err := s.sessionState(ctx, "RENAMESCRIPT")
	if err != nil {
		return err
	}

	renameErr := s.server.rdb.RenameScriptWithRetry(ctx, accountID, oldName, newName)
	switch {
	case renameErr == nil:
		s.pinToMasterDB("RENAMESCRIPT")
		return nil
	case errors.Is(renameErr, consts.ErrDBNotFound):
		return errNonExistent
	case errors.Is(renameErr, consts.ErrDBUniqueViolation):
		return &managesieveserver.Error{Code: "ALREADYEXISTS", Message: "A script with the new name already exists"}
	case errors.Is(renameErr, db.ErrSieveScriptNotStorable):
		return &managesieveserver.Error{Message: msieve.Quote("Script validation failed: " + msieve.SanitizeText(renameErr.Error()))}
	default:
		return errTryLater
	}
}

// HaveSpace implements managesieveserver.Session (RFC 5804 §2.5). The library
// has already rejected sizes above max_script_size; this enforces the
// per-account script-count quota. The name is significant: a HAVESPACE for an
// existing script is a replacement, which does not increase the script count.
func (s *ManageSieveSession) HaveSpace(ctx context.Context, name string, _ int64) error {
	// HAVESPACE is advisory; if the DB layer is unavailable we optimistically
	// report space (only the size bound applies). In production rdb is always
	// set; this guard also keeps the handler usable from unit tests that
	// construct a minimal session.
	if s.server.rdb == nil {
		return nil
	}

	ctx, cancel := applyCommandTimeout(ctx, "HAVESPACE", s.server.commandTimeouts)
	defer cancel()
	accountID, readCtx, err := s.sessionState(ctx, "HAVESPACE")
	if err != nil {
		return err
	}

	scripts, dbErr := s.server.rdb.GetUserScriptsWithRetry(readCtx, accountID)
	if dbErr != nil {
		return errTryLater
	}
	exists := false
	for _, sc := range scripts {
		if sc.Name == name {
			exists = true
			break
		}
	}
	if !exists && len(scripts) >= db.MaxScriptsPerAccount() {
		return &managesieveserver.Error{Code: "QUOTA/MAXSCRIPTS", Message: "Maximum number of scripts reached"}
	}
	return nil
}

// --- Teardown ---

func (s *ManageSieveSession) closeWithoutLock() error {
	// Observe connection duration
	metrics.ConnectionDuration.WithLabelValues("managesieve", s.server.name, s.server.hostname).Observe(time.Since(s.startTime).Seconds())

	// Decrement connection counters
	totalCount := s.server.totalConnections.Add(-1)
	var authCount int64 = 0

	s.conn.Close()

	// Remove session from active tracking
	s.server.removeSession(s)

	// Release connection from limiter
	if s.releaseConn != nil {
		s.releaseConn()
		s.releaseConn = nil // Prevent double release
	}

	// Prometheus metrics - connection closed
	metrics.ConnectionsCurrent.WithLabelValues("managesieve", s.server.name, s.server.hostname).Dec()

	if s.User != nil {
		// If authenticated, decrement the authenticated connections counter
		if s.authenticated {
			metrics.AuthenticatedConnectionsCurrent.WithLabelValues("managesieve", s.server.name, s.server.hostname).Dec()
			authCount = s.server.authenticatedConnections.Add(-1)

			// Unregister connection from tracker
			s.unregisterConnection()
		} else {
			authCount = s.server.authenticatedConnections.Load()
		}
		s.InfoLog("session closed", "total_connections", totalCount, "authenticated_connections", authCount)
		s.User = nil
		s.Id = ""
		s.authenticated = false
		if s.cancel != nil {
			s.cancel()
		}
	} else {
		authCount = s.server.authenticatedConnections.Load()
		s.InfoLog("session closed unauthenticated", "total_connections", totalCount, "authenticated_connections", authCount)
		if s.cancel != nil {
			s.cancel()
		}
	}

	return nil
}

func (s *ManageSieveSession) Close() error {
	// Not on s.ctx: Server.Close cancels it before the library closes the sessions.
	acquired, release := s.mutexHelper.AcquireWriteLockForClose()
	if !acquired {
		s.WarnLog("failed to acquire write lock within timeout", "operation", "close")
		// Still close the connection even if we can't acquire the lock
		return s.closeWithoutLock()
	}
	defer release()
	return s.closeWithoutLock()
}

// registerConnection takes a slot for the logging-in account in the connection
// tracker. The error is the tracker's refusal: the account is at
// max_connections_per_user or max_connections_per_user_per_ip. It runs
// synchronously within the authenticating command, so it is bounded by the
// per-command context (plus the query timeout).
func (s *ManageSieveSession) registerConnection(ctx context.Context, accountID int64, email string) error {
	if s.server.connTracker == nil {
		return nil
	}
	// Use configured database query timeout for connection tracking (database INSERT)
	queryTimeout := s.server.rdb.GetQueryTimeout()
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	// The client's address, not the TCP peer: behind a proxy the peer is
	// the proxy for every client. RemoteIP already holds the address from
	// the PROXY header.
	clientAddr := s.RemoteIP

	if err := s.server.connTracker.RegisterConnection(ctx, accountID, email, "ManageSieve", clientAddr); err != nil {
		return err
	}
	s.tracked = true
	s.trackedClientAddr = clientAddr
	return nil
}

// unregisterConnection releases the session's slot in the connection tracker,
// if it holds one.
func (s *ManageSieveSession) unregisterConnection() {
	if !s.tracked {
		return
	}
	s.tracked = false

	// Use configured database query timeout for connection tracking (database DELETE)
	queryTimeout := s.server.rdb.GetQueryTimeout()
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()

	if err := s.server.connTracker.UnregisterConnection(ctx, s.AccountID(), "ManageSieve", s.trackedClientAddr); err != nil {
		s.WarnLog("failed to unregister connection", "error", err)
	}
}

// startTerminationPoller starts a goroutine that waits for kick notifications
func (s *ManageSieveSession) startTerminationPoller() {
	if s.server.connTracker == nil || s.User == nil {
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
			logger.Info("connection kicked, disconnecting",
				"protocol", s.Protocol, "user", user, "account_id", accountID, "session", sessionID)
			conn.Close()
		case <-s.ctx.Done():
			// Session ended normally
		}
	}()
}
