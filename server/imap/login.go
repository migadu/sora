package imap

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/server"
)

// authFailedError is the ONE bad-credential reply. Every path that must be
// indistinguishable from a wrong password returns this rather than a hand-written
// copy: a copy drifts from the original and re-creates, inverted, the very oracle
// it was written to close.
func authFailedError() *imap.Error {
	return &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCodeAuthenticationFailed,
		Text: "Invalid address or password",
	}
}

// refusedInMaintenance answers a login the maintenance gate refused, after the credentials
// checked out: a temporary failure, so the client (or the proxy, which answers its own
// client the same way) tries again, by when the proxies route it to another backend.
// address names the account, which the session's user field does not yet.
func (s *IMAPSession) refusedInMaintenance(address string) *imap.Error {
	s.InfoLog("login refused: this backend is in maintenance", "address", address)
	return &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCodeUnavailable,
		Text: "Server in maintenance, please try again later",
	}
}

// loginSetupError answers and logs a post-credential-check session setup failure
// before s.Session.User is populated, naming the account address and auth method
// while preserving internalError's canceled, transient, and server-bug replies.
func (s *IMAPSession) loginSetupError(msg, address, method string, err error) *imap.Error {
	if errors.Is(err, context.Canceled) {
		s.InfoLog(msg, "address", address, "method", method, "error", err)
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Text: "Command aborted",
		}
	}

	s.WarnLog(msg, "address", address, "method", method, "error", err)

	if isTransientError(db.ClassifyDBError(err)) {
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeUnavailable,
			Text: "Service temporarily unavailable, please try again later",
		}
	}

	return &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCodeServerBug,
		Text: fmt.Sprintf("%s: %v", msg, err),
	}
}

// createDefaultMailboxes makes sure the account has its default mailboxes
// (consts.DefaultMailboxes), as every login does before the session starts. When the
// read pool did not show them, this is the account's first login: they have just
// been created on the writer, and a replica that has not replayed that yet has no
// INBOX. The session then reads from the writer, as after any write of its own.
func (s *IMAPSession) createDefaultMailboxes(ctx context.Context, accountID int64) error {
	onWriter, err := s.server.rdb.EnsureDefaultMailboxesWithRetry(ctx, accountID)
	if err != nil {
		return err
	}
	if onWriter {
		s.useMasterDB.Store(true)
	}
	return nil
}

// Login handles the IMAP LOGIN command. It always applies the authentication
// gate (progressive delay + rate-limit check) before authenticating.
func (s *IMAPSession) Login(ctx context.Context, address, password string) error {
	return s.login(ctx, address, password, "", true)
}

// login authenticates address/password. applyGate controls whether the
// progressive authentication delay and per-IP/username rate-limit check are
// applied here.
//
// authzid is the SASL authorization identity, empty for LOGIN. One naming somebody
// other than address is refused, but only after the credentials checked out: RFC
// 4616 section 2 verifies the authentication identity and password first, then that
// they permit acting as the authorization identity.
//
// The LOGIN command passes applyGate=true. The SASL PLAIN handler (sasl.go)
// passes applyGate=false for the regular-user path because it has ALREADY
// applied the delay + rate-limit once for the AUTHENTICATE command. Without
// this, AUTHENTICATE would apply both twice — roughly doubling auth latency and
// double-counting against the rate limiter relative to LOGIN.
func (s *IMAPSession) login(ctx context.Context, address, password, authzid string, applyGate bool) error {
	if applyGate {
		s.authSessionGeneration = s.server.connTracker.SessionGeneration()
	}
	authStart := time.Now()

	// Get the underlying net.Conn for proxy-aware rate limiting
	netConn := s.conn.NetConn()

	// Create proxy info from session data
	var proxyInfo *server.ProxyProtocolInfo
	if s.ProxyIP != "" {
		// This is a proxied connection, reconstruct proxy info
		proxyInfo = &server.ProxyProtocolInfo{
			SrcIP: s.RemoteIP,
			// Note: ProxyIP is not a field in ProxyProtocolInfo,
			// but GetConnectionIPs will extract the proxy from the connection
		}
	}

	// Rate-limit keys for this attempt. Canonicalised from the submitted address so
	// that the check below and every RecordAuthAttempt* call in this function use
	// the SAME keys. Checking the raw string while recording the parsed address let
	// an attacker vary the case or the +detail to sidestep Tier 1 entirely, while
	// the resulting block landed on the victim's canonical address. A suffixed name
	// "user@domain.com@SUFFIX" is counted under the base address AND the suffix
	// (AuthRateLimitKeys), whatever the suffix is: guesses at the master password
	// stay metered across targets, and the grouping does not reveal whether the
	// suffix is the master username.
	authKeys := server.AuthRateLimitKeys(address)

	if applyGate {
		// Apply progressive authentication delay BEFORE any other checks
		// Create a fake net.Addr from the RemoteIP for delay calculation
		remoteAddr := &server.StringAddr{Addr: s.RemoteIP}
		if err := server.ApplyAuthenticationDelay(ctx, s.server.authLimiter, remoteAddr, "imap"); err != nil {
			if errors.Is(err, server.ErrDelayQueueFull) {
				// Delay queue full - reject immediately to prevent goroutine exhaustion
				s.InfoLog("delay queue full, rejecting connection", "address", address)
				return &imap.Error{
					Type: imap.StatusResponseTypeBye,
					Code: imap.ResponseCodeAlert,
					Text: "Too many concurrent authentication attempts. Please try again later.",
				}
			}
			// Context cancelled or other error
			return &imap.Error{
				Type: imap.StatusResponseTypeBye,
				Text: "Connection closed",
			}
		}

		// Check authentication rate limiting after delay using proxy-aware method
		if s.server.authLimiter != nil {
			if err := server.CanAttemptAuthKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys); err != nil {
				// Check if this is a rate limit error
				var rateLimitErr *server.RateLimitError
				if errors.As(err, &rateLimitErr) {
					s.InfoLog("rate limit exceeded",
						"address", address,
						"reason", rateLimitErr.Reason,
						"failure_count", rateLimitErr.FailureCount,
						"blocked_until", rateLimitErr.BlockedUntil.Format(time.RFC3339))

					// Track rate limiting as a specific error type
					metrics.ProtocolErrors.WithLabelValues("imap", "LOGIN", "rate_limited", "client_error").Inc()
				} else {
					// Unknown rate limiting error (shouldn't happen, but handle gracefully)
					s.DebugLog("rate limited", "error", err)
					metrics.ProtocolErrors.WithLabelValues("imap", "LOGIN", "rate_limited", "client_error").Inc()
				}

				// Return the SAME response as a bad-credential failure (NO [AUTHENTICATIONFAILED],
				// identical text to the regular-auth path below) instead of a distinct BYE/ALERT.
				// A divergent rate-limit response is an oracle: it confirms a targeted account/IP is
				// being limited, which on a shared egress IP signals a deliberate lockout. The block
				// is still enforced — only its observable form is made indistinguishable. (security-audit M14)
				return authFailedError()
			}
		}
	}

	// An empty password is a credential no account can have. Refused without a
	// lookup, but, like an address that does not parse (below), as a failed login:
	// recorded and counted, so a client sending it is slowed and blocked like one
	// guessing passwords. No master password is empty, so this answers nothing
	// about one.
	if password == "" {
		s.InfoLog("login refused: empty password")
		metrics.AuthenticationAttempts.WithLabelValues("imap", s.server.name, s.server.hostname, "failure").Inc()
		if s.server.authLimiter != nil {
			server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
		}
		return authFailedError()
	}

	// Parse address with potential suffix (master username or remotelookup token)
	addressParsed, err := server.NewAddress(address)
	if err != nil {
		s.DebugLog("failed to parse address", "error", err)
		// Track invalid address format as client error
		metrics.ProtocolErrors.WithLabelValues("imap", "LOGIN", "invalid_address", "client_error").Inc()
		// A failed login like any other: recorded, counted and answered exactly
		// like a wrong password. A master SASL self-login (authorization identity
		// = authentication identity = a non-address master SASL username) falls
		// through to here with any password but the master SASL one, which
		// sasl.go section 2 answers with authFailedError(), so a different reply
		// or count here confirms a guessed master SASL password. It holds for
		// every username, or the reply would single out the master SASL one.
		metrics.AuthenticationAttempts.WithLabelValues("imap", s.server.name, s.server.hostname, "failure").Inc()
		if s.server.authLimiter != nil {
			server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
		}
		return authFailedError()
	}

	// The account the session is for, and how it was authenticated. Both branches
	// below only establish these; the session is then set up by ONE path after
	// them, so a master login prepares the account exactly like a regular one
	// (default mailboxes, cache warmup, connection tracking, kick poller).
	var AccountID int64
	var method string

	// Master username authentication: user@domain.com@MASTER_USERNAME, with the master
	// password. Any other password in that form is not answered here: it is the base
	// address's own login, checked below as under any other suffix. Its answer must not
	// depend on whether the suffix is the master username: a distinct reply, a quicker
	// one (#801), or a refusal of the account's own password (#949) confirms the
	// configured master username, the precondition for every other master-form attack.
	// Its failure is recorded under authKeys, the suffix's key among them, so guesses
	// at the master password stay metered; its success clears only the account's key.
	masterForm := len(s.server.masterUsername) > 0 && addressParsed.HasSuffix() && checkMasterCredential(addressParsed.Suffix(), s.server.masterUsername)
	if masterForm && len(s.server.masterPassword) > 0 && checkMasterCredential(password, s.server.masterPassword) {
		// Every refusal of the correct master password below costs what a wrong one
		// costs (refuseLikeWrongPassword), or its response time confirms the guessed
		// password, here to a peer the gate keeps out. No limiter: the helper records
		// the failure, once.
		if !s.AdmitMasterLogin(ctx, s.server.settings.Load().masterSASLGate, nil, netConn, proxyInfo, authKeys, "master username") {
			return s.refuseLikeWrongPassword(ctx, address, password, netConn, proxyInfo, authKeys)
		}
		// Use base address (without suffix) to get account
		AccountID, err = s.server.rdb.GetMasterLoginTargetWithRetry(ctx, addressParsed.BaseAddress())
		if err != nil {
			// The database could not be asked, so nothing is known about the target:
			// a temporary failure (RFC 5530 section 3), not a failed login charged to
			// the master credential. Checked before the context errors, as on the
			// regular path: a lookup that timed out because the database hangs is no
			// shutdown, and a wrong master password, which the regular path answers,
			// must get the same reply.
			if server.IsTemporaryAuthFailure(err) {
				s.WarnLog("impersonation target lookup unavailable", "target_user", addressParsed.BaseAddress(), "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("imap", s.server.name, s.server.hostname, "unavailable").Inc()
				return &imap.Error{
					Type: imap.StatusResponseTypeNo,
					Code: imap.ResponseCodeUnavailable,
					Text: server.ErrAuthServiceUnavailable.Error(),
				}
			}

			// Check if error is due to context cancellation (server shutdown)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				s.InfoLog("master username auth cancelled due to server shutdown")
				return &imap.Error{
					Type: imap.StatusResponseTypeNo,
					Code: imap.ResponseCodeUnavailable,
					Text: server.ErrServerShuttingDown.Error(),
				}
			}

			// Same reply, accounting and password-verification work as a bad
			// credential, as in the AUTHENTICATE PLAIN master path (sasl.go). This
			// site is reachable ONLY with the correct master password, so a
			// distinguishable reply, a failure the master credential is not charged
			// for, or a quicker one confirms a guessed tenant-wide password without
			// completing an authentication.
			s.WarnLog("impersonation target rejected (account not found)", "target_user", addressParsed.BaseAddress(), "error", err)
			return s.refuseLikeWrongPassword(ctx, address, password, netConn, proxyInfo, authKeys)
		}
		method = "master"
	} else {
		// Regular authentication - use the already parsed address. A suffix other than
		// the master username (a remotelookup token in proxy scenarios), or the master
		// username without the master password, is ignored: the base address is checked.

		s.DebugLog("authentication attempt", "address", addressParsed.BaseAddress())

		// Use base address (without +detail and without suffix) for authentication.
		// Its result is logged here, once, with the session's fields.
		var reason string
		AccountID, method, reason, err = s.server.Authenticate(ctx, addressParsed.BaseAddress(), password)
		if err != nil {
			// The database could not be asked, or the stored hash cannot be checked, so
			// nothing is known about the credentials: a temporary failure (RFC 5530
			// section 3, "a subsystem is down"), not counted as a failed login, or clients
			// retrying a saved password through an outage stay blocked after it. Checked
			// before the context errors below: a lookup that ran into its timeout because
			// the database hangs carries DeadlineExceeded too, and is not a shutdown.
			if server.IsTemporaryAuthFailure(err) {
				s.WarnLog("authentication unavailable", "address", addressParsed.BaseAddress(), "reason", reason, "method", method, "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("imap", s.server.name, s.server.hostname, "unavailable").Inc()
				return &imap.Error{
					Type: imap.StatusResponseTypeNo,
					Code: imap.ResponseCodeUnavailable,
					Text: server.ErrAuthServiceUnavailable.Error(),
				}
			}

			// Check if error is due to context cancellation (server shutdown)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				// Server is shutting down - return temporary failure without recording as auth failure
				s.InfoLog("authentication cancelled due to server shutdown")
				return &imap.Error{
					Type: imap.StatusResponseTypeNo,
					Code: imap.ResponseCodeUnavailable,
					Text: server.ErrServerShuttingDown.Error(),
				}
			}

			s.InfoLog("authentication failed", "address", addressParsed.BaseAddress(), "reason", reason, "cached", false, "method", method)
			if masterForm {
				// Kept for the operator debugging a client with the wrong master password.
				s.WarnLog("master username authentication failed (invalid master password)")
			}

			// Record failed authentication
			metrics.AuthenticationAttempts.WithLabelValues("imap", s.server.name, s.server.hostname, "failure").Inc()
			if s.server.authLimiter != nil {
				server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo, authKeys, false)
			}

			return authFailedError()
		}
	}

	// The credentials checked out; now the authorization (RFC 4616 section 2). Acting
	// as somebody else is the master SASL credentials' privilege (sasl.go), so this
	// account may act only as itself. Refused here, not before the password, so only a
	// client that proved its credentials learns it is not permitted, which is what RFC
	// 5530 section 3 defines AUTHORIZATIONFAILED as: "Authentication succeeded in using
	// the authentication identity, but the server cannot or will not allow the
	// authentication identity to act as the requested authorization identity".
	// Refusing it earlier answered every username but the master SASL one without a
	// password check, which confirmed the master SASL username. Not recorded as a
	// failure: the credentials were right.
	if authzid != "" && authzid != address {
		s.InfoLog("authorization failed", "address", addressParsed.BaseAddress(), "authzid", authzid, "method", method)
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeAuthorizationFailed,
			Text: "Proxy login not permitted for this user.",
		}
	}

	// Ensure the default mailboxes (INBOX/Sent/Drafts/Archive/Junk/Trash, consts.DefaultMailboxes) exist
	if err := s.createDefaultMailboxes(ctx, AccountID); err != nil {
		return s.loginSetupError("failed to create default mailboxes", addressParsed.BaseAddress(), method, err)
	}

	// Get primary email address for this account
	// User.Address should always be the primary address (not the login address with +alias)
	primaryAddr, err := s.server.rdb.GetPrimaryEmailForAccountWithRetry(ctx, AccountID)
	if err != nil {
		return s.loginSetupError("failed to get primary email", addressParsed.BaseAddress(), method, err)
	}

	// Record successful authentication. Only a master login clears the suffix's key;
	// the master form with the account's own password (#949) is the account's login
	// and clears only its key, or it would clear the failed guesses at the master
	// password.
	server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, netConn, proxyInfo,
		server.AuthSuccessRateLimitKeys(address, server.IsMasterUsernameLogin(address, password, s.server.masterUsername, s.server.masterPassword)), true)

	return s.completeAuthentication(AccountID, addressParsed, primaryAddr, method, authStart, true)
}

// completeAuthentication admits the session through the maintenance gate and
// connection tracker before setting user state, incrementing authentication and
// connection metrics, or logging "authentication successful". Shared by login
// and both master-impersonation paths in sasl.go.
func (s *IMAPSession) completeAuthentication(accountID int64, address, primaryAddr server.Address, method string, authStart time.Time, trackActivity bool) error {
	loginAddr := address.BaseAddress()
	if !s.server.maintenanceGate.Admit(&s.server.authenticatedConnections, "imap") {
		return s.refusedInMaintenance(loginAddr)
	}

	if err := s.registerConnection(accountID, loginAddr); err != nil {
		s.server.authenticatedConnections.Add(-1)
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeLimit,
			Text: "Maximum connections reached",
		}
	}

	duration := time.Since(authStart)

	// Prometheus metrics - successful authentication
	metrics.AuthenticationAttempts.WithLabelValues("imap", s.server.name, s.server.hostname, "success").Inc()
	metrics.AuthenticatedConnectionsCurrent.WithLabelValues("imap", s.server.name, s.server.hostname).Inc()

	// IMPORTANT: Set user state AFTER incrementing both counters to prevent race condition
	// If session closes between counter increments and user state setting, cleanup won't decrement
	s.IMAPUser = NewIMAPUser(primaryAddr, accountID)
	s.Session.User = &s.IMAPUser.User

	// Log authentication with alias detection, once the session's user and account_id
	// fields name the account
	cached := method == "cache"
	if loginAddr != primaryAddr.FullAddress() {
		s.InfoLog("authentication successful", "login_address", loginAddr, "primary_address", primaryAddr.FullAddress(), "cached", cached, "method", method, "duration", fmt.Sprintf("%.3fs", duration.Seconds()))
	} else {
		s.InfoLog("authentication successful", "address", loginAddr, "cached", cached, "method", method, "duration", fmt.Sprintf("%.3fs", duration.Seconds()))
	}

	if trackActivity {
		metrics.TrackDomainConnection("imap", address.Domain())
		metrics.TrackUserActivity("imap", loginAddr, "connection", 1)
	}

	// Start termination poller to check for kick commands. Required on every
	// authenticated path: it is the only delivery path for kicks, and imapproxy
	// authenticates to its backends with master AUTHENTICATE, so without it
	// proxied backend sessions are tracked but unkickable.
	s.startTerminationPoller()

	// Trigger cache warmup for the authenticated user (if configured)
	s.triggerCacheWarmup()

	return nil
}

func checkMasterCredential(provided string, actual []byte) bool {
	return subtle.ConstantTimeCompare([]byte(provided), actual) == 1
}
