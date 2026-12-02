package managesieveproxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/migadu/go-managesieve/managesieve"
	"github.com/migadu/go-managesieve/managesieveserver"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/lookupcache"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

// Session represents a ManageSieve proxy session. The go-managesieve library
// owns the client-facing pre-authentication protocol (greeting, CAPABILITY,
// STARTTLS, AUTHENTICATE wire framing, error budget); this session
// authenticates the user (cache/remotelookup/master/DB), dials and
// authenticates the backend, then hijacks the raw client socket and relays
// bytes bidirectionally.
type Session struct {
	authSessionGeneration uint64 // captured before each credential verdict
	server                *Server
	settings              *reloadableSettings     // the settings its protocol server was built with (see reloadableSettings)
	msConn                *managesieveserver.Conn // library connection (Hijack seam)
	clientConn            net.Conn                // Reassigned on hijack (the TLS conn after STARTTLS); writes must hold mu
	listenerConn          net.Conn                // The accepted connection, never reassigned: its SoraConn carries the JA4, username and timeouts
	backendConn           net.Conn                // Reassigned on backend connect/STARTTLS; writes must hold mu (sendGracefulShutdownBye reads it from the Stop goroutine)
	backendReader         *bufio.Reader           // Buffered reader from authentication phase
	clientReader          *bufio.Reader           // Hijacked reader holding any pipelined client bytes
	username              string
	accountID             int64
	isRemoteLookupAccount bool
	routingInfo           *proxy.UserRoutingInfo
	routingMethod         string // Routing method used: remotelookup, affinity, consistent_hash, roundrobin
	authMethod            string // How the login authenticated (cache, remotelookup, main_db, master), for the "authentication complete" line
	authCached            bool   // Whether that login was answered from the lookup or auth cache
	serverAddr            string
	sessionID             string // Proxy session ID for end-to-end tracing
	clientAddr            string // Cached client address to avoid race with connection close
	mu                    sync.Mutex
	ctx                   context.Context
	cancel                context.CancelFunc
	startTime             time.Time
	releaseConn           func() // Connection limiter cleanup function
	proxyInfo             *server.ProxyProtocolInfo
	gracefulShutdown      bool   // Set during server shutdown to prevent copy goroutine from closing clientConn
	submittedUsername     string // Username exactly as submitted by the client (lookup-cache key)
	connRegistered        bool   // connTracker.RegisterConnection accepted this session: close() unregisters only then
}

var _ managesieveserver.Session = (*Session)(nil)

// Close implements managesieveserver.Session; the library calls it exactly
// once at teardown (including after a hijacked relay finishes).
func (s *Session) Close() error {
	s.close()
	s.cancel()
	return nil
}

// AuthenticatePlain implements managesieveserver.Session. The library has
// already handled the SASL PLAIN wire exchange and the TLS/re-auth gates.
// On success the client socket is hijacked and the relay runs synchronously
// (the library's command loop is parked in this call until the relay
// finishes; returning triggers session teardown).
//
// The proxy logs in to the backend as the account the credentials log in to, so
// an authorization identity naming any other account is refused (see below).
func (s *Session) AuthenticatePlain(_ context.Context, authzID, username, password string) error {
	authStart := time.Now()
	if err := s.authenticateUserWithAuthzID(authzID, username, password, authStart); err != nil {
		if errors.Is(err, errAuthorizationFailed) {
			return &managesieveserver.Error{Message: `"Proxy authentication requires master credentials"`}
		}
		s.DebugLog("authentication failed", "error", err)
		// Rate limiter blocked the attempt: reply with the same line as a bad
		// password (indistinguishable — a distinguishable throttle reply is an
		// oracle for credential stuffers) but drop the connection instead of
		// letting the client keep hammering it.
		var rateLimitErr *server.RateLimitError
		if errors.As(err, &rateLimitErr) {
			return &managesieveserver.Error{Message: `"Authentication failed"`, Close: true}
		}
		// Server shutdown or a service the login depends on is down: a temporary
		// failure, RFC 5804 section 1.3 TRYLATER.
		if server.IsTemporaryAuthFailure(err) {
			return &managesieveserver.Error{Code: "TRYLATER", Message: "Service temporarily unavailable, please try again later"}
		}
		return &managesieveserver.Error{Message: `"Authentication failed"`}
	}

	// Connect to backend and authenticate
	backendConnStart := time.Now()
	if err := s.connectToBackendAndAuth(); err != nil {
		s.DebugLog("backend connection/auth failed", "error", err)
		// The client's credentials were accepted and the backend failed: a
		// temporary failure, RFC 5804 section 1.3 TRYLATER.
		if server.IsTemporaryAuthFailure(err) || server.IsBackendError(err) {
			return &managesieveserver.Error{Code: "TRYLATER", Message: "Backend server temporarily unavailable"}
		}
		return &managesieveserver.Error{Message: `"Backend server error"`}
	}

	// Register connection. The tracker only returns an error when a per-user
	// or per-user-per-IP connection limit is exceeded, so enforce it (this
	// runs before the OK is sent). Session teardown (close) will close the
	// backend connection.
	if err := s.registerConnection(); err != nil {
		s.InfoLog("connection rejected by connection tracker", "error", err)
		return &managesieveserver.Error{Code: "TRYLATER", Message: "Too many connections", Close: true}
	}

	clientConn, clientReader, err := s.msConn.Hijack()
	if err != nil {
		// The library still owns the client connection; close only what we
		// own and let the normal teardown (Session.Close) do the rest.
		if s.backendConn != nil {
			s.backendConn.Close()
		}
		s.WarnLog("failed to hijack client connection", "error", err)
		return &managesieveserver.Error{Code: "TRYLATER", Message: "Service temporarily unavailable", Close: true}
	}

	// The hijacked conn is the live client transport (the TLS conn after a
	// STARTTLS upgrade). Republish it so the relay, shutdown broadcast, and
	// loggers write to the right layer.
	s.mu.Lock()
	s.clientConn = clientConn
	s.mu.Unlock()
	s.clientReader = clientReader

	// Set username on client connection for timeout logging
	if soraConn, ok := s.listenerConn.(interface{ SetUsername(string) }); ok {
		soraConn.SetUsername(s.username)
	}

	// Success response — exact bytes as before the library migration.
	writer := bufio.NewWriter(clientConn)
	writer.WriteString("OK \"Authenticated\"\r\n")
	writer.Flush()

	// Log backend authentication with total duration
	backendDuration := time.Since(backendConnStart)
	s.InfoLog("authentication complete",
		"address", s.username,
		"backend", s.serverAddr,
		"routing", s.routingMethod,
		"method", s.authMethod,
		"cached", s.authCached,
		"duration", fmt.Sprintf("%.3fs", backendDuration.Seconds()))

	// Clear the read deadline before the relay phase, which sets its own.
	if s.settings.authIdleTimeout > 0 {
		if err := clientConn.SetReadDeadline(time.Time{}); err != nil {
			s.DebugLog("failed to clear read deadline", "error", err)
		}
	}

	// Run the relay synchronously: returning ends the library's command loop
	// and triggers teardown, so the relay must complete first.
	s.startProxy()
	return nil
}

// The authenticated-state script methods are unreachable: AuthenticatePlain
// hijacks the connection on success, so the library never dispatches script
// commands to this session.

func (s *Session) ListScripts(context.Context) ([]managesieve.ScriptInfo, error) {
	return nil, errors.New("not implemented")
}
func (s *Session) GetScript(context.Context, string) (string, error) {
	return "", errors.New("not implemented")
}
func (s *Session) PutScript(context.Context, string, string) (bool, error) {
	return false, errors.New("not implemented")
}
func (s *Session) CheckScript(context.Context, string) (string, error) {
	return "", errors.New("not implemented")
}
func (s *Session) SetActive(context.Context, string) error    { return errors.New("not implemented") }
func (s *Session) DeleteScript(context.Context, string) error { return errors.New("not implemented") }
func (s *Session) RenameScript(context.Context, string, string) error {
	return errors.New("not implemented")
}
func (s *Session) HaveSpace(context.Context, string, int64) error {
	return errors.New("not implemented")
}

// InfoLog logs at INFO level with session context
// getLogger returns a ProxySessionLogger for this session
func (s *Session) getLogger() *server.ProxySessionLogger {
	return &server.ProxySessionLogger{
		Protocol:   "managesieve_proxy",
		ServerName: s.server.name,
		ClientConn: s.listenerConn,
		Username:   s.username,
		AccountID:  s.accountID,
		SessionID:  s.sessionID,
		Debug:      s.server.loadSettings().debug,
	}
}

func (s *Session) InfoLog(msg string, keysAndValues ...any) {
	s.getLogger().InfoLog(msg, keysAndValues...)
}

// DebugLog logs at DEBUG level with session context
func (s *Session) DebugLog(msg string, keyvals ...any) {
	s.getLogger().DebugLog(msg, keyvals...)
}

// WarnLog logs at WARN level with session context
func (s *Session) WarnLog(msg string, keyvals ...any) {
	s.getLogger().WarnLog(msg, keyvals...)
}

// ErrorLog logs at ERROR level with session context
func (s *Session) ErrorLog(msg string, keyvals ...any) {
	s.getLogger().ErrorLog(msg, keyvals...)
}

var errAuthorizationFailed = errors.New("authorization failed")

// authorizeIdentity verifies that the authenticated credentials for username
// (which resolve to resolvedEmail for backend impersonation) are permitted to
// act as authzID (RFC 4616 section 2). Refused only after credentials check out
// and before session state, rate-limiter success, or login/connection metrics
// are recorded.
func (s *Session) authorizeIdentity(authzID, username, resolvedEmail, method string) error {
	if authzID != "" && authzID != username && authzID != resolvedEmail {
		s.username = resolvedEmail
		s.InfoLog("authorization failed", "address", resolvedEmail, "authzid", authzID, "method", method)
		return errAuthorizationFailed
	}
	return nil
}

// authenticateUser authenticates the user against the database.
func (s *Session) authenticateUser(username, password string, authStart time.Time) error {
	return s.authenticateUserWithAuthzID("", username, password, authStart)
}

func (s *Session) authenticateUserWithAuthzID(authzID, username, password string, authStart time.Time) (retErr error) {
	s.authSessionGeneration = s.server.connTracker.SessionGeneration()
	cacheGeneration := s.server.lookupCache.Generation()

	defer func() {
		if retErr != nil {
			s.submittedUsername = ""
			s.username = ""
			s.accountID = 0
			s.isRemoteLookupAccount = false
			s.routingInfo = nil
		}
	}()

	// Remember the username exactly as submitted: the lookup cache is keyed on
	// it (every Set below uses it), so invalidation must use the same value —
	// not the resolved s.username, which can differ for token/master/+detail logins.
	s.submittedUsername = username

	// Parse once (regular addresses and the user@domain.com@SUFFIX form alike). The base
	// address, without +detail or @SUFFIX, names the user in every line this attempt logs,
	// refusals included, until a successful login replaces it with the resolved address;
	// the raw name stands in when it does not parse.
	parsedAddr, parseErr := server.NewAddress(username)
	if parseErr == nil {
		s.username = parsedAddr.BaseAddress()
	} else {
		s.username = username
	}

	// Rate-limit keys for this attempt. Canonicalised from the submitted username so
	// that the CanAttemptAuth* check and every RecordAuthAttempt* call below use the
	// SAME keys. Checking the raw string while recording a mix of raw username,
	// base address and resolved email let an attacker vary the case or the +detail
	// to sidestep Tier 1 entirely, and landed the recorded block on the canonical
	// address of the victim.
	//
	// A suffixed name, "user@domain.com@SUFFIX", is counted under its base address and
	// under its suffix (AuthRateLimitKeys), whatever the suffix is: the master username
	// (whose password this proxy validates itself, see below) or a remote lookup token.
	// The suffix's key meters guesses at the master password or at a token across
	// targets; the base address's meters guesses at the account's own password across
	// suffixes. Neither depends on the configuration, so the throttling does not reveal
	// whether a suffix is the master username, and one token's failures do not count
	// against another token. Decided here, from the raw identity, so check site and
	// record sites cannot drift.
	authKeys := server.AuthRateLimitKeys(username)
	// A success clears the suffix's key only when the suffix's credential authorized
	// it: the master password, or the remote lookup answering for the suffixed name
	// (see the success sites). Any other success is the base address's own login (#949,
	// or a suffix ignored by the database login), and clearing the suffix's key would
	// let any account holder reset the failed guesses at that suffix's credential.
	masterLogin := server.IsMasterUsernameLogin(username, password, s.server.masterUsername, s.server.masterPassword)

	// Use configured remotelookup timeout instead of hardcoded value
	authTimeout := s.server.connManager.GetRemoteLookupTimeout()
	ctx, cancel := context.WithTimeout(s.ctx, authTimeout)
	defer cancel()

	// Apply progressive authentication delay BEFORE any other checks
	// Keyed on the REAL client IP, resolved exactly like the recording path
	// (RecordAuthAttemptWithProxy -> GetConnectionIPs). clientConn.RemoteAddr() is
	// the upstream load balancer whenever this proxy sits behind haproxy/nginx/NLB,
	// and the load balancer never accumulates failures — so keying the delay on it
	// meant the delay never fired in exactly the deployment proxies exist for.
	realClientIP, _ := server.GetConnectionIPs(s.clientConn, s.proxyInfo)
	remoteAddr := &server.StringAddr{Addr: realClientIP}
	if err := server.ApplyAuthenticationDelay(s.ctx, s.server.authLimiter, remoteAddr, "managesieve_proxy"); err != nil {
		if errors.Is(err, server.ErrDelayQueueFull) {
			// Delay queue full - reject immediately to prevent goroutine exhaustion
			s.InfoLog("delay queue full, rejecting connection", "username", username)
			return errors.New("too many concurrent authentication attempts")
		}
		// Context cancelled or other error
		return err
	}

	// Check if the authentication attempt is allowed by the rate limiter using proxy-aware methods.
	// Before the lookup cache: a blocked address or IP+username pair is refused whether or
	// not the answer is cached (the cache only saves the database work), and a cached
	// success must not be recorded for an attempt the limiter would have refused.
	if err := server.CanAttemptAuthKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys); err != nil {
		// Check if this is a rate limit error
		var rateLimitErr *server.RateLimitError
		if errors.As(err, &rateLimitErr) {
			s.InfoLog("rate limit exceeded",
				"username", username,
				"reason", rateLimitErr.Reason,
				"failure_count", rateLimitErr.FailureCount,
				"blocked_until", rateLimitErr.BlockedUntil.Format(time.RFC3339))

			// Track rate limiting
			metrics.ProtocolErrors.WithLabelValues("managesieve_proxy", "AUTH", "rate_limited", "client_error").Inc()

			// Return the error - caller will send appropriate ManageSieve response
			return rateLimitErr
		}

		// Unknown rate limiting error
		metrics.ProtocolErrors.WithLabelValues("managesieve_proxy", "AUTH", "rate_limited", "client_error").Inc()
		return err
	}

	// Credentials no account can have: an empty password, or a SASL PLAIN field that
	// is not UTF-8 (RFC 4616 section 2: "SAFE = ... any UTF-8 encoded Unicode
	// character except NUL"). Refused without a lookup, but as a failed login,
	// recorded and counted like a name that does not parse.
	if password == "" || !utf8.ValidString(authzID) || !utf8.ValidString(username) || !utf8.ValidString(password) {
		s.InfoLog("authentication refused: empty password, or SASL PLAIN field not valid UTF-8")
		server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
		metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "failure").Inc()
		return consts.ErrAuthenticationFailed
	}

	// Check cache
	// Use server name as cache key to avoid collisions between different proxies/servers
	if s.server.lookupCache != nil {
		if cached, found := s.server.lookupCache.Get(s.server.name, username); found {
			// Does this login use the same password the entry was cached with?
			// Constant-time, and false for an entry that carries no digest (cache
			// corruption, or a negative entry written by a path that has no password).
			passwordMatches := cached.PasswordDigest.Matches(password)

			if cached.IsNegative {
				// Negative cache entry - authentication previously failed
				if passwordMatches {
					// Same wrong password - return cached failure
					// NOTE: We do NOT refresh negative cache entries. They should expire
					// after negative_ttl to allow retry. Brute force protection is handled
					// by rate limiting, not by extending cache TTL.
					s.DebugLog("cache hit - negative entry with same password", "username", username, "age", time.Since(cached.CreatedAt))
					metrics.LookupCacheResults.WithLabelValues("managesieve_proxy", "hit_negative").Inc()
					server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
					metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "failure").Inc()
					return consts.ErrAuthenticationFailed
				} else {
					// Different password - ALWAYS revalidate (user might have fixed their password)
					// Brute force protection is handled by protocol-level rate limiting
					s.DebugLog("cache negative entry - revalidating with different password", "username", username, "age", time.Since(cached.CreatedAt))
					metrics.LookupCacheResults.WithLabelValues("managesieve_proxy", "revalidate_negative_different_pw").Inc()
					// Fall through to full authentication
				}
			} else {
				// Positive cache entry - successful authentication previously cached
				if passwordMatches {
					// Same password - use cached routing info
					// NOTE: We do NOT refresh routing cache. Entries should expire after
					// positive_ttl to allow periodic revalidation via remotelookup/database.
					// This ensures that when a domain moves backends or password changes,
					// active users eventually pick up the changes.
					s.DebugLog("cache hit - positive entry with matching password", "username", username, "age", time.Since(cached.CreatedAt))
					metrics.LookupCacheResults.WithLabelValues("managesieve_proxy", "hit").Inc()

					// The resolved address when the entry has one; otherwise keep
					// the base address set above.
					resolvedEmail := s.username
					if cached.ActualEmail != "" {
						resolvedEmail = cached.ActualEmail
					}
					if err := s.authorizeIdentity(authzID, username, resolvedEmail, "cache"); err != nil {
						return err
					}

					// Populate session with cached routing info
					s.accountID = cached.AccountID
					s.isRemoteLookupAccount = cached.FromRemoteLookup
					s.username = resolvedEmail

					// Rebuild the routing info from the entry whether it carries an explicit
					// server, a pool name, or neither (a locally found user): a session that
					// reaches DetermineRoute without routing info has the lookup run again,
					// which would both defeat the cache and follow an answer that changed
					// before the entry expired. IMAP, POP3 and LMTP do the same.
					// Rebuilt exactly as the uncached login routed (proxy.RouteFromCache): the pin,
					// its enforcement and every backend-leg setting the lookup answer carried.
					s.routingInfo = proxy.RouteFromCache(cached)

					// The entry was written by a login under this exact submitted name with this
					// password. From the remote lookup (FromRemoteLookup) it is a lookup answer for
					// the suffixed name, token included, or a master login (route-only, written
					// only after the master password checked out); from the database it is the
					// base address's own login unless it is a master login.
					server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo,
						server.AuthSuccessRateLimitKeys(username, masterLogin || cached.FromRemoteLookup), true)
					metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "success").Inc()
					if addr, err := server.NewAddress(s.username); err == nil {
						metrics.TrackDomainConnection("managesieve_proxy", addr.Domain())
						metrics.TrackUserActivity("managesieve_proxy", addr.FullAddress(), "connection", 1)
					}

					// Single consolidated log for authentication success
					duration := time.Since(authStart)
					s.authMethod, s.authCached = "cache", true
					s.DebugLog("authentication successful",
						"address", s.username,
						"backend", "none", // Cache hit - no backend yet
						"method", "cache",
						"cached", true,
						"duration", fmt.Sprintf("%.3fs", duration.Seconds()))

					return nil // Authentication complete from cache
				} else {
					// Different password on positive cache - revalidate if old enough, or if
					// the two passwords are the master username form's two credentials (#949)
					if cached.IsOld(s.server.positiveRevalidationWindow) ||
						proxy.MasterFormOtherCredential(username, password, cached.PasswordDigest, s.server.masterUsername, s.server.masterPassword) {
						s.DebugLog("cache hit - positive entry with different password (old enough to revalidate)", "username", username, "age", time.Since(cached.CreatedAt))
						metrics.LookupCacheResults.WithLabelValues("managesieve_proxy", "revalidate_positive_different_pw").Inc()
						// The database or the remote lookup decides this password, so drop
						// the entry before asking (the SQLite auth cache drops a missed entry
						// the same way). Kept, it would outlive an outage, which gives no
						// verdict and is not counted, and still sign in its password: every
						// guess during the outage would be checked against it, unseen by the
						// auth rate limiter, until it expired.
						s.invalidateLookupCache("password differs from cached login")
						cacheGeneration = s.server.lookupCache.Generation()
						// Fall through to full authentication
					} else {
						// Different password but too fresh
						s.DebugLog("cache hit - positive entry with different password (too fresh)", "username", username, "age", time.Since(cached.CreatedAt))
						metrics.LookupCacheResults.WithLabelValues("managesieve_proxy", "hit_positive_wrong_pw").Inc()
						// Cost what a failed login for an unknown address costs, or the instant
						// answer shows that this address has an account. (#346)
						db.DummyVerifyPassword(password)
						server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
						metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "failure").Inc()
						return consts.ErrAuthenticationFailed
					}
				}
			}
		} else {
			// Cache miss - proceed with full authentication
			s.DebugLog("cache miss", "username", username)
			metrics.LookupCacheResults.WithLabelValues("managesieve_proxy", "miss").Inc()
		}
	}

	// Parse username to check for master username or token suffix
	// Format: user@domain.com@SUFFIX
	// If SUFFIX matches configured master username: validate locally, send base address to remotelookup
	// Otherwise: treat as token, send full username (including @SUFFIX) to remotelookup
	var usernameForRemoteLookup string
	var masterAuthValidated bool

	if parseErr == nil && parsedAddr.HasSuffix() {
		// Has suffix - check if it matches configured master username
		if len(s.server.masterUsername) > 0 && checkMasterCredential(parsedAddr.Suffix(), s.server.masterUsername) {
			// Suffix matches master username - validate master password locally
			if len(s.server.masterPassword) == 0 || !checkMasterCredential(password, s.server.masterPassword) {
				// Not the master password: the base address's own login, checked below
				// exactly as under any other suffix, with the same lookup, password
				// verification and lookup-cache entry, and under the same submitted name
				// (the lookup service may route or refuse tokens differently). A distinct
				// reply, a quicker one (#801), or a refusal of the account's own password
				// (#949) confirms a guessed master username. Its failure is recorded under
				// authKeys, the suffix's key among them, like any suffixed failure.
				s.DebugLog("master username without the master password, checked like another suffix", "address", parsedAddr.BaseAddress())
				usernameForRemoteLookup = username
			} else {
				// Master credentials validated - use base address (without @MASTER suffix) for remotelookup
				s.DebugLog("master username authentication successful, using base address for routing", "address", parsedAddr.BaseAddress())
				usernameForRemoteLookup = parsedAddr.BaseAddress()
				masterAuthValidated = true
			}
		} else {
			// Suffix doesn't match master username - treat as token
			// Send FULL username (including @TOKEN) to remotelookup for validation
			s.DebugLog("token detected in username, sending full username to remotelookup", "username", username)
			usernameForRemoteLookup = username
			masterAuthValidated = false
		}
	} else {
		// No suffix - regular username
		usernameForRemoteLookup = username
		masterAuthValidated = false
	}

	// Try remotelookup authentication/routing if configured
	// - For master username: sends base address to get routing info (password already validated)
	// - For others: sends full username (may contain token) for remotelookup authentication
	if s.server.connManager.HasRouting() {
		routingInfo, authResult, err := s.server.connManager.AuthenticateAndRouteWithClientIP(ctx, usernameForRemoteLookup, password, realClientIP, masterAuthValidated)

		// Log remotelookup response with all details
		backend := "none"
		actualEmail := "none"
		if routingInfo != nil {
			if routingInfo.ServerAddress != "" {
				backend = routingInfo.ServerAddress
			}
			if routingInfo.ActualEmail != "" {
				actualEmail = routingInfo.ActualEmail
			}
		}
		if err != nil {
			s.DebugLog("remotelookup authentication", "client_username", username, "sent_to_remotelookup", usernameForRemoteLookup, "master_auth", masterAuthValidated, "result", authResult.String(), "backend", backend, "actual_email", actualEmail, "error", err)
		} else {
			s.DebugLog("remotelookup authentication", "client_username", username, "sent_to_remotelookup", usernameForRemoteLookup, "master_auth", masterAuthValidated, "result", authResult.String(), "backend", backend, "actual_email", actualEmail)
		}

		if err != nil {
			// Check if this is due to context cancellation (server shutdown)
			if errors.Is(err, server.ErrServerShuttingDown) {
				s.InfoLog("remotelookup cancelled due to server shutdown")
				metrics.RemoteLookupResult.WithLabelValues("managesieve", "shutdown").Inc()
				return server.ErrServerShuttingDown
			}

			// An error is no verdict on the user, whatever its kind (network, 5xx,
			// circuit breaker, a malformed answer, or one this proxy cannot classify):
			// NEVER fall back to the database. Only a definite "not found" does, and
			// only with lookup_local_users (below); without it this node may have no
			// database at all. Nothing is wrong with the client's credentials: answer a
			// temporary failure (NO (TRYLATER)) and do not charge the auth rate
			// limiter, or clients retrying during an outage get delayed and blocked.
			s.WarnLog("remotelookup transient error - service unavailable", "error", err)
			metrics.RemoteLookupResult.WithLabelValues("managesieve", "transient_error_rejected").Inc()
			metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
			return server.ErrAuthServiceUnavailable
		} else {
			switch authResult {
			case proxy.AuthSuccess:
				// RemoteLookup returned success - use routing info
				s.DebugLog("remotelookup successful", "master_auth_validated", masterAuthValidated)
				s.DebugLog("remotelookup routing", "server", routingInfo.ServerAddress, "tls", routingInfo.RemoteTLS, "starttls", routingInfo.RemoteTLSUseStartTLS, "tls_verify", routingInfo.RemoteTLSVerify, "proxy_protocol", routingInfo.RemoteUseProxyProtocol)
				metrics.RemoteLookupResult.WithLabelValues("managesieve", "success").Inc()

				// Determine the resolved email for caching and backend impersonation
				// Use ActualEmail from remotelookup response if available, otherwise derive from username
				var resolvedEmail string
				if routingInfo.ActualEmail != "" {
					resolvedEmail = routingInfo.ActualEmail
				} else if masterAuthValidated {
					resolvedEmail = usernameForRemoteLookup // Base address already
				} else {
					resolvedEmail = username // Fallback to original
				}

				// Cache successful authentication with routing info
				// CRITICAL: Cache key is submitted username (e.g., "user@TOKEN")
				// BUT store ActualEmail so cache hits can use the resolved address
				// Always digest the password, even for master auth, to prevent cache bypass
				if s.server.lookupCache != nil {
					entry := &lookupcache.CacheEntry{
						PasswordDigest: lookupcache.NewPasswordDigest(password),
						ActualEmail:    resolvedEmail, // Store resolved email for cache hits
						Result:         lookupcache.AuthSuccess,
						IsNegative:     false,
					}
					proxy.CacheRoute(entry, routingInfo) // the route, its settings, FromRemoteLookup
					s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, entry)
				}

				method := "remotelookup"
				if masterAuthValidated {
					method = "master"
				}
				if err := s.authorizeIdentity(authzID, username, resolvedEmail, method); err != nil {
					return err
				}

				s.accountID = routingInfo.AccountID
				s.isRemoteLookupAccount = routingInfo.IsRemoteLookupAccount
				s.routingInfo = routingInfo
				s.username = resolvedEmail // Use for backend impersonation

				// The lookup answered for the name as submitted, a suffix (token) included,
				// and the password matched the hash it returned (or, route-only, the master
				// password checked out above): the suffix's credential authorized this
				// login, so its key is cleared too. Successes under a token thus reset the
				// token's count, as they reset the mailbox's.
				server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo,
					server.AuthSuccessRateLimitKeys(username, true), true)
				metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "success").Inc()

				// For metrics, use resolvedEmail for accurate tracking
				if addr, err := server.NewAddress(resolvedEmail); err == nil {
					metrics.TrackDomainConnection("managesieve_proxy", addr.Domain())
					metrics.TrackUserActivity("managesieve_proxy", addr.FullAddress(), "connection", 1)
				}

				// Single consolidated log for authentication success
				duration := time.Since(authStart)
				s.authMethod, s.authCached = method, false
				s.DebugLog("authentication successful",
					"address", s.username,
					"backend", "none", // Backend not connected yet at this point
					"method", method,
					"cached", false,
					"duration", fmt.Sprintf("%.3fs", duration.Seconds()))

				return nil // Authentication complete

			case proxy.AuthFailed:
				// User found in remotelookup, but password was wrong
				// For master username, this shouldn't happen (password already validated)
				// For others, reject immediately
				if masterAuthValidated {
					s.WarnLog("remotelookup failed but master auth was already validated - routing issue", "username", username)
				}

				// Cache negative result (wrong password)
				if s.server.lookupCache != nil {
					s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, &lookupcache.CacheEntry{
						PasswordDigest: lookupcache.NewPasswordDigest(password),
						Result:         lookupcache.AuthFailed,
						IsNegative:     true,
					})
				}

				server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
				metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "failure").Inc()

				// Single consolidated log for authentication failure
				s.InfoLog("authentication failed", "reason", "invalid_password", "cached", false, "method", "remotelookup")

				return consts.ErrAuthenticationFailed

			case proxy.AuthTemporarilyUnavailable:
				// RemoteLookup service is temporarily unavailable - tell user to retry later
				s.WarnLog("remotelookup service temporarily unavailable")
				metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
				return server.ErrAuthServiceUnavailable

			case proxy.AuthUserNotFound:
				// User not found in remotelookup (404/3xx)
				if s.server.remotelookupConfig != nil && s.server.remotelookupConfig.ShouldLookupLocalUsers() {
					s.InfoLog("User not found in remotelookup, local lookup enabled - trying main DB")
					metrics.RemoteLookupResult.WithLabelValues("managesieve", "user_not_found_fallback").Inc()
					// Fallthrough to main DB auth
				} else {
					// The lookup service never sees the password. A wrong password for an
					// address it knows is refused after a verification against the returned
					// hash, and the refusal is cached (AuthFailed above). Refuse this one
					// the same way, or the response time to the login and to its repeat
					// shows which addresses the service knows. A master login checks no
					// hash for a known address, so it spends none here either.
					if !masterAuthValidated {
						db.DummyVerifyPassword(password)
					}
					if s.server.lookupCache != nil {
						s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, &lookupcache.CacheEntry{
							PasswordDigest: lookupcache.NewPasswordDigest(password),
							Result:         lookupcache.AuthUserNotFound,
							IsNegative:     true,
						})
					}
					s.InfoLog("User not found in remotelookup, local lookup disabled - rejecting")
					metrics.RemoteLookupResult.WithLabelValues("managesieve", "user_not_found_rejected").Inc()
					server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
					metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "failure").Inc()
					return consts.ErrAuthenticationFailed
				}
			}
		}
	}

	// Fallback to main DB
	// If master auth was already validated, just get account ID and continue
	// Otherwise, authenticate via main DB
	//
	// A username that does not parse names no account: a failed login like any
	// other, recorded and counted. Every login without a remote lookup gets here.
	if parseErr != nil {
		server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
		metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "failure").Inc()
		return fmt.Errorf("invalid address format: %w", parseErr)
	}
	address := parsedAddr

	var accountID int64
	var err error
	if masterAuthValidated {
		// Master authentication already validated - just get account ID
		s.DebugLog("master auth already validated, getting account ID from main database")
		accountID, err = s.server.rdb.GetMasterLoginTargetWithRetry(ctx, address.BaseAddress())
		if err != nil {
			// Check if error is due to session context cancellation (server shutdown)
			// Note: Must check s.ctx.Err(), not just the query error, because the query context
			// can timeout (DeadlineExceeded) independently from server shutdown
			if s.ctx.Err() != nil {
				s.InfoLog("master auth cancelled due to server shutdown")
				return server.ErrServerShuttingDown
			}

			// The database could not be asked, so nothing is known about the target: a
			// temporary failure (NO (TRYLATER)), not a failed login charged to the master
			// credential.
			if server.IsTemporaryAuthFailure(err) {
				s.WarnLog("authentication unavailable", "method", "master", "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
				return server.ErrAuthServiceUnavailable
			}

			server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
			metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "failure").Inc()
			return fmt.Errorf("account not found: %w", err)
		}
	} else {
		// Regular authentication via main DB
		s.DebugLog("Authenticating via main DB")
		// Use base address (without +detail) for authentication
		accountID, err = s.server.rdb.AuthenticateWithRetry(ctx, address.BaseAddress(), password)
		if err != nil {
			// Check if error is due to session context cancellation (server shutdown)
			// Note: Must check s.ctx.Err(), not just the query error, because the query context
			// can timeout (DeadlineExceeded) independently from server shutdown
			if s.ctx.Err() != nil {
				s.InfoLog("authentication cancelled due to server shutdown")
				return server.ErrServerShuttingDown
			}

			// The database could not be asked, or the stored hash cannot be checked, so
			// nothing is known about the credentials: a temporary failure (NO
			// (TRYLATER)), neither counted as a failed login nor cached.
			if proxy.IsTemporaryDBAuthFailure(err) {
				reason, _ := proxy.ClassifyDBAuthFailure(err)
				s.WarnLog("authentication unavailable", "reason", reason, "method", "main_db", "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
				return server.ErrAuthServiceUnavailable
			}

			// Cache negative result (authentication failed)
			// Only cache auth failures, not transient DB errors
			reason, isDefinitiveFailure := proxy.ClassifyDBAuthFailure(err)

			if isDefinitiveFailure {
				if s.server.lookupCache != nil {
					s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, &lookupcache.CacheEntry{
						PasswordDigest: lookupcache.NewPasswordDigest(password),
						Result:         lookupcache.AuthFailed,
						IsNegative:     true,
					})
				}
				// Single consolidated log for authentication failure
				s.InfoLog("authentication failed", "reason", reason, "cached", false, "method", "main_db")
			} else {
				s.DebugLog("NOT caching transient error - circuit breaker will handle", "username", username, "error", err)
				// Single consolidated log for authentication failure (transient)
				s.InfoLog("authentication failed", "reason", reason, "cached", false, "method", "main_db")
			}

			server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
			metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "failure").Inc()
			return fmt.Errorf("%w: %w", consts.ErrAuthenticationFailed, err)
		}
	}

	// Cache successful authentication (main DB)
	if s.server.lookupCache != nil {
		s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, &lookupcache.CacheEntry{
			AccountID:        accountID,
			PasswordDigest:   lookupcache.NewPasswordDigest(password),
			ServerAddress:    "", // Will be populated by affinity/routing in next connection
			Result:           lookupcache.AuthSuccess,
			FromRemoteLookup: false,
			IsNegative:       false,
		})
	}

	resolvedEmail := address.BaseAddress()
	method := "main_db"
	if masterAuthValidated {
		method = "master"
	}
	if err := s.authorizeIdentity(authzID, username, resolvedEmail, method); err != nil {
		return err
	}

	s.accountID = accountID
	s.isRemoteLookupAccount = false
	// A session that reaches DetermineRoute with no routing info has the routing lookup
	// run for it, which for a user the lookup 404'd moments ago is a second round trip to
	// the same answer. A lookup-cache hit for this user rebuilds exactly this from the
	// entry written below, so give the uncached login the same starting point.
	s.routingInfo = &proxy.UserRoutingInfo{
		AccountID: accountID,
	}
	s.username = resolvedEmail // Set username for backend impersonation (without +detail)
	// The database checked the base address's own password, the suffix ignored,
	// unless this is a master login.
	server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo,
		server.AuthSuccessRateLimitKeys(username, masterAuthValidated), true)
	metrics.AuthenticationAttempts.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname, "success").Inc()
	metrics.TrackDomainConnection("managesieve_proxy", address.Domain())
	// The base address, the name a lookup-cache hit replaying this login counts the user under.
	metrics.TrackUserActivity("managesieve_proxy", resolvedEmail, "connection", 1)

	// Single consolidated log for authentication success
	duration := time.Since(authStart)
	s.authMethod, s.authCached = method, false
	s.DebugLog("authentication successful",
		"address", s.username,
		"backend", "none", // Backend not connected yet at this point
		"method", method,
		"cached", false,
		"duration", fmt.Sprintf("%.3fs", duration.Seconds()))

	return nil
}

// connectToBackendAndAuth connects to backend and authenticates.
// backendHandshakeTimeout returns a read timeout for the backend greeting/STARTTLS/auth
// reads, falling back to 30s when no backend connect timeout is configured.
func backendHandshakeTimeout(connectTimeout time.Duration) time.Duration {
	if connectTimeout <= 0 {
		return 30 * time.Second
	}
	return connectTimeout
}

func (s *Session) connectToBackendAndAuth() error {
	routeResult, err := proxy.DetermineRoute(proxy.RouteParams{
		Ctx:                   s.ctx,
		Username:              s.username,
		ClientIP:              server.GetRealClientIP(s.clientConn, s.proxyInfo),
		Protocol:              "managesieve",
		IsRemoteLookupAccount: s.isRemoteLookupAccount,
		RoutingInfo:           s.routingInfo,
		ConnManager:           s.server.connManager,
		EnableAffinity:        s.server.enableAffinity,
		ProxyName:             "ManageSieve Proxy",
	})
	if err != nil {
		// No pool to route into (a pool this proxy lacks, or none named and none default):
		// fail the connection rather than let the fallback dial another pool's backend.
		s.invalidateLookupCache("no backend pool for route")
		return fmt.Errorf("%w: failed to determine route: %w", server.ErrBackendConnectionFailed, err)
	}

	// Update session routing info if it was fetched by DetermineRoute
	s.routingInfo = routeResult.RoutingInfo
	s.routingMethod = routeResult.RoutingMethod
	preferredAddr := routeResult.PreferredAddr
	isRemoteLookupRoute := routeResult.IsRemoteLookupRoute

	// 4. Connect using the determined address (or round-robin if empty)
	// Track which routing method was used for this connection.
	metrics.ProxyRoutingMethod.WithLabelValues("managesieve", routeResult.RoutingMethod).Inc()

	// Budget for the whole connect-with-fallback, not for a single dial: connect_timeout
	// alone would be spent by a black-holed preferred backend, leaving every round-robin
	// fallback dial to fail instantly on an already-expired context.
	connectCtx, connectCancel := context.WithTimeout(s.ctx, s.server.connManager.ConnectBudget())
	defer connectCancel()

	// The backend's PROXY header names the real client (the incoming PROXY header's source).
	clientHost, clientPort := server.GetRealClientAddr(s.clientConn, s.proxyInfo)
	serverHost, serverPort := server.GetHostPortFromAddr(s.clientConn.LocalAddr())
	conn, actualAddr, err := s.server.connManager.ConnectWithProxy(
		connectCtx,
		preferredAddr,
		clientHost, clientPort, serverHost, serverPort, s.routingInfo.ForDial(s.listenerConn, s.sessionID),
	)
	if err != nil {
		metrics.ProxyBackendConnections.WithLabelValues("managesieve", "failure").Inc()
		// Invalidate the cache so the next attempt re-resolves routing: a
		// cached ServerAddress may be stale (e.g. account moved backends).
		s.invalidateLookupCache("backend connect failure")
		// Wrap with the sentinel so the client sees (TRYLATER) instead of a
		// generic "Backend server error".
		return fmt.Errorf("%w: failed to connect to backend: %w", server.ErrBackendConnectionFailed, err)
	}
	if isRemoteLookupRoute && actualAddr != preferredAddr {
		// The remotelookup route specified a server, but we connected to a different one.
		// This means the preferred server failed and the connection manager fell back.
		// For remotelookup routes, this is a hard failure.
		conn.Close()
		metrics.ProxyBackendConnections.WithLabelValues("managesieve", "failure").Inc()
		s.invalidateLookupCache("remotelookup route unavailable")
		return fmt.Errorf("%w: remotelookup route to %s failed, and fallback is disabled for remotelookup routes", server.ErrBackendConnectionFailed, preferredAddr)
	}

	metrics.ProxyBackendConnections.WithLabelValues("managesieve", "success").Inc()
	s.mu.Lock()
	s.backendConn = conn
	s.mu.Unlock()
	s.serverAddr = actualAddr

	// Record successful connection for future affinity
	// Auth-only remotelookup users (IsRemoteLookupAccount=true but ServerAddress="") should get affinity
	if s.server.enableAffinity && actualAddr != "" {
		proxy.UpdateAffinityAfterConnection(proxy.RouteParams{
			Username:              s.username,
			Protocol:              "managesieve",
			IsRemoteLookupAccount: s.isRemoteLookupAccount,
			RoutingInfo:           s.routingInfo, // Pass routing info so UpdateAffinity can check ServerAddress
			ConnManager:           s.server.connManager,
			EnableAffinity:        s.server.enableAffinity,
			ProxyName:             "ManageSieve Proxy",
		}, actualAddr, routeResult.RoutingMethod == "affinity")
	}

	// Read backend greeting and capabilities
	backendReader := bufio.NewReader(s.backendConn)
	backendWriter := bufio.NewWriter(s.backendConn)
	// Bound every backend read during the greeting/STARTTLS/auth handshake so a silent
	// or half-open backend can't hang the client connection indefinitely (M6). Refreshed
	// per phase and cleared after auth (authenticateToBackend) before the relay phase,
	// which manages its own lifecycle.
	backendIOTimeout := backendHandshakeTimeout(s.server.connManager.GetConnectTimeout())
	s.backendConn.SetReadDeadline(time.Now().Add(backendIOTimeout))
	// Just consume the backend greeting, don't forward it (we already sent our own).
	if err := s.readBackendCapabilities(backendReader, "greeting"); err != nil {
		s.backendConn.Close()
		return err
	}

	// remote_tls_use_starttls: the connection manager dialed plaintext and left the upgrade
	// to us. Whether this connection needs it is asked of the settings the dial used
	// (the route's or the proxy's own), so the two cannot disagree.
	if tlsConfig := s.server.connManager.BackendStartTLSConfig(s.routingInfo, actualAddr, s.backendConn); tlsConfig != nil {
		s.DebugLog("Negotiating StartTLS with backend", "backend", actualAddr, "insecure_skip_verify", tlsConfig.InsecureSkipVerify)

		// Send STARTTLS command
		_, err := backendWriter.WriteString("STARTTLS\r\n")
		if err != nil {
			s.backendConn.Close()
			return fmt.Errorf("%w: failed to send STARTTLS command: %w", server.ErrBackendConnectionFailed, err)
		}
		backendWriter.Flush()

		// Read the STARTTLS response (bounded), with any literal its text is sent as
		response, err := readBackendRecord(backendReader)
		if err != nil {
			s.backendConn.Close()
			return fmt.Errorf("%w: failed to read STARTTLS response: %w", server.ErrBackendConnectionFailed, err)
		}

		if backendStatus(response) != "OK" {
			s.backendConn.Close()
			return fmt.Errorf("%w: backend STARTTLS failed: %s", server.ErrBackendConnectionFailed, strings.TrimSpace(response))
		}

		// Bytes already buffered came in plaintext after the OK, where anyone on the path
		// could have put them. The reader replaced below would drop them; a stream that
		// broke the protocol there fails the connection instead (cf. CVE-2011-0411).
		if backendReader.Buffered() > 0 {
			s.backendConn.Close()
			return fmt.Errorf("%w: backend sent data after its STARTTLS response", server.ErrBackendConnectionFailed)
		}

		// Upgrade connection to TLS
		tlsConn := tls.Client(s.backendConn, tlsConfig)
		err = tlsConn.Handshake()
		if err != nil {
			s.backendConn.Close()
			return fmt.Errorf("%w: TLS handshake with backend failed: %w", server.ErrBackendConnectionFailed, err)
		}

		s.DebugLog("StartTLS negotiation successful with backend", "backend", actualAddr)
		s.mu.Lock()
		s.backendConn = tlsConn
		s.mu.Unlock()
		backendReader = bufio.NewReader(tlsConn)
		backendWriter = bufio.NewWriter(tlsConn)

		// Refresh the read deadline for the post-STARTTLS capability read (M6).
		s.backendConn.SetReadDeadline(time.Now().Add(backendIOTimeout))

		// Read backend capabilities sent automatically after STARTTLS
		if err := s.readBackendCapabilities(backendReader, "capabilities after STARTTLS"); err != nil {
			s.backendConn.Close()
			return err
		}
	}

	// Now authenticate to backend, reading on from the reader that read the capabilities:
	// what it buffered behind them would be lost with a new one.
	s.backendReader = backendReader
	return s.authenticateToBackend()
}

// backendStatus returns the status of a backend response line: "OK", "NO" or "BYE", or
// "" when the line is none of them. RFC 5804 section 4: response-ok = "OK" [SP "("
// resp-code ")"] [SP string] CRLF, response-nobye = ("NO" / "BYE") likewise, and
// "Implementations MUST accept these strings in a case-insensitive fashion". The atom
// begins at column 0 and ends at SP or CRLF, and the length check keeps the folding
// ASCII-only so a multi-byte fold-equivalent such as U+212A (KELVIN SIGN) cannot match.
func backendStatus(line string) string {
	atom, _, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
	for _, status := range []string{"OK", "NO", "BYE"} {
		if len(atom) == len(status) && strings.EqualFold(atom, status) {
			return status
		}
	}
	return ""
}

// readBackendCapabilities reads a capability list from the backend (its greeting, or the
// list it re-issues after STARTTLS) up to the response that ends it: RFC 5804 section 4,
// response-capability = *(single-capability) response-oknobye. A capability name is a
// quoted or literal string, so a record with a backendStatus is that response. Literal
// data must be consumed before another record's status is inspected. NO or BYE is the
// backend refusing the connection (a sora backend over its max_connections_per_ip answers
// NO (TRYLATER)): it ends the read at once with the backend's line instead of being read
// past until EOF or the read deadline. The argument what names the list in a read error.
func (s *Session) readBackendCapabilities(r *bufio.Reader, what string) error {
	for {
		// Bounded: a misbehaving backend must not be able to grow the buffer
		// without limit with a newline-less stream inside the deadline window.
		line, err := readBackendRecord(r)
		if err != nil {
			return fmt.Errorf("%w: failed to read backend %s: %w", server.ErrBackendConnectionFailed, what, err)
		}
		switch backendStatus(line) {
		case "OK":
			return nil
		case "NO", "BYE":
			line = strings.TrimSpace(line)
			s.WarnLog("backend refused the connection", "backend", s.serverAddr, "response", line)
			return fmt.Errorf("%w: backend refused the connection: %s", server.ErrBackendConnectionFailed, line)
		}
	}
}

// readBackendRecord returns the first physical line after consuming a whole
// capability line or response, including server literals: a capability's value and
// the text of an OK, NO or BYE are strings, which may be literal-s2c (RFC 5804
// section 4). Literal contents may contain CRLF and status words; none begin a new
// response. Keep the existing 8 KiB bound across the complete record, including
// literal contents.
func readBackendRecord(r *bufio.Reader) (string, error) {
	remaining := 8192
	line, err := server.ReadBoundedLine(r, remaining)
	if err != nil {
		return "", err
	}
	first := line
	for {
		remaining -= len(line)
		text := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		start := strings.LastIndexByte(text, '{')
		if start < 0 || (start > 0 && text[start-1] != ' ' && text[start-1] != '(') || !strings.HasSuffix(text, "}") {
			return first, nil
		}
		size, err := strconv.ParseUint(text[start+1:len(text)-1], 10, 32)
		if err != nil {
			return "", fmt.Errorf("invalid backend literal size: %w", err)
		}
		if size > uint64(remaining) {
			return "", server.ErrLineTooLong
		}
		if _, err := io.CopyN(io.Discard, r, int64(size)); err != nil {
			return "", err
		}
		remaining -= int(size)
		line, err = server.ReadBoundedLine(r, remaining)
		if err != nil {
			return "", err
		}
	}
}

// authenticateToBackend authenticates to the backend using master credentials. It reads
// from s.backendReader, which the proxy phase goes on using so no buffered data is lost.
func (s *Session) authenticateToBackend() error {
	backendWriter := bufio.NewWriter(s.backendConn)
	if s.backendReader == nil {
		s.backendReader = bufio.NewReader(s.backendConn)
	}
	backendReader := s.backendReader

	// Send AUTHENTICATE PLAIN command with impersonation
	settings := s.server.loadSettings() // one copy of the credentials, however a reload replaces them meanwhile
	authString := fmt.Sprintf("%s\x00%s\x00%s", s.username, string(settings.masterSASLUsername), string(settings.masterSASLPassword))
	encoded := base64.StdEncoding.EncodeToString([]byte(authString))

	// Do NOT log `encoded` or the master SASL username: `encoded` base64-decodes
	// to "user\x00masterUser\x00masterPassword", i.e. the tenant-wide master
	// impersonation credential. The IMAP/POP3 proxies deliberately never log it.
	s.DebugLog("authenticating to backend via master SASL", "impersonate_user", s.username)

	// ManageSieve requires quoted strings for command arguments
	_, err := backendWriter.WriteString(fmt.Sprintf("AUTHENTICATE \"PLAIN\" \"%s\"\r\n", encoded))
	if err != nil {
		return fmt.Errorf("%w: failed to send AUTHENTICATE command: %w", server.ErrBackendAuthFailed, err)
	}
	backendWriter.Flush()

	// Bound the backend auth-response read; cleared on success before the relay phase (M6).
	s.backendConn.SetReadDeadline(time.Now().Add(backendHandshakeTimeout(s.server.connManager.GetConnectTimeout())))

	// Read the authentication response (bounded), with any literal its text is sent as:
	// what is left in the reader goes to the client once the relay starts.
	response, err := readBackendRecord(backendReader)
	if err != nil {
		// CRITICAL: Invalidate cache on backend authentication failure
		s.invalidateLookupCache("backend auth read error")
		return fmt.Errorf("%w: failed to read auth response: %w", server.ErrBackendAuthFailed, err)
	}

	s.DebugLog("Backend auth response", "response", strings.TrimSpace(response))

	if backendStatus(response) != "OK" {
		// CRITICAL: Invalidate cache on backend authentication failure
		// This ensures the next request does fresh remotelookup/database lookup
		// to pick up backend changes (e.g., domain moved to different server)
		s.invalidateLookupCache("backend auth rejection")
		return fmt.Errorf("%w: %s", server.ErrBackendAuthFailed, strings.TrimSpace(response))
	}

	// Clear the handshake read deadline so the relay phase (startProxy) is unbounded (M6).
	s.backendConn.SetReadDeadline(time.Time{})

	s.DebugLog("Backend authentication successful")

	return nil
}

// invalidateLookupCache removes this session's lookup-cache entry so the next
// attempt re-resolves authentication/routing. The cache is keyed on the
// username exactly as the client submitted it (which may carry a token,
// master suffix or +detail), NOT on the resolved s.username.
func (s *Session) invalidateLookupCache(reason string) {
	username := s.submittedUsername
	if username == "" {
		username = s.username
	}
	if username == "" {
		return
	}
	s.server.lookupCache.InvalidateUser(s.server.name, username)
	s.DebugLog("invalidated lookup cache", "reason", reason, "username", username)
}

// drainClientReaderToBackend forwards any bytes still buffered in the
// pre-auth client reader to the backend. A client may pipeline its first
// commands behind AUTHENTICATE in the same TCP segment; those bytes sit in
// s.clientReader's buffer and would be silently dropped if proxying read only
// from the raw connection.
func (s *Session) drainClientReaderToBackend() (int64, error) {
	if s.clientReader == nil {
		return 0, nil
	}
	n := s.clientReader.Buffered()
	if n == 0 {
		return 0, nil
	}
	pipelined, err := s.clientReader.Peek(n)
	if err != nil {
		return 0, err
	}
	if err := s.backendConn.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return 0, fmt.Errorf("failed to set write deadline: %w", err)
	}
	nw, werr := s.backendConn.Write(pipelined)
	_ = s.backendConn.SetWriteDeadline(time.Time{})
	if werr != nil {
		return int64(nw), werr
	}
	if _, derr := s.clientReader.Discard(n); derr != nil {
		return int64(nw), derr
	}
	s.DebugLog("forwarded pipelined client data to backend", "bytes", nw)
	return int64(nw), nil
}

// startProxy starts bidirectional proxying between client and backend.
func (s *Session) startProxy() {
	if s.backendConn == nil {
		s.DebugLog("Backend connection not established")
		return
	}

	s.DebugLog("startProxy() called")

	var wg sync.WaitGroup

	s.DebugLog("Created waitgroup")

	// Start activity updater
	activityCtx, activityCancel := context.WithCancel(s.ctx)
	defer activityCancel()
	s.DebugLog("Starting activity updater")
	go s.updateActivityPeriodically(activityCtx)

	// Client to backend
	wg.Add(1)
	s.DebugLog("Starting client-to-backend copy goroutine")
	go func() {
		defer wg.Done()
		// If this copy returns, it means the client has closed the connection or there was an error.
		// We use half-close (CloseWrite) to signal EOF to the backend while allowing the backend
		// to finish sending its response. This prevents "broken pipe" errors on LOGOUT.
		// The backend-to-client goroutine will fully close the connection when it's done reading.
		defer func() {
			// Try to half-close the connection (shutdown writes, keep reads open)
			// This works for both *net.TCPConn and *tls.Conn (Go 1.23+)
			if closeWriter, ok := s.backendConn.(interface{ CloseWrite() error }); ok {
				if err := closeWriter.CloseWrite(); err != nil {
					s.DebugLog("Failed to half-close backend connection", "error", err)
				}
			} else {
				// Fallback for connections that don't support half-close
				s.backendConn.Close()
			}
		}()
		// Forward any bytes the client pipelined behind AUTHENTICATE that are
		// still buffered in the pre-auth reader; CopyWithDeadline reads from
		// the raw conn and would otherwise silently drop them.
		bytesIn, err := s.drainClientReaderToBackend()
		if err == nil {
			var copied int64
			copied, err = server.CopyWithDeadline(s.ctx, s.backendConn, s.clientConn, "client-to-backend")
			bytesIn += copied
		}
		metrics.BytesThroughput.WithLabelValues("managesieve_proxy", "in").Add(float64(bytesIn))
		if err != nil && !isClosingError(err) {
			s.DebugLog("Error copying from client to backend", "error", err)
		}
		s.DebugLog("Client-to-backend copy goroutine exiting")
	}()

	// Backend to client
	wg.Add(1)
	s.DebugLog("Starting backend-to-client copy goroutine")
	go func() {
		defer wg.Done()
		// If this copy returns, it means the backend has closed the connection or there was an error.
		// We close the client connection to unblock the client-to-backend copy operation.
		// The backend connection is NOT closed here — it is closed after wg.Wait() to avoid
		// racing with the client-to-backend goroutine's CloseWrite (which would cause "broken pipe"
		// on the storage backend). The full backendConn.Close() happens after both goroutines exit.
		defer func() {
			s.mu.Lock()
			if !s.gracefulShutdown {
				s.clientConn.Close()
			}
			s.mu.Unlock()
		}()
		var bytesOut int64
		var err error
		// Use the buffered reader from authentication phase to avoid losing buffered data
		if s.backendReader != nil {
			// Copy from buffered reader with deadline protection
			// This ensures we don't lose any data that was buffered during authentication
			// or any subsequent data that gets read into the buffer during the proxy phase
			bytesOut, err = s.copyBufferedReaderToConn(s.clientConn, s.backendReader)
		} else {
			// Fallback to direct copy if no buffered reader (shouldn't happen in normal flow)
			bytesOut, err = server.CopyWithDeadline(s.ctx, s.clientConn, s.backendConn, "backend-to-client")
		}
		metrics.BytesThroughput.WithLabelValues("managesieve_proxy", "out").Add(float64(bytesOut))
		if err != nil && !isClosingError(err) {
			s.DebugLog("Error copying from backend to client", "error", err)
		}
		s.DebugLog("Backend-to-client copy goroutine exiting")
	}()

	// Context cancellation handler - ensures connections are closed when context is cancelled
	// This unblocks the copy goroutines if they're stuck in blocked Read() calls
	// NOTE: This is NOT part of the waitgroup to avoid circular dependency where:
	//   - wg.Wait() waits for this goroutine
	//   - this goroutine waits for ctx.Done()
	//   - ctx.Done() fires when handleConnection() returns
	//   - handleConnection() can't return because it's blocked in wg.Wait()
	s.DebugLog("Starting context cancellation handler goroutine")
	go func() {
		s.DebugLog("Context cancellation handler waiting for ctx.Done()")
		<-s.ctx.Done()
		s.DebugLog("Context cancelled - closing connections")
		s.clientConn.Close()
		s.backendConn.Close()
		s.DebugLog("Context cancellation handler goroutine exiting")
	}()

	s.DebugLog("Waiting for copy goroutines to finish")
	wg.Wait() // Wait for both copy operations to finish
	// Full close of backend connection after both goroutines have exited.
	// This ensures the client-to-backend goroutine's CloseWrite() has time to signal
	// EOF to the backend before the connection is fully torn down, preventing
	// "broken pipe" errors on the storage backend.
	s.backendConn.Close()
	s.DebugLog("Copy goroutines finished - startProxy() returning")
}

// close closes all connections.
func (s *Session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Remove session from active tracking
	s.server.removeSession(s)

	// Release connection limiter slot IMMEDIATELY (don't wait for goroutine to exit)
	if s.releaseConn != nil {
		s.releaseConn()
		s.releaseConn = nil // Prevent double-release
		s.DebugLog("Connection limit released in close()")
	}

	// Log disconnection at INFO level
	duration := time.Since(s.startTime).Round(time.Second)
	s.InfoLog("disconnected", "duration", duration, "backend", s.serverAddr)

	// Decrement current connections metric
	metrics.ConnectionsCurrent.WithLabelValues("managesieve_proxy", s.server.name, s.server.hostname).Dec()

	// Unregister connection SYNCHRONOUSLY to prevent leak
	// CRITICAL: Must be synchronous to ensure unregister completes before session goroutine exits
	// Background goroutine was causing leaks when server shutdown or high load prevented execution
	// NOTE: accountID can be 0 for remotelookup accounts, so we don't check accountID > 0
	// Only a session the tracker registered unregisters. The account ID is set
	// as soon as the client's credentials are accepted, before the backend leg
	// and the registration: a session whose backend leg failed, or whose
	// registration was refused, holds no slot, and unregistering it would free
	// the slot of another session of the account from the same IP.
	if s.server.connTracker != nil && s.connRegistered {
		s.connRegistered = false // the slot is released once, however often close() runs
		// Use a new background context for this final operation, as s.ctx is likely already cancelled.
		// UnregisterConnection is fast (in-memory only), so this won't block for long
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()

		// Use cached client address to avoid race with connection close
		if err := s.server.connTracker.UnregisterConnection(ctx, s.accountID, "ManageSieve", s.clientAddr); err != nil {
			// Connection tracking is non-critical monitoring data, so log but continue
			s.WarnLog("Failed to unregister connection", "error", err)
		}
	}

	if s.clientConn != nil {
		s.clientConn.Close()
	}

	if s.backendConn != nil {
		s.backendConn.Close()
	}
}

// registerConnection registers the connection in the database.
func (s *Session) registerConnection() error {
	// Use configured database query timeout for connection tracking (database INSERT)
	// Default to 30 seconds if database is not available (proxy-only mode)
	queryTimeout := 30 * time.Second
	if s.server.rdb != nil {
		queryTimeout = s.server.rdb.GetQueryTimeout()
	}
	ctx, cancel := context.WithTimeout(s.ctx, queryTimeout)
	defer cancel()

	// Use cached client address (real IP) to match UnregisterConnection in close()
	if s.server.connTracker != nil {
		if err := s.server.connTracker.RegisterConnection(ctx, s.accountID, s.username, "ManageSieve", s.clientAddr); err != nil {
			return err
		}
		s.connRegistered = true
	}
	return nil
}

// updateActivityPeriodically updates the connection activity in the database.
func (s *Session) updateActivityPeriodically(ctx context.Context) {
	// If connection tracking is disabled, do nothing and wait for session to end.
	if s.server.connTracker == nil {
		<-ctx.Done()
		return
	}

	// Register for kick notifications
	kickChan := s.server.connTracker.RegisterSessionIfGeneration(s.accountID, s.authSessionGeneration)
	defer s.server.connTracker.UnregisterSession(s.accountID, kickChan)

	for {
		select {
		case <-kickChan:
			// Kick notification received - close connections. Snapshot the
			// conns under the session mutex: conn writes hold it, and either
			// conn may legitimately be nil here.
			s.InfoLog("connection kicked")
			s.mu.Lock()
			clientConn, backendConn := s.clientConn, s.backendConn
			s.mu.Unlock()
			if clientConn != nil {
				clientConn.Close()
			}
			if backendConn != nil {
				backendConn.Close()
			}
			return
		case <-ctx.Done():
			return
		}
	}
}

// copyBufferedReaderToConn copies data from a buffered reader to a connection with write deadline protection.
// This is used for backend-to-client copying when the backend connection has a buffered reader
// from the authentication phase. We must read from the buffered reader to avoid losing any data
// that was buffered but not yet read.
func (s *Session) copyBufferedReaderToConn(dst net.Conn, src *bufio.Reader) (int64, error) {
	const writeDeadline = 30 * time.Second
	const readDeadline = 30 * time.Minute // Detect stale backends without disturbing normal sessions
	var totalBytes int64
	buf := make([]byte, 32*1024)
	nextDeadline := time.Now()

	// Enable TCP keepalive on the backend connection to detect dead peers
	// (mirrors CopyWithDeadline, which handles the client-to-backend side).
	if tcpConn, ok := s.backendConn.(*net.TCPConn); ok {
		tcpConn.SetKeepAlive(true)
		tcpConn.SetKeepAlivePeriod(2 * time.Minute)
	}

	for {
		select {
		case <-s.ctx.Done():
			return totalBytes, s.ctx.Err()
		default:
		}

		// Bound each read so a silently dead backend cannot pin this goroutine
		// (and the whole session) forever when no absolute session timeout is
		// configured. The reader wraps s.backendConn, so the deadline applies.
		_ = s.backendConn.SetReadDeadline(time.Now().Add(readDeadline))

		nr, err := src.Read(buf)
		if nr > 0 {
			// Only update write deadline once per second to reduce syscall frequency
			now := time.Now()
			if now.After(nextDeadline) {
				if err := dst.SetWriteDeadline(now.Add(writeDeadline)); err != nil {
					return totalBytes, fmt.Errorf("failed to set write deadline: %w", err)
				}
				nextDeadline = now.Add(time.Second)
			}

			nw, ew := dst.Write(buf[0:nr])
			if nw > 0 {
				totalBytes += int64(nw)
			}
			if ew != nil {
				if netErr, ok := ew.(net.Error); ok && netErr.Timeout() {
					return totalBytes, fmt.Errorf("write timeout in backend-to-client: %w", ew)
				}
				return totalBytes, ew
			}
			if nr != nw {
				return totalBytes, io.ErrShortWrite
			}
		}
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return totalBytes, fmt.Errorf("read timeout in backend-to-client after %v (connection appears stale): %w", readDeadline, err)
			}
			if err != io.EOF {
				return totalBytes, err
			}
			return totalBytes, nil
		}
	}
}

func isClosingError(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}

// checkMasterCredential compares two credentials using constant-time comparison.

func checkMasterCredential(provided string, expected []byte) bool {
	return subtle.ConstantTimeCompare([]byte(provided), expected) == 1
}
