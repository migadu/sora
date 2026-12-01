package pop3proxy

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
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/lookupcache"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"

	"github.com/migadu/go-pop3/pop3"
	"github.com/migadu/go-pop3/pop3server"
)

// Compile-time checks: the library discovers SASL support via type assertion,
// so a signature drift would silently disable AUTH instead of failing the build.
//
// DELIBERATE: the proxy implements SessionLang/SessionUTF8 so a client that
// sends UTF8/LANG pre-auth gets a correct answer, and a pre-auth UTF8 is
// mirrored to UTF8-capable backends right after connecting (see
// utf8Requested/mirrorUTF8 in connectToBackend). Whether the capabilities
// are ADVERTISED in CAPA is a separate, config-gated decision
// (remote_use_utf8 → SuppressedCaps in buildLibServer, default hidden):
// classic Outlook responds to a UTF8 advert by sending the command *after*
// PASS, when the connection is already a raw relay — a Dovecot backend then
// answers "-ERR Unknown command: UTF8" and Outlook aborts the whole download
// with 0x800CCC90 (prod incident 2026-07-06). Keep the interfaces (blind
// pre-auth UTF8 must still work); the default CAPA set is pinned by
// integration_tests/pop3proxy/insecure_auth_test.go.
var (
	_ pop3server.Session     = (*POP3ProxySession)(nil)
	_ pop3server.SessionSASL = (*POP3ProxySession)(nil)
	_ pop3server.SessionLang = (*POP3ProxySession)(nil)
	_ pop3server.SessionUTF8 = (*POP3ProxySession)(nil)
)

type POP3ProxySession struct {
	authSessionGeneration uint64 // captured before each credential verdict
	server                *POP3ProxyServer
	settings              *reloadableSettings // the settings its protocol server was built with (see reloadableSettings)
	clientConn            net.Conn            // Reassigned on hijack; writes must hold mutex (sendGracefulShutdownMessage reads it from the Stop goroutine)
	listenerConn          net.Conn            // The accepted connection, never reassigned: its SoraConn carries the JA4, which the hijacked TLS conn does not after STLS
	backendConn           net.Conn            // Assigned in connectToBackend; writes must hold mutex (same reason)
	backendReader         *bufio.Reader       // Buffered reader from authentication phase
	clientReader          *bufio.Reader       // Buffered reader from the pre-auth phase; reused by the relay so a command pipelined with PASS/AUTH is not dropped
	ctx                   context.Context
	cancel                context.CancelFunc
	RemoteIP              string
	username              string
	accountID             int64
	isRemoteLookupAccount bool
	routingInfo           *proxy.UserRoutingInfo
	routingMethod         string // Routing method used: remotelookup, affinity, consistent_hash, roundrobin
	authMethod            string // How the login authenticated (cache, remotelookup, main_db, master), for the "authentication complete" line
	authCached            bool   // Whether that login was answered from the lookup or auth cache
	serverAddr            string
	sessionID             string // Proxy session ID for end-to-end tracing (also forwarded to the backend)
	authenticated         bool
	mutex                 sync.Mutex
	startTime             time.Time
	releaseConn           func() // Connection limiter cleanup function
	proxyInfo             *server.ProxyProtocolInfo
	gracefulShutdown      bool   // Set during server shutdown to prevent copy goroutine from closing clientConn
	submittedUsername     string // Username exactly as submitted by the client (lookup-cache key)
	utf8Requested         bool   // Client enabled UTF8 pre-auth; mirrored to the backend before AUTH (RFC 6856)
	connRegistered        bool   // connTracker.RegisterConnection accepted this session: close() unregisters only then
	closed                bool   // Guards close() against double teardown (guarded by mutex)
	pop3Conn              *pop3server.Conn
}

// InfoLog logs a client command with password masking if debug is enabled.
// InfoLog logs at INFO level with session context
// getLogger returns a ProxySessionLogger for this session
func (s *POP3ProxySession) getLogger() *server.ProxySessionLogger {
	return &server.ProxySessionLogger{
		Protocol:   "pop3_proxy",
		ServerName: s.server.name,
		ClientConn: s.listenerConn,
		Username:   s.username,
		AccountID:  s.accountID,
		SessionID:  s.sessionID,
		Debug:      s.server.loadSettings().debug,
	}
}

func (s *POP3ProxySession) InfoLog(msg string, keysAndValues ...any) {
	s.getLogger().InfoLog(msg, keysAndValues...)
}

// DebugLog logs at DEBUG level with session context
func (s *POP3ProxySession) DebugLog(msg string, keysAndValues ...any) {
	s.getLogger().DebugLog(msg, keysAndValues...)
}

// WarnLog logs at WARN level with session context
func (s *POP3ProxySession) WarnLog(msg string, keysAndValues ...any) {
	s.getLogger().WarnLog(msg, keysAndValues...)
}

// ErrorLog logs at ERROR level with session context
func (s *POP3ProxySession) ErrorLog(msg string, keysAndValues ...any) {
	s.getLogger().ErrorLog(msg, keysAndValues...)
}

func (s *POP3ProxySession) authenticate(username, password string) error {
	s.authSessionGeneration = s.server.connTracker.SessionGeneration()
	cacheGeneration := s.server.lookupCache.Generation()

	// Remember the username exactly as submitted: the lookup cache is keyed on
	// it (every Set below uses it), so invalidation must use the same value —
	// not the resolved s.username, which can differ for token/master/+detail logins.
	s.submittedUsername = username

	// Parse once (regular addresses and the user@domain.com@SUFFIX form alike). The base
	// address, without +detail or @SUFFIX, names the user from here on: in every line this
	// attempt logs and, unless a resolved address replaces it, as the routing key of the
	// login, cached or not. The raw name stands in when it does not parse.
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
	masterLogin := server.IsMasterUsernameLogin(username, password, []byte(s.server.masterUsername), []byte(s.server.masterPassword))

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
	if err := server.ApplyAuthenticationDelay(ctx, s.server.authLimiter, remoteAddr, "pop3_proxy"); err != nil {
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
	if err := server.CanAttemptAuthKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys); err != nil {
		// Check if this is a rate limit error
		var rateLimitErr *server.RateLimitError
		if errors.As(err, &rateLimitErr) {
			s.InfoLog("rate limit exceeded",
				"username", username,
				"reason", rateLimitErr.Reason,
				"failure_count", rateLimitErr.FailureCount,
				"blocked_until", rateLimitErr.BlockedUntil.Format(time.RFC3339))

			// Track rate limiting
			metrics.ProtocolErrors.WithLabelValues("pop3_proxy", "AUTH", "rate_limited", "client_error").Inc()

			// Return the error - caller will send appropriate POP3 response
			return rateLimitErr
		}

		// Unknown rate limiting error
		metrics.ProtocolErrors.WithLabelValues("pop3_proxy", "AUTH", "rate_limited", "client_error").Inc()
		return err
	}

	// Credentials no account can have: an empty password, or a user name or password
	// that is not valid UTF-8 (RFC 6856 section 2.2: "The server MUST reject UTF-8
	// usernames or passwords that fail to comply with the formal syntax in UTF-8").
	// Refused without a lookup, but, like a user name that does not parse, as a failed
	// login: recorded and counted, so a client sending garbage is slowed and blocked
	// like one guessing passwords. Valid UTF-8 is compared as sent, without SASLprep.
	if password == "" || !utf8.ValidString(username) || !utf8.ValidString(password) {
		s.InfoLog("login refused: empty password, or user name or password not valid UTF-8")
		server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
		metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "failure").Inc()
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
					metrics.LookupCacheResults.WithLabelValues("pop3_proxy", "hit_negative").Inc()
					server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
					metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "failure").Inc()
					return consts.ErrAuthenticationFailed
				} else {
					// Different password - ALWAYS revalidate (user might have fixed their password)
					// Brute force protection is handled by protocol-level rate limiting
					s.DebugLog("cache negative entry - revalidating with different password", "username", username, "age", time.Since(cached.CreatedAt))
					metrics.LookupCacheResults.WithLabelValues("pop3_proxy", "revalidate_negative_different_pw").Inc()
					// Fall through to full auth
				}
			} else {
				// Positive cache entry (successful auth)
				if passwordMatches {
					// Same password - use cached routing info
					// NOTE: We do NOT refresh routing cache. Entries should expire after
					// positive_ttl to allow periodic revalidation via remotelookup/database.
					// This ensures that when a domain moves backends or password changes,
					// active users eventually pick up the changes.
					s.accountID = cached.AccountID
					s.DebugLog("cache hit - using cached auth", "username", username, "backend", cached.ServerAddress, "age", time.Since(cached.CreatedAt))
					metrics.LookupCacheResults.WithLabelValues("pop3_proxy", "hit").Inc()

					s.isRemoteLookupAccount = cached.FromRemoteLookup
					// Rebuilt exactly as the uncached login routed (proxy.RouteFromCache): the pin,
					// its enforcement and every backend-leg setting the lookup answer carried.
					s.routingInfo = proxy.RouteFromCache(cached)
					// The resolved address when the entry has one; otherwise s.username keeps
					// the base address set above, the name the uncached login routed by.
					if cached.ActualEmail != "" {
						s.username = cached.ActualEmail
					}

					// The entry was written by a login under this exact submitted name with this
					// password. From the remote lookup (FromRemoteLookup) it is a lookup answer for
					// the suffixed name, token included, or a master login (route-only, written
					// only after the master password checked out); from the database it is the
					// base address's own login unless it is a master login.
					server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo,
						server.AuthSuccessRateLimitKeys(username, masterLogin || cached.FromRemoteLookup), true)
					metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "success").Inc()

					// Track domain and user activity using resolved email
					if addr, err := server.NewAddress(s.username); err == nil {
						metrics.TrackDomainConnection("pop3_proxy", addr.Domain())
						metrics.TrackUserActivity("pop3_proxy", addr.FullAddress(), "connection", 1)
					}

					// Set username on client connection for timeout logging
					if soraConn, ok := s.clientConn.(interface{ SetUsername(string) }); ok {
						soraConn.SetUsername(s.username)
					}

					// Check if context is cancelled (server shutting down) before attempting backend connection
					if err := s.ctx.Err(); err != nil {
						s.WarnLog("context cancelled during cache hit, cannot connect to backend", "error", err)
						return server.ErrServerShuttingDown // Triggers UNAVAILABLE response instead of auth failed
					}

					// Connect to backend to set routing method and establish connection
					if err := s.connectToBackend(); err != nil {
						return fmt.Errorf("failed to connect to backend: %w", err)
					}

					// Single consolidated log for authentication success (AFTER backend connection succeeds)
					s.authMethod, s.authCached = "cache", true
					s.DebugLog("authentication successful", "cached", true, "method", "cache")

					return nil
				} else {
					// Different password on positive entry - always revalidate
					// Use configured window: revalidate if entry is older than positiveRevalidationWindow,
					// or if the two passwords are the master username form's two credentials (#949)
					if cached.IsOld(s.server.positiveRevalidationWindow) ||
						proxy.MasterFormOtherCredential(username, password, cached.PasswordDigest, []byte(s.server.masterUsername), []byte(s.server.masterPassword)) {
						s.DebugLog("cache positive entry - revalidating with different password", "username", username, "age", time.Since(cached.CreatedAt), "window", s.server.positiveRevalidationWindow)
						metrics.LookupCacheResults.WithLabelValues("pop3_proxy", "revalidate_positive_different_pw").Inc()
						// The database or the remote lookup decides this password, so drop
						// the entry before asking (the SQLite auth cache drops a missed entry
						// the same way). Kept, it would outlive an outage, which gives no
						// verdict and is not counted, and still sign in its password: every
						// guess during the outage would be checked against it, unseen by the
						// auth rate limiter, until it expired.
						s.invalidateLookupCache("password differs from cached login")
						cacheGeneration = s.server.lookupCache.Generation()
						// Fall through to full auth
					} else {
						// Entry is fresh - likely wrong password attempt
						s.DebugLog("cache hit - wrong password on fresh positive entry", "username", username)
						metrics.LookupCacheResults.WithLabelValues("pop3_proxy", "hit_positive_wrong_pw").Inc()
						// Cost what a failed login for an unknown address costs, or the instant
						// answer shows that this address has an account. (#346)
						db.DummyVerifyPassword(password)
						server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
						metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "failure").Inc()
						return consts.ErrAuthenticationFailed
					}
				}
			}
		} else {
			s.DebugLog("cache miss", "username", username)
			metrics.LookupCacheResults.WithLabelValues("pop3_proxy", "miss").Inc()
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
		if len(s.server.masterUsername) > 0 && checkMasterCredential(parsedAddr.Suffix(), []byte(s.server.masterUsername)) {
			// Suffix matches master username - validate master password locally
			if len(s.server.masterPassword) == 0 || !checkMasterCredential(password, []byte(s.server.masterPassword)) {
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
				s.DebugLog("master username authentication successful, using base address for routing", "base_address", parsedAddr.BaseAddress())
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
				metrics.RemoteLookupResult.WithLabelValues("pop3", "shutdown").Inc()
				return server.ErrServerShuttingDown
			}

			// An error is no verdict on the user, whatever its kind (network, 5xx,
			// circuit breaker, a malformed answer, or one this proxy cannot classify):
			// NEVER fall back to the database. Only a definite "not found" does, and
			// only with lookup_local_users (below); without it this node may have no
			// database at all. Nothing is wrong with the client's credentials: answer a
			// temporary failure (-ERR [SYS/TEMP]) and do not charge the auth rate
			// limiter, or clients retrying during an outage get delayed and blocked.
			s.WarnLog("remotelookup transient error - service unavailable", "error", err)
			metrics.RemoteLookupResult.WithLabelValues("pop3", "transient_error_rejected").Inc()
			metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
			return server.ErrAuthServiceUnavailable
		} else {
			switch authResult {
			case proxy.AuthSuccess:
				// RemoteLookup returned success - use routing info
				s.accountID = routingInfo.AccountID
				s.DebugLog("remotelookup successful", "master_auth_validated", masterAuthValidated)
				metrics.RemoteLookupResult.WithLabelValues("pop3", "success").Inc()
				s.isRemoteLookupAccount = routingInfo.IsRemoteLookupAccount
				s.routingInfo = routingInfo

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
				s.username = resolvedEmail // Use for backend impersonation

				// Set username on client connection for timeout logging
				if soraConn, ok := s.clientConn.(interface{ SetUsername(string) }); ok {
					soraConn.SetUsername(s.username)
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

				s.authenticated = true
				// The lookup answered for the name as submitted, a suffix (token) included,
				// and the password matched the hash it returned (or, route-only, the master
				// password checked out above): the suffix's credential authorized this
				// login, so its key is cleared too. Successes under a token thus reset the
				// token's count, as they reset the mailbox's.
				server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo,
					server.AuthSuccessRateLimitKeys(username, true), true)
				metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "success").Inc()

				// For metrics, use resolvedEmail for accurate tracking
				if addr, err := server.NewAddress(resolvedEmail); err == nil {
					metrics.TrackDomainConnection("pop3_proxy", addr.Domain())
					metrics.TrackUserActivity("pop3_proxy", addr.FullAddress(), "connection", 1)
				}

				// Single consolidated log for authentication success
				method := "remotelookup"
				if masterAuthValidated {
					method = "master"
				}
				s.authMethod, s.authCached = method, false
				s.DebugLog("authentication successful", "cached", false, "method", method)

				// Connect to backend
				if err := s.connectToBackend(); err != nil {
					return fmt.Errorf("failed to connect to backend: %w", err)
				}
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

				server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
				metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "failure").Inc()

				// Single consolidated log for authentication failure
				s.InfoLog("authentication failed", "reason", "invalid_password", "cached", false, "method", "remotelookup")

				return consts.ErrAuthenticationFailed

			case proxy.AuthTemporarilyUnavailable:
				// RemoteLookup service is temporarily unavailable - tell user to retry later
				s.WarnLog("remotelookup service temporarily unavailable")
				metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
				return server.ErrAuthServiceUnavailable

			case proxy.AuthUserNotFound:
				// User not found in remotelookup (404/3xx)
				if s.server.remotelookupConfig != nil && s.server.remotelookupConfig.ShouldLookupLocalUsers() {
					s.InfoLog("user not found in remotelookup, local lookup enabled - attempting main DB")
					metrics.RemoteLookupResult.WithLabelValues("pop3", "user_not_found_fallback").Inc()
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
					s.InfoLog("user not found in remotelookup, local lookup disabled - rejecting")
					metrics.RemoteLookupResult.WithLabelValues("pop3", "user_not_found_rejected").Inc()
					server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
					metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "failure").Inc()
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
		server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
		metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "failure").Inc()
		return fmt.Errorf("invalid address format: %w", parseErr)
	}
	address := parsedAddr

	var err error
	var accountID int64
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
			// temporary failure (-ERR [SYS/TEMP]), not a failed login charged to the master
			// credential.
			if server.IsTemporaryAuthFailure(err) {
				s.WarnLog("authentication unavailable", "method", "master", "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
				return server.ErrAuthServiceUnavailable
			}

			server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
			metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "failure").Inc()
			return fmt.Errorf("account not found: %w", err)
		}
	} else {
		// Regular authentication via main DB
		s.DebugLog("Authenticating user via main database")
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
			// nothing is known about the credentials: a temporary failure (-ERR
			// [SYS/TEMP]), neither counted as a failed login nor cached.
			if proxy.IsTemporaryDBAuthFailure(err) {
				reason, _ := proxy.ClassifyDBAuthFailure(err)
				s.WarnLog("authentication unavailable", "reason", reason, "method", "main_db", "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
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

			server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
			metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "failure").Inc()
			return fmt.Errorf("%w: %w", consts.ErrAuthenticationFailed, err)
		}
	}

	// The database checked the base address's own password, the suffix ignored,
	// unless this is a master login.
	server.RecordAuthAttemptKeys(ctx, s.server.authLimiter, s.clientConn, s.proxyInfo,
		server.AuthSuccessRateLimitKeys(username, masterAuthValidated), true)

	// Track successful authentication.
	metrics.AuthenticationAttempts.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "success").Inc()
	metrics.TrackDomainConnection("pop3_proxy", address.Domain())
	// The base address, the name a lookup-cache hit replaying this login counts the user under.
	metrics.TrackUserActivity("pop3_proxy", address.BaseAddress(), "connection", 1)

	// Single consolidated log for authentication success
	method := "main_db"
	if masterAuthValidated {
		method = "master"
	}
	s.authMethod, s.authCached = method, false
	s.DebugLog("authentication successful", "cached", false, "method", method)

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

	// Store user details on the session
	s.authenticated = true
	// Use base address (without +detail) for backend impersonation
	s.username = address.BaseAddress()
	s.accountID = accountID
	s.isRemoteLookupAccount = false
	// A session that reaches DetermineRoute with no routing info has the routing lookup
	// run for it, which for a user the lookup 404'd moments ago is a second round trip to
	// the same answer. A lookup-cache hit for this user rebuilds exactly this from the
	// entry written above, so give the uncached login the same starting point. The
	// server-level forwarding settings must be carried: connectToBackend reads them from
	// routingInfo whenever it is non-nil.
	s.routingInfo = &proxy.UserRoutingInfo{
		AccountID:        accountID,
		RemoteUseXCLIENT: s.server.remoteUseXCLIENT,
		RemoteUseUTF8:    s.server.remoteUseUTF8,
	}

	// Set username on client connection for timeout logging
	if soraConn, ok := s.clientConn.(interface{ SetUsername(string) }); ok {
		soraConn.SetUsername(s.username)
	}

	// Connect to backend
	if err := s.connectToBackend(); err != nil {
		return fmt.Errorf("failed to connect to backend: %w", err)
	}

	return nil
}

func (s *POP3ProxySession) connectToBackend() error {
	routeResult, err := proxy.DetermineRoute(proxy.RouteParams{
		Ctx:                   s.ctx,
		Username:              s.username,
		ClientIP:              server.GetRealClientIP(s.clientConn, s.proxyInfo),
		Protocol:              "pop3",
		IsRemoteLookupAccount: s.isRemoteLookupAccount,
		RoutingInfo:           s.routingInfo,
		ConnManager:           s.server.connManager,
		EnableAffinity:        s.server.enableAffinity,
		ProxyName:             "POP3 Proxy",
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
	metrics.ProxyRoutingMethod.WithLabelValues("pop3", routeResult.RoutingMethod).Inc()

	// The backend's PROXY header names the real client (the incoming PROXY header's source).
	clientHost, clientPort := server.GetRealClientAddr(s.clientConn, s.proxyInfo)
	serverHost, serverPort := server.GetHostPortFromAddr(s.clientConn.LocalAddr())
	backendConn, actualAddr, err := s.server.connManager.ConnectWithProxy(
		s.ctx,
		preferredAddr,
		clientHost, clientPort, serverHost, serverPort, s.routingInfo.ForDial(s.listenerConn, s.sessionID),
	)
	if err != nil {
		s.DebugLog("Failed to connect to backend", "error", err, "addr", preferredAddr)
		metrics.ProxyBackendConnections.WithLabelValues("pop3", "failure").Inc()
		// Invalidate the cache so the next attempt re-resolves routing: a
		// cached ServerAddress may be stale (e.g. account moved backends).
		s.invalidateLookupCache("backend connect failure")
		// Wrap with the sentinel so the client sees "[SYS/TEMP] Backend server
		// temporarily unavailable" instead of "Authentication failed".
		return fmt.Errorf("%w: failed to connect to backend: %w", server.ErrBackendConnectionFailed, err)
	}
	if isRemoteLookupRoute && actualAddr != preferredAddr {
		// The remotelookup route specified a server, but we connected to a different one.
		// This means the preferred server failed and the connection manager fell back.
		// For remotelookup routes, this is a hard failure.
		backendConn.Close()
		metrics.ProxyBackendConnections.WithLabelValues("pop3", "failure").Inc()
		s.invalidateLookupCache("remotelookup route unavailable")
		return fmt.Errorf("%w: remotelookup route to %s failed, and fallback is disabled for remotelookup routes", server.ErrBackendConnectionFailed, preferredAddr)
	}

	metrics.ProxyBackendConnections.WithLabelValues("pop3", "success").Inc()
	s.mutex.Lock()
	s.backendConn = backendConn
	s.mutex.Unlock()
	s.serverAddr = actualAddr
	s.DebugLog("Backend connection established in connectToBackend()", "backend", actualAddr)

	// Record successful connection for future affinity if enabled
	// Auth-only remotelookup users (IsRemoteLookupAccount=true but ServerAddress="") should get affinity
	if s.server.enableAffinity && actualAddr != "" {
		proxy.UpdateAffinityAfterConnection(proxy.RouteParams{
			Username:              s.username,
			Protocol:              "pop3",
			IsRemoteLookupAccount: s.isRemoteLookupAccount,
			RoutingInfo:           s.routingInfo, // Pass routing info so UpdateAffinity can check ServerAddress
			ConnManager:           s.server.connManager,
			EnableAffinity:        s.server.enableAffinity,
			ProxyName:             "POP3 Proxy",
		}, actualAddr, routeResult.RoutingMethod == "affinity")
	}

	// Read backend greeting. Bounded, and with a read deadline so a backend
	// that accepts TCP but never speaks cannot hang authentication (the client
	// is blocked waiting for its PASS/AUTH reply while we wait here).
	greetingTimeout := s.server.connManager.GetConnectTimeout()
	if err := s.backendConn.SetReadDeadline(time.Now().Add(greetingTimeout)); err != nil {
		s.backendConn.Close()
		return fmt.Errorf("%w: failed to set greeting read deadline: %w", server.ErrBackendConnectionFailed, err)
	}
	backendReader := bufio.NewReader(s.backendConn)
	greeting, err := server.ReadBoundedLine(backendReader, 1024)
	if err != nil {
		s.backendConn.Close()
		return fmt.Errorf("%w: failed to read backend greeting: %w", server.ErrBackendConnectionFailed, err)
	}
	if err := s.backendConn.SetReadDeadline(time.Time{}); err != nil {
		s.backendConn.Close()
		return fmt.Errorf("%w: failed to clear greeting read deadline: %w", server.ErrBackendConnectionFailed, err)
	}

	if !isPositiveResponse(greeting) {
		s.backendConn.Close()
		return fmt.Errorf("%w: unexpected backend greeting: %s", server.ErrBackendConnectionFailed, greeting)
	}

	// remote_tls_use_starttls: the connection manager dialed plaintext, and the upgrade
	// must come before anything else is sent (XCLIENT carries the client's address, AUTH
	// the master credential).
	if tlsConfig := s.server.connManager.BackendStartTLSConfig(s.routingInfo, s.serverAddr, s.backendConn); tlsConfig != nil {
		if backendReader, err = s.startTLSWithBackend(backendReader, tlsConfig, greetingTimeout); err != nil {
			s.backendConn.Close()
			return fmt.Errorf("%w: STLS with backend: %w", server.ErrBackendConnectionFailed, err)
		}
	}

	// Store backendReader for use in proxy phase to avoid losing buffered data
	s.backendReader = backendReader

	backendWriter := bufio.NewWriter(s.backendConn)

	// Send XCLIENT command to backend with forwarding parameters if enabled.
	// This MUST be done before authenticating.
	useXCLIENT := s.server.remoteUseXCLIENT
	skipForwarding := s.server.remoteSkipForwardingWithProxyProtocol
	// The route's setting applies to the backend the lookup named or its pool picked (as for the dial)
	if s.routingInfo.UsesRouteSettings(s.serverAddr) {
		useXCLIENT = s.routingInfo.RemoteUseXCLIENT
		skipForwarding = s.routingInfo.RemoteSkipForwardingWithProxyProtocol
	}
	// Explicit opt-in: PROXY does not carry all ID/XCLIENT metadata.
	// Preserve configured forwarding unless this route accepts that omission.
	if skipForwarding && useXCLIENT && s.server.connManager.SendsProxyHeader(s.routingInfo, s.serverAddr, clientHost, clientPort, serverHost, serverPort) {
		useXCLIENT = false
	}
	if useXCLIENT {
		if err := s.sendForwardingParametersToBackend(backendWriter, backendReader); errors.Is(err, errXCLIENTRefused) {
			// Go on without them: the -ERR ended the exchange.
			s.WarnLog("Failed to send forwarding parameters to backend", "error", err)
		} else if err != nil {
			// The XCLIENT reply was not read (a write or read error, or the deadline). It
			// may still come, and AUTH would take a late +OK for its own reply.
			s.backendConn.Close()
			return fmt.Errorf("%w: XCLIENT exchange with backend: %w", server.ErrBackendConnectionFailed, err)
		}
	}

	// Mirror a pre-auth UTF8 request on the backend leg: RFC 6856 requires
	// UTF8 before authentication, and the client was already told +OK. Only
	// backends that implement RFC 6856 get the mirror — the route decides
	// (remote_use_utf8 in [server.remote_lookup] for lookup-routed backends,
	// the proxy server's remote_use_utf8 for pool backends), same pattern as
	// useXCLIENT above. Skipping the mirror is the designed degradation for
	// non-sora backends (Dovecot): the session simply stays in ASCII mode,
	// exactly as it did pre-migration.
	mirrorUTF8 := s.server.remoteUseUTF8
	if s.routingInfo.UsesRouteSettings(s.serverAddr) {
		mirrorUTF8 = s.routingInfo.RemoteUseUTF8
	}
	if s.utf8Requested && mirrorUTF8 {
		if err := s.backendConn.SetDeadline(time.Now().Add(greetingTimeout)); err != nil {
			s.backendConn.Close()
			return fmt.Errorf("%w: failed to set UTF8 deadline: %w", server.ErrBackendConnectionFailed, err)
		}
		if _, err := backendWriter.WriteString("UTF8\r\n"); err != nil {
			s.backendConn.Close()
			return fmt.Errorf("%w: failed to send UTF8 to backend: %w", server.ErrBackendConnectionFailed, err)
		}
		if err := backendWriter.Flush(); err != nil {
			s.backendConn.Close()
			return fmt.Errorf("%w: failed to flush UTF8 to backend: %w", server.ErrBackendConnectionFailed, err)
		}
		resp, err := server.ReadBoundedLine(backendReader, 1024)
		if err != nil {
			s.backendConn.Close()
			return fmt.Errorf("%w: failed to read UTF8 response: %w", server.ErrBackendConnectionFailed, err)
		}
		if !isPositiveResponse(resp) {
			// Best-effort: pre-migration code never forwarded UTF8, so a
			// backend without UTF8 support degrades exactly as it did before.
			s.WarnLog("backend rejected UTF8 mode; continuing without it", "response", strings.TrimSpace(resp))
		}
	}

	// Authenticate to backend using master SASL credentials via AUTH PLAIN.
	// Bound the whole exchange with a deadline so a backend that wedges after
	// the greeting cannot hang the session (mirrors the IMAP proxy).
	if err := s.backendConn.SetDeadline(time.Now().Add(greetingTimeout)); err != nil {
		s.backendConn.Close()
		return fmt.Errorf("%w: failed to set auth deadline: %w", server.ErrBackendAuthFailed, err)
	}
	settings := s.server.loadSettings() // one copy of the credentials, however a reload replaces them meanwhile
	authString := fmt.Sprintf("%s\x00%s\x00%s", s.username, settings.masterSASLUsername, settings.masterSASLPassword)
	encoded := base64.StdEncoding.EncodeToString([]byte(authString))

	if _, err := backendWriter.WriteString(fmt.Sprintf("AUTH PLAIN %s\r\n", encoded)); err != nil {
		s.backendConn.Close()
		return fmt.Errorf("%w: failed to send AUTH PLAIN to backend: %w", server.ErrBackendAuthFailed, err)
	}
	if err := backendWriter.Flush(); err != nil {
		s.backendConn.Close()
		return fmt.Errorf("%w: failed to flush AUTH PLAIN to backend: %w", server.ErrBackendAuthFailed, err)
	}

	// Read auth response (bounded)
	authResp, err := server.ReadBoundedLine(backendReader, 1024)
	if err != nil {
		s.backendConn.Close()
		// CRITICAL: Invalidate cache on backend authentication failure
		// This ensures the next request does fresh remotelookup/database lookup
		s.invalidateLookupCache("backend auth read error")
		return fmt.Errorf("%w: failed to read auth response: %w", server.ErrBackendAuthFailed, err)
	}

	if !isPositiveResponse(authResp) {
		s.backendConn.Close()
		// CRITICAL: Invalidate cache on backend authentication failure
		// This ensures the next request does fresh remotelookup/database lookup
		// to pick up backend changes (e.g., domain moved to different server)
		s.invalidateLookupCache("backend auth rejection")
		return fmt.Errorf("%w: %s", server.ErrBackendAuthFailed, strings.TrimSpace(authResp))
	}

	// Clear the auth deadline; the relay phase manages its own deadlines.
	if err := s.backendConn.SetDeadline(time.Time{}); err != nil {
		s.backendConn.Close()
		return fmt.Errorf("%w: failed to clear auth deadline: %w", server.ErrBackendAuthFailed, err)
	}

	s.DebugLog("Authenticated to backend")

	return nil
}

// isPositiveResponse reports whether a backend response line carries the +OK status
// indicator, and isNegativeResponse whether it carries -ERR. See hasStatusIndicator.
func isPositiveResponse(line string) bool { return hasStatusIndicator(line, "+OK") }

func isNegativeResponse(line string) bool { return hasStatusIndicator(line, "-ERR") }

// hasStatusIndicator reports whether line starts with the status indicator status as a
// whole: RFC 2449 section 3, single-line = status [SP text] CRLF, so that +OKAY is not
// +OK. The match ignores case, as ABNF strings do (RFC 2234 section 2.3), though RFC
// 1939 section 3 has servers send the indicators in upper case.
func hasStatusIndicator(line, status string) bool {
	if len(line) < len(status) || !strings.EqualFold(line[:len(status)], status) {
		return false
	}
	rest := line[len(status):]
	return rest == "" || rest[0] == ' ' || rest[0] == '\r' || rest[0] == '\n'
}

// startTLSWithBackend upgrades the backend connection with STLS (RFC 2595), within
// timeout, republishes it under the mutex and returns the reader for the TLS connection.
func (s *POP3ProxySession) startTLSWithBackend(reader *bufio.Reader, tlsConfig *tls.Config, timeout time.Duration) (*bufio.Reader, error) {
	if err := s.backendConn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("setting the STLS deadline: %w", err)
	}
	if _, err := io.WriteString(s.backendConn, "STLS\r\n"); err != nil {
		return nil, fmt.Errorf("sending STLS: %w", err)
	}
	resp, err := server.ReadBoundedLine(reader, 1024)
	if err != nil {
		return nil, fmt.Errorf("reading the STLS response: %w", err)
	}
	if !isPositiveResponse(resp) {
		return nil, fmt.Errorf("backend refused STLS: %s", strings.TrimSpace(resp))
	}
	// Bytes already buffered came in plaintext after the +OK, where anyone on the path
	// could have put them. The reader returned below would drop them; a stream that
	// broke the protocol there fails the connection instead (cf. CVE-2011-0411).
	if reader.Buffered() > 0 {
		return nil, errors.New("backend sent data after its STLS response")
	}
	tlsConn := tls.Client(s.backendConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clearing the STLS deadline: %w", err)
	}
	s.mutex.Lock()
	s.backendConn = tlsConn
	s.mutex.Unlock()
	s.DebugLog("backend connection upgraded with STLS", "backend", s.serverAddr)
	return bufio.NewReader(tlsConn), nil
}

// invalidateLookupCache removes this session's lookup-cache entry so the next
// attempt re-resolves authentication/routing. The cache is keyed on the
// username exactly as the client submitted it (which may carry a token,
// master suffix or +detail), NOT on the resolved s.username.
func (s *POP3ProxySession) invalidateLookupCache(reason string) {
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

func (s *POP3ProxySession) startProxying() {
	if s.backendConn == nil {
		s.WarnLog("Backend connection not established - startProxying() returning early")
		return
	}

	defer s.backendConn.Close()

	s.DebugLog("startProxying() called - backend connected to", "backend", s.serverAddr)

	var wg sync.WaitGroup

	s.DebugLog("Created waitgroup")

	// Start activity updater
	activityCtx, activityCancel := context.WithCancel(s.ctx)
	defer activityCancel()
	s.DebugLog("Starting activity updater")
	go s.updateActivityPeriodically(activityCtx)

	// Copy from client to backend with command filtering
	wg.Add(1)
	s.DebugLog("Starting client-to-backend copy goroutine")
	go func() {
		defer wg.Done()
		// If this copy returns, it means the client has closed the connection or there was an error.
		// We use half-close (CloseWrite) to signal EOF to the backend while allowing the backend
		// to finish sending its response. This prevents "broken pipe" errors on QUIT.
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
		s.filteredCopyClientToBackend()
		s.DebugLog("Client-to-backend copy goroutine exiting")
	}()

	// Copy from backend to client with write deadline protection
	wg.Add(1)
	s.DebugLog("Starting backend-to-client copy goroutine")
	go func() {
		defer wg.Done()
		// If this copy returns, it means the backend has closed the connection or there was an error.
		// We close the client connection to unblock the client-to-backend copy operation.
		// The backend connection is NOT closed here — it is closed after wg.Wait() (via the
		// parent-level defer) to avoid racing with the client-to-backend goroutine's CloseWrite
		// (which would cause "broken pipe" on the storage backend).
		defer func() {
			s.mutex.Lock()
			if !s.gracefulShutdown {
				s.clientConn.Close()
			}
			s.mutex.Unlock()
		}()
		var bytesOut int64
		var err error
		// Use the buffered reader from authentication phase to avoid losing buffered data
		if s.backendReader != nil {
			// Copy from buffered reader with deadline protection
			// This ensures we don't lose any data that was buffered during authentication
			// or any subsequent data that gets read into the buffer during the proxy phase
			bytesOut, err = s.copyReaderToConnWithDeadline(s.clientConn, s.backendReader, "backend-to-client")
		} else {
			// Fallback to direct copy if no buffered reader (shouldn't happen in normal flow)
			bytesOut, err = server.CopyWithDeadline(s.ctx, s.clientConn, s.backendConn, "backend-to-client")
		}
		metrics.BytesThroughput.WithLabelValues("pop3_proxy", "out").Add(float64(bytesOut))
		if err != nil {
			if isClosingError(err) {
				s.DebugLog("backend-to-client copy ended normally (connection closed)", "error", err, "bytes_copied", bytesOut)
			} else {
				s.WarnLog("error copying backend to client", "error", err, "bytes_copied", bytesOut)
			}
		} else {
			s.DebugLog("backend-to-client copy completed successfully", "bytes_copied", bytesOut)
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
	s.DebugLog("Copy goroutines finished - startProxying() returning")
}

// close closes all connections and unregisters from tracking. It is idempotent:
// teardown can be reached both from the library's Session.Close and from error
// paths during authentication.
func (s *POP3ProxySession) close() {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.closed {
		return
	}
	s.closed = true

	// Cancel the session context so any helper goroutines (activity updater,
	// context-cancellation watchdog in startProxying) terminate with the session.
	if s.cancel != nil {
		s.cancel()
	}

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
	metrics.ConnectionsCurrent.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname).Dec()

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

		if err := s.server.connTracker.UnregisterConnection(ctx, s.accountID, "POP3", s.RemoteIP); err != nil {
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
func (s *POP3ProxySession) registerConnection() error {
	// Use configured database query timeout for connection tracking (database INSERT)
	// Default to 30 seconds if database is not available (proxy-only mode)
	queryTimeout := 30 * time.Second
	if s.server.rdb != nil {
		queryTimeout = s.server.rdb.GetQueryTimeout()
	}
	ctx, cancel := context.WithTimeout(s.ctx, queryTimeout)
	defer cancel()

	if s.server.connTracker != nil {
		if err := s.server.connTracker.RegisterConnection(ctx, s.accountID, s.username, "POP3", s.RemoteIP); err != nil {
			return err
		}
		s.connRegistered = true
	}
	return nil
}

// updateActivityPeriodically updates the connection activity in the database.
func (s *POP3ProxySession) updateActivityPeriodically(ctx context.Context) {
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
			// conns (and the backend address for the log) under the session
			// mutex: conn writes hold it, and either conn may be nil here.
			s.mutex.Lock()
			clientConn, backendConn, serverAddr := s.clientConn, s.backendConn, s.serverAddr
			s.mutex.Unlock()
			s.InfoLog("connection kicked - disconnecting", "backend", serverAddr)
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

func isClosingError(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}

// filteredCopyClientToBackend copies data from client to backend, filtering out empty commands
func (s *POP3ProxySession) filteredCopyClientToBackend() {
	// Reuse the pre-auth reader so any command the client pipelined with PASS/AUTH
	// (already buffered during authentication) is forwarded rather than dropped.
	reader := s.clientReader
	if reader == nil {
		reader = bufio.NewReader(s.clientConn)
	}
	writer := bufio.NewWriter(s.backendConn)
	var totalBytesIn int64
	defer func() {
		// Record total bytes when the copy loop exits
		metrics.BytesThroughput.WithLabelValues("pop3_proxy", "in").Add(float64(totalBytesIn))
	}()

	// Write deadline for backend writes (30 seconds should be enough for any command)
	const writeDeadline = 30 * time.Second

	for {
		// Idle control for the authenticated phase. When command_timeout is
		// set it arms the SoraConn idle checker, which owns idle enforcement:
		// it tracks activity in both directions (an in-flight backend->client
		// response keeps the session alive), emits the idle metric and the
		// idle notice, and closes the connection, which unblocks the read
		// below. Arming this deadline with the same value raced the checker
		// and could deliver the notice twice, so it is only a stale-connection
		// backstop well past the knob (the role CopyWithDeadline plays on the
		// other proxies). Without command_timeout the checker is idle-blind,
		// so fall back to enforcing auth_idle_timeout (the pre-auth knob, 2m
		// default) right here rather than silently losing idle protection.
		// RFC 1939 recommends an autologout timer of at least 10 minutes,
		// which that short pre-auth timeout would violate.
		// The checker's idle timeout is the one its listener gave this connection
		// when it accepted it, whatever a reload has changed since.
		checkedIdle := s.settings.commandTimeout
		if checked, ok := server.ConnCheckedTimeouts(s.clientConn); ok {
			checkedIdle = checked.Idle
		}
		checkerOwnsIdle := checkedIdle > 0
		readDeadline := s.settings.authIdleTimeout
		if checkerOwnsIdle {
			readDeadline = max(2*checkedIdle, 30*time.Minute)
		}
		if readDeadline > 0 {
			if err := s.clientConn.SetReadDeadline(time.Now().Add(readDeadline)); err != nil {
				s.WarnLog("Failed to set read deadline", "error", err)
				return
			}
		}

		// Bounded read: POP3 commands are tiny (RFC 1939 caps request lines at
		// 512 octets); an unbounded ReadString would let an authenticated
		// client grow the buffer without limit with a newline-less stream.
		line, err := server.ReadBoundedLine(reader, 4096)
		if err != nil {
			if err == server.ErrLineTooLong {
				// net.Conn writes are whole-write atomic, so writing directly to
				// clientConn cannot byte-interleave with the backend-to-client copy.
				_, _ = s.clientConn.Write([]byte("-ERR Line too long, closing connection\r\n"))
				s.WarnLog("relay line too long, closing connection")
				return
			}
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				if checkerOwnsIdle {
					// Backstop expiry: the idle checker kept the session alive
					// (two-way activity, e.g. a long download) yet the client
					// sent no command for the whole window. Close without a
					// notice — one written here could land inside an in-flight
					// backend->client response.
					s.InfoLog("Client sent no command for the relay backstop window, closing connection", "backstop", readDeadline)
					return
				}
				s.DebugLog("Idle timeout for authenticated user, closing connection")
				// The idle checker is disarmed without command_timeout, so this
				// deadline is the idle enforcement: account the timeout and give
				// the client a reason (whole-write atomic, so it cannot
				// byte-interleave with the backend->client copy).
				metrics.ConnectionTimeoutsTotal.WithLabelValues("pop3_proxy", s.server.name, s.server.hostname, "idle").Inc()
				_, _ = s.clientConn.Write([]byte("-ERR Idle timeout, please reconnect\r\n"))
				return
			}
			if err != io.EOF && !isClosingError(err) {
				s.WarnLog("error reading from client", "error", err)
			}
			return
		}

		// Check for context cancellation
		select {
		case <-s.ctx.Done():
			return
		default:
		}

		// Skip empty lines (just \r\n or \n)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Set write deadline to prevent blocking on slow backend
		if err := s.backendConn.SetWriteDeadline(time.Now().Add(writeDeadline)); err != nil {
			s.WarnLog("Failed to set write deadline", "error", err)
			return
		}

		// Forward the command to backend
		n, err := writer.WriteString(line)
		totalBytesIn += int64(n)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				s.WarnLog("Backend write timeout (slow backend), closing connection")
				return
			}
			if !isClosingError(err) {
				s.WarnLog("error writing to backend", "error", err)
			}
			return
		}

		if err := writer.Flush(); err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				s.WarnLog("Backend flush timeout (slow backend), closing connection")
				return
			}
			if !isClosingError(err) {
				s.WarnLog("error flushing to backend", "error", err)
			}
			return
		}
	}
}

// copyReaderToConnWithDeadline copies data from a buffered reader to a connection with write deadline protection.
// This is used for backend-to-client copying when the backend connection has a buffered reader
// from the authentication phase. We must read from the buffered reader to avoid losing any data
// that was buffered but not yet read.
func (s *POP3ProxySession) copyReaderToConnWithDeadline(dst net.Conn, src *bufio.Reader, direction string) (int64, error) {
	const writeDeadline = 30 * time.Second
	// Generous backend read backstop: a steadily-streaming backend refreshes it
	// every iteration, so it only trips on prolonged backend silence — e.g. a
	// backend wedged mid-RETR that would otherwise block until the absolute
	// session timeout. It is longer than the client-side idle timeout (which
	// drops normal idle sessions first), so it never fires in normal use.
	const backendReadDeadline = 30 * time.Minute
	var totalBytes int64
	buf := make([]byte, 32*1024)
	nextDeadline := time.Now()

	// Enable TCP keepalive on the backend connection to detect dead peers
	// (mirrors CopyWithDeadline and the IMAP proxy's backend-to-client copy).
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

		if s.backendConn != nil {
			if err := s.backendConn.SetReadDeadline(time.Now().Add(backendReadDeadline)); err != nil {
				return totalBytes, fmt.Errorf("failed to set backend read deadline: %w", err)
			}
		}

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
					return totalBytes, fmt.Errorf("write timeout in %s: %w", direction, ew)
				}
				return totalBytes, ew
			}
			if nr != nw {
				return totalBytes, io.ErrShortWrite
			}
		}
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return totalBytes, fmt.Errorf("read timeout in %s after %v (connection appears stale): %w", direction, backendReadDeadline, err)
			}
			if err != io.EOF {
				return totalBytes, err
			}
			return totalBytes, nil
		}
	}
}

func checkMasterCredential(provided string, actual []byte) bool {
	return subtle.ConstantTimeCompare([]byte(provided), actual) == 1
}

// Implement pop3server.Session and related interfaces

func (s *POP3ProxySession) Close() error {
	s.close()
	return nil
}

func (s *POP3ProxySession) Login(ctx context.Context, username, password string) error {
	// Legacy compatibility (pre-migration parity): USER/PASS arguments wrapped
	// in double quotes are unquoted. SASL fields come from base64 and were
	// never unquoted.
	username = server.UnquoteString(username)
	password = server.UnquoteString(password)
	return s.doLogin(ctx, username, password)
}

// loginErrorReply is the reply to a USER/PASS or AUTH login that authenticate refused
// with err: a backend outage or a temporary failure is -ERR [SYS/TEMP], anything else
// [AUTH] Authentication failed.
func loginErrorReply(err error) *pop3server.Error {
	var rateLimitErr *server.RateLimitError
	if errors.As(err, &rateLimitErr) {
		// DELIBERATE: byte-identical to the bad-password reply below —
		// a distinguishable throttle reply ([LOGIN-DELAY], "too many
		// attempts") is an oracle that lets credential-stuffers detect
		// when the limiter engages, pace just under it, and separate
		// "throttled, untested" from "tested and wrong". RFC 3206 [AUTH]
		// is the code for rejected auth; [LOGIN-DELAY] would imply valid
		// credentials. Only Close differs: drop the connection to shed
		// load, the text must not change.
		return &pop3server.Error{Code: "AUTH", Message: "Authentication failed", Close: true}
	}
	if server.IsTemporaryAuthFailure(err) {
		return &pop3server.Error{Code: "SYS/TEMP", Message: "Service temporarily unavailable, please try again later"}
	}
	if server.IsBackendError(err) {
		return &pop3server.Error{Code: "SYS/TEMP", Message: "Backend server temporarily unavailable"}
	}
	return &pop3server.Error{Code: "AUTH", Message: "Authentication failed"}
}

func (s *POP3ProxySession) doLogin(ctx context.Context, username, password string) error {
	authStart := time.Now()
	s.username = username
	if err := s.authenticate(username, password); err != nil {
		return loginErrorReply(err)
	}

	if err := s.registerConnection(); err != nil {
		s.InfoLog("connection rejected by connection tracker", "error", err)
		return &pop3server.Error{Code: "SYS/TEMP", Message: "Too many connections", Close: true}
	}

	clientConn, clientReader, err := s.pop3Conn.Hijack()
	if err != nil {
		// The library still owns the client connection; close only what we own
		// and let the normal teardown (Session.Close) do the rest.
		if s.backendConn != nil {
			s.backendConn.Close()
		}
		s.WarnLog("failed to hijack client connection", "error", err)
		return &pop3server.Error{Code: "SYS/TEMP", Message: "Service temporarily unavailable, please try again later", Close: true}
	}

	s.mutex.Lock()
	s.clientConn = clientConn
	s.clientReader = clientReader
	s.mutex.Unlock()

	// Write "+OK Authentication successful" response to client
	writer := bufio.NewWriter(clientConn)
	writer.WriteString("+OK Authentication successful\r\n")
	writer.Flush()

	s.authenticated = true

	s.InfoLog("authentication complete",
		"address", s.username,
		"backend", s.serverAddr,
		"routing", s.routingMethod,
		"method", s.authMethod,
		"cached", s.authCached,
		"duration", fmt.Sprintf("%.3fs", time.Since(authStart).Seconds()))

	// Clear the read deadline before moving to the proxying phase, which sets its own.
	if s.settings.authIdleTimeout > 0 {
		if err := s.clientConn.SetReadDeadline(time.Time{}); err != nil {
			s.WarnLog("Failed to clear read deadline", "error", err)
		}
	}

	// Run the relay synchronously: the library's command loop is parked in this
	// call until the relay finishes, and returning triggers session teardown
	// (Session.Close closes both connections and releases the limiter slot), so
	// the relay must complete first.
	s.startProxying()

	return nil
}

func (s *POP3ProxySession) AuthenticatePlain(ctx context.Context, identity, username, password string) error {
	// The proxy performs no impersonation of its own: an authorization identity
	// is only meaningful on the backend, where the proxy re-authenticates with
	// master SASL credentials. Reject mismatched identities rather than silently
	// dropping them (same policy as the previous implementation).
	if identity != "" && identity != username {
		return &pop3server.Error{Code: "AUTH", Message: "Authorization identity not supported on proxy (configure master SASL on backend)"}
	}
	return s.doLogin(ctx, username, password)
}

func (s *POP3ProxySession) AuthenticateMechanisms() []string {
	return []string{"PLAIN"}
}

// The proxy answers LANG/UTF8 locally pre-auth; whether they are advertised
// in CAPA is gated by remote_use_utf8 (default: hidden) — see the comment on
// the interface assertions at the top of this file for the Outlook incident
// behind that default. After authentication the connection is a raw relay
// and the backend answers everything.

func (s *POP3ProxySession) EnableUTF8(ctx context.Context) error {
	// Remember the request so connectToBackend can mirror it on the backend
	// leg: RFC 6856 requires UTF8 before authentication to take effect, and
	// the backend session must be in the same mode as the client believes.
	s.utf8Requested = true
	return nil
}

func (s *POP3ProxySession) SetLanguage(ctx context.Context, lang string) (string, error) {
	// A language range is ASCII (RFC 4647 section 2.1), matched case-insensitively.
	isDefault := server.EqualFoldASCII(lang, "i-default")
	if !isDefault && lang != "*" && !server.EqualFoldASCII(lang, "en") {
		return "", &pop3server.Error{Message: "Unsupported language"}
	}
	if isDefault {
		return "i-default", nil
	}
	return "en", nil
}

func (s *POP3ProxySession) ListLanguages(ctx context.Context) ([]pop3server.LanguageInfo, error) {
	return []pop3server.LanguageInfo{
		{Tag: "en", Description: "English"},
		{Tag: "i-default", Description: "Default"},
	}, nil
}

func (s *POP3ProxySession) Stat(ctx context.Context) (int, int64, error) {
	return 0, 0, errors.New("not implemented")
}

func (s *POP3ProxySession) List(ctx context.Context, msg int) ([]pop3.MessageInfo, error) {
	return nil, errors.New("not implemented")
}

func (s *POP3ProxySession) Uidl(ctx context.Context, msg int) ([]pop3.MessageUidl, error) {
	return nil, errors.New("not implemented")
}

func (s *POP3ProxySession) Retr(ctx context.Context, msgNum int) (io.ReadCloser, error) {
	return nil, errors.New("not implemented")
}

func (s *POP3ProxySession) Top(ctx context.Context, msgNum int, lines int) (io.ReadCloser, error) {
	return nil, errors.New("not implemented")
}

func (s *POP3ProxySession) Dele(ctx context.Context, msgNum int) error {
	return errors.New("not implemented")
}

func (s *POP3ProxySession) Rset(ctx context.Context) error {
	return errors.New("not implemented")
}

func (s *POP3ProxySession) Noop(ctx context.Context) error {
	return errors.New("not implemented")
}

func (s *POP3ProxySession) Quit(ctx context.Context) (int, error) {
	return 0, errors.New("not implemented")
}
