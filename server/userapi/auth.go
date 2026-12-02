package userapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/migadu/sora/logger"

	"github.com/golang-jwt/jwt/v5"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/server"
)

// contextKey is a custom type for context keys to avoid collisions
type contextKey string

const (
	contextKeyEmail     contextKey = "email"
	contextKeyAccountID contextKey = "accountID"
)

// JWTClaims represents the JWT token claims
type JWTClaims struct {
	Email     string `json:"email"`
	AccountID int64  `json:"account_id"`
	// AuthEpoch is the credential's password epoch (credentials.updated_at, unix
	// seconds) at the time the token was issued. The refresh endpoint compares it
	// against the current epoch so a password change invalidates the session; a
	// missing/zero value (e.g. a token issued before this field existed) is treated
	// as stale and forces re-login. See db.GetCredentialEpoch.
	AuthEpoch int64 `json:"auth_epoch,omitempty"`
	jwt.RegisteredClaims
}

// LoginRequest represents the login request payload
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// LoginResponse represents the login response payload
type LoginResponse struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
	Email     string `json:"email"`
	AccountID int64  `json:"account_id"`
}

// RefreshTokenRequest represents the token refresh request
type RefreshTokenRequest struct {
	Token string `json:"token"`
}

// handleLogin handles user authentication and JWT token generation.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	// An email of blanks is no email: the credential lookup trims it and refuses what is
	// left with an error that is not "user not found" (and the User API proxy, which trims
	// it to route the login, finds no user in it either).
	if strings.TrimSpace(req.Email) == "" || req.Password == "" {
		s.writeError(w, http.StatusBadRequest, "Email and password are required")
		return
	}

	ctx := r.Context()

	// Get client IP for rate limiting
	clientIP := getClientIP(r)
	remoteAddr := &server.StringAddr{Addr: clientIP}

	// Rate-limit key for this attempt. Canonicalised from the submitted email so
	// that the check and every RecordAuthAttempt call below use the SAME key. The
	// credential lookup is case-insensitive, so keying on the raw string let an
	// attacker flip the case on each attempt and never trip Tier 1.
	authKey := server.AuthRateLimitKey(req.Email)

	// Reject empty passwords immediately
	if req.Password == "" {
		s.writeLoginRefused(w)
		return
	}

	// Apply progressive authentication delay BEFORE any other checks. It runs after
	// net/http set the request's write deadline, so it moves that deadline past itself.
	if err := server.ApplyHTTPAuthenticationDelay(ctx, w, s.authLimiter, remoteAddr, "userapi", writeTimeout); err != nil {
		if errors.Is(err, server.ErrDelayQueueFull) {
			// Delay queue full - reject immediately to prevent goroutine exhaustion
			logger.Info("User API: Delay queue full, rejecting connection", "email", req.Email, "remote", remoteAddr)
			s.writeError(w, http.StatusTooManyRequests, "Too many concurrent authentication attempts. Please try again later.")
			return
		}
		// Context cancelled or other error
		s.writeError(w, http.StatusServiceUnavailable, "Service unavailable")
		return
	}

	// Check authentication rate limiting before credential work. A blocked address
	// or IP+username pair must not reach the database or record a successful attempt.
	if s.authLimiter != nil {
		if err := s.authLimiter.CanAttemptAuth(ctx, remoteAddr, authKey); err != nil {
			// Return the SAME response as a bad-credential failure (401 "Invalid credentials")
			// rather than a distinct 429. A divergent rate-limit response lets an attacker tell
			// "this account/IP is being limited" apart from "wrong password", and on a shared
			// egress IP confirms a targeted account is under attack. The block is still enforced;
			// only its observable response is made indistinguishable. (security-audit M14)
			// (Timing is intentionally NOT equalized here: running bcrypt on an already-blocked
			// attempt would turn the rate limiter into a CPU-amplification vector. The fast
			// rejection is existence-independent, so it is not a user-enumeration oracle.)
			logger.Debug("User API: Login rate limited", "name", s.name, "ip", clientIP, "email", req.Email, "error", err)
			s.writeLoginRefused(w)
			return
		}
	}

	// Validate and canonicalise the submitted address (lowercased, trimmed, and U-label
	// IDN domains folded to their Punycode A-label form, matching CreateAccount). An
	// input that does not parse as a user address (or carries an @-suffix, which User
	// API logins never use and NewAddress leaves unvalidated) names no account: answer
	// it like an unknown user after one dummy verification and record the failed
	// attempt, without touching PostgreSQL (where NUL bytes fail with
	// SQLSTATE 22021 and used to answer 503 uncounted).
	addr, err := server.NewAddress(strings.TrimSpace(req.Email))
	if err != nil || addr.HasSuffix() {
		logger.Debug("User API: Invalid login address", "name", s.name, "ip", clientIP, "error", err)
		db.DummyVerifyPassword(req.Password)
		if s.authLimiter != nil {
			s.authLimiter.RecordAuthAttempt(ctx, remoteAddr, authKey, false)
		}
		s.writeLoginRefused(w)
		return
	}
	email := addr.FullAddress()

	// Read the hash and token epoch together from the primary. There is no login
	// cache: a cached password verdict cannot supply the epoch of that same hash.
	accountID, hashedPassword, epoch, err := s.rdb.GetCredentialForTokenWithRetry(ctx, email)
	if err != nil {
		if errors.Is(err, consts.ErrUserNotFound) {
			// Equalize response timing with the wrong-password path (which runs bcrypt) so
			// response time can't reveal whether the account exists. (security-audit M14)
			db.DummyVerifyPassword(req.Password)
			// Record failed attempt
			if s.authLimiter != nil {
				s.authLimiter.RecordAuthAttempt(ctx, remoteAddr, authKey, false)
			}
			// Don't reveal whether user exists or not
			s.writeLoginRefused(w)
			return
		}
		// The database could not be asked: a temporary failure, not counted as a
		// failed login.
		logger.Warn("HTTP Mail API: Error retrieving credentials", "name", s.name, "error", err)
		s.writeError(w, http.StatusServiceUnavailable, "Service unavailable")
		return
	}

	// Verify password
	if err := db.VerifyPassword(hashedPassword, req.Password); err != nil {
		if errors.Is(err, db.ErrUnverifiableHash) {
			// No password matches the stored hash, so this is no verdict on the submitted
			// one: the stored data is at fault, and only an administrator can repair it.
			// Answered like a database outage, as the proxies and the backends do: a
			// temporary failure, not counted as a failed login (a block earned on it
			// would outlast the repair). VerifyPassword logged why, without the address.
			logger.Warn("User API: authentication unavailable", "name", s.name, "email", email, "reason", "unverifiable_hash", "error", err)
			s.writeError(w, http.StatusServiceUnavailable, "Service unavailable")
			return
		}
		// Record failed attempt
		if s.authLimiter != nil {
			s.authLimiter.RecordAuthAttempt(ctx, remoteAddr, authKey, false)
		}
		s.writeLoginRefused(w)
		return
	}

	// Record successful attempt
	if s.authLimiter != nil {
		s.authLimiter.RecordAuthAttempt(ctx, remoteAddr, authKey, true)
	}

	// Account creation makes no mailboxes: like an IMAP or POP3 login, this one
	// creates the default ones (consts.DefaultMailboxes) for an account that has
	// none yet, on the cache path as on the database path.
	if err := s.rdb.CreateDefaultMailboxesWithRetry(ctx, accountID); err != nil {
		logger.Warn("HTTP Mail API: Error creating default mailboxes", "name", s.name, "account_id", accountID, "error", err)
		s.writeError(w, http.StatusServiceUnavailable, "Service unavailable")
		return
	}

	// Generate JWT token
	token, expiresAt, err := s.generateToken(email, accountID, epoch.Unix())
	if err != nil {
		logger.Warn("HTTP Mail API: Error generating token", "name", s.name, "error", err)
		s.writeError(w, http.StatusInternalServerError, "Token generation failed")
		return
	}

	response := LoginResponse{
		Token:     token,
		ExpiresAt: expiresAt.Unix(),
		Email:     email,
		AccountID: accountID,
	}

	s.writeJSON(w, http.StatusOK, response)
}

// handleRefreshToken handles JWT token refresh
func (s *Server) handleRefreshToken(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req RefreshTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if req.Token == "" {
		s.writeError(w, http.StatusBadRequest, "Token is required")
		return
	}

	// Parse and validate existing token
	claims, err := s.validateToken(req.Token)
	if err != nil {
		s.writeTokenRefused(w)
		return
	}

	// Refresh-gate: re-validate account state before renewing. A stateless JWT is
	// otherwise non-revocable, so refresh is where we cut off sessions for accounts
	// that have been deleted/disabled, reassigned to another account, or had their
	// password changed since the token was issued. This bounds a leaked token to at
	// most one token_duration window. tokenAccount refuses the first two, as on every
	// request; the password check is refresh's own.
	email, accountID, epoch, err := s.tokenAccount(r.Context(), claims, s.refreshAccount)
	if err != nil {
		if errors.Is(err, errTokenNotBound) {
			// Refresh is rare (once per token_duration per client): Info, unlike the
			// per-request refusal in jwtAuthMiddleware.
			logger.Info("HTTP Mail API: Refusing refresh", "name", s.name, "reason", err)
			s.writeTokenRefused(w)
			return
		}
		if r.Context().Err() != nil {
			// The client went away: still fail closed, but nobody reads the answer and
			// there is nothing to warn about.
			s.writeError(w, http.StatusServiceUnavailable, "Service unavailable")
			return
		}
		logger.Warn("HTTP Mail API: Error revalidating account on refresh", "name", s.name, "error", err)
		s.writeError(w, http.StatusServiceUnavailable, "Service unavailable")
		return
	}
	if claims.AuthEpoch < epoch.Unix() {
		// Password changed after this token was issued (or the token predates the
		// auth_epoch claim) — force a fresh login instead of renewing.
		logger.Info("HTTP Mail API: Refusing refresh for stale token (password changed)", "name", s.name, "email", email)
		s.writeTokenRefused(w)
		return
	}

	// Generate new token with extended expiration, carrying the current epoch.
	newToken, expiresAt, err := s.generateToken(email, accountID, epoch.Unix())
	if err != nil {
		logger.Warn("HTTP Mail API: Error generating refresh token", "name", s.name, "error", err)
		s.writeError(w, http.StatusInternalServerError, "Token generation failed")
		return
	}

	response := LoginResponse{
		Token:     newToken,
		ExpiresAt: expiresAt.Unix(),
		Email:     email,
		AccountID: accountID,
	}

	s.writeJSON(w, http.StatusOK, response)
}

// generateToken creates a new JWT token for the user. authEpoch binds the token
// to the credential's password version (see JWTClaims.AuthEpoch) so a later
// password change can invalidate it on refresh.
func (s *Server) generateToken(email string, accountID int64, authEpoch int64) (string, time.Time, error) {
	expiresAt := time.Now().Add(s.tokenDuration)

	claims := JWTClaims{
		Email:     email,
		AccountID: accountID,
		AuthEpoch: authEpoch,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    s.tokenIssuer,
			Subject:   email,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString([]byte(s.settings.Load().jwtSecret))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to sign token: %w", err)
	}

	return tokenString, expiresAt, nil
}

// validateToken validates a JWT token and returns the claims
func (s *Server) validateToken(tokenString string) (*JWTClaims, error) {
	// Pin the algorithm to HS256 (rejects alg=none / key-confusion), require an exp
	// claim, and enforce the issuer we sign tokens with (when configured).
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithExpirationRequired(),
	}
	if s.tokenIssuer != "" {
		opts = append(opts, jwt.WithIssuer(s.tokenIssuer))
	}

	token, err := jwt.ParseWithClaims(tokenString, &JWTClaims{}, func(token *jwt.Token) (any, error) {
		// Verify signing method
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(s.settings.Load().jwtSecret), nil
	}, opts...)

	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	if claims, ok := token.Claims.(*JWTClaims); ok && token.Valid {
		return claims, nil
	}

	return nil, fmt.Errorf("invalid token claims")
}

// errTokenNotBound is tokenAccount's refusal: the token does not name an active
// account of this server's database. It is answered 401 like an invalid token. The
// error tokenAccount returns wraps it with the reason, for the caller to log.
var errTokenNotBound = errors.New("token does not name an active local account")

// tokenAccountTimeout bounds tokenAccount's lookup, retries included. The read path
// retries up to four times with the [database] query_timeout (30s by default) each, and
// the primary path three times with up to 10s each: either can outlast writeTimeout, and
// an answer after writeTimeout never reaches the client. With this bound a hung database
// is a 503 the client receives, with the rest of writeTimeout left to the handler.
const tokenAccountTimeout = 10 * time.Second

// accountLookup resolves a canonical address to its active account in this server's
// database, returning consts.ErrUserNotFound when it has none. epoch is the
// credential's password epoch, or zero when the lookup does not read it.
type accountLookup func(ctx context.Context, address string) (accountID int64, epoch time.Time, err error)

// requestAccount is jwtAuthMiddleware's lookup: the active account from the read pool
// (a replica when one is configured), without the epoch.
//
// Every protected request makes it, so it must not depend on the primary: with the
// primary down or saturated, read-only requests keep working from the replica, as they
// did before tokens were bound. The price is replica lag: for the seconds a replica
// trails the primary, a token of an account just deleted, moved or given another address
// is still honoured. That is small next to what the binding closes (the rest of the
// token's lifetime, up to token_duration), and refresh re-checks on the primary.
func (s *Server) requestAccount(ctx context.Context, address string) (int64, time.Time, error) {
	if s.activeAccountID == nil {
		return 0, time.Time{}, errors.New("no database to resolve the token's account")
	}
	id, err := s.activeAccountID(ctx, address)
	return id, time.Time{}, err
}

// refreshAccount is handleRefreshToken's lookup: the active account and the
// credential's password epoch, from the primary. Refresh is the revocation gate (it
// extends a token by a full token_duration), so it does not trust a replica.
func (s *Server) refreshAccount(ctx context.Context, address string) (int64, time.Time, error) {
	if s.credentialEpoch == nil {
		return 0, time.Time{}, errors.New("no database to resolve the token's account")
	}
	return s.credentialEpoch(ctx, address)
}

// tokenAccount binds a validated token to the account it names in this server's
// database, using lookup, and returns the token's address in canonical form, that
// account, and the epoch lookup returned.
//
// A token names its user twice: by address and by account ID. The ID is local to the
// database that issued it. Servers sharing jwt_secret and token_issuer (the backends
// of every named pool) accept each other's tokens, so a token issued before its user
// moved to another pool, or before its address was deleted or given to another
// account, carries an ID that here is nobody's or another user's. The token is honoured
// only when its address is a credential of an active account here with that same ID.
//
// It returns an error wrapping errTokenNotBound when the token is refused, and any other
// error when the database could not answer within tokenAccountTimeout (the caller fails
// closed with 503). handleRefreshToken and jwtAuthMiddleware both use it, with their own
// lookup, so renewal and use canonicalize and refuse a token alike.
func (s *Server) tokenAccount(ctx context.Context, claims *JWTClaims, lookup accountLookup) (email string, accountID int64, epoch time.Time, err error) {
	if claims.AccountID <= 0 {
		return "", 0, time.Time{}, fmt.Errorf("%w: account ID %d", errTokenNotBound, claims.AccountID)
	}
	addr, err := server.NewAddress(strings.TrimSpace(claims.Email))
	if err != nil || addr.HasSuffix() {
		return "", 0, time.Time{}, fmt.Errorf("%w: not a plain address: %q", errTokenNotBound, claims.Email)
	}
	email = addr.FullAddress()

	ctx, cancel := context.WithTimeout(ctx, tokenAccountTimeout)
	defer cancel()
	accountID, epoch, err = lookup(ctx, email)
	if err != nil {
		if errors.Is(err, consts.ErrUserNotFound) {
			// Account soft-deleted or credential removed since the token was issued,
			// or the token comes from another database that lacks the address.
			return "", 0, time.Time{}, fmt.Errorf("%w: %s is not an active account here", errTokenNotBound, email)
		}
		return "", 0, time.Time{}, err
	}
	if accountID != claims.AccountID {
		// Credential reassigned to (or recreated on) a different account since the
		// token was issued, or a token numbered by another database: never act as
		// another account.
		return "", 0, time.Time{}, fmt.Errorf("%w: %s is account %d here, the token names %d", errTokenNotBound, email, accountID, claims.AccountID)
	}
	return email, accountID, epoch, nil
}

// jwtAuthMiddleware validates JWT tokens and adds user context
func (s *Server) jwtAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Validate JWT token from Authorization header
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			server.SetBearerChallenge(w.Header(), server.UserAPIRealm, "")
			s.writeError(w, http.StatusUnauthorized, "Authorization header required")
			return
		}

		// Extract token from "Bearer <token>"
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			server.SetBearerChallenge(w.Header(), server.UserAPIRealm, "")
			s.writeError(w, http.StatusUnauthorized, "Authorization header must be 'Bearer <token>'")
			return
		}

		tokenString := parts[1]

		// Validate token
		claims, err := s.validateToken(tokenString)
		if err != nil {
			logger.Warn("HTTP Mail API: Token validation error", "name", s.name, "error", err)
			s.writeTokenRefused(w)
			return
		}

		// Every handler authorizes with the account ID in the context, and an ID means
		// an account only in the database that numbered it: bind the token to this
		// server's account on every request, not only on refresh.
		// The lookup reads the replica (requestAccount explains the trade-off).
		email, accountID, _, err := s.tokenAccount(r.Context(), claims, s.requestAccount)
		if err != nil {
			if errors.Is(err, errTokenNotBound) {
				// Debug: a client polling with a stale token repeats this every request.
				logger.Debug("HTTP Mail API: Refusing token", "name", s.name, "reason", err)
				s.writeTokenRefused(w)
				return
			}
			if r.Context().Err() != nil {
				// The client went away: still fail closed, but nobody reads the answer and
				// there is nothing to warn about.
				s.writeError(w, http.StatusServiceUnavailable, "Service unavailable")
				return
			}
			logger.Warn("HTTP Mail API: Error resolving token account", "name", s.name, "error", err)
			s.writeError(w, http.StatusServiceUnavailable, "Service unavailable")
			return
		}

		ctx := context.WithValue(r.Context(), contextKeyEmail, email)
		ctx = context.WithValue(ctx, contextKeyAccountID, accountID)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// getAccountIDFromContext retrieves the account ID from the request context
func getAccountIDFromContext(ctx context.Context) (int64, error) {
	accountID, ok := ctx.Value(contextKeyAccountID).(int64)
	if !ok {
		return 0, fmt.Errorf("account ID not found in context")
	}
	return accountID, nil
}
