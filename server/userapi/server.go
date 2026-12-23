package userapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"

	"github.com/migadu/sora/logger"

	"github.com/migadu/sora/cache"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/sieveengine"
	"github.com/migadu/sora/server/uploader"
	"github.com/migadu/sora/storage"
)

// reloadableSettings are the settings a config reload (SIGHUP) replaces. ReloadConfig
// publishes a new one whole and none is changed after: a request loads it once and
// uses that copy throughout, so it never mixes the values of two reloads.
type reloadableSettings struct {
	jwtSecret      string
	allowedOrigins []string
	allowedHosts   []string
}

// Server represents the HTTP Mail API server for user operations
type Server struct {
	name              string
	addr              string
	settings          atomic.Pointer[reloadableSettings] // the settings ReloadConfig replaces
	tokenDuration     time.Duration
	tokenIssuer       string
	maxConnections    int // Max concurrent connections; 0 -> unlimited
	rdb               *resilient.ResilientDatabase
	storage           *storage.S3Storage
	rs3               *resilient.ResilientS3Storage // storage behind retries + breaker; nil when storage is
	uploader          *uploader.UploadWorker
	uploadMaxAttempts int // [uploader] max_attempts for a node without uploader; see ServerOptions
	cache             *cache.Cache
	authLimiter       *server.AuthRateLimiter
	server            *http.Server
	tls               bool
	tlsConfig         *tls.Config // What the listener serves with (server.ListenerTLS); nil without tls
	proxyReader       *server.ProxyProtocolReader
	sieveExtensions   []string
	sharedMailboxes   config.SharedMailboxesConfig // [shared_mailboxes]; see ServerOptions

	// The two lookups tokenAccount binds a token to its account with. Both resolve an
	// address to its active account and the credential's password epoch with the same
	// query (lower(address) on the unique credentials index, deleted_at IS NULL); they
	// differ in where they read.
	//
	// activeAccountID (rdb.GetCredentialEpochFromReadPoolWithRetry) reads the read pool,
	// a replica when one is configured; jwtAuthMiddleware uses it on every request, so
	// read-only requests keep working while the primary is down or saturated.
	//
	// credentialEpoch (rdb.GetCredentialEpochWithRetry) reads the primary;
	// handleRefreshToken uses it, since a refresh extends a token by a full
	// token_duration and a replica may still show revoked state.
	//
	// Both are nil without a database, and then every token is refused with 503,
	// never let through unbound. Tests without a database set them.
	activeAccountID func(ctx context.Context, address string) (int64, time.Time, error)
	credentialEpoch func(ctx context.Context, address string) (int64, time.Time, error)
}

// ServerOptions holds configuration options for the HTTP Mail API server
type ServerOptions struct {
	Name           string
	Addr           string
	JWTSecret      string
	TokenDuration  time.Duration
	TokenIssuer    string
	MaxConnections int // Max concurrent connections; 0 -> unlimited
	AllowedOrigins []string
	AllowedHosts   []string
	Storage        *storage.S3Storage
	Cache          *cache.Cache
	// Uploader is this node's upload worker: bodies not yet in S3 are read from its
	// staging spool, and its max_attempts tells a body still on its way from one the
	// worker has given up on (see loadMessageBody). Optional.
	Uploader *uploader.UploadWorker
	// UploadMaxAttempts is [uploader] max_attempts, used when there is no Uploader (a
	// User API node without imap, lmtp or pop3): the uploaders give up on a body after
	// that many attempts, so it is gone, not "retry later". 0 counts every pending
	// upload as on its way.
	UploadMaxAttempts           int
	AuthRateLimit               server.AuthRateLimiterConfig
	LookupCache                 *config.LookupCacheConfig // Ignored: login reads the hash and token epoch together from the primary
	TLS                         bool
	TLSConfig                   *tls.Config // TLS config from manager (takes precedence over cert files)
	TLSCertFile                 string
	TLSKeyFile                  string
	TLSVerify                   bool
	ProxyProtocol               bool
	ProxyProtocolTimeout        string
	ProxyProtocolTrustedProxies []string
	TrustedNetworks             []string // Fallback if trusted proxies empty; exempt from AuthRateLimit unless its ExemptNetworks is set
	// SieveExtensions is the configured [sieve] enabled_extensions set (empty = the
	// default set), the one delivery compiles a user's script with. The capabilities
	// endpoint reports it, so a client offers only rules that will run.
	SieveExtensions []string
	// SharedMailboxes is the [shared_mailboxes] config. The User API does not create
	// shared mailboxes, so mailbox creation refuses a name in the shared namespace
	// rather than making a personal mailbox there.
	SharedMailboxes config.SharedMailboxesConfig
}

// minJWTSecretLength is the minimum accepted JWT signing secret length. RFC 7518
// §3.2 requires an HS256 key of at least 256 bits (32 bytes); a weaker secret is
// brute-forceable offline, allowing token forgery for any account.
const minJWTSecretLength = 32

// maxTokenDuration caps how long a User API JWT may live (config.MaxTokenDuration,
// which config validate reports a longer token_duration against).
const maxTokenDuration = config.MaxTokenDuration

// checkJWTSecret refuses a JWT secret the server must not sign with, at start-up and
// on a config reload alike.
func checkJWTSecret(secret string) error {
	if secret == "" {
		return fmt.Errorf("JWT secret is required for Mail API server")
	}
	if len(secret) < minJWTSecretLength {
		return fmt.Errorf("JWT secret must be at least %d bytes for HS256 (RFC 7518 §3.2); got %d", minJWTSecretLength, len(secret))
	}
	if secret == "your-secret-jwt-signing-key-here" {
		return fmt.Errorf("JWT secret is the placeholder value from config.toml.example — set a real, random jwt_secret")
	}
	return nil
}

// New creates a new HTTP Mail API server
func New(rdb *resilient.ResilientDatabase, options ServerOptions) (*Server, error) {
	if err := checkJWTSecret(options.JWTSecret); err != nil {
		return nil, err
	}

	if options.TokenDuration <= 0 {
		options.TokenDuration = 24 * time.Hour // Default to 24 hours; a negative lifetime would mint expired tokens
	}
	if options.TokenDuration > maxTokenDuration {
		logger.Warn("User API: token_duration exceeds maximum; clamping",
			"name", options.Name, "configured", options.TokenDuration.String(), "max", maxTokenDuration.String())
		options.TokenDuration = maxTokenDuration
	}

	if options.TokenIssuer == "" {
		options.TokenIssuer = "sora-mail-api"
	}

	// The certificate source and tls_verify follow the rule every listener
	// shares (server.ListenerTLS).
	var tlsConfig *tls.Config
	if options.TLS {
		var err error
		tlsConfig, err = server.ListenerTLS{
			Protocol: "User API", Name: options.Name,
			CertFile: options.TLSCertFile, KeyFile: options.TLSKeyFile, Verify: options.TLSVerify,
			Global: options.TLSConfig,
		}.Config()
		if err != nil {
			return nil, err
		}
	}

	// Create auth rate limiter
	authLimiter := server.NewAuthRateLimiterWithTrustedNetworks("user-api", options.Name, "", options.AuthRateLimit, options.TrustedNetworks)
	server.RegisterRateLimiter("userapi", options.Name, authLimiter)

	if options.LookupCache != nil && options.LookupCache.Enabled {
		logger.Warn("User API: lookup_cache is ignored; each login reads its credential hash and token epoch from the primary", "name", options.Name)
	}

	// Initialize PROXY protocol reader if enabled
	var proxyReader *server.ProxyProtocolReader
	if options.ProxyProtocol {
		proxyConfig := server.ProxyProtocolConfig{
			Enabled:        true,
			Timeout:        options.ProxyProtocolTimeout,
			TrustedProxies: getProxyProtocolTrustedProxies(options.ProxyProtocolTrustedProxies, options.TrustedNetworks),
		}
		var err error
		proxyReader, err = server.NewProxyProtocolReader("USER-API", proxyConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to create PROXY protocol reader: %w", err)
		}
		logger.Info("PROXY protocol enabled for incoming connections", "server", options.Name)
	}

	s := &Server{
		name:              options.Name,
		addr:              options.Addr,
		sieveExtensions:   sieveengine.EffectiveExtensions(options.SieveExtensions),
		maxConnections:    options.MaxConnections,
		tokenDuration:     options.TokenDuration,
		tokenIssuer:       options.TokenIssuer,
		rdb:               rdb,
		storage:           options.Storage,
		rs3:               newResilientStorage(options.Storage),
		cache:             options.Cache,
		uploader:          options.Uploader,
		uploadMaxAttempts: options.UploadMaxAttempts,
		authLimiter:       authLimiter,
		tls:               options.TLS,
		tlsConfig:         tlsConfig,
		proxyReader:       proxyReader,
		sharedMailboxes:   options.SharedMailboxes,
	}
	if rdb != nil {
		s.activeAccountID = rdb.GetCredentialEpochFromReadPoolWithRetry
		s.credentialEpoch = rdb.GetCredentialEpochWithRetry
	}
	s.settings.Store(&reloadableSettings{
		jwtSecret:      options.JWTSecret,
		allowedOrigins: options.AllowedOrigins,
		allowedHosts:   options.AllowedHosts,
	})
	warnUnusableAllowedHosts(options.Name, options.AllowedHosts)

	return s, nil
}

// Start starts the HTTP Mail API server
// ReloadConfig updates runtime-configurable settings from new config.
func (s *Server) ReloadConfig(cfg config.ServerConfig) error {
	var reloaded []string
	var refused error
	next := *s.settings.Load()

	if cfg.JWTSecret != "" && cfg.JWTSecret != next.jwtSecret {
		// Tokens signed with the previous secret stop validating, as on the User API
		// proxy, which reloads it too.
		if err := checkJWTSecret(cfg.JWTSecret); err != nil {
			// The rest still reloads. The error has the caller log a failed reload, so an
			// operator rotating a leaked secret learns that the old one is still live.
			refused = fmt.Errorf("jwt_secret refused, the previous one stays in use: %w", err)
		} else {
			next.jwtSecret = cfg.JWTSecret
			reloaded = append(reloaded, "jwt_secret")
		}
	}
	// Reload receives the complete config, so an empty or removed list means what
	// it does at startup: no origin is authorized, and every host is allowed.
	if !slices.Equal(cfg.AllowedOrigins, next.allowedOrigins) {
		next.allowedOrigins = slices.Clone(cfg.AllowedOrigins)
		reloaded = append(reloaded, "allowed_origins")
	}
	if !slices.Equal(cfg.AllowedHosts, next.allowedHosts) {
		next.allowedHosts = slices.Clone(cfg.AllowedHosts)
		warnUnusableAllowedHosts(s.name, next.allowedHosts)
		reloaded = append(reloaded, "allowed_hosts")
	}

	if len(reloaded) > 0 {
		s.settings.Store(&next)
		logger.Info("User API config reloaded", "name", s.name, "updated", reloaded)
	}
	return refused
}

func Start(ctx context.Context, rdb *resilient.ResilientDatabase, options ServerOptions, errChan chan error) *Server {
	server, err := New(rdb, options)
	if err != nil {
		errChan <- fmt.Errorf("failed to create HTTP Mail API server: %w", err)
		return nil
	}
	go func() {
		if err := server.Run(ctx); err != nil && ctx.Err() == nil {
			errChan <- fmt.Errorf("HTTP Mail API server failed: %w", err)
		}
	}()
	return server
}

// writeTimeout is the http.Server WriteTimeout: no answer later than this after a request
// was read reaches its client, unless the handler moves the deadline (a delayed login,
// server.ApplyHTTPAuthenticationDelay).
const writeTimeout = 30 * time.Second

// Run starts the HTTP Mail API server and blocks until it stops. It returns nil
// when stopped via ctx cancellation.
func (s *Server) Run(ctx context.Context) error {
	defer server.UnregisterRateLimiter("userapi", s.name)
	if ctx.Err() != nil {
		return nil
	}

	protocol := "HTTP"
	if s.tls {
		protocol = "HTTPS"
	}
	serverName := s.name
	if serverName == "" {
		serverName = "default"
	}
	logger.Info("HTTP Mail API: Starting server", "name", serverName, "protocol", protocol, "addr", s.addr)

	router := s.SetupRoutes()

	httpServer := &http.Server{
		Addr:              s.addr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second, // slowloris-on-headers defense
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       120 * time.Second,
	}
	if s.tls {
		httpServer.TLSConfig = s.tlsConfig
	}
	s.server = httpServer

	if ctx.Err() != nil {
		return nil
	}

	stopCtx, stopCancel := context.WithCancel(ctx)
	defer stopCancel()

	// Graceful shutdown
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-stopCtx.Done()
		if ctx.Err() == nil {
			return
		}
		logger.Info("HTTP Mail API: Shutting down server...", "name", s.name)
		server.UnregisterRateLimiter("userapi", s.name)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("HTTP Mail API: Error shutting down server", "name", s.name, "error", err)
		}
	}()

	// Create listener
	listener, err := net.Listen("tcp", s.addr)
	if err != nil {
		stopCancel()
		<-shutdownDone
		return fmt.Errorf("failed to create listener: %w", err)
	}

	// Wrap listener with PROXY protocol support if enabled. The shared
	// listener parses headers per-connection off the accept path and never
	// surfaces per-connection PROXY errors to http.Server.Serve (the old
	// inline listener returned them, and net/http treats non-temporary
	// Accept errors as fatal — one malformed header killed the listener).
	// The HTTP variant makes RemoteAddr() report the forwarded client IP,
	// which is what allowed_hosts and rate limiting read via r.RemoteAddr.
	listener = server.WrapProxyProtocolHTTP(listener, s.proxyReader, "USER-API")

	// Cap concurrent connections (0 = unlimited, like the other server types) to
	// prevent connection/goroutine exhaustion on the HTTP API.
	if s.maxConnections > 0 {
		listener = netutil.LimitListener(listener, s.maxConnections)
	}

	if ctx.Err() != nil {
		listener.Close()
		<-shutdownDone
		return nil
	}

	// Start server with or without TLS. The certificate is in TLSConfig
	// already, from the global [tls] manager or the certificate files.
	if s.tls {
		err = httpServer.ServeTLS(listener, "", "")
	} else {
		err = httpServer.Serve(listener)
	}
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		<-shutdownDone
		return nil
	}
	stopCancel()
	<-shutdownDone
	return err
}

// SetupRoutes configures all HTTP routes and middleware
func (s *Server) SetupRoutes() http.Handler {
	mux := http.NewServeMux()

	// Public routes (no authentication required)
	mux.HandleFunc("/user/auth/login", s.routeHandler("POST", s.handleLogin))
	mux.HandleFunc("/user/auth/refresh", s.routeHandler("POST", s.handleRefreshToken))

	// Mailbox operations
	mux.Handle("/user/mailboxes", s.jwtAuthMiddleware(s.multiMethodHandler(map[string]http.HandlerFunc{
		"GET":  s.handleListMailboxes,
		"POST": s.handleCreateMailbox,
	})))
	mux.Handle("/user/mailboxes/", s.jwtAuthMiddleware(http.HandlerFunc(s.handleMailboxWithName)))

	// Message operations
	mux.Handle("/user/messages/", s.jwtAuthMiddleware(http.HandlerFunc(s.handleMessageOperations)))

	// Sieve filter operations
	mux.Handle("/user/filters", s.jwtAuthMiddleware(s.routeHandler("GET", s.handleListFilters)))
	mux.Handle("/user/filters/", s.jwtAuthMiddleware(http.HandlerFunc(s.handleFilterOperations)))

	// Every other path (ServeMux's own 404 is text/plain)
	mux.HandleFunc("/", s.notFound)

	// Wrap with middleware (in reverse order - last applied is outermost)
	handler := s.loggingMiddleware(mux)
	handler = s.corsMiddleware(handler)
	handler = s.allowedHostsMiddleware(handler)

	return handler
}

// handleMailboxWithName routes mailbox operations that include a mailbox name
func (s *Server) handleMailboxWithName(w http.ResponseWriter, r *http.Request) {
	// The endpoint is picked by what follows the name, in the escaped path (an
	// encoded "/" belongs to the name, see pathName) and only after a name: a
	// DELETE of the top-level mailbox "search" deletes that mailbox.
	path := strings.TrimPrefix(escapedRoutingPath(r), "/user/mailboxes/")

	// Check for subscribe/unsubscribe operations
	if strings.HasSuffix(path, "/subscribe") {
		if r.Method != "POST" {
			s.methodNotAllowed(w, "POST")
			return
		}
		s.handleSubscribeMailbox(w, r)
		return
	}
	if strings.HasSuffix(path, "/unsubscribe") {
		if r.Method != "POST" {
			s.methodNotAllowed(w, "POST")
			return
		}
		s.handleUnsubscribeMailbox(w, r)
		return
	}

	// Check for message listing/search
	if strings.HasSuffix(path, "/messages") {
		if r.Method != "GET" {
			s.methodNotAllowed(w, "GET")
			return
		}
		s.handleListMessages(w, r)
		return
	}
	if strings.HasSuffix(path, "/search") {
		if r.Method != "GET" {
			s.methodNotAllowed(w, "GET")
			return
		}
		s.handleSearchMessages(w, r)
		return
	}

	// Otherwise it's the mailbox itself, which can only be deleted
	if r.Method == "DELETE" {
		s.handleDeleteMailbox(w, r)
		return
	}

	s.methodNotAllowed(w, "DELETE")
}

// handleMessageOperations routes message operations
func (s *Server) handleMessageOperations(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Check for body/raw endpoints
	if strings.HasSuffix(path, "/body") {
		if r.Method != "GET" {
			s.methodNotAllowed(w, "GET")
			return
		}
		s.handleGetMessageBody(w, r)
		return
	}
	if strings.HasSuffix(path, "/raw") {
		if r.Method != "GET" {
			s.methodNotAllowed(w, "GET")
			return
		}
		s.handleGetMessageRaw(w, r)
		return
	}

	// Otherwise it's a basic message operation
	switch r.Method {
	case "GET":
		s.handleGetMessage(w, r)
	case "PATCH":
		s.handleUpdateMessage(w, r)
	case "DELETE":
		s.handleDeleteMessage(w, r)
	default:
		s.methodNotAllowed(w, "GET", "PATCH", "DELETE")
	}
}

// handleFilterOperations routes Sieve filter operations
func (s *Server) handleFilterOperations(w http.ResponseWriter, r *http.Request) {
	// As in handleMailboxWithName: /activate is matched only after a script
	// name, so a script named "activate" is addressed by that name.
	path := strings.TrimPrefix(escapedRoutingPath(r), "/user/filters/")

	// Check for capabilities endpoint
	if path == "capabilities" {
		if r.Method != "GET" {
			s.methodNotAllowed(w, "GET")
			return
		}
		s.handleGetCapabilities(w, r)
		return
	}

	// Check for activate endpoint
	if strings.HasSuffix(path, "/activate") {
		if r.Method != "POST" {
			s.methodNotAllowed(w, "POST")
			return
		}
		s.handleActivateFilter(w, r)
		return
	}

	// Otherwise it's a CRUD operation on the filter itself
	switch r.Method {
	case "GET":
		s.handleGetFilter(w, r)
	case "PUT":
		s.handlePutFilter(w, r)
	case "DELETE":
		s.handleDeleteFilter(w, r)
	default:
		s.methodNotAllowed(w, "GET", "PUT", "DELETE")
	}
}

// Middleware functions

func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		logger.Debug("HTTP Mail API: request", "name", s.name, "method", r.Method, "path", r.URL.Path, "remote", r.RemoteAddr)
		next.ServeHTTP(w, r)
		logger.Debug("HTTP Mail API: request completed", "name", s.name, "method", r.Method, "path", r.URL.Path, "duration", time.Since(start))
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The CORS policy is shared with the User API proxy, which applies it to the
		// responses it writes itself.
		server.SetCORSHeaders(w.Header(), r.Header.Get("Origin"), s.settings.Load().allowedOrigins)

		// Handle preflight requests
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowedHostsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHosts := s.settings.Load().allowedHosts
		if len(allowedHosts) == 0 {
			// No restrictions, allow all hosts
			next.ServeHTTP(w, r)
			return
		}

		clientIP := getClientIP(r)
		if !isIPAllowed(clientIP, allowedHosts) {
			s.writeError(w, http.StatusForbidden, "Host not allowed")
			return
		}

		next.ServeHTTP(w, r)
	})
}

// Utility functions

func getClientIP(r *http.Request) string {
	// Extract IP from RemoteAddr (which may be set by PROXY protocol or real TCP peer)
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		// If splitting fails, return as-is (already an IP without port)
		return r.RemoteAddr
	}
	return host
}

// isIPAllowed reports whether clientIP matches an IP or CIDR entry of allowedHosts.
// An entry that is neither (a host name, a typo) matches no client but does not stop
// the other entries from matching; warnUnusableAllowedHosts reports it once per list.
func isIPAllowed(clientIP string, allowedHosts []string) bool {
	return helpers.IPInNetworks(net.ParseIP(clientIP), allowedHosts)
}

// warnUnusableAllowedHosts logs the allowed_hosts entries that are not an IP address
// or CIDR, when a list is configured (startup) or replaced (reload).
func warnUnusableAllowedHosts(name string, allowedHosts []string) {
	for _, entry := range helpers.InvalidNetworkEntries(allowedHosts) {
		logger.Warn("HTTP Mail API: allowed_hosts entry is not an IP address or CIDR and matches no client", "name", name, "entry", entry)
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		logger.Warn("HTTP Mail API: Error encoding JSON response", "name", s.name, "error", err)
	}
}

func (s *Server) writeError(w http.ResponseWriter, status int, message string) {
	s.writeJSON(w, status, map[string]string{"error": message})
}

// maxJSONBodyBytes caps a JSON request body other than a login, a refresh or a Sieve
// script: a mailbox name or a list of flags, each far smaller.
const maxJSONBodyBytes = 64 << 10

// decodeJSONBody decodes the first JSON value of r's body into dst, reading at most
// limit bytes of it, so that no request makes the decoder buffer more than limit. When
// it cannot, it answers the request and returns false: 413 for a body over the limit (a
// body too large is not malformed, RFC 9110 section 15.5.14), 400 for anything else.
//
// The limit is on the whole body, not on its JSON value: the rest of the body is read
// (and discarded, no further than the limit) before anything is answered, so a small
// value followed by enough data to take the body over the limit is 413 too, as is a body
// over the limit that fails to decode. The User API proxy counts a login or refresh body
// the same way, so both answer a body alike. Data after the value that keeps the body
// within the limit is ignored, as json.Decoder always ignored it.
func (s *Server) decodeJSONBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decodeErr := json.NewDecoder(r.Body).Decode(dst)
	_, drainErr := io.Copy(io.Discard, r.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(decodeErr, &tooLarge) || errors.As(drainErr, &tooLarge) {
		s.writeError(w, http.StatusRequestEntityTooLarge, server.UserAPIBodyTooLarge)
		return false
	}
	if decodeErr != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	return true
}

// writeTokenRefused answers 401 for a bearer token the request presented and that was
// refused: expired, malformed, badly signed, or no longer valid for its account, in the
// Authorization header or as the token of a refresh. The challenge says
// error="invalid_token" (RFC 6750 section 3.1), so a client can tell it apart from a
// request that carried no token.
func (s *Server) writeTokenRefused(w http.ResponseWriter) {
	server.SetBearerChallenge(w.Header(), server.UserAPIRealm, server.BearerInvalidToken)
	s.writeError(w, http.StatusUnauthorized, "Invalid or expired token")
}

// writeLoginRefused answers 401 {"error": "Invalid credentials"} for a refused login:
// unknown address, deleted account, wrong password, or a client the rate limiter blocks,
// all alike. RFC 9110 section 15.5.2 requires a challenge on every 401, and RFC 6750
// section 3 lets a resource server send the Bearer one "in response to other conditions
// as well": it is the realm's challenge, without an error code because a login presents
// no token (section 3.1), the one a request without a token gets on every other endpoint.
func (s *Server) writeLoginRefused(w http.ResponseWriter) {
	server.SetBearerChallenge(w.Header(), server.UserAPIRealm, "")
	s.writeError(w, http.StatusUnauthorized, "Invalid credentials")
}

// getProxyProtocolTrustedProxies returns the hosts trusted to send PROXY headers: the
// ProxyProtocolTrustedProxies option if set, otherwise trusted_networks. No config key
// sets that option (there is no proxy_protocol_trusted_proxies, #542), so in a running
// server PROXY trust is always [servers] trusted_networks.
func getProxyProtocolTrustedProxies(proxyProtocolTrusted, trustedNetworks []string) []string {
	if len(proxyProtocolTrusted) > 0 {
		return proxyProtocolTrusted
	}
	return trustedNetworks
}
