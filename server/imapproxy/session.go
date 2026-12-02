package imapproxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/lookupcache"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/idgen"
	"github.com/migadu/sora/server/proxy"
)

// Session represents an IMAP proxy session.
type Session struct {
	authSessionGeneration uint64 // captured before each credential verdict
	server                *Server
	settings              *reloadableSettings // the server's settings when the session started (see reloadableSettings)
	startTLSInProgress    bool                // Protected by mu; asynchronous notices are omitted during negotiation
	greeted               bool                // The greeting has been written, under mu: before it the implicit-TLS handshake may be pending, and a BYE written then would wait for it or be refused
	clientConn            net.Conn            // The client transport: listenerConn, or the TLS conn above it after STARTTLS (reassigned under mu)
	listenerConn          net.Conn            // The accepted connection, never reassigned: its SoraConn carries the JA4, username and timeouts
	backendConn           net.Conn            // Reassigned on backend connect/error; writes must hold mu (sendGracefulShutdownMessage reads it from the Stop goroutine)
	backendReader         *bufio.Reader
	backendWriter         *bufio.Writer
	clientReader          *bufio.Reader
	clientWriter          *bufio.Writer
	username              string
	accountID             int64
	isRemoteLookupAccount bool
	routingInfo           *proxy.UserRoutingInfo
	routingMethod         string // Routing method used: remotelookup, affinity, consistent_hash, roundrobin
	authMethod            string // How the login authenticated (cache, remotelookup, main_db, master), for the "authentication complete" line
	authCached            bool   // Whether that login was answered from the lookup or auth cache
	serverAddr            string
	sessionID             string                    // Proxy session ID for end-to-end tracing
	clientAddr            string                    // Cached client address to avoid touching closed connection
	proxyInfo             *server.ProxyProtocolInfo // PROXY protocol info (real client IP/port)
	mu                    sync.Mutex
	ctx                   context.Context
	cancel                context.CancelFunc
	errorCount            int
	startTime             time.Time
	releaseConn           func() // Connection limiter cleanup function
	gracefulShutdown      bool   // Set during server shutdown to prevent copy goroutine from closing clientConn
	closingForMaintenance bool   // Closed for backend maintenance: the session ends with endForMaintenance once the backend has closed
	proxying              bool   // In proxy mode: the login reply has gone out (guarded by mu)

	// writeMu orders the writes to clientConn once the session proxies: the backend-to-client
	// copy, and a BYE the proxy adds (sendBye), which must land between two responses. It
	// guards resp, byePending and byeSent. Taken before mu, never while holding it.
	writeMu           sync.Mutex
	resp              responseBoundary // where the backend's response stream stands
	byePending        string           // a BYE to write as soon as the stream is between responses
	byeSent           bool             // a BYE was written: none is written again
	submittedUsername string           // Username exactly as submitted by the client (lookup-cache key)
	connRegistered    bool             // connTracker.RegisterConnection accepted this session: close() unregisters only then
}

// newSession creates a new IMAP proxy session.
func newSession(s *Server, conn net.Conn) *Session {
	sessionCtx, sessionCancel := context.WithCancel(s.ctx)

	// PROXY protocol handling happens inside the listener chain (the header
	// must be read from the raw stream BEFORE the TLS wrapper); discover the
	// PROXY info via the wrapper-chain walk. This runs BEFORE the deferred
	// TLS handshake in handleConnection, where gating on the client IP needs
	// it.
	proxyInfo := server.GetProxyProtocolInfo(conn)

	// Determine real client address (from PROXY header or direct connection)
	clientAddr := server.GetRealClientIP(conn, proxyInfo)

	return &Session{
		server:       s,
		settings:     s.loadSettings(),
		clientConn:   conn,
		listenerConn: conn,
		clientReader: bufio.NewReader(conn),
		clientWriter: bufio.NewWriter(conn),
		clientAddr:   clientAddr,
		proxyInfo:    proxyInfo,
		ctx:          sessionCtx,
		cancel:       sessionCancel,
		errorCount:   0,
		startTime:    time.Now(),
		// Generate the session id once, up front, so every log line for this
		// connection carries it. It's also forwarded to the backend (PROXY v2 TLV /
		// ID command) and logged there as proxy_session for end-to-end tracing.
		sessionID: idgen.New(),
	}
}

// handleConnection handles the proxy session.
func (s *Session) handleConnection() {
	defer s.cancel()
	defer s.close()
	defer s.DebugLog("handleConnection() returning")

	// Ensure connections are closed when context is cancelled (e.g. by absolute timeout or server shutdown)
	// This serves as a fail-safe to unblock reads that don't inherently respect context cancellation
	go func() {
		<-s.ctx.Done()
		// Force close connection to unblock any pending Read calls
		// Use mutex to ensure safe access consistent with close()
		s.mu.Lock()
		if s.clientConn != nil {
			s.clientConn.Close()
		}
		backend := s.backendConn
		s.mu.Unlock()
		// The backend too: closing the client does not unblock a read on the backend
		// (a greeting or login reply that never comes), which would hold the session
		// until the connect timeout. Raw socket first, outside the mutex: a TLS
		// close_notify can wait for its peer. connectToBackend refuses to install a
		// connection once the context has ended, so none is missed here.
		closeMaintenanceTransport(backend)
	}()

	// Enforce absolute session timeout to prevent hung sessions from leaking
	if s.settings.absoluteSessionTimeout > 0 {
		// The timer goroutine only cancels: logging there read the session's
		// username/account fields while the session goroutine wrote them. The
		// session goroutine logs it on the way out instead.
		var timedOut atomic.Bool
		timeout := time.AfterFunc(s.settings.absoluteSessionTimeout, func() {
			timedOut.Store(true)
			s.cancel() // Force cancel context to unblock any stuck I/O
		})
		defer func() {
			if timeout.Stop() || !timedOut.Load() {
				return // ended before the timeout
			}
			s.InfoLog("Absolute session timeout reached - force closed", "duration", s.settings.absoluteSessionTimeout)
		}()
	}

	s.InfoLog("connected")

	// Complete the deferred TLS handshake (implicit-TLS listeners). The helper
	// walks the Unwrap() chain, so the handshake runs through the PROXY conn
	// and consumes any ClientHello bytes buffered alongside the PROXY header.
	// Failure is a silent close: no plaintext banner onto a broken TLS stream.
	if _, err := server.PerformDeferredTLSHandshake(s.clientConn); err != nil {
		s.WarnLog("TLS handshake failed", "error", err)
		return
	}

	// Send greeting
	if err := s.sendGreeting(); err != nil {
		if !errors.Is(err, errSessionShuttingDown) {
			s.ErrorLog("Failed to send greeting", "error", err)
		}
		return
	}

	// Handle authentication phase
	authenticated := false
	for !authenticated {
		// Set a read deadline for the client command to prevent idle connections
		// from sitting in the authentication phase forever.
		if s.settings.authIdleTimeout > 0 {
			if err := s.clientConn.SetReadDeadline(time.Now().Add(s.settings.authIdleTimeout)); err != nil {
				s.ErrorLog("Failed to set read deadline", "error", err)
				return
			}
		}

		// Read command from client
		line, err := s.readPreAuthLine() // bound pre-auth line to prevent memory exhaustion
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				s.DebugLog("client timed out waiting for command")
				s.sendResponse("* BYE Idle timeout")
				return
			}
			if errors.Is(err, server.ErrLineTooLong) {
				s.sendResponse("* BYE Command line too long")
				return
			}
			if err != io.EOF {
				s.DebugLog("error reading from client", "error", err)
			}
			return
		}

		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")

		// Use the shared command parser. IMAP commands have tags.
		tag, command, args, err := server.ParseLine(line, true)

		// LOGIN and ID read the literals in their arguments. Every other
		// command, and a line that does not parse, is answered without its
		// arguments being read, but the literals ending its lines still belong
		// to it: read them first, or they are parsed as the next command.
		if (err != nil || (command != "LOGIN" && command != "ID")) && s.skipLiterals(line, false) != nil {
			return
		}

		if err != nil {
			// This would be a malformed line, e.g., unclosed quote.
			// Send a tagged BAD response if we have a tag.
			var resp string
			if tag != "" {
				resp = fmt.Sprintf("%s BAD %s", tag, err.Error())
			} else {
				resp = fmt.Sprintf("* BAD %s", err.Error())
			}
			if s.handleAuthError(resp) {
				return
			}
			continue
		}

		// Log the parsed client command, masking credentials (LOGIN/AUTHENTICATE) so a
		// cleartext password never reaches the debug log.
		s.DebugLog("client command", "cmd", helpers.MaskSensitive(line, command, "LOGIN", "AUTHENTICATE"))

		if tag == "" { // Empty line
			continue
		}
		if command == "" { // Tag only
			if s.handleAuthError(fmt.Sprintf("%s BAD Command is missing", tag)) {
				return
			}
			continue
		}

		switch command {
		case "LOGIN":
			// Check insecure_auth: reject LOGIN over non-TLS when insecure_auth is false
			if !s.server.insecureAuth && !server.ConnIsTLS(s.clientConn) {
				if s.skipLiterals(line, false) != nil ||
					s.handleAuthError(fmt.Sprintf("%s NO [PRIVACYREQUIRED] Authentication requires TLS connection", tag)) {
					return
				}
				continue
			}
			authStart := time.Now()
			// LOGIN has exactly two arguments. A username literal ends this
			// physical line; its password follows the literal's octets. A
			// literal is announced immediately before the CRLF: "{N+}" or "{N}"
			// followed by white space is neither a literal nor an atom.
			usernameLiteral := len(args) > 0 && strings.HasPrefix(args[0], "{") && strings.HasSuffix(args[0], "}")
			passwordLiteral := len(args) == 2 && strings.HasPrefix(args[1], "{") && strings.HasSuffix(args[1], "}")
			_, _, hasTrailingLiteral := trailingLiteral(line)
			if strings.Contains(line, "\r") || len(args) > 2 || (usernameLiteral && len(args) > 1) ||
				(hasTrailingLiteral && !usernameLiteral && !passwordLiteral) ||
				((usernameLiteral || passwordLiteral) && !strings.HasSuffix(line, "}")) {
				if s.skipLiterals(line, false) != nil ||
					s.handleAuthError(fmt.Sprintf("%s BAD Invalid LOGIN arguments", tag)) {
					return
				}
				continue
			}
			var username, password string

			// Handle literals in LOGIN command
			if len(args) >= 1 {
				username = server.UnquoteString(args[0])

				// Check if username is a literal
				if strings.HasPrefix(args[0], "{") && strings.HasSuffix(args[0], "}") {
					literalSize, nonSync, err := server.ParseLiteral(args[0])
					if err != nil || preAuthLiteralTooBig(literalSize, nonSync) {
						if s.skipLiterals(line, false) != nil ||
							s.handleAuthError(fmt.Sprintf("%s BAD Invalid literal in username", tag)) {
							return
						}
						continue
					}

					// Send continuation (RFC 9051: continue-req = "+" SP ...) only for
					// synchronizing literals; for {N+} the data is already in flight.
					if !nonSync {
						s.sendResponse("+ ")
					}

					// Read literal data
					literalBuf := make([]byte, literalSize)
					if _, err := io.ReadFull(s.clientReader, literalBuf); err != nil {
						s.handleAuthError(fmt.Sprintf("%s BAD Failed to read username literal", tag))
						return // The literal boundary is unknown after a partial read.
					}
					username = string(literalBuf)

					// Read the rest of the line (should be password or another literal)
					line, err := s.readPreAuthLine() // bound pre-auth line to prevent memory exhaustion
					if err != nil {
						if err != io.EOF {
							s.DebugLog("error reading password after username literal", "error", err)
						}
						return
					}
					rest := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
					if rest == "" {
						if s.handleAuthError(fmt.Sprintf("%s BAD LOGIN requires username and password", tag)) {
							return
						}
						continue
					}

					// RFC 9051 §9: login = "LOGIN" SP userid SP password. After reading the
					// username literal octets, the continuation line must start with a single
					// SP followed immediately by the password, without embedded CR or
					// surrounding whitespace.
					afterSP, hasLeadingSP := strings.CutPrefix(rest, " ")
					if !hasLeadingSP || afterSP == "" || strings.Contains(afterSP, "\r") || strings.TrimSpace(afterSP) != afterSP {
						if s.skipLiterals(rest, false) != nil ||
							s.handleAuthError(fmt.Sprintf("%s BAD Invalid LOGIN arguments", tag)) {
							return
						}
						continue
					}
					line = afterSP

					// The remainder must contain just the password. Parse it as
					// an argument so quoted spaces and escapes stay one value.
					_, _, passwordArgs, parseErr := server.ParseLine("x LOGIN "+line, true)
					_, _, hasTrailingLiteral := trailingLiteral(rest)
					passwordLiteral := strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}")
					if parseErr != nil || len(passwordArgs) != 1 || (hasTrailingLiteral && !passwordLiteral) ||
						(passwordLiteral && !strings.HasSuffix(rest, "}")) {
						if s.skipLiterals(rest, false) != nil ||
							s.handleAuthError(fmt.Sprintf("%s BAD Invalid LOGIN arguments", tag)) {
							return
						}
						continue
					}

					// Check if password is a literal
					if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
						literalSize, nonSync, err := server.ParseLiteral(line)
						if err != nil || preAuthLiteralTooBig(literalSize, nonSync) {
							if s.skipLiterals(line, false) != nil ||
								s.handleAuthError(fmt.Sprintf("%s BAD Invalid literal in password", tag)) {
								return
							}
							continue
						}

						// Send continuation (RFC 9051: continue-req = "+" SP ...) only for
						// synchronizing literals; for {N+} the data is already in flight.
						if !nonSync {
							s.sendResponse("+ ")
						}

						// Read literal data
						literalBuf := make([]byte, literalSize)
						if _, err := io.ReadFull(s.clientReader, literalBuf); err != nil {
							s.handleAuthError(fmt.Sprintf("%s BAD Failed to read password literal", tag))
							return // The literal boundary is unknown after a partial read.
						}
						password = string(literalBuf)

						// The password is the final argument: drain any extra
						// literal before refusing it, never authenticate a prefix.
						extra, err := s.finishLoginLiteral()
						if err != nil {
							return
						}
						if extra {
							if s.handleAuthError(fmt.Sprintf("%s BAD Invalid LOGIN arguments", tag)) {
								return
							}
							continue
						}
					} else {
						password = server.UnquoteString(line)
					}
				} else if len(args) >= 2 {
					// Normal case - both args on one line
					password = server.UnquoteString(args[1])

					// Check if password is a literal (username was not)
					if strings.HasPrefix(args[1], "{") && strings.HasSuffix(args[1], "}") {
						literalSize, nonSync, err := server.ParseLiteral(args[1])
						if err != nil || preAuthLiteralTooBig(literalSize, nonSync) {
							if s.skipLiterals(line, false) != nil ||
								s.handleAuthError(fmt.Sprintf("%s BAD Invalid literal in password", tag)) {
								return
							}
							continue
						}

						// Send continuation (RFC 9051: continue-req = "+" SP ...) only for
						// synchronizing literals; for {N+} the data is already in flight.
						if !nonSync {
							s.sendResponse("+ ")
						}

						// Read literal data
						literalBuf := make([]byte, literalSize)
						if _, err := io.ReadFull(s.clientReader, literalBuf); err != nil {
							s.handleAuthError(fmt.Sprintf("%s BAD Failed to read password literal", tag))
							return // The literal boundary is unknown after a partial read.
						}
						password = string(literalBuf)

						// The password is the final argument: drain any extra
						// literal before refusing it, never authenticate a prefix.
						extra, err := s.finishLoginLiteral()
						if err != nil {
							return
						}
						if extra {
							if s.handleAuthError(fmt.Sprintf("%s BAD Invalid LOGIN arguments", tag)) {
								return
							}
							continue
						}
					}
				} else {
					if s.handleAuthError(fmt.Sprintf("%s BAD LOGIN requires username and password", tag)) {
						return
					}
					continue
				}
			} else {
				if s.handleAuthError(fmt.Sprintf("%s BAD LOGIN requires username and password", tag)) {
					return
				}
				continue
			}

			// A missing argument above is BAD ("arguments invalid", RFC 9051
			// §6.2.3); an empty user name or password given as a string is a
			// well-formed LOGIN whose credentials no account has: refused by
			// authenticateUser like any other failed login, same reply and count.

			if err := s.authenticateUser(username, password); err != nil {
				s.DebugLog("authentication failed", "error", err)
				// The rate limiter requests a disconnect via a BYE-typed error;
				// honor it instead of letting the client keep hammering on the
				// same connection.
				var imapErr *imap.Error
				if errors.As(err, &imapErr) && imapErr.Type == imap.StatusResponseTypeBye {
					s.sendResponse(fmt.Sprintf("%s NO Authentication failed", tag))
					s.sendResponse(fmt.Sprintf("* BYE [%s] %s", imapErr.Code, imapErr.Text))
					return
				}
				// Check if error is due to server shutdown or temporary unavailability
				if server.IsTemporaryAuthFailure(err) {
					s.sendResponse(fmt.Sprintf("%s NO [UNAVAILABLE] %s", tag, err.Error()))
				} else {
					s.sendResponse(fmt.Sprintf("%s NO Authentication failed", tag))
				}
				continue
			}

			// Only set username if it wasn't already set by remotelookup (which may have extracted actual email from token)
			if s.username == "" {
				// Parse and use base address (without +detail) for backend impersonation
				if addr, err := server.NewAddress(username); err == nil {
					s.username = addr.BaseAddress()
				} else {
					s.username = username // Fallback if parsing fails
				}
			}

			// Set username on client connection for timeout logging
			if soraConn, ok := s.listenerConn.(interface{ SetUsername(string) }); ok {
				soraConn.SetUsername(s.username)
			}

			if !s.postAuthenticationSetup(tag, authStart) {
				// postAuthenticationSetup already sent the tagged error and final BYE
				return
			}
			authenticated = true

		case "AUTHENTICATE":
			// Check insecure_auth: reject SASL PLAIN over non-TLS when insecure_auth
			// is false (same gate as LOGIN; PLAIN carries cleartext credentials).
			if !s.server.insecureAuth && !server.ConnIsTLS(s.clientConn) {
				if s.handleAuthError(fmt.Sprintf("%s NO [PRIVACYREQUIRED] Authentication requires TLS connection", tag)) {
					return
				}
				continue
			}
			authStart := time.Now()
			// RFC 9051 §6.2.2 and §9:
			//   authenticate = "AUTHENTICATE" SP auth-type [SP initial-resp] *(CRLF base64)
			//   auth-type    = atom
			//   initial-resp = (base64 / "=")
			// A missing mechanism, extra arguments, a non-atom mechanism, or a
			// trailing literal is "arguments invalid" (BAD); a named mechanism
			// the proxy does not support is NO.
			if len(args) < 1 {
				if s.handleAuthError(fmt.Sprintf("%s BAD AUTHENTICATE requires a mechanism name", tag)) {
					return
				}
				continue
			}
			_, _, hasTrailingLiteral := trailingLiteral(line)
			if len(args) > 2 || hasTrailingLiteral || !isIMAPAtom(args[0]) {
				if s.handleAuthError(fmt.Sprintf("%s BAD Invalid AUTHENTICATE arguments", tag)) {
					return
				}
				continue
			}

			var decoded []byte
			if len(args) == 2 {
				var ok bool
				decoded, ok = decodeSASLResponse(args[1], true)
				if !ok {
					if s.handleAuthError(fmt.Sprintf("%s BAD Invalid base64 encoding", tag)) {
						return
					}
					continue
				}
			}
			// server.ParseLine trims whitespace (including CR) around the line and
			// between tokens; reject any bare or duplicate CR remaining in line.
			if strings.Contains(line, "\r") {
				if s.handleAuthError(fmt.Sprintf("%s BAD Invalid AUTHENTICATE arguments", tag)) {
					return
				}
				continue
			}

			if server.ToUpperASCII(args[0]) != "PLAIN" {
				if s.handleAuthError(fmt.Sprintf("%s NO AUTHENTICATE PLAIN is the only supported mechanism", tag)) {
					return
				}
				continue
			}

			if len(args) == 1 {
				// No initial response, send continuation request
				// (RFC 9051: continue-req = "+" SP ...)
				s.sendResponse("+ ")

				// Read SASL response from client
				saslLine, err := s.readPreAuthLine() // bound pre-auth SASL response
				if err != nil {
					if err != io.EOF {
						s.DebugLog("error reading SASL response", "error", err)
					}
					return // Client connection error, can't continue
				}
				saslLine = strings.TrimSuffix(strings.TrimSuffix(saslLine, "\n"), "\r")

				if saslLine == "*" {
					// RFC 9051 §6.2.2: a single "*" in reply to a continuation
					// request cancels the authentication exchange. Client-side
					// cancellation is not an error we should count.
					s.sendResponse(fmt.Sprintf("%s BAD Authentication cancelled", tag))
					continue
				}

				var ok bool
				decoded, ok = decodeSASLResponse(saslLine, false)
				if !ok {
					if s.handleAuthError(fmt.Sprintf("%s BAD Invalid base64 encoding", tag)) {
						return
					}
					continue
				}
			}

			parts := strings.Split(string(decoded), "\x00")
			if len(parts) != 3 {
				if s.handleAuthError(fmt.Sprintf("%s NO Invalid SASL PLAIN response", tag)) {
					return
				}
				continue
			}

			authzID := parts[0]
			authnID := parts[1]
			password := parts[2]

			if err := s.authenticateUserWithAuthzID(authzID, authnID, password); err != nil {
				if errors.Is(err, errAuthorizationFailed) {
					s.sendResponse(fmt.Sprintf("%s NO [AUTHORIZATIONFAILED] Proxy login not permitted for this user.", tag))
					continue
				}
				s.DebugLog("authentication failed", "error", err)
				// The rate limiter requests a disconnect via a BYE-typed error;
				// honor it instead of letting the client keep hammering on the
				// same connection.
				var imapErr *imap.Error
				if errors.As(err, &imapErr) && imapErr.Type == imap.StatusResponseTypeBye {
					s.sendResponse(fmt.Sprintf("%s NO Authentication failed", tag))
					s.sendResponse(fmt.Sprintf("* BYE [%s] %s", imapErr.Code, imapErr.Text))
					return
				}
				// This is an actual authentication failure, not a protocol error.
				// The rate limiter handles this, so we don't count it as a command error.
				// Check if error is due to server shutdown or temporary unavailability
				if server.IsTemporaryAuthFailure(err) {
					s.sendResponse(fmt.Sprintf("%s NO [UNAVAILABLE] %s", tag, err.Error()))
				} else {
					s.sendResponse(fmt.Sprintf("%s NO Authentication failed", tag))
				}
				continue
			}

			// Only set username if it wasn't already set by remotelookup (which may have extracted actual email from token)
			if s.username == "" {
				// Parse and use base address (without +detail) for backend impersonation
				if addr, err := server.NewAddress(authnID); err == nil {
					s.username = addr.BaseAddress()
				} else {
					s.username = authnID // Fallback if parsing fails
				}
			}

			// Set username on client connection for timeout logging
			if soraConn, ok := s.listenerConn.(interface{ SetUsername(string) }); ok {
				soraConn.SetUsername(s.username)
			}

			if !s.postAuthenticationSetup(tag, authStart) {
				// postAuthenticationSetup already sent the tagged error and final BYE
				return
			}
			authenticated = true

		case "LOGOUT":
			s.sendResponse("* BYE Proxy logging out")
			s.sendResponse(fmt.Sprintf("%s OK LOGOUT completed", tag))
			return

		case "STARTTLS":
			if !s.handleStartTLS(tag, args) {
				return
			}

		case "CAPABILITY":
			s.sendResponse("* CAPABILITY " + s.preAuthCapabilities() + s.server.additionalCapsSuffix)
			s.sendResponse(fmt.Sprintf("%s OK CAPABILITY completed", tag))

		case "ID":
			// The ID argument list may carry string literals (RFC 2971 allows
			// nstring values; IMAP4rev2 clients such as Outlook send them as
			// non-synchronizing {N+} literals). ParseLine only sees the first
			// physical line, so drain any literal continuation lines here —
			// otherwise the literal payload is read back as commands and burns
			// the pre-auth error budget before LOGIN is ever reached.
			if err := s.skipLiterals(line, true); err != nil {
				if !errors.Is(err, errSyncLiteralTooBig) ||
					s.handleAuthError(fmt.Sprintf("%s BAD Invalid literal", tag)) {
					return
				}
				continue
			}
			idName := s.server.idName
			if idName == "" {
				idName = "Sora"
			}
			version := s.server.idVersion
			if version == "" {
				version = "1.0"
			}
			vendor := s.server.idVendor
			if vendor == "" {
				vendor = "Migadu-Mail GmbH"
			}
			supportURL := s.server.idSupportURL
			if supportURL == "" {
				supportURL = "https://migadu.com"
			}
			// Handle ID command - this is where we add forwarding parameter support
			s.sendResponse(fmt.Sprintf("* ID (\"name\" %q \"version\" %q \"vendor\" %q \"support-url\" %q)", idName, version, vendor, supportURL))
			s.sendResponse(fmt.Sprintf("%s OK ID completed", tag))

		case "NOOP":
			s.sendResponse(fmt.Sprintf("%s OK NOOP completed", tag))

		default:
			if s.handleAuthError(tag + " " + preAuthCommandError(command, args)) {
				return
			}
			continue
		}
	}

	// Clear the read deadline once authenticated, as the connection will now be
	// in proxy mode where idle is handled by the backend (e.g., IDLE command).
	if s.settings.authIdleTimeout > 0 {
		if err := s.clientConn.SetReadDeadline(time.Time{}); err != nil {
			s.WarnLog("failed to clear read deadline", "error", err)
		}
	}
	// Start proxying (at this point backend connection must be successful)
	s.DebugLog("starting proxy for user")
	s.startProxy()
}

// readPreAuthLine requires a complete physical line before pre-authentication
// consumes it. ReadBoundedLine also returns partial EOF data without an error;
// that must not authenticate a prefix or finish a literal command. Keep the
// existing line bound and bare-LF tolerance local to this proxy unchanged.
func (s *Session) readPreAuthLine() (string, error) {
	line, err := server.ReadBoundedLine(s.clientReader, 65536)
	if err == nil && !strings.HasSuffix(line, "\n") {
		return "", io.ErrUnexpectedEOF
	}
	return line, err
}

// finishLoginLiteral consumes the final CRLF after a password literal.
// Anything before the line ending (including whitespace or an extra CR) is
// invalid; any trailing literals still belong to LOGIN and must be drained
// before the command can be rejected.
func (s *Session) finishLoginLiteral() (extra bool, err error) {
	rest, err := s.readPreAuthLine()
	if err != nil {
		return false, err
	}
	rest = strings.TrimSuffix(strings.TrimSuffix(rest, "\n"), "\r")
	if rest == "" {
		return false, nil
	}
	return true, s.skipLiterals(rest, false)
}

// maxNonSyncLiteral is the most octets a non-synchronizing literal may carry.
// Before authentication the proxy advertises LITERAL- and IMAP4rev2, and under
// both a larger one is invalid: "non-synchronizing literals used in any command
// MUST NOT be larger than 4096 bytes" (RFC 7888 §5; RFC 9051 §4.3).
const maxNonSyncLiteral = 4096

// maxPreAuthLiteral bounds each synchronizing literal the pre-auth loop reads.
const maxPreAuthLiteral = 8192

// preAuthLiteralTooBig reports whether the pre-auth loop refuses a literal of
// size octets: over maxNonSyncLiteral for a non-synchronizing one, over
// maxPreAuthLiteral for a synchronizing one.
func preAuthLiteralTooBig(size int, nonSync bool) bool {
	if nonSync {
		return size > maxNonSyncLiteral
	}
	return size > maxPreAuthLiteral
}

var (
	// errSyncLiteralTooBig: skipLiterals sent no continuation request for a
	// synchronizing literal over maxPreAuthLiteral, so the client sends nothing
	// more of the command, and the caller rejects it.
	errSyncLiteralTooBig = errors.New("synchronizing literal too big")
	// errNonSyncLiteralTooBig: skipLiterals ended the session with BYE over a
	// non-synchronizing literal over maxNonSyncLiteral.
	errNonSyncLiteralTooBig = errors.New("non-synchronizing literal too big")
)

// skipLiterals reads the rest of a command whose arguments the pre-auth loop
// does not use, given the command's last line read (without CRLF). A line
// ending in a literal announcement is followed by the literal's octets and then
// by another line of the same command, which may end in a literal again.
//
// The client sends the octets of a non-synchronizing literal "{N+}" without
// waiting, and the server "MUST treat the specified number of following octets
// and the following line ... as part of the same command" (RFC 7888 §3), so
// they are always read: left unread, they would be parsed as further commands.
// A synchronizing literal "{N}" is read only when sync is set, after a
// continuation request. Otherwise the client is still waiting for that request,
// and the response that rejects the command tells it to send no more of it
// (RFC 9051 §2.2.1).
//
// A literal preAuthLiteralTooBig refuses is not read. A non-synchronizing one
// over the LITERAL- bound is invalid and its octets are already in flight, so
// the session ends with BYE [TOOBIG] (RFC 7888 §4 and §5) and
// errNonSyncLiteralTooBig. With sync set, a synchronizing one gets no
// continuation request and errSyncLiteralTooBig. A read error is returned as is.
func (s *Session) skipLiterals(line string, sync bool) error {
	for {
		size, nonSync, ok := trailingLiteral(line)
		if !ok || (!nonSync && !sync) {
			return nil
		}
		if preAuthLiteralTooBig(size, nonSync) {
			if !nonSync {
				return errSyncLiteralTooBig
			}
			s.DebugLog("non-synchronizing literal over the LITERAL- bound", "size", size)
			s.sendResponse("* BYE [TOOBIG] Non-synchronizing literal too big")
			return errNonSyncLiteralTooBig
		}
		if !nonSync {
			s.sendResponse("+ ")
		}
		if _, err := s.clientReader.Discard(size); err != nil {
			return err
		}
		next, err := s.readPreAuthLine()
		if err != nil {
			return err
		}
		line = strings.TrimSuffix(strings.TrimSuffix(next, "\n"), "\r")
	}
}

// trailingLiteral reports the literal announced at the end of a command line
// without its CRLF: "{N}", or "{N+}" for a non-synchronizing one. Only an
// announcement "immediately preceding the CRLF" is one (RFC 7888 §3; RFC 9051
// §9: literal = "{" number64 ["+"] "}" CRLF *CHAR8): followed by white space it
// announces nothing, and the line is the whole command.
func trailingLiteral(line string) (size int, nonSync, ok bool) {
	if !strings.HasSuffix(line, "}") {
		return 0, false, false
	}
	start := strings.LastIndexByte(line, '{')
	if start < 0 {
		return 0, false, false
	}
	digits := line[start+1 : len(line)-1]
	if strings.HasSuffix(digits, "+") {
		nonSync = true
		digits = digits[:len(digits)-1]
	}
	if digits == "" {
		return 0, false, false
	}
	// Only the pre-auth bound matters here. Saturate instead of using
	// Atoi: an all-digit count overflowing int is still an oversized literal,
	// whose in-flight payload cannot safely become further commands.
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false, false
		}
		if size <= maxPreAuthLiteral {
			size = size*10 + int(c-'0')
			if size > maxPreAuthLiteral {
				size = maxPreAuthLiteral + 1
			}
		}
	}
	return size, nonSync, true
}

// isIMAPAtom reports whether s is a non-empty IMAP atom (RFC 9051 §9), matching
// go-imap's imapwire.IsAtomChar so quoted strings, literals, wildcards, and
// control characters are rejected as invalid AUTHENTICATE mechanism syntax.
func isIMAPAtom(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', ')', '{', ' ', '%', '*', '"', '\\', ']':
			return false
		}
		if unicode.IsControl(rune(s[i])) {
			return false
		}
	}
	return true
}

// decodeSASLResponse decodes an IMAP SASL initial-resp or continuation base64
// response (RFC 9051 §6.2.2, §9). A single "=" is valid only as initial-resp
// (zero-length response). Quoted strings are not unquoted, and embedded CR/LF
// (which Go's base64 decoder silently ignores) are rejected.
func decodeSASLResponse(s string, initial bool) ([]byte, bool) {
	if initial && s == "=" {
		return []byte{}, true
	}
	if strings.ContainsAny(s, "\r\n") {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

// preAuthRequiredState maps the commands a backend implements that are not
// valid in the not-authenticated state to their minimum required state.
// Fixed-state commands use the backend's (go-imap) state wording. ESEARCH
// uses the authenticated minimum: the backend can require a selected mailbox
// depending on its IN clause, which this pre-auth rejection does not parse.
// UID commands are keyed "UID <command>".
var preAuthRequiredState = map[string]string{
	"UNAUTHENTICATE": "authenticated",
	"ENABLE":         "authenticated",
	"CREATE":         "authenticated",
	"DELETE":         "authenticated",
	"RENAME":         "authenticated",
	"SUBSCRIBE":      "authenticated",
	"UNSUBSCRIBE":    "authenticated",
	"STATUS":         "authenticated",
	"LIST":           "authenticated",
	"LSUB":           "authenticated",
	"NAMESPACE":      "authenticated",
	"GETACL":         "authenticated",
	"SETACL":         "authenticated",
	"DELETEACL":      "authenticated",
	"LISTRIGHTS":     "authenticated",
	"MYRIGHTS":       "authenticated",
	"IDLE":           "authenticated",
	"NOTIFY":         "authenticated",
	"SELECT":         "authenticated",
	"EXAMINE":        "authenticated",
	"APPEND":         "authenticated",
	"GETMETADATA":    "authenticated",
	"SETMETADATA":    "authenticated",
	"ESEARCH":        "authenticated",
	"CHECK":          "selected",
	"CLOSE":          "selected",
	"UNSELECT":       "selected",
	"EXPUNGE":        "selected",
	"FETCH":          "selected",
	"STORE":          "selected",
	"COPY":           "selected",
	"MOVE":           "selected",
	"SEARCH":         "selected",
	"SORT":           "selected",
	"THREAD":         "selected",
	"UID EXPUNGE":    "selected",
	"UID FETCH":      "selected",
	"UID STORE":      "selected",
	"UID COPY":       "selected",
	"UID MOVE":       "selected",
	"UID SEARCH":     "selected",
	"UID SORT":       "selected",
	"UID THREAD":     "selected",
}

// preAuthCommandError is the tagged reply text (without the tag) for a command
// the pre-auth loop does not handle: an unknown command, or one valid only
// after authentication. Unknown commands receive BAD (RFC 9051 §7.1.3).
// For a known command in the wrong state, §3 permits BAD or NO; choosing BAD
// matches the backend's status. The fixed-state commands also use its wording;
// ESEARCH reports the authenticated minimum rather than parsing its scope.
func preAuthCommandError(command string, args []string) string {
	name := command
	if command == "UID" && len(args) > 0 {
		name += " " + server.ToUpperASCII(args[0])
	}
	if state, ok := preAuthRequiredState[name]; ok {
		return "BAD [CLIENTBUG] This command is only valid in the " + state + " state"
	}
	return "BAD Unknown command"
}

// handleAuthError increments the error count, sends an error response, and
// returns true if the connection should be dropped.
func (s *Session) handleAuthError(response string) bool {
	s.errorCount++
	s.sendResponse(response)
	if s.errorCount >= s.settings.maxAuthErrors {
		s.WarnLog("too many authentication errors, dropping connection")
		// Send a final BYE message before closing.
		s.sendResponse("* BYE Too many invalid commands")
		return true
	}
	return false
}

// PreAuthCapabilities is the capability list the proxy advertises before
// authentication, in the greeting and in response to CAPABILITY. It is the
// single source of truth for both so they cannot drift.
//
// Every token here is a promise the pre-auth loop actually keeps:
//   - IMAP4rev2/IMAP4rev1: rev2 clients (Outlook) send {N+} literals as
//     baseline behavior; the pre-auth parser accepts them (LOGIN, ID).
//   - SASL-IR (RFC 4959): AUTHENTICATE PLAIN <initial-response> is accepted;
//     advertising it saves compliant clients a round trip.
//   - LITERAL- (RFC 7888): non-synchronizing literals up to 4096 bytes, which
//     the pre-auth loop enforces (maxNonSyncLiteral; a larger one ends the
//     session with BYE [TOOBIG]). It reads synchronizing literals up to 8 KiB,
//     so LITERAL+ (any size) would be a promise it cannot keep.
//     Credentials and ID values fit comfortably; larger literals fall back to
//     synchronizing form, which is handled with a continuation.
//   - AUTH=PLAIN: the only SASL mechanism the proxy accepts. Do NOT list
//     mechanisms the loop rejects — a bare "LOGIN" token used to sit here; it
//     is not a capability (RFC 3501 signals LOGIN support by the ABSENCE of
//     LOGINDISABLED) and read as AUTH=LOGIN it advertised a mechanism that
//     AUTHENTICATE refused.
//
// Post-auth the session is a raw relay and the backend's real capabilities
// take over. TestIMAPProxyGreetingCapabilities pins this list.
//
// It is the list over TLS (or with insecure_auth). Before a STARTTLS upgrade
// the session advertises preAuthCapabilities' variant instead.
const PreAuthCapabilities = "IMAP4rev2 IMAP4rev1 SASL-IR LITERAL- AUTH=PLAIN"

// preAuthCapabilities is the list the session advertises now: PreAuthCapabilities,
// or, while a STARTTLS listener's connection is still plaintext, the same list
// with STARTTLS, and with LOGINDISABLED in place of AUTH=PLAIN unless
// insecure_auth (RFC 9051 §6.2.3), since LOGIN and AUTHENTICATE are refused
// until the upgrade.
func (s *Session) preAuthCapabilities() string {
	if !s.canStartTLS() {
		return PreAuthCapabilities
	}
	if s.server.insecureAuth {
		return "IMAP4rev2 IMAP4rev1 SASL-IR LITERAL- STARTTLS AUTH=PLAIN"
	}
	return "IMAP4rev2 IMAP4rev1 SASL-IR LITERAL- STARTTLS LOGINDISABLED"
}

// canStartTLS reports whether STARTTLS is on offer: the listener is a STARTTLS
// one and this connection has not upgraded yet. Session goroutine only.
func (s *Session) canStartTLS() bool {
	return s.server.startTLSConfig != nil && !server.ConnIsTLS(s.clientConn)
}

// startTLSHandshakeTimeout bounds the handshake after STARTTLS, as SoraTLSConn
// bounds an implicit-TLS one.
const startTLSHandshakeTimeout = 10 * time.Second

// handleStartTLS runs the STARTTLS command (RFC 9051 §6.2.1). It returns false
// when the session must end: the error budget is spent, or the handshake failed
// after the client was told to begin it.
func (s *Session) handleStartTLS(tag string, args []string) bool {
	if !s.canStartTLS() {
		return !s.handleAuthError(fmt.Sprintf("%s BAD STARTTLS not available", tag))
	}
	if len(args) > 0 {
		return !s.handleAuthError(fmt.Sprintf("%s BAD STARTTLS takes no arguments", tag))
	}
	// Bytes the client sent after STARTTLS were sent in plaintext, where anyone
	// on the path could have added them; the upgraded session must never read
	// them as commands (CVE-2011-0411). They stay plaintext commands instead.
	if s.clientReader.Buffered() > 0 {
		return !s.handleAuthError(fmt.Sprintf("%s BAD STARTTLS must be the last command sent before TLS negotiation", tag))
	}
	// Stop asynchronous plaintext notices before acknowledging the upgrade.
	// The TLS connection is not published until HandshakeContext succeeds.
	// sendBye holds writeMu while using its snapshot of clientConn. Wait for
	// any earlier plaintext notice before acknowledging STARTTLS, then make
	// later notices see the transition flag under the same lock order.
	server.BeginStartTLS(s.listenerConn)
	s.writeMu.Lock()
	s.mu.Lock()
	s.startTLSInProgress = true
	s.mu.Unlock()
	err := s.sendResponse(fmt.Sprintf("%s OK Begin TLS negotiation now", tag))
	s.writeMu.Unlock()
	if err != nil {
		return false
	}

	plain := s.clientConn
	tlsConn := tls.Server(plain, s.server.startTLSConfig)
	ctx, cancel := context.WithTimeout(s.ctx, startTLSHandshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		s.WarnLog("TLS handshake after STARTTLS failed", "error", err)
		return false
	}

	server.CompleteStartTLS(plain, tlsConn)
	// The shutdown and maintenance BYE and close() read clientConn under mu
	// from other goroutines.
	s.mu.Lock()
	s.clientConn = tlsConn
	s.startTLSInProgress = false
	s.clientReader = bufio.NewReader(tlsConn)
	s.clientWriter = bufio.NewWriter(tlsConn)
	shuttingDown := s.gracefulShutdown
	s.mu.Unlock()
	if shuttingDown {
		s.sendBye("* BYE Server shutting down, please reconnect\r\n")
		return false
	}
	return true
}

var errSessionShuttingDown = errors.New("session shutting down")

// sendGreeting sends the IMAP greeting unless graceful shutdown has already
// claimed the session.
func (s *Session) sendGreeting() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.gracefulShutdown {
		return errSessionShuttingDown
	}

	greeting := "* OK [CAPABILITY " + s.preAuthCapabilities() + s.server.additionalCapsSuffix + "] Proxy Ready\r\n"
	_, err := s.clientWriter.WriteString(greeting)
	if err != nil {
		return err
	}
	if err := s.clientWriter.Flush(); err != nil {
		return err
	}
	s.greeted = true
	return nil
}

// sendResponse sends a response to the client.
func (s *Session) sendResponse(response string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.clientWriter.WriteString(response + "\r\n")
	if err != nil {
		return err
	}
	return s.clientWriter.Flush()
}

// getLogger returns a ProxySessionLogger for this session
func (s *Session) getLogger() *server.ProxySessionLogger {
	return &server.ProxySessionLogger{
		Protocol:   "imap_proxy",
		ServerName: s.server.name,
		ClientConn: s.listenerConn,
		Username:   s.username,
		AccountID:  s.accountID,
		SessionID:  s.sessionID,
		Debug:      s.server.loadSettings().debug,
	}
}

// InfoLog logs at INFO level with session context
func (s *Session) InfoLog(msg string, keysAndValues ...any) {
	s.getLogger().InfoLog(msg, keysAndValues...)
}

// DebugLog logs at DEBUG level with session context
func (s *Session) DebugLog(msg string, keysAndValues ...any) {
	s.getLogger().DebugLog(msg, keysAndValues...)
}

// WarnLog logs at WARN level with session context
func (s *Session) WarnLog(msg string, keysAndValues ...any) {
	s.getLogger().WarnLog(msg, keysAndValues...)
}

// ErrorLog logs at ERROR level with session context
func (s *Session) ErrorLog(msg string, keysAndValues ...any) {
	s.getLogger().ErrorLog(msg, keysAndValues...)
}

var errAuthorizationFailed = errors.New("authorization failed")

// authorizeIdentity verifies that the authenticated credentials for username
// (which resolve to resolvedEmail for backend impersonation) are permitted to
// act as authzID (RFC 4616 section 2). Refused only after credentials check out
// (RFC 5530 section 3 AUTHORIZATIONFAILED) and before session state, rate-limiter
// success, or login/connection metrics are recorded.
func (s *Session) authorizeIdentity(authzID, username, resolvedEmail, method string) error {
	if authzID != "" && authzID != username && authzID != resolvedEmail {
		s.username = resolvedEmail
		s.InfoLog("authorization failed", "address", resolvedEmail, "authzid", authzID, "method", method)
		return errAuthorizationFailed
	}
	return nil
}

// authenticateUser authenticates a LOGIN.
func (s *Session) authenticateUser(username, password string) error {
	return s.authenticateCredentials("", username, password, false)
}

// authenticateUserWithAuthzID authenticates an AUTHENTICATE PLAIN message.
func (s *Session) authenticateUserWithAuthzID(authzID, username, password string) error {
	return s.authenticateCredentials(authzID, username, password, true)
}

// authenticateCredentials checks the credentials of a login; saslPlain says they
// came in a SASL PLAIN message, whose fields RFC 4616 defines as UTF-8.
func (s *Session) authenticateCredentials(authzID, username, password string, saslPlain bool) (retErr error) {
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

	// Set username early for logging - will be updated if remotelookup resolves to a different address
	// Parse username to get base address (strip +detail for consistent logging)
	if addr, err := server.NewAddress(username); err == nil {
		s.username = addr.BaseAddress()
	} else {
		s.username = username // Fallback to raw username if parsing fails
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
	// This allows slow networks enough time for initial TLS handshake while reusing connections
	authTimeout := s.server.connManager.GetRemoteLookupTimeout()
	ctx, cancel := context.WithTimeout(s.ctx, authTimeout)
	defer cancel()

	// Apply progressive authentication delay BEFORE any other checks.
	// Keyed on the REAL client IP, resolved exactly like the recording path
	// (RecordAuthAttemptWithProxy -> GetConnectionIPs). clientConn.RemoteAddr() is
	// the upstream load balancer whenever this proxy sits behind haproxy/nginx/NLB,
	// and the load balancer never accumulates failures — so keying the delay on it
	// meant the delay never fired in exactly the deployment proxies exist for.
	realClientIP, _ := server.GetConnectionIPs(s.clientConn, s.proxyInfo)
	delayAddr := &server.StringAddr{Addr: realClientIP}
	if err := server.ApplyAuthenticationDelay(s.ctx, s.server.authLimiter, delayAddr, "imap_proxy"); err != nil {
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

			// Track rate limiting as a specific error type
			metrics.ProtocolErrors.WithLabelValues("imap_proxy", "AUTH", "rate_limited", "client_error").Inc()

			// Send BYE with ALERT to immediately close connection
			return &imap.Error{
				Type: imap.StatusResponseTypeBye,
				Code: imap.ResponseCodeAlert,
				Text: "Too many failed authentication attempts. Please try again later.",
			}
		}

		// Unknown rate limiting error (shouldn't happen, but handle gracefully)
		metrics.ProtocolErrors.WithLabelValues("imap_proxy", "AUTH", "rate_limited", "client_error").Inc()
		return err
	}

	// Credentials no account can have: an empty password, or a SASL PLAIN field that
	// is not UTF-8 (RFC 4616 section 2: "SAFE = ... any UTF-8 encoded Unicode
	// character except NUL"). Refused without a lookup, but as a failed login,
	// recorded and counted like a name that does not parse.
	if password == "" || (saslPlain && (!utf8.ValidString(authzID) || !utf8.ValidString(username) || !utf8.ValidString(password))) {
		s.InfoLog("authentication refused: empty password, or SASL PLAIN field not valid UTF-8")
		server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
		metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "failure").Inc()
		return consts.ErrAuthenticationFailed
	}

	// Check cache
	// Use server name as cache key to avoid collisions between different proxies/servers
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
				metrics.LookupCacheResults.WithLabelValues("imap_proxy", "hit_negative").Inc()
				server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
				metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "failure").Inc()
				return consts.ErrAuthenticationFailed
			} else {
				// Different password - ALWAYS revalidate (user might have fixed their password)
				// Brute force protection is handled by protocol-level rate limiting
				s.DebugLog("cache negative entry - revalidating with different password", "username", username, "age", time.Since(cached.CreatedAt))
				metrics.LookupCacheResults.WithLabelValues("imap_proxy", "revalidate_negative_different_pw").Inc()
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
				s.DebugLog("cache hit - using cached auth", "username", username, "backend", cached.ServerAddress, "age", time.Since(cached.CreatedAt))
				metrics.LookupCacheResults.WithLabelValues("imap_proxy", "hit").Inc()

				// The resolved address when the entry has one (e.g. "user@example.com" for
				// "user@TOKEN"); otherwise keep the base address set above, the name the
				// uncached login routed by. The submitted name would route a +detail or
				// @SUFFIX login under another key than the uncached one.
				resolvedEmail := s.username
				if cached.ActualEmail != "" {
					resolvedEmail = cached.ActualEmail
				}
				if err := s.authorizeIdentity(authzID, username, resolvedEmail, "cache"); err != nil {
					return err
				}

				// Check if context is cancelled (server shutting down)
				if err := s.ctx.Err(); err != nil {
					s.WarnLog("context cancelled during cache hit", "error", err)
					return server.ErrServerShuttingDown // Triggers UNAVAILABLE response instead of auth failed
				}

				s.accountID = cached.AccountID
				s.isRemoteLookupAccount = cached.FromRemoteLookup
				// Rebuilt exactly as the uncached login routed (proxy.RouteFromCache): the pin,
				// its enforcement and every backend-leg setting the lookup answer carried.
				s.routingInfo = proxy.RouteFromCache(cached)
				s.routingInfo.ClientConn = s.listenerConn // Always set current client connection for JA4
				s.username = resolvedEmail

				// The entry was written by a login under this exact submitted name with this
				// password. From the remote lookup (FromRemoteLookup) it is a lookup answer for
				// the suffixed name, token included, or a master login (route-only, written
				// only after the master password checked out); from the database it is the
				// base address's own login unless it is a master login.
				server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo,
					server.AuthSuccessRateLimitKeys(username, masterLogin || cached.FromRemoteLookup), true)
				metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "success").Inc()

				// Track domain and user activity using resolved email
				if addr, err := server.NewAddress(s.username); err == nil {
					metrics.TrackDomainConnection("imap_proxy", addr.Domain())
					metrics.TrackUserActivity("imap_proxy", addr.FullAddress(), "connection", 1)
				}

				// Set username on client connection for timeout logging
				if soraConn, ok := s.listenerConn.(interface{ SetUsername(string) }); ok {
					soraConn.SetUsername(s.username)
				}

				// Single consolidated log for authentication success
				s.authMethod, s.authCached = "cache", true
				s.DebugLog("authentication successful", "cached", true, "method", "cache")

				// NOTE: the backend connection is established by
				// postAuthenticationSetup (the single owner of connectToBackend).
				// Connecting here as well used to open a second backend
				// connection and leak the first one on every cache hit.
				return nil
			} else {
				// Different password on positive entry - always revalidate
				// Use configured window: revalidate if entry is older than positiveRevalidationWindow,
				// or if the two passwords are the master username form's two credentials (#949)
				if cached.IsOld(s.server.positiveRevalidationWindow) ||
					proxy.MasterFormOtherCredential(username, password, cached.PasswordDigest, s.server.masterUsername, s.server.masterPassword) {
					s.DebugLog("cache positive entry - revalidating with different password", "username", username, "age", time.Since(cached.CreatedAt))
					metrics.LookupCacheResults.WithLabelValues("imap_proxy", "revalidate_positive_different_pw").Inc()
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
					metrics.LookupCacheResults.WithLabelValues("imap_proxy", "hit_positive_wrong_pw").Inc()
					// Cost what a failed login for an unknown address costs, or the instant
					// answer shows that this address has an account. (#346)
					db.DummyVerifyPassword(password)
					server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
					metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "failure").Inc()
					return consts.ErrAuthenticationFailed
				}
			}
		}
	} else if s.server.lookupCache != nil {
		// A disabled cache (nil) reads nothing and counts nothing.
		s.DebugLog("cache miss", "username", username)
		metrics.LookupCacheResults.WithLabelValues("imap_proxy", "miss").Inc()
	}

	// Parse username to check for master username or token suffix
	// Format: user@domain.com@SUFFIX
	// If SUFFIX matches configured master username: validate locally, send base address to remotelookup
	// Otherwise: treat as token, send full username (including @SUFFIX) to remotelookup
	var usernameForRemoteLookup string
	var masterAuthValidated bool

	// Parse username (handles both regular addresses and addresses with @SUFFIX)
	parsedAddr, parseErr := server.NewAddress(username)

	if parseErr == nil && parsedAddr.HasSuffix() {
		// Has suffix - check if it matches configured master username
		s.DebugLog("login name has a suffix", "provided_suffix", parsedAddr.Suffix())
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
		s.DebugLog("remotelookup authentication", "client_username", username, "sent_to_remotelookup", usernameForRemoteLookup, "master_auth", masterAuthValidated, "result", authResult.String(), "backend", backend, "actual_email", actualEmail, "error", err)

		if err != nil {
			// Check if this is due to context cancellation (server shutdown)
			if errors.Is(err, server.ErrServerShuttingDown) {
				s.InfoLog("remotelookup cancelled due to server shutdown")
				metrics.RemoteLookupResult.WithLabelValues("imap", "shutdown").Inc()
				return server.ErrServerShuttingDown
			}

			// An error is no verdict on the user, whatever its kind (network, 5xx,
			// circuit breaker, a malformed answer, or one this proxy cannot classify):
			// NEVER fall back to the database. Only a definite "not found" does, and
			// only with lookup_local_users (below); without it this node may have no
			// database at all. Nothing is wrong with the client's credentials: answer a
			// temporary failure (NO [UNAVAILABLE]) and do not charge the auth rate
			// limiter, or clients retrying during an outage get delayed and blocked.
			s.WarnLog("remotelookup transient error - service unavailable", "error", err)
			metrics.RemoteLookupResult.WithLabelValues("imap", "transient_error_rejected").Inc()
			metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
			return server.ErrAuthServiceUnavailable
		} else {
			switch authResult {
			case proxy.AuthSuccess:
				// RemoteLookup returned success - use routing info
				s.DebugLog("remotelookup successful", "master_auth_validated", masterAuthValidated)
				metrics.RemoteLookupResult.WithLabelValues("imap", "success").Inc()

				// Determine the resolved email for backend impersonation
				// Use ActualEmail from remotelookup response if available, otherwise derive from username
				var resolvedEmail string
				if routingInfo.ActualEmail != "" {
					resolvedEmail = routingInfo.ActualEmail
				} else if masterAuthValidated {
					resolvedEmail = usernameForRemoteLookup // Base address already
				} else {
					resolvedEmail = username // Fallback to original
				}

				// Cache successful remotelookup authentication
				// CRITICAL: Cache key is submitted username (e.g., "user@TOKEN")
				// BUT store ActualEmail so cache hits can use the resolved address
				// This allows token-based auth to work correctly on cache hits
				entry := &lookupcache.CacheEntry{
					PasswordDigest: lookupcache.NewPasswordDigest(password),
					ActualEmail:    resolvedEmail, // Store resolved email for cache hits
					Result:         lookupcache.AuthSuccess,
					IsNegative:     false,
				}
				proxy.CacheRoute(entry, routingInfo) // the route, its settings, FromRemoteLookup
				s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, entry)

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
				metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "success").Inc()

				// For metrics, use resolvedEmail for accurate tracking
				if addr, err := server.NewAddress(resolvedEmail); err == nil {
					metrics.TrackDomainConnection("imap_proxy", addr.Domain())
					metrics.TrackUserActivity("imap_proxy", addr.FullAddress(), "connection", 1)
				}

				// Single consolidated log for authentication success
				s.authMethod, s.authCached = method, false
				s.DebugLog("authentication successful", "cached", false, "method", method)

				return nil // Authentication complete

			case proxy.AuthFailed:
				// User found in remotelookup, but password was wrong
				// For master username, this shouldn't happen (password already validated)
				// For others, reject immediately
				if masterAuthValidated {
					s.WarnLog("remotelookup failed but master auth was already validated - routing issue", "username", username)
				}
				server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
				metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "failure").Inc()

				// Cache negative result (failed authentication) WITH password hash
				// This allows us to detect repeated wrong passwords vs different wrong passwords
				// Always digest the password, even for master auth, to prevent cache bypass
				s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, &lookupcache.CacheEntry{
					PasswordDigest: lookupcache.NewPasswordDigest(password),
					Result:         lookupcache.AuthFailed,
					IsNegative:     true,
				})

				// Single consolidated log for authentication failure
				s.InfoLog("authentication failed", "reason", "invalid_password", "cached", false, "method", "remotelookup")

				return consts.ErrAuthenticationFailed

			case proxy.AuthTemporarilyUnavailable:
				// RemoteLookup service is temporarily unavailable - tell user to retry later
				s.WarnLog("remotelookup service temporarily unavailable")
				metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
				return server.ErrAuthServiceUnavailable

			case proxy.AuthUserNotFound:
				// User not found in remotelookup (404/3xx)
				if s.server.remotelookupConfig != nil && s.server.remotelookupConfig.ShouldLookupLocalUsers() {
					s.InfoLog("user not found in remotelookup, local lookup enabled - attempting main DB")
					metrics.RemoteLookupResult.WithLabelValues("imap", "user_not_found_fallback").Inc()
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
					s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, &lookupcache.CacheEntry{
						PasswordDigest: lookupcache.NewPasswordDigest(password),
						Result:         lookupcache.AuthUserNotFound,
						IsNegative:     true,
					})
					s.InfoLog("user not found in remotelookup, local lookup disabled - rejecting")
					metrics.RemoteLookupResult.WithLabelValues("imap", "user_not_found_rejected").Inc()
					server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
					metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "failure").Inc()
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
		metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "failure").Inc()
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
			// temporary failure (NO [UNAVAILABLE]), not a failed login charged to the master
			// credential. The bare sentinel, because the reply carries the error's text.
			if server.IsTemporaryAuthFailure(err) {
				s.WarnLog("authentication unavailable", "method", "master", "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
				return server.ErrAuthServiceUnavailable
			}

			s.InfoLog("master auth failed - account not found", "error", err)
			server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
			metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "failure").Inc()
			return fmt.Errorf("account not found: %w", err)
		}
	} else {
		// Regular authentication via main DB (may use DB-level auth cache internally)
		s.DebugLog("authenticating user via main database")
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
			// [UNAVAILABLE]), neither counted as a failed login nor cached. The bare
			// sentinel, because the reply carries the error's text.
			if proxy.IsTemporaryDBAuthFailure(err) {
				reason, _ := proxy.ClassifyDBAuthFailure(err)
				s.WarnLog("authentication unavailable", "reason", reason, "method", "main_db", "error", err)
				metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "unavailable").Inc()
				return server.ErrAuthServiceUnavailable
			}

			server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo, authKeys, false)
			metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "failure").Inc()

			// Only cache definitive authentication failures (user not found, wrong
			// password), NOT transient errors (DB connection errors, timeouts, etc):
			// circuit breakers handle those.
			reason, isDefinitiveFailure := proxy.ClassifyDBAuthFailure(err)

			if isDefinitiveFailure {
				s.DebugLog("caching definitive auth failure", "username", username)
				// Cache WITH password hash to detect repeated wrong passwords
				// Always digest the password, even for master auth, to prevent cache bypass
				s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, &lookupcache.CacheEntry{
					PasswordDigest: lookupcache.NewPasswordDigest(password),
					Result:         lookupcache.AuthFailed,
					IsNegative:     true,
				})

				// Single consolidated log for authentication failure
				s.InfoLog("authentication failed", "reason", reason, "cached", false, "method", "main_db")
			} else {
				s.DebugLog("NOT caching transient error - circuit breaker will handle", "username", username, "error", err)
				// Single consolidated log for authentication failure (transient)
				s.InfoLog("authentication failed", "reason", reason, "cached", false, "method", "main_db")
			}

			return fmt.Errorf("%w: %w", consts.ErrAuthenticationFailed, err)
		}
	}

	// Cache successful DB authentication
	// ServerAddress will be determined later by DetermineRoute in connectToBackend
	// Always digest the password, even for master auth, to prevent cache bypass
	s.server.lookupCache.SetIfGeneration(cacheGeneration, s.server.name, username, &lookupcache.CacheEntry{
		AccountID:      accountID,
		PasswordDigest: lookupcache.NewPasswordDigest(password),
		ServerAddress:  "", // Will be populated by affinity/routing in next connection
		// Preserve the server-level ID-forwarding setting: cache hits rebuild
		// routingInfo from this entry and postAuthenticationSetup reads
		// RemoteUseIDCommand from routingInfo. Without this, ID forwarding
		// (real client IP to the backend) silently turned off on cache hits.
		RemoteUseIDCommand: s.server.remoteUseIDCommand,
		Result:             lookupcache.AuthSuccess,
		FromRemoteLookup:   false,
		IsNegative:         false,
	})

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
		AccountID:          accountID,
		RemoteUseIDCommand: s.server.remoteUseIDCommand,
	}
	// Set username to base address (without master username suffix or +detail)
	// This is what gets sent to the backend for impersonation
	s.username = resolvedEmail
	// The database checked the base address's own password, the suffix ignored, unless
	// this is a master login.
	server.RecordAuthAttemptKeys(s.ctx, s.server.authLimiter, s.clientConn, s.proxyInfo,
		server.AuthSuccessRateLimitKeys(username, masterAuthValidated), true)

	// Track successful authentication.
	metrics.AuthenticationAttempts.WithLabelValues("imap_proxy", s.server.name, s.server.hostname, "success").Inc()

	// Track domain and user connection activity for the login event. The user is the base
	// address, the name a lookup-cache hit replaying this login counts it under.
	metrics.TrackDomainConnection("imap_proxy", address.Domain())
	metrics.TrackUserActivity("imap_proxy", resolvedEmail, "connection", 1)

	// Single consolidated log for authentication success
	s.authMethod, s.authCached = method, false
	s.DebugLog("authentication successful", "cached", false, "method", method)

	return nil
}

// connectToBackend establishes a connection to the backend server.
func (s *Session) connectToBackend() error {
	routeResult, err := proxy.DetermineRoute(proxy.RouteParams{
		Ctx:                   s.ctx,
		Username:              s.username,
		ClientIP:              server.GetRealClientIP(s.clientConn, s.proxyInfo),
		Protocol:              "imap",
		IsRemoteLookupAccount: s.isRemoteLookupAccount,
		RoutingInfo:           s.routingInfo,
		ConnManager:           s.server.connManager,
		EnableAffinity:        s.server.enableAffinity,
		ProxyName:             "IMAP Proxy",
	})
	if err != nil {
		// No pool to route into (a pool this proxy lacks, or none named and none default):
		// fail the connection rather than let the fallback dial another pool's backend.
		return fmt.Errorf("failed to determine route: %w", err)
	}

	// Update session routing info if it was fetched by DetermineRoute
	s.routingInfo = routeResult.RoutingInfo
	s.routingMethod = routeResult.RoutingMethod
	preferredAddr := routeResult.PreferredAddr
	isRemoteLookupRoute := routeResult.IsRemoteLookupRoute

	// 4. Connect using the determined address (or round-robin if empty)
	// Create a new context for this connection attempt, respecting the overall session context.
	// Track which routing method was used for this connection.
	metrics.ProxyRoutingMethod.WithLabelValues("imap", routeResult.RoutingMethod).Inc()

	// Budget for the whole connect-with-fallback, not for a single dial: connect_timeout
	// alone would be spent by a black-holed preferred backend, leaving every round-robin
	// fallback dial to fail instantly on an already-expired context.
	connectCtx, connectCancel := context.WithTimeout(s.ctx, s.server.connManager.ConnectBudget())
	defer connectCancel()

	// Ensure routing info has client connection for JA4 fingerprint extraction
	if s.routingInfo == nil {
		// Create minimal routing info with client connection for JA4 extraction
		// Copy server's settings to avoid overriding them with zero values later
		s.routingInfo = &proxy.UserRoutingInfo{
			ClientConn:         s.listenerConn,
			RemoteUseIDCommand: s.server.remoteUseIDCommand,
			ProxySessionID:     s.sessionID, // Include session ID for end-to-end tracing
		}
	} else {
		s.routingInfo.ClientConn = s.listenerConn
		s.routingInfo.ProxySessionID = s.sessionID
	}

	// The backend's PROXY header names the real client (the incoming PROXY header's source).
	clientHost, clientPort := server.GetRealClientAddr(s.clientConn, s.proxyInfo)
	serverHost, serverPort := server.GetHostPortFromAddr(s.clientConn.LocalAddr())
	backendConn, actualAddr, err := s.server.connManager.ConnectWithProxy(
		connectCtx,
		preferredAddr,
		clientHost, clientPort, serverHost, serverPort, s.routingInfo,
	)
	if err != nil {
		metrics.ProxyBackendConnections.WithLabelValues("imap", "failure").Inc()
		return fmt.Errorf("failed to connect to backend: %w", err)
	}
	if isRemoteLookupRoute && actualAddr != preferredAddr {
		// The remotelookup route specified a server, but we connected to a different one.
		// This means the preferred server failed and the connection manager fell back.
		// For remotelookup routes, this is a hard failure.
		backendConn.Close()
		metrics.ProxyBackendConnections.WithLabelValues("imap", "failure").Inc()
		return fmt.Errorf("remotelookup route to %s failed, and fallback is disabled for remotelookup routes", preferredAddr)
	}

	// Track backend connection success
	metrics.ProxyBackendConnections.WithLabelValues("imap", "success").Inc()

	s.mu.Lock()
	if err := s.ctx.Err(); err != nil {
		// The context watchdog has already run (it takes mu after ctx.Done) and
		// would not close a connection installed now.
		s.mu.Unlock()
		backendConn.Close()
		return fmt.Errorf("session ended while connecting to the backend: %w", err)
	}
	s.backendConn = backendConn
	s.backendReader = bufio.NewReader(backendConn)
	s.backendWriter = bufio.NewWriter(backendConn)
	s.serverAddr = actualAddr // under mu: the maintenance drain reads it from another goroutine
	s.mu.Unlock()

	// Record successful connection for future affinity if enabled
	// Auth-only remotelookup users (IsRemoteLookupAccount=true but ServerAddress="") should get affinity
	if s.server.enableAffinity && actualAddr != "" {
		proxy.UpdateAffinityAfterConnection(proxy.RouteParams{
			Username:              s.username,
			Protocol:              "imap",
			IsRemoteLookupAccount: s.isRemoteLookupAccount,
			RoutingInfo:           s.routingInfo, // Pass routing info so UpdateAffinity can check ServerAddress
			ConnManager:           s.server.connManager,
			EnableAffinity:        s.server.enableAffinity,
			ProxyName:             "IMAP Proxy",
		}, actualAddr, routeResult.RoutingMethod == "affinity")
	}

	// Set a deadline for reading the greeting to prevent hanging
	readTimeout := s.server.connManager.GetConnectTimeout()
	if err := s.backendConn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		s.backendConn.Close()
		s.ErrorLog("Failed to set read deadline for backend greeting", "backend", s.serverAddr, "error", err)
		return fmt.Errorf("failed to set read deadline for greeting: %w", err)
	}

	// Read greeting from backend (bounded so a misbehaving backend cannot
	// balloon memory with a newline-less stream)
	greeting, err := server.ReadBoundedLine(s.backendReader, 8192)
	if err != nil {
		s.backendConn.Close()
		s.ErrorLog("Failed to read backend greeting", "backend", s.serverAddr, "error", err)
		return fmt.Errorf("failed to read backend greeting: %w", err)
	}
	// Only an untagged OK greeting is usable: BYE means the backend refuses
	// service, and PREAUTH would be an already-authenticated connection that
	// cannot go through our AUTHENTICATE impersonation flow.
	if tag, ok := statusOK(greeting); tag != "*" || !ok {
		s.backendConn.Close()
		s.ErrorLog("Unexpected backend greeting", "backend", s.serverAddr, "greeting", strings.TrimRight(greeting, "\r\n"))
		return fmt.Errorf("unexpected backend greeting: %s", strings.TrimRight(greeting, "\r\n"))
	}

	// remote_tls_use_starttls: the connection manager dialed plaintext, and the upgrade
	// must come before anything else is sent (ID forwarding carries the client's address,
	// AUTHENTICATE the master credential).
	if tlsConfig := s.server.connManager.BackendStartTLSConfig(s.routingInfo, actualAddr, s.backendConn); tlsConfig != nil {
		if err := s.startTLSWithBackend(tlsConfig, readTimeout); err != nil {
			s.backendConn.Close()
			s.ErrorLog("STARTTLS with backend failed", "backend", s.serverAddr, "error", err)
			return fmt.Errorf("STARTTLS with backend: %w", err)
		}
	}

	// Clear the read deadline after successful greeting
	if err := s.backendConn.SetReadDeadline(time.Time{}); err != nil {
		s.WarnLog("failed to clear read deadline", "error", err)
	}

	// Send ID command to backend with forwarding parameters if enabled.
	// This MUST be done before authenticating to the backend, as the ID command
	// is only valid in the "Not Authenticated" state.
	useIDCommand := s.server.remoteUseIDCommand
	skipForwarding := s.server.remoteSkipForwardingWithProxyProtocol
	// The route's setting applies to the backend the lookup named or its pool picked (as for the dial)
	if s.routingInfo.UsesRouteSettings(s.serverAddr) {
		useIDCommand = s.routingInfo.RemoteUseIDCommand
		skipForwarding = s.routingInfo.RemoteSkipForwardingWithProxyProtocol
	}
	// Explicit opt-in: PROXY does not carry all ID/XCLIENT metadata.
	// Preserve configured forwarding unless this route accepts that omission.
	if skipForwarding && useIDCommand && s.server.connManager.SendsProxyHeader(s.routingInfo, s.serverAddr, clientHost, clientPort, serverHost, serverPort) {
		useIDCommand = false
	}
	if useIDCommand {
		if err := s.sendForwardingParametersToBackend(); errors.Is(err, errIDRefused) {
			// Go on without them: the tagged reply ended the exchange.
			s.WarnLog("failed to send forwarding parameters to backend", "error", err)
		} else if err != nil {
			// The ID reply was not read to its tagged end (a write or read error, or the
			// deadline). It may still come, and AUTHENTICATE would read it as its own.
			s.backendConn.Close()
			s.ErrorLog("ID exchange with backend failed", "backend", s.serverAddr, "error", err)
			return fmt.Errorf("ID exchange with backend: %w", err)
		}
	}

	return nil
}

// startTLSWithBackend upgrades the backend connection with STARTTLS (RFC 9051 §6.2.1),
// within timeout, and republishes the connection, its reader and writer under mu.
func (s *Session) startTLSWithBackend(tlsConfig *tls.Config, timeout time.Duration) error {
	if err := s.backendConn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("setting the STARTTLS deadline: %w", err)
	}
	tag := fmt.Sprintf("s%d", rand.Intn(10000))
	s.mu.Lock()
	_, err := s.backendWriter.WriteString(tag + " STARTTLS\r\n")
	if err == nil {
		err = s.backendWriter.Flush()
	}
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("sending STARTTLS: %w", err)
	}
	for i := 0; i < 32; i++ {
		line, err := server.ReadBoundedLine(s.backendReader, 8192)
		if err != nil {
			return fmt.Errorf("reading the STARTTLS response: %w", err)
		}
		if strings.HasPrefix(line, "* ") {
			continue // untagged response before the tagged reply
		}
		responseTag, rest, hasTag := strings.Cut(line, " ")
		status, _, hasText := strings.Cut(rest, " ")
		// Tags are exact; protocol status atoms are ASCII case-insensitive
		// (RFC 9051 section 9). A prefix such as OKAY is not an OK status.
		if !hasTag || responseTag != tag || !hasText || len(status) != 2 || !strings.EqualFold(status, "OK") {
			return fmt.Errorf("backend refused STARTTLS: %s", strings.TrimSpace(line))
		}
		// Bytes already buffered came in plaintext after the OK, where anyone on the path
		// could have put them. The reader replaced below would drop them; a stream that
		// broke the protocol there fails the connection instead (cf. CVE-2011-0411).
		if s.backendReader.Buffered() > 0 {
			return errors.New("backend sent data after its STARTTLS response")
		}
		tlsConn := tls.Client(s.backendConn, tlsConfig)
		if err := tlsConn.Handshake(); err != nil {
			return fmt.Errorf("TLS handshake: %w", err)
		}
		if err := tlsConn.SetDeadline(time.Time{}); err != nil {
			return fmt.Errorf("clearing the STARTTLS deadline: %w", err)
		}
		s.mu.Lock()
		s.backendConn = tlsConn
		s.backendReader = bufio.NewReader(tlsConn)
		s.backendWriter = bufio.NewWriter(tlsConn)
		s.mu.Unlock()
		s.DebugLog("backend connection upgraded with STARTTLS", "backend", s.serverAddr)
		return nil
	}
	return errors.New("no tagged STARTTLS response from backend")
}

// statusOK returns the tag of a backend response line ("*" when it is untagged) and
// whether its status is OK. RFC 9051 section 9: the status is a whole atom (greeting =
// "*" SP (resp-cond-auth / resp-cond-bye) CRLF, response-tagged = tag SP resp-cond-state
// CRLF, resp-cond-state = ("OK" / "NO" / "BAD") SP resp-text), and "Implementations MUST
// accept these strings in a case-insensitive fashion". The atom ends at SP or the line
// end, so OKAY, or OK run into its text, is not OK. The length check keeps the folding
// ASCII: a multi-byte rune that folds to K (the Kelvin sign) cannot fit.
func statusOK(line string) (tag string, ok bool) {
	tag, rest, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
	status, _, _ := strings.Cut(rest, " ")
	return tag, len(status) == 2 && strings.EqualFold(status, "OK")
}

// authenticateToBackend authenticates to the backend using master credentials.
func (s *Session) authenticateToBackend() (string, error) {
	// Authenticate to the backend using master credentials in a single step.
	// SASL PLAIN format: [authz-id]\0authn-id\0password
	settings := s.server.loadSettings() // one copy of the credentials, however a reload replaces them meanwhile
	authString := fmt.Sprintf("%s\x00%s\x00%s", s.username, string(settings.masterSASLUsername), string(settings.masterSASLPassword))
	encoded := base64.StdEncoding.EncodeToString([]byte(authString))

	// Set a deadline for the authentication process
	authTimeout := s.server.connManager.GetConnectTimeout()
	if err := s.backendConn.SetDeadline(time.Now().Add(authTimeout)); err != nil {
		s.ErrorLog("Failed to set auth deadline", "backend", s.serverAddr, "error", err)
		return "", fmt.Errorf("failed to set auth deadline: %w", err)
	}

	tag := fmt.Sprintf("p%d", rand.Intn(10000))
	// Send AUTHENTICATE PLAIN with initial response
	authCmd := fmt.Sprintf("%s AUTHENTICATE PLAIN %s\r\n", tag, encoded)

	s.mu.Lock()
	_, err := s.backendWriter.WriteString(authCmd)
	if err != nil {
		s.mu.Unlock()
		s.ErrorLog("Failed to send AUTHENTICATE command to backend", "backend", s.serverAddr, "error", err)
		return "", fmt.Errorf("%w: failed to send AUTHENTICATE command: %w", server.ErrBackendAuthFailed, err)
	}
	s.backendWriter.Flush()
	s.mu.Unlock()

	// Read authentication response. The backend may emit untagged lines
	// (e.g. "* CAPABILITY ...") before the tagged reply; skip them instead of
	// misclassifying them as an auth failure. Reads are bounded so a
	// misbehaving backend cannot balloon memory.
	var response string
	for i := 0; i < 32; i++ {
		line, err := server.ReadBoundedLine(s.backendReader, 65536)
		if err != nil {
			s.ErrorLog("Failed to read auth response from backend", "backend", s.serverAddr, "error", err)
			return "", fmt.Errorf("%w: failed to read auth response: %w", server.ErrBackendAuthFailed, err)
		}
		if strings.HasPrefix(line, "* ") {
			continue // untagged response before the tagged reply
		}
		response = line
		break
	}
	if response == "" {
		return "", fmt.Errorf("%w: no tagged auth response from backend", server.ErrBackendAuthFailed)
	}

	// Clear the deadline after successful authentication
	if err := s.backendConn.SetDeadline(time.Time{}); err != nil {
		s.WarnLog("failed to clear auth deadline", "error", err)
	}

	if responseTag, ok := statusOK(response); responseTag != tag || !ok {
		return "", fmt.Errorf("%w: %s", server.ErrBackendAuthFailed, strings.TrimSpace(response))
	}

	s.DebugLog("backend authentication successful")

	return strings.TrimRight(response, "\r\n"), nil
}

// postAuthenticationSetup handles the common tasks after a user is successfully authenticated.
// Returns true if setup was successful, false if backend connection failed.
func (s *Session) postAuthenticationSetup(clientTag string, authStart time.Time) bool {
	// Connect to backend
	if err := s.connectToBackend(); err != nil {
		s.ErrorLog("Failed to connect to backend", "error", err)
		// Invalidate the cache so the next attempt re-resolves routing: a
		// cached ServerAddress may be stale (e.g. account moved backends).
		s.invalidateLookupCache("backend connect failure")
		s.sendResponse(fmt.Sprintf("%s NO [UNAVAILABLE] Backend server temporarily unavailable", clientTag))
		s.sendResponse("* BYE Backend server unavailable, please try again")
		return false
	}

	// Authenticate to backend with master credentials
	backendResponse, err := s.authenticateToBackend()
	if err != nil {
		s.ErrorLog("Backend authentication failed", "backend", s.serverAddr, "error", err)

		// CRITICAL: Invalidate cache on backend authentication failure
		// This ensures the next request does fresh remotelookup/database lookup
		// to pick up backend changes (e.g., domain moved to different server)
		s.invalidateLookupCache("backend auth failure")

		// Check if this is a timeout or connection error (backend unavailable)
		// rather than an actual authentication failure
		if server.IsTemporaryAuthFailure(err) || server.IsBackendError(err) {
			s.sendResponse(fmt.Sprintf("%s NO [UNAVAILABLE] Backend server temporarily unavailable", clientTag))
		} else {
			s.sendResponse(fmt.Sprintf("%s NO [UNAVAILABLE] Backend server authentication failed", clientTag))
		}
		// Close the backend connection since authentication failed
		s.mu.Lock()
		if s.backendConn != nil {
			s.backendConn.Close()
			s.backendConn = nil
			s.backendReader = nil
			s.backendWriter = nil
		}
		s.mu.Unlock()
		s.sendResponse("* BYE Backend server unavailable, please try again")
		return false
	}

	// Register connection. The tracker only returns an error when a per-user
	// or per-user-per-IP connection limit is exceeded, so enforce it here —
	// the backend server does the same and replies NO [LIMIT].
	if err := s.registerConnection(); err != nil {
		s.InfoLog("connection rejected by connection tracker", "error", err)
		s.sendResponse(fmt.Sprintf("%s NO [LIMIT] Too many connections", clientTag))
		s.sendResponse("* BYE Too many connections")
		s.mu.Lock()
		if s.backendConn != nil {
			s.backendConn.Close()
			s.backendConn = nil
			s.backendReader = nil
			s.backendWriter = nil
		}
		s.mu.Unlock()
		return false
	}

	// Log authentication at INFO level with all required fields
	duration := time.Since(authStart)
	s.InfoLog("authentication complete",
		"address", s.username,
		"backend", s.serverAddr,
		"routing", s.routingMethod,
		"method", s.authMethod,
		"cached", s.authCached,
		"duration", fmt.Sprintf("%.3fs", duration.Seconds()))

	// Forward the backend's success response, replacing the client's tag.
	var responsePayload string
	if idx := strings.Index(backendResponse, " "); idx != -1 {
		// The payload is everything after the first space (e.g., "OK Authentication successful")
		responsePayload = backendResponse[idx+1:]
	} else {
		// Fallback if the response format is unexpected
		responsePayload = "OK Authentication successful"
	}
	s.sendResponse(fmt.Sprintf("%s %s", clientTag, responsePayload))
	return true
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
// commands behind LOGIN/AUTHENTICATE in the same TCP segment; those bytes sit
// in s.clientReader's buffer and would be silently dropped if proxying read
// only from the raw connection.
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
	defer func() {
		if r := recover(); r != nil {
			s.ErrorLog("PANIC in startProxy()", "panic", r)
			// Re-panic to preserve stack trace
			panic(r)
		}
	}()
	s.DebugLog("startProxy() called")
	if s.backendConn == nil {
		s.ErrorLog("Backend connection not established")
		return
	}
	s.mu.Lock()
	s.proxying = true // from here on a BYE cannot overtake the login reply
	s.mu.Unlock()

	var wg sync.WaitGroup
	s.DebugLog("Created waitgroup")

	// Start activity updater
	activityCtx, activityCancel := context.WithCancel(s.ctx)
	defer activityCancel()
	s.DebugLog("Starting activity updater")
	go s.updateActivityPeriodically(activityCtx)

	// Client to backend
	s.DebugLog("Starting client-to-backend copy goroutine")
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer s.DebugLog("Client-to-backend copy goroutine exiting")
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
		// Forward any bytes the client pipelined behind its login command that
		// are still buffered in the pre-auth reader; CopyWithDeadline reads
		// from the raw conn and would otherwise silently drop them.
		bytesIn, err := s.drainClientReaderToBackend()
		if err == nil {
			var copied int64
			copied, err = server.CopyWithDeadline(s.ctx, s.backendConn, s.clientConn, "client-to-backend")
			bytesIn += copied
		}
		s.DebugLog("Client-to-backend copy finished", "bytes", bytesIn, "error", err)
		metrics.BytesThroughput.WithLabelValues("imap_proxy", "in").Add(float64(bytesIn))
		if err != nil && !isClosingError(err) {
			s.DebugLog("error copying from client to backend", "error", err)
		}
		if s.isClosingForMaintenance() {
			s.drainClientInput()
		}
	}()

	// Backend to client
	s.DebugLog("Starting backend-to-client copy goroutine")
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer s.DebugLog("Backend-to-client copy goroutine exiting")
		// If this copy returns, it means the backend has closed the connection or there was an error.
		// We close the client connection to unblock the client-to-backend copy operation.
		// The backend connection is NOT closed here — it is closed after wg.Wait() to avoid
		// racing with the client-to-backend goroutine's CloseWrite (which would cause "broken pipe"
		// on the storage backend). The full backendConn.Close() happens after both goroutines exit.
		// UNLESS a graceful shutdown is in progress, in which case sendGracefulShutdownBye
		// needs clientConn to remain open so it can write the BYE message first, or the
		// session was closed for maintenance, which endForMaintenance ends.
		defer func() {
			s.mu.Lock()
			maintenance := s.closingForMaintenance
			if !s.gracefulShutdown {
				s.clientConn.Close()
			}
			s.mu.Unlock()
			if maintenance {
				s.endForMaintenance()
			}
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
		s.DebugLog("Backend-to-client copy finished", "bytes", bytesOut, "error", err)
		metrics.BytesThroughput.WithLabelValues("imap_proxy", "out").Add(float64(bytesOut))
		if err != nil && !isClosingError(err) {
			s.DebugLog("error copying from backend to client", "error", err)
		}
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
		defer s.DebugLog("Context cancellation handler goroutine exiting")
		s.DebugLog("Context cancellation handler waiting for ctx.Done()")
		<-s.ctx.Done()
		s.DebugLog("Context cancelled - closing connections")
		s.clientConn.Close()
		s.backendConn.Close()
	}()

	s.DebugLog("Waiting for copy goroutines to finish")
	wg.Wait()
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

	s.DebugLog("Session close() called")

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
	metrics.ConnectionsCurrent.WithLabelValues("imap_proxy", s.server.name, s.server.hostname).Dec()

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

		s.DebugLog("Attempting to unregister connection")

		// Use cached client address to avoid race with connection close
		if err := s.server.connTracker.UnregisterConnection(ctx, s.accountID, "IMAP", s.clientAddr); err != nil {
			// Connection tracking is non-critical monitoring data, so log but continue
			s.WarnLog("Failed to unregister connection", "error", err)
		} else {
			s.DebugLog("Successfully unregistered connection")
		}
	} else {
		s.DebugLog("Skipping unregister - not registered with connTracker")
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
		if err := s.server.connTracker.RegisterConnection(ctx, s.accountID, s.username, "IMAP", s.clientAddr); err != nil {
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
	s.DebugLog("registering session for kick notifications")
	kickChan := s.server.connTracker.RegisterSessionIfGeneration(s.accountID, s.authSessionGeneration)
	defer s.server.connTracker.UnregisterSession(s.accountID, kickChan)

	for {
		select {
		case <-kickChan:
			// Kick notification received - close connections. Snapshot the
			// conns under the session mutex: the command loop reassigns and
			// nils backendConn on backend errors (those writes hold mu), and
			// either conn may legitimately be nil here.
			s.InfoLog("connection kicked - disconnecting user")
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
	const readDeadline = 30 * time.Minute // Detect stale backends while supporting IMAP IDLE (29min, RFC 2177)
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

			nw, ew := s.forwardToClient(dst, buf[0:nr])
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

func checkMasterCredential(provided string, actual []byte) bool {
	return subtle.ConstantTimeCompare([]byte(provided), actual) == 1
}
