package adminapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

// An Admin API on a node without a database (config.ServerConfig.NeedsDatabase) serves
// the account endpoints by forwarding them to the Admin API on a backend of the [[pool]]
// the remote lookup routes the account's logins into, as a proxy on this node would.
// The backends run the same Admin API on the pool's database, with the same keys: the
// request goes to any one of them, with the client's own key.

const (
	// maxForwardedBody bounds the body of a forwarded request. The account endpoints
	// take small JSON objects; the body is read whole before it is sent, so that a body
	// too large is refused here and not as a broken upstream connection, and so that it
	// can be sent again to another backend when the first cannot be reached.
	maxForwardedBody = 1 << 20
	// forwardTimeout bounds one forwarded request, as the Admin API's own write timeout
	// bounds its answer: a message restore may take minutes.
	forwardTimeout = 5 * time.Minute
	// forwardConnectTimeout bounds the connection to one backend; the next is tried after it.
	forwardConnectTimeout = 5 * time.Second
	// backendDownFor is how long a backend that could not be reached is tried after the
	// pool's others.
	backendDownFor = 30 * time.Second
	// forwardCredentialsTimeout bounds the listing of an account's addresses before it is
	// deleted: past it, the deletion goes ahead without them.
	forwardCredentialsTimeout = 30 * time.Second
)

// poolBackends is one [[pool]] as the account requests are forwarded to it: the Admin
// API on each of its backends.
type poolBackends struct {
	name      string
	isDefault bool
	hosts     []string // config.BackendHost of every backend, each once: the Admin API runs on each
	ported    []string // host:port of each backend written with a port (config.BackendHostPort)
	port      int      // the backends' Admin API port: remote_ports.admin_api, else the server's
	scheme    string   // "https" with the pool's remote_tls, else "http"
	apiKey    string   // the pool's admin_api_key; "" sends the client's own key
	client    *http.Client
}

// newPoolBackends builds the forwarding targets from the [[pool]] blocks. A port written
// on a backend is its mail port: the Admin API is reached at the pool's
// remote_ports.admin_api, else at port (ServerOptions.BackendPort). Two pools never
// reach one Admin API (config.ValidatePools refuses it as well): it serves one
// installation, and the other pool's requests would change accounts there.
func (s *Server) newPoolBackends(pools []config.PoolConfig, port int) ([]poolBackends, error) {
	out := make([]poolBackends, 0, len(pools))
	endpoints := make(map[string]string) // host:port -> pool
	for _, p := range pools {
		target := poolBackends{name: p.Name, isDefault: p.Default, port: p.RemotePorts[config.AdminAPIPortKey], scheme: "http", apiKey: p.AdminAPIKey}
		if target.port == 0 {
			target.port = port
		}
		if target.port <= 0 || target.port > 65535 {
			return nil, fmt.Errorf("[[pool]] %q: no port for the Admin API on its backends: set remote_ports.admin_api, or remote_port on the Admin API", p.Name)
		}
		for _, b := range p.Backends {
			host, mailPort := config.BackendHostPort(b)
			if host == "" {
				continue
			}
			if mailPort != "" {
				target.ported = append(target.ported, net.JoinHostPort(host, mailPort))
			}
			if slices.Contains(target.hosts, host) {
				continue
			}
			endpoint := net.JoinHostPort(host, strconv.Itoa(target.port))
			if other, clash := endpoints[endpoint]; clash {
				return nil, fmt.Errorf("[[pool]] %q: its backends' Admin API at %s is pool %q's too: give each pool remote_ports.admin_api, the port of its own backends' Admin API", p.Name, endpoint, other)
			}
			endpoints[endpoint] = p.Name
			target.hosts = append(target.hosts, host)
		}
		if p.RemoteTLS {
			target.scheme = "https"
		}
		client, err := s.newForwardClient(p)
		if err != nil {
			return nil, fmt.Errorf("[[pool]] %q: remote_tls_ca_file: %w", p.Name, err)
		}
		target.client = client
		out = append(out, target)
	}
	return out, nil
}

// newForwardClient returns the HTTP client for one pool's backends, with the pool's
// certificate checks (remote_tls_verify, remote_tls_ca_file) as its proxies have them. It
// dials the backend directly, never through an HTTP proxy of the environment, and
// follows no redirect: the request carries an Admin API key.
func (s *Server) newForwardClient(p config.PoolConfig) (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !p.GetRemoteTLSVerify()}
	if p.RemoteTLSCAFile != "" {
		pem, err := os.ReadFile(p.RemoteTLSCAFile)
		if err != nil {
			return nil, err
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", p.RemoteTLSCAFile)
		}
		tlsConfig.RootCAs = roots
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialBackend(ctx, network, addr)
		},
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   forwardTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func defaultDialBackend(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: forwardConnectTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
}

// forwards reports whether this node forwards account endpoints: it has no database
// and declares [[pool]] blocks.
func (s *Server) forwards() bool {
	return s.rdb == nil && len(s.pools) > 0
}

// forwardedEffect is what a successful forwarded change does on this node, as the
// local handler does it after the database change.
type forwardedEffect int

const (
	effectNone         forwardedEffect = iota
	effectEndSessions                  // the account is deleted (DELETE /admin/accounts/{email})
	effectForgetLogins                 // a password or an address changed
)

// accountRoute serves an account endpoint: with a database here, next; without one,
// the Admin API of the account's pool (forwardAccount); with neither, 503. Like
// requireDatabase it runs inside the route's method check.
func (s *Server) accountRoute(next http.HandlerFunc, effect forwardedEffect) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case s.rdb != nil:
			next(w, r)
		case s.forwards():
			s.forwardAccount(w, r, effect)
		default:
			s.writeError(w, http.StatusServiceUnavailable, "Not available on this node: no database")
		}
	}
}

// accountRoutingError is a request forwardAccount cannot route, with the status and
// message it is answered with.
type accountRoutingError struct {
	status  int
	message string
}

func (e *accountRoutingError) Error() string { return e.message }

// forwardAccount sends an account request to the Admin API of the pool that holds the
// account, and copies its answer back. After a successful change that ends sessions
// or invalidates logins, the same happens on this node's servers as after a local one.
func (s *Server) forwardAccount(w http.ResponseWriter, r *http.Request, effect forwardedEffect) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxForwardedBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.writeError(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		s.writeError(w, http.StatusBadRequest, "Cannot read request body")
		return
	}

	addresses, err := forwardedAccountAddresses(r, body)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// POST /admin/accounts is the one account route without an {email}.
	creating := r.PathValue("email") == ""
	pool, pinned, answered, err := s.routeAccount(r.Context(), addresses, r.URL.Query().Get("pool"), creating)
	if err != nil {
		// Written with each status constant, as every other answer of the API is.
		var routing *accountRoutingError
		switch {
		case errors.As(err, &routing) && routing.status == http.StatusBadRequest:
			s.writeError(w, http.StatusBadRequest, routing.message)
		case errors.As(err, &routing):
			s.writeError(w, http.StatusServiceUnavailable, routing.message)
		default:
			s.writeError(w, http.StatusInternalServerError, "Cannot route the account")
		}
		return
	}

	// The pool parameter is this node's; the Admin API on the backends has none.
	query := r.URL.Query()
	query.Del("pool")
	target := r.URL.EscapedPath()
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	authorization := r.Header.Get("Authorization")
	if pool.apiKey != "" {
		authorization = "Bearer " + pool.apiKey
	}

	// The account's sessions are held under every address it signs in with, and the
	// account is deleted through any one of them: learn the others first, as the
	// local handler reads them from the database before it deletes.
	var credentials []string
	if effect == effectEndSessions {
		credentials = s.forwardedCredentials(r.Context(), pool, s.backendOrder(pool, pinned, addresses[0]), addresses[0], authorization)
	}

	// Ordered after the listing, which may have found a backend down.
	hosts := s.backendOrder(pool, pinned, addresses[0])
	resp, backend, err := s.sendToPool(r.Context(), pool, hosts, r.Method, target, r.Header.Get("Content-Type"), authorization, body)
	if err != nil {
		logger.Warn("HTTP API: No Admin API of the pool answered", "name", s.name, "pool", pool.name, "error", err)
		s.writeError(w, http.StatusBadGateway, fmt.Sprintf("Admin API of pool %q unreachable", pool.name))
		return
	}
	defer resp.Body.Close()

	// The client's key was accepted here. A refusal there is a fault in the configuration:
	// the backends take other keys, or their allowed_hosts do not admit this node.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		logger.Warn("HTTP API: Admin API of the pool refused this node's request; its api_key (or the pool's admin_api_key) and its allowed_hosts must admit this node's requests",
			"name", s.name, "pool", pool.name, "backend", backend, "status", resp.StatusCode)
		s.writeError(w, http.StatusBadGateway, fmt.Sprintf("Admin API of pool %q refused this node's request (%d)", pool.name, resp.StatusCode))
		return
	}

	for _, h := range []string{"Content-Type", "Allow", "Retry-After", "Location"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		logger.Debug("HTTP API: Forwarded answer cut short", "name", s.name, "pool", pool.name, "backend", backend, "error", err)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		s.applyForwardedChange(effect, addresses[0], append([]string{answered}, credentials...))
	}
}

// forwardedCredentials asks the pool's Admin API for the addresses of the account
// address names (GET /admin/accounts/{email}/credentials). It returns nil when it gets
// no list: the change is forwarded all the same, and only the sessions of the addresses
// already known end, as when the local handler cannot resolve the account.
func (s *Server) forwardedCredentials(ctx context.Context, pool *poolBackends, hosts []string, address, authorization string) []string {
	ctx, cancel := context.WithTimeout(ctx, forwardCredentialsTimeout)
	defer cancel()
	resp, backend, err := s.sendToPool(ctx, pool, hosts, http.MethodGet, "/admin/accounts/"+url.PathEscape(address)+"/credentials", "", authorization, nil)
	if err != nil {
		logger.Warn("HTTP API: Cannot list the account's addresses; only the sessions of those already known end", "name", s.name, "pool", pool.name, "email", address, "error", err)
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil // the change gets the same answer
	}
	var list struct {
		Credentials []struct {
			Address string `json:"Address"` // db.Credential, without JSON tags
		} `json:"credentials"`
	}
	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("status %d", resp.StatusCode)
	} else {
		err = json.NewDecoder(io.LimitReader(resp.Body, maxForwardedBody)).Decode(&list)
	}
	if err != nil {
		logger.Warn("HTTP API: Cannot list the account's addresses; only the sessions of those already known end", "name", s.name, "pool", pool.name, "backend", backend, "email", address, "error", err)
		return nil
	}
	credentials := make([]string, 0, len(list.Credentials))
	for _, c := range list.Credentials {
		if c.Address != "" {
			credentials = append(credentials, c.Address)
		}
	}
	return credentials
}

// sendToPool sends a request to the Admin API on the first of hosts that can be
// connected to, and returns its answer and the backend that gave it. A backend that
// cannot be connected to never got the request, and the next one is tried; once a
// request is sent it is never sent again, as it may have changed the account.
func (s *Server) sendToPool(ctx context.Context, pool *poolBackends, hosts []string, method, target, contentType, authorization string, body []byte) (*http.Response, string, error) {
	var errs []error
	for _, host := range hosts {
		backend := net.JoinHostPort(host, strconv.Itoa(pool.port))
		upstream, err := http.NewRequestWithContext(ctx, method, pool.scheme+"://"+backend+target, bytes.NewReader(body))
		if err != nil {
			return nil, backend, err
		}
		if contentType != "" {
			upstream.Header.Set("Content-Type", contentType)
		}
		if authorization != "" {
			upstream.Header.Set("Authorization", authorization)
		}
		resp, err := pool.client.Do(upstream)
		if err == nil {
			s.markBackendUp(backend)
			return resp, backend, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", backend, err))
		var dial *net.OpError
		if !errors.As(err, &dial) || dial.Op != "dial" || ctx.Err() != nil {
			return nil, backend, errors.Join(errs...)
		}
		s.markBackendDown(backend)
		logger.Warn("HTTP API: Cannot connect to the Admin API of a pool backend, trying the next", "name", s.name, "pool", pool.name, "backend", backend, "error", err)
	}
	if len(errs) == 0 {
		return nil, "", fmt.Errorf("pool %q has no backend", pool.name)
	}
	return nil, "", errors.Join(errs...)
}

// backendOrder is the order the pool's backends are tried in: the server the remote
// lookup pins the account to first, else starting at one the account's address picks,
// so its requests go to one backend while it answers; a backend recently unreachable
// comes after the others.
func (s *Server) backendOrder(pool *poolBackends, pinned, address string) []string {
	hosts := slices.Clone(pool.hosts)
	if i := slices.Index(hosts, pinned); pinned != "" && i >= 0 {
		hosts = append(append([]string{pinned}, hosts[:i]...), hosts[i+1:]...)
	} else if len(hosts) > 1 {
		h := fnv.New32a()
		_, _ = h.Write([]byte(address))
		start := int(h.Sum32() % uint32(len(hosts)))
		hosts = slices.Concat(hosts[start:], hosts[:start])
	}
	var up, down []string
	for _, host := range hosts {
		if s.backendIsDown(net.JoinHostPort(host, strconv.Itoa(pool.port))) {
			down = append(down, host)
		} else {
			up = append(up, host)
		}
	}
	return append(up, down...)
}

func (s *Server) backendIsDown(backend string) bool {
	s.backendMu.Lock()
	defer s.backendMu.Unlock()
	until, ok := s.backendDown[backend]
	return ok && time.Now().Before(until)
}

func (s *Server) markBackendDown(backend string) {
	s.backendMu.Lock()
	defer s.backendMu.Unlock()
	if s.backendDown == nil {
		s.backendDown = make(map[string]time.Time)
	}
	s.backendDown[backend] = time.Now().Add(backendDownFor)
}

func (s *Server) markBackendUp(backend string) {
	s.backendMu.Lock()
	defer s.backendMu.Unlock()
	delete(s.backendDown, backend)
}

// forwardedAccountAddresses returns the addresses that name the account of a request:
// the {email} of its path, and for POST /admin/accounts/{email}/credentials the email of
// the body, the address it adds; or for POST /admin/accounts the email of the body, or the
// email of each of its credentials. The account is routed by all of them, so that an
// address the lookup routes to another pool is never added to this one.
func forwardedAccountAddresses(r *http.Request, body []byte) ([]string, error) {
	var addresses []string
	if email := r.PathValue("email"); email != "" {
		addresses = []string{email}
		if r.Method == http.MethodPost && r.Pattern == "/admin/accounts/{email}/credentials" {
			var req AddCredentialRequest
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, errors.New("Invalid JSON body")
			}
			if req.Email != "" {
				addresses = append(addresses, req.Email)
			}
		}
	} else {
		var req CreateAccountRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, errors.New("Invalid JSON body")
		}
		if req.Email != "" {
			addresses = append(addresses, req.Email)
		}
		for _, c := range req.Credentials {
			if c.Email != "" {
				addresses = append(addresses, c.Email)
			}
		}
		if len(addresses) == 0 {
			return nil, errors.New("email is required (or credentials, each with an email)")
		}
	}
	for i, a := range addresses {
		parsed, err := server.NewAddress(a)
		if err != nil {
			return nil, fmt.Errorf("invalid email address: %v", err)
		}
		addresses[i] = parsed.FullAddress()
	}
	return addresses, nil
}

// routeAccount picks the pool of the account the addresses name, and returns the
// backend host the remote lookup pins the first of them to ("" when it pins none) and
// the address it answers for it ("" when it does not know it). An address the lookup
// knows goes where a proxy routes its logins: the pool the answer names, the pool
// holding the server it pins, or the default pool. requested (the pool query
// parameter) must agree with that. An account the lookup does not know (one it
// refuses, or one being created) goes to requested: never to the default pool, which
// would put an account in an installation nobody chose. Creating an account always
// names its pool, also when the lookup already knows one of its addresses.
func (s *Server) routeAccount(ctx context.Context, addresses []string, requested string, creating bool) (*poolBackends, string, string, error) {
	switch {
	case requested != "" && s.poolNamed(requested) == nil:
		return nil, "", "", &accountRoutingError{http.StatusBadRequest, fmt.Sprintf("unknown pool %q", requested)}
	case requested == "" && creating:
		return nil, "", "", &accountRoutingError{http.StatusBadRequest, "pool is required: name the pool to create the account in with ?pool=<name>"}
	}

	routed, pinned, answered := "", "", ""
	for i, address := range addresses {
		pool, host, account, known, err := s.lookupAccountPool(ctx, address)
		if err != nil {
			return nil, "", "", err
		}
		if i == 0 {
			pinned, answered = host, account
		}
		if !known {
			// An address being added can contradict the account's pool, but
			// cannot choose it when the account itself has no route.
			if i == 0 && requested == "" {
				break
			}
			continue
		}
		if routed != "" && pool != routed {
			return nil, "", "", &accountRoutingError{http.StatusBadRequest,
				fmt.Sprintf("the remote lookup routes the account's addresses to different pools (%q, %q)", routed, pool)}
		}
		routed = pool
	}

	switch {
	case routed != "" && requested != "" && requested != routed:
		return nil, "", "", &accountRoutingError{http.StatusBadRequest,
			fmt.Sprintf("pool %q differs from the pool the remote lookup routes the account to (%q)", requested, routed)}
	case routed != "":
		return s.poolNamed(routed), pinned, answered, nil
	case requested != "":
		return s.poolNamed(requested), pinned, answered, nil
	}
	return nil, "", "", &accountRoutingError{http.StatusBadRequest, "the remote lookup does not route the account to a pool: name its pool with ?pool=<name>"}
}

// lookupAccountPool asks the remote lookup where address is routed: the pool, and the
// backend host when the lookup pins the account to a server. known is false when the
// lookup does not know the address or refuses it (a proxy routes it nowhere); a lookup
// that gives no answer is an error, as forwarding by a guess could change an account
// in the wrong installation. A pinned server must be a backend of exactly one pool:
// the request goes to a backend of this node's configuration only, with the pool's
// TLS settings.
func (s *Server) lookupAccountPool(ctx context.Context, address string) (pool, pinned, answered string, known bool, err error) {
	if s.accountLookup == nil {
		return "", "", "", false, nil
	}
	info, result, lookupErr := s.accountLookup.LookupUserRouteWithOptions(ctx, address, "", true)
	switch {
	case lookupErr != nil || result == proxy.AuthTemporarilyUnavailable:
		logger.Warn("HTTP API: Remote lookup gave no answer; the account is not forwarded", "name", s.name, "email", address, "error", lookupErr)
		return "", "", "", false, &accountRoutingError{http.StatusServiceUnavailable, "Cannot route the account: remote lookup unavailable"}
	case result != proxy.AuthSuccess || info == nil:
		return "", "", "", false, nil
	}
	switch {
	case info.ServerAddress != "":
		// A host may be in several pools, on different mail ports: the backend written
		// with the pinned port is the one, as for the proxies (PoolOfBackend).
		host, port := config.BackendHostPort(info.ServerAddress)
		var owners []string
		if port != "" {
			for _, p := range s.pools {
				if slices.Contains(p.ported, net.JoinHostPort(host, port)) {
					owners = append(owners, p.name)
				}
			}
		}
		if len(owners) == 0 {
			for _, p := range s.pools {
				if slices.Contains(p.hosts, host) {
					owners = append(owners, p.name)
				}
			}
		}
		if len(owners) != 1 {
			return "", "", "", false, &accountRoutingError{http.StatusServiceUnavailable,
				fmt.Sprintf("Cannot route the account: the remote lookup pins it to %s, which is in %d pools", info.ServerAddress, len(owners))}
		}
		return owners[0], host, info.ActualEmail, true, nil
	case info.PoolName != "":
		if s.poolNamed(info.PoolName) == nil {
			return "", "", "", false, &accountRoutingError{http.StatusServiceUnavailable,
				fmt.Sprintf("Cannot route the account: the remote lookup names pool %q, which this node does not have", info.PoolName)}
		}
		return info.PoolName, "", info.ActualEmail, true, nil
	default:
		p := s.defaultPool()
		if p == nil {
			return "", "", "", false, &accountRoutingError{http.StatusServiceUnavailable,
				"Cannot route the account: the remote lookup names no pool and no [[pool]] has default = true"}
		}
		return p.name, "", info.ActualEmail, true, nil
	}
}

func (s *Server) poolNamed(name string) *poolBackends {
	for i := range s.pools {
		if s.pools[i].name == name {
			return &s.pools[i]
		}
	}
	return nil
}

func (s *Server) defaultPool() *poolBackends {
	for i := range s.pools {
		if s.pools[i].isDefault {
			return &s.pools[i]
		}
	}
	return nil
}

// applyForwardedChange does on this node what the local handler does after a
// successful change: a deleted account's sessions end, and a changed password or
// a removed address drops the account's cached logins. The account is named by the
// request's address and by others: the address the lookup answered for it, which the
// proxies here key its logins by in the spelling the lookup wrote it in, and for a
// deletion the account's other addresses.
func (s *Server) applyForwardedChange(effect forwardedEffect, address string, others []string) {
	if effect == effectNone {
		return
	}
	a := sessionAccount{addresses: []string{address}}
	for _, other := range others {
		if other != "" {
			a.addresses = append(a.addresses, other)
		}
	}
	if effect == effectEndSessions {
		s.endAccountSessions(a.ids(), address)
	} else {
		s.forgetAccountLogins(a.ids(), address)
	}
}
