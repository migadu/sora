package adminapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

// An Admin API on a node without a database (config.ServerConfig.NeedsDatabase) serves
// the account endpoints by forwarding them to the Admin API of the installation that
// holds the account: the [[pool]] the remote lookup routes the account's logins into,
// as a proxy on this node would. Each pool names that Admin API in admin_api_url.

const (
	// maxForwardedBody bounds the body of a forwarded request. The account endpoints
	// take small JSON objects; the body is read whole before it is sent, so that a body
	// too large is refused here and not as a broken upstream connection.
	maxForwardedBody = 1 << 20
	// forwardTimeout bounds one forwarded request, as the Admin API's own write timeout
	// bounds its answer: a message restore may take minutes.
	forwardTimeout = 5 * time.Minute
)

// poolAdminAPI is the Admin API behind one [[pool]].
type poolAdminAPI struct {
	name      string
	isDefault bool
	hosts     []string // config.BackendHost of every backend, to place a lookup answer's server
	baseURL   string   // admin_api_url without a trailing "/"; "" when the pool names none
	apiKey    string
	client    *http.Client
}

// newPoolAdminAPIs builds the forwarding targets from the [[pool]] blocks. A pool
// without admin_api_url is kept: an account routed into it is answered 503.
func newPoolAdminAPIs(pools []config.PoolConfig) ([]poolAdminAPI, error) {
	out := make([]poolAdminAPI, 0, len(pools))
	for _, p := range pools {
		target := poolAdminAPI{name: p.Name, isDefault: p.Default, baseURL: strings.TrimRight(p.AdminAPIURL, "/"), apiKey: p.AdminAPIKey}
		for _, b := range p.Backends {
			if host := config.BackendHost(b); host != "" {
				target.hosts = append(target.hosts, host)
			}
		}
		if target.baseURL != "" {
			client, err := newForwardClient(p.AdminAPICAFile)
			if err != nil {
				return nil, fmt.Errorf("[[pool]] %q: admin_api_ca_file: %w", p.Name, err)
			}
			target.client = client
		}
		out = append(out, target)
	}
	return out, nil
}

// newForwardClient returns the HTTP client for one pool's Admin API. It follows no
// redirect: the request carries the pool's API key, which must reach admin_api_url only.
func newForwardClient(caFile string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Transport: transport,
		Timeout:   forwardTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// forwards reports whether this node forwards account endpoints: it has no database
// and some pool names an Admin API.
func (s *Server) forwards() bool {
	return s.rdb == nil && slices.ContainsFunc(s.pools, func(p poolAdminAPI) bool { return p.baseURL != "" })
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
	pool, answered, err := s.routeAccount(r.Context(), addresses, r.URL.Query().Get("pool"))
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
	if pool.baseURL == "" {
		s.writeError(w, http.StatusServiceUnavailable, fmt.Sprintf("Not available on this node: pool %q has no admin_api_url", pool.name))
		return
	}

	// The pool parameter is this node's; the Admin API behind the pool has none.
	query := r.URL.Query()
	query.Del("pool")
	target := pool.baseURL + r.URL.EscapedPath()
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	upstream, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(body))
	if err != nil {
		logger.Warn("HTTP API: Cannot build the forwarded request", "name", s.name, "pool", pool.name, "error", config.MaskURLError(err))
		s.writeError(w, http.StatusInternalServerError, "Cannot forward the request")
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upstream.Header.Set("Content-Type", ct)
	}
	upstream.Header.Set("Authorization", "Bearer "+pool.apiKey)

	resp, err := pool.client.Do(upstream)
	if err != nil {
		logger.Warn("HTTP API: Admin API of the pool unreachable", "name", s.name, "pool", pool.name, "error", config.MaskURLError(err))
		s.writeError(w, http.StatusBadGateway, fmt.Sprintf("Admin API of pool %q unreachable", pool.name))
		return
	}
	defer resp.Body.Close()

	// A refusal of this node's key or address is a fault in this node's configuration,
	// not in the client's request: the client's own key was accepted here.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		logger.Warn("HTTP API: Admin API of the pool refused this node's request; check the pool's admin_api_key and that Admin API's allowed_hosts",
			"name", s.name, "pool", pool.name, "status", resp.StatusCode)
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
		logger.Debug("HTTP API: Forwarded answer cut short", "name", s.name, "pool", pool.name, "error", err)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		s.applyForwardedChange(effect, addresses[0], answered)
	}
}

// forwardedAccountAddresses returns the addresses that name the account of a request:
// the {email} of its path, or for POST /admin/accounts the email of the body, or the
// email of each of its credentials.
func forwardedAccountAddresses(r *http.Request, body []byte) ([]string, error) {
	var addresses []string
	if email := r.PathValue("email"); email != "" {
		addresses = []string{email}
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
// address the remote lookup answers for the first of them ("" when it does not know
// it). An address the lookup knows goes where a proxy routes its logins: the pool the
// answer names, the pool holding the server it pins, or the default pool. requested
// (the pool query parameter) must agree with that. An account the lookup does not
// know (a new one, or one it refuses) goes to requested, else the default pool.
func (s *Server) routeAccount(ctx context.Context, addresses []string, requested string) (poolAdminAPI, string, error) {
	if requested != "" && s.poolNamed(requested) == nil {
		return poolAdminAPI{}, "", &accountRoutingError{http.StatusBadRequest, fmt.Sprintf("unknown pool %q", requested)}
	}

	routed, answered := "", ""
	for i, address := range addresses {
		pool, account, known, err := s.lookupAccountPool(ctx, address)
		if err != nil {
			return poolAdminAPI{}, "", err
		}
		if i == 0 {
			answered = account
		}
		if !known {
			continue
		}
		if routed != "" && pool != routed {
			return poolAdminAPI{}, "", &accountRoutingError{http.StatusBadRequest,
				fmt.Sprintf("the remote lookup routes the account's addresses to different pools (%q, %q)", routed, pool)}
		}
		routed = pool
	}

	name := routed
	switch {
	case routed != "" && requested != "" && requested != routed:
		return poolAdminAPI{}, "", &accountRoutingError{http.StatusBadRequest,
			fmt.Sprintf("pool %q differs from the pool the remote lookup routes the account to (%q)", requested, routed)}
	case routed == "" && requested != "":
		name = requested
	case routed == "":
		if p := s.defaultPool(); p != nil {
			name = p.name
		}
	}
	if name == "" {
		return poolAdminAPI{}, "", &accountRoutingError{http.StatusBadRequest, "no pool for the account: name one with the pool parameter, or set default = true on a [[pool]]"}
	}
	return *s.poolNamed(name), answered, nil
}

// lookupAccountPool asks the remote lookup where address is routed. known is false
// when the lookup does not know the address or refuses it (a proxy routes it nowhere);
// a lookup that gives no answer is an error, as forwarding by a guess could change an
// account in the wrong installation.
func (s *Server) lookupAccountPool(ctx context.Context, address string) (pool, answered string, known bool, err error) {
	if s.accountLookup == nil {
		return "", "", false, nil
	}
	info, result, lookupErr := s.accountLookup.LookupUserRouteWithOptions(ctx, address, "", true)
	switch {
	case lookupErr != nil || result == proxy.AuthTemporarilyUnavailable:
		logger.Warn("HTTP API: Remote lookup gave no answer; the account is not forwarded", "name", s.name, "email", address, "error", lookupErr)
		return "", "", false, &accountRoutingError{http.StatusServiceUnavailable, "Cannot route the account: remote lookup unavailable"}
	case result != proxy.AuthSuccess || info == nil:
		return "", "", false, nil
	}
	switch {
	case info.ServerAddress != "":
		host := config.BackendHost(info.ServerAddress)
		var owners []string
		for _, p := range s.pools {
			if slices.Contains(p.hosts, host) {
				owners = append(owners, p.name)
			}
		}
		if len(owners) != 1 {
			return "", "", false, &accountRoutingError{http.StatusServiceUnavailable,
				fmt.Sprintf("Cannot route the account: the remote lookup pins it to %s, which is in %d pools", info.ServerAddress, len(owners))}
		}
		return owners[0], info.ActualEmail, true, nil
	case info.PoolName != "":
		if s.poolNamed(info.PoolName) == nil {
			return "", "", false, &accountRoutingError{http.StatusServiceUnavailable,
				fmt.Sprintf("Cannot route the account: the remote lookup names pool %q, which this node does not have", info.PoolName)}
		}
		return info.PoolName, info.ActualEmail, true, nil
	default:
		p := s.defaultPool()
		if p == nil {
			return "", "", false, &accountRoutingError{http.StatusServiceUnavailable,
				"Cannot route the account: the remote lookup names no pool and no [[pool]] has default = true"}
		}
		return p.name, info.ActualEmail, true, nil
	}
}

func (s *Server) poolNamed(name string) *poolAdminAPI {
	for i := range s.pools {
		if s.pools[i].name == name {
			return &s.pools[i]
		}
	}
	return nil
}

func (s *Server) defaultPool() *poolAdminAPI {
	for i := range s.pools {
		if s.pools[i].isDefault {
			return &s.pools[i]
		}
	}
	return nil
}

// applyForwardedChange does on this node what the local handler does after a
// successful change: a deleted account's sessions end, and a changed password or
// a removed address drops the account's cached logins. The proxies here key a login
// by the ID derived from the address the lookup answered, so that address counts.
func (s *Server) applyForwardedChange(effect forwardedEffect, address, answered string) {
	if effect == effectNone {
		return
	}
	a := sessionAccount{addresses: []string{address}}
	if answered != "" && !strings.EqualFold(answered, address) {
		a.addresses = append(a.addresses, answered)
	}
	if effect == effectEndSessions {
		s.endAccountSessions(a.ids(), address)
	} else {
		s.forgetAccountLogins(a.ids(), address)
	}
}
