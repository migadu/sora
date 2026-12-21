package adminapi

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

// fakePoolAdminAPI is the Admin API on one or more backends of a pool: it records the
// requests it gets and answers each with status and body.
type fakePoolAdminAPI struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
	status   int
	body     string
}

type recordedRequest struct {
	method, host, rawPath, query, auth, contentType, body string
}

func newFakePoolAdminAPI(t *testing.T) *fakePoolAdminAPI {
	t.Helper()
	f := &fakePoolAdminAPI{status: http.StatusOK, body: `{"message":"ok"}`}
	f.Server = httptest.NewServer(f)
	t.Cleanup(f.Close)
	return f
}

func (f *fakePoolAdminAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.requests = append(f.requests, recordedRequest{r.Method, r.Host, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(body)})
	status, answer := f.status, f.body
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, answer)
}

func (f *fakePoolAdminAPI) got() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedRequest(nil), f.requests...)
}

// backendNetwork stands for the network between this node and the pools' backends: a
// backend address (host:port, as the Admin API dials it) reaches the listener it maps
// to, and any other address cannot be connected to.
type backendNetwork struct {
	mu     sync.Mutex
	routes map[string]string
	dialed []string
}

func (n *backendNetwork) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, addr)
	target, ok := n.routes[addr]
	n.mu.Unlock()
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

func (n *backendNetwork) attempts() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.dialed...)
}

// routedLookup answers route-only lookups with a pool, a pinned server or neither.
type routedLookup struct {
	routes map[string]proxy.UserRoutingInfo // asked address -> answer (AuthSuccess)
	err    error
}

func (l *routedLookup) LookupUserRouteWithOptions(_ context.Context, email, password string, routeOnly bool) (*proxy.UserRoutingInfo, proxy.AuthResult, error) {
	if !routeOnly || password != "" {
		return nil, proxy.AuthFailed, errors.New("the Admin API must send route-only lookups without a password")
	}
	if l.err != nil {
		return nil, proxy.AuthTemporarilyUnavailable, l.err
	}
	if info, ok := l.routes[email]; ok {
		if info.ActualEmail == "" {
			info.ActualEmail = email
		}
		return &info, proxy.AuthSuccess, nil
	}
	return nil, proxy.AuthUserNotFound, nil
}

const poolBKey = "pool-b-admin-api-key-0123"

// testPools are the [[pool]] blocks of forwardingServer:
//   - pool-a, the default: two backends, one written with its IMAP port, whose Admin
//     API is at the node's backend port (8080), with the node's keys;
//   - pool-b: one backend, whose Admin API is at remote_ports.admin_api and takes
//     another key (admin_api_key);
//   - pool-c: one backend that cannot be connected to.
func testPools() []config.PoolConfig {
	return []config.PoolConfig{
		{Name: "pool-a", Backends: []string{"10.0.1.1", "10.0.1.2:143"}, Default: true},
		{Name: "pool-b", Backends: []string{"10.0.2.1"}, RemotePorts: map[string]int{"imap": 993, config.AdminAPIPortKey: 9443}, AdminAPIKey: poolBKey},
		{Name: "pool-c", Backends: []string{"10.0.3.1"}},
	}
}

// newForwardingServer is an Admin API without a database in front of pools, its backends
// reached through network.
func newForwardingServer(t *testing.T, opts ServerOptions, network *backendNetwork) http.Handler {
	t.Helper()
	opts.Name, opts.APIKey = "forwarding", rwKey
	if opts.BackendPort == 0 {
		opts.BackendPort = 8080
	}
	s, err := New(nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	s.dialBackend = network.dial
	return s.setupRoutes()
}

// forwardingServer is an Admin API without a database in front of testPools, pool-a's
// backends answered by one fake Admin API and pool-b's by another.
func forwardingServer(t *testing.T, lookup AccountLookup, trackers map[string]*server.ConnectionTracker) (http.Handler, *fakePoolAdminAPI, *fakePoolAdminAPI) {
	t.Helper()
	a, b := newFakePoolAdminAPI(t), newFakePoolAdminAPI(t)
	network := &backendNetwork{routes: map[string]string{
		"10.0.1.1:8080": a.Listener.Addr().String(),
		"10.0.1.2:8080": a.Listener.Addr().String(),
		"10.0.2.1:9443": b.Listener.Addr().String(),
	}}
	h := newForwardingServer(t, ServerOptions{
		AccountLookup:      lookup,
		Pools:              testPools(),
		ConnectionTrackers: func() map[string]*server.ConnectionTracker { return trackers },
	}, network)
	return h, a, b
}

func errorOf(t *testing.T, body []byte) string {
	t.Helper()
	var e map[string]string
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("answer %q is not a JSON error: %v", body, err)
	}
	return e["error"]
}

// Without a database the account endpoints reach the Admin API on a backend of the
// account's pool: the pool the remote lookup routes the account to, the pool holding the
// server it pins, or the default pool when its answer names neither; for a new account,
// or one the lookup does not know, the pool the request names. The request goes as sent, to
// the backend's host at the Admin API port (never the port written on the backend), with
// the client's own key, or the pool's admin_api_key when it has one, and without the
// pool parameter; its answer comes back as sent.
func TestForwardAccountRoutesToThePoolsBackends(t *testing.T) {
	lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{
		"anna@example.com":   {PoolName: "pool-b"},
		"pinned@example.com": {ServerAddress: "10.0.2.1:143"},
		"plain@example.com":  {AuthOnlyMode: true},
		"alias@example.com":  {PoolName: "pool-b", ActualEmail: "anna@example.com"},
	}}

	tests := []struct {
		name, method, target string
		body                 any
		wantPool             string // "a" or "b"
		wantPath, wantQuery  string
	}{
		{"new account to the pool it names", "POST", "/admin/accounts?pool=pool-b", map[string]string{"email": "new@example.com", "password": "pw-123456"}, "b", "/admin/accounts", ""},
		{"new account whose address the lookup routes", "POST", "/admin/accounts?pool=pool-b", map[string]string{"email": "anna@example.com", "password": "pw-123456"}, "b", "/admin/accounts", ""},
		{"new account with credentials", "POST", "/admin/accounts?pool=pool-b", map[string]any{"credentials": []map[string]any{{"email": "new@example.com", "password": "pw-123456", "is_primary": true}, {"email": "alias@example.com", "password": "pw-123456"}}}, "b", "/admin/accounts", ""},
		{"account in the pool the lookup names", "GET", "/admin/accounts/anna@example.com", nil, "b", "/admin/accounts/anna@example.com", ""},
		{"the pool named agrees with the lookup", "GET", "/admin/accounts/anna@example.com?pool=pool-b", nil, "b", "/admin/accounts/anna@example.com", ""},
		{"account pinned to a pool's server", "PUT", "/admin/accounts/pinned@example.com", map[string]string{"password": "pw-123456"}, "b", "/admin/accounts/pinned@example.com", ""},
		{"account the lookup routes without a pool", "GET", "/admin/accounts/plain@example.com/quota", nil, "a", "/admin/accounts/plain@example.com/quota", ""},
		{"account the lookup does not know, in the pool named", "POST", "/admin/accounts/gone@example.com/restore?pool=pool-b", nil, "b", "/admin/accounts/gone@example.com/restore", ""},
		{"alias", "GET", "/admin/credentials/alias@example.com", nil, "b", "/admin/credentials/alias@example.com", ""},
		{"other query parameters stay", "DELETE", "/admin/accounts/anna@example.com?purge=true&pool=pool-b", nil, "b", "/admin/accounts/anna@example.com", "purge=true"},
		{"escaped slash stays escaped", "GET", "/admin/accounts/a%2Fb@example.com/credentials?pool=pool-a", nil, "a", "/admin/accounts/a%2Fb@example.com/credentials", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, a, b := forwardingServer(t, lookup, nil)
			want, other, key, hosts := a, b, rwKey, []string{"10.0.1.1:8080", "10.0.1.2:8080"}
			if tt.wantPool == "b" {
				want, other, key, hosts = b, a, poolBKey, []string{"10.0.2.1:9443"}
			}
			want.status, want.body = http.StatusCreated, `{"message":"from the pool"}`

			rec := serveAdminRequest(t, h, tt.method, tt.target, tt.body)
			if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), "from the pool") {
				t.Fatalf("answer %d %s, want the pool's 201", rec.Code, rec.Body)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type %q, want the pool's application/json", ct)
			}
			if n := len(other.got()); n != 0 {
				t.Errorf("the other pool got %d requests", n)
			}
			got := want.got()
			if len(got) != 1 {
				t.Fatalf("pool %s got %d requests, want 1", tt.wantPool, len(got))
			}
			r := got[0]
			if r.method != tt.method || r.rawPath != tt.wantPath || r.query != tt.wantQuery {
				t.Errorf("forwarded %s %s?%s, want %s %s?%s", r.method, r.rawPath, r.query, tt.method, tt.wantPath, tt.wantQuery)
			}
			if !strings.Contains(strings.Join(hosts, " "), r.host) {
				t.Errorf("forwarded to %s, want one of %v", r.host, hosts)
			}
			if r.auth != "Bearer "+key {
				t.Errorf("forwarded Authorization %q, want %q", r.auth, "Bearer "+key)
			}
			if tt.body != nil {
				sent, _ := json.Marshal(tt.body)
				if r.body != string(sent) || r.contentType != "application/json" {
					t.Errorf("forwarded body %q (%s), want %q", r.body, r.contentType, sent)
				}
			}
		})
	}
}

// What cannot be routed is answered here, and reaches no backend.
func TestForwardAccountRefusals(t *testing.T) {
	lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{
		"anna@example.com":   {PoolName: "pool-b"},
		"bob@example.com":    {PoolName: "pool-a"},
		"stray@example.com":  {ServerAddress: "192.0.2.99:143"},
		"absent@example.com": {PoolName: "pool-z"},
	}}
	tests := []struct {
		name, method, target string
		body                 any
		status               int
		message              string
	}{
		{"pool the lookup contradicts", "GET", "/admin/accounts/anna@example.com?pool=pool-a", nil, http.StatusBadRequest, `pool "pool-a" differs from the pool the remote lookup routes the account to ("pool-b")`},
		{"unknown pool", "POST", "/admin/accounts?pool=nope", map[string]string{"email": "new@example.com", "password": "pw-123456"}, http.StatusBadRequest, `unknown pool "nope"`},
		// pool-a is the default: a new account never goes there unnamed.
		{"new account without a pool", "POST", "/admin/accounts", map[string]string{"email": "new@example.com", "password": "pw-123456"}, http.StatusBadRequest, "pool is required"},
		{"new account the lookup routes, without a pool", "POST", "/admin/accounts", map[string]string{"email": "anna@example.com", "password": "pw-123456"}, http.StatusBadRequest, "pool is required"},
		{"new account in another pool than the lookup's", "POST", "/admin/accounts?pool=pool-a", map[string]string{"email": "anna@example.com", "password": "pw-123456"}, http.StatusBadRequest, `differs from the pool the remote lookup routes the account to ("pool-b")`},
		{"account the lookup does not know, without a pool", "GET", "/admin/accounts/stranger@example.com", nil, http.StatusBadRequest, "name its pool with ?pool=<name>"},
		{"credentials in two pools", "POST", "/admin/accounts?pool=pool-a", map[string]any{"credentials": []map[string]string{{"email": "anna@example.com", "password": "pw-123456"}, {"email": "bob@example.com", "password": "pw-123456"}}}, http.StatusBadRequest, "different pools"},
		{"no address", "POST", "/admin/accounts", map[string]string{"password": "pw-123456"}, http.StatusBadRequest, "email is required"},
		{"bad JSON", "POST", "/admin/accounts", "{", http.StatusBadRequest, "Invalid JSON body"},
		{"bad address", "GET", "/admin/accounts/not-an-address", nil, http.StatusBadRequest, "invalid email address"},
		{"pinned server in no pool", "GET", "/admin/accounts/stray@example.com", nil, http.StatusServiceUnavailable, "which is in 0 pools"},
		{"pool this node does not have", "GET", "/admin/accounts/absent@example.com", nil, http.StatusServiceUnavailable, `names pool "pool-z"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, a, b := forwardingServer(t, lookup, nil)
			var rec *httptest.ResponseRecorder
			if s, ok := tt.body.(string); ok {
				req := httptest.NewRequest(tt.method, tt.target, strings.NewReader(s))
				req.Header.Set("Authorization", "Bearer "+rwKey)
				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, req)
			} else {
				rec = serveAdminRequest(t, h, tt.method, tt.target, tt.body)
			}
			if rec.Code != tt.status || !strings.Contains(errorOf(t, rec.Body.Bytes()), tt.message) {
				t.Errorf("answer %d %s, want %d containing %q", rec.Code, rec.Body, tt.status, tt.message)
			}
			if n := len(a.got()) + len(b.got()); n != 0 {
				t.Errorf("the pools got %d requests", n)
			}
		})
	}

	t.Run("lookup unavailable", func(t *testing.T) {
		h, a, b := forwardingServer(t, &routedLookup{err: errors.New("lookup down")}, nil)
		rec := serveAdminRequest(t, h, "DELETE", "/admin/accounts/anna@example.com", nil)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(errorOf(t, rec.Body.Bytes()), "remote lookup unavailable") {
			t.Errorf("answer %d %s, want 503: no change goes to a guessed pool", rec.Code, rec.Body)
		}
		if n := len(a.got()) + len(b.got()); n != 0 {
			t.Errorf("the pools got %d requests", n)
		}
	})

	t.Run("body too large", func(t *testing.T) {
		h, a, _ := forwardingServer(t, lookup, nil)
		req := httptest.NewRequest("POST", "/admin/accounts", strings.NewReader(`{"email":"new@example.com","password":"`+strings.Repeat("x", maxForwardedBody)+`"}`))
		req.Header.Set("Authorization", "Bearer "+rwKey)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("answer %d %s, want 413", rec.Code, rec.Body)
		}
		if n := len(a.got()); n != 0 {
			t.Errorf("the pool got %d requests", n)
		}
	})
}

// The backend's answers are passed on, except a refusal of the key or of this node's
// address, which is a fault in the configuration and not in the client's request: 502.
// A pool none of whose backends can be connected to is 502 too.
func TestForwardAccountUpstreamAnswers(t *testing.T) {
	lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{
		"anna@example.com":  {PoolName: "pool-b"},
		"carol@example.com": {PoolName: "pool-c"},
	}}
	for _, tt := range []struct {
		upstream int
		want     int
	}{
		{http.StatusNotFound, http.StatusNotFound},
		{http.StatusConflict, http.StatusConflict},
		{http.StatusInternalServerError, http.StatusInternalServerError},
		{http.StatusUnauthorized, http.StatusBadGateway},
		{http.StatusForbidden, http.StatusBadGateway},
	} {
		h, _, b := forwardingServer(t, lookup, nil)
		b.status, b.body = tt.upstream, `{"error":"from the pool"}`
		rec := serveAdminRequest(t, h, "GET", "/admin/accounts/anna@example.com", nil)
		if rec.Code != tt.want {
			t.Errorf("pool answered %d: answer %d %s, want %d", tt.upstream, rec.Code, rec.Body, tt.want)
		}
	}

	h, _, b := forwardingServer(t, lookup, nil)
	b.Close()
	rec := serveAdminRequest(t, h, "GET", "/admin/accounts/anna@example.com", nil)
	if rec.Code != http.StatusBadGateway || !strings.Contains(errorOf(t, rec.Body.Bytes()), `pool "pool-b" unreachable`) {
		t.Errorf("pool's backend down: answer %d %s, want 502", rec.Code, rec.Body)
	}
	rec = serveAdminRequest(t, h, "GET", "/admin/accounts/carol@example.com", nil)
	if rec.Code != http.StatusBadGateway || !strings.Contains(errorOf(t, rec.Body.Bytes()), `pool "pool-c" unreachable`) {
		t.Errorf("pool without a reachable backend: answer %d %s, want 502", rec.Code, rec.Body)
	}
}

// The pool's backends share its database, so any of them serves the account. One that
// cannot be connected to never got the request, and the next one is tried; it is then
// tried after the others for a while. A request a backend got is never sent again, even
// when its answer is lost: it may have changed the account.
func TestForwardAccountFailsOverBetweenBackends(t *testing.T) {
	pools := []config.PoolConfig{{Name: "pool-a", Backends: []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"}, Default: true}}
	body := map[string]string{"email": "new@example.com", "password": "pw-123456"}

	t.Run("an unreachable backend is passed over", func(t *testing.T) {
		live := newFakePoolAdminAPI(t)
		network := &backendNetwork{routes: map[string]string{"10.0.1.2:8080": live.Listener.Addr().String()}}
		// The lookup pins the account to the unreachable 10.0.1.1, so it is tried first.
		lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{"anna@example.com": {ServerAddress: "10.0.1.1:143"}}}
		h := newForwardingServer(t, ServerOptions{AccountLookup: lookup, Pools: pools}, network)
		for i := range 3 {
			if rec := serveAdminRequest(t, h, "GET", "/admin/accounts/anna@example.com", nil); rec.Code != http.StatusOK {
				t.Fatalf("request %d: answer %d %s, want the live backend's 200", i, rec.Code, rec.Body)
			}
		}
		for i := range 3 {
			if rec := serveAdminRequest(t, h, "POST", "/admin/accounts?pool=pool-a", body); rec.Code != http.StatusOK {
				t.Fatalf("creation %d: answer %d %s, want the live backend's 200", i, rec.Code, rec.Body)
			}
		}
		if n := len(live.got()); n != 6 {
			t.Errorf("the live backend got %d requests, want 6", n)
		}
		// Each unreachable backend is dialed at most once: afterwards it is tried after
		// the others, and the live one answers first.
		dialed := map[string]int{}
		for _, addr := range network.attempts() {
			dialed[addr]++
		}
		if dialed["10.0.1.1:8080"] != 1 || dialed["10.0.1.3:8080"] > 1 {
			t.Errorf("dialed %v, want the pinned unreachable backend once and the other at most once", network.attempts())
		}
	})

	t.Run("a pinned server is asked first", func(t *testing.T) {
		live := newFakePoolAdminAPI(t)
		network := &backendNetwork{routes: map[string]string{
			"10.0.1.1:8080": live.Listener.Addr().String(),
			"10.0.1.2:8080": live.Listener.Addr().String(),
			"10.0.1.3:8080": live.Listener.Addr().String(),
		}}
		lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{"anna@example.com": {ServerAddress: "10.0.1.3:143"}}}
		h := newForwardingServer(t, ServerOptions{AccountLookup: lookup, Pools: pools}, network)
		if rec := serveAdminRequest(t, h, "GET", "/admin/accounts/anna@example.com", nil); rec.Code != http.StatusOK {
			t.Fatalf("answer %d %s", rec.Code, rec.Body)
		}
		if got := live.got(); len(got) != 1 || got[0].host != "10.0.1.3:8080" {
			t.Errorf("forwarded to %+v, want the pinned 10.0.1.3:8080", got)
		}
	})

	t.Run("a request sent is not sent again", func(t *testing.T) {
		var mu sync.Mutex
		got := 0
		lost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			got++
			mu.Unlock()
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close() // the request arrived; its answer never leaves
			}
		}))
		t.Cleanup(lost.Close)
		network := &backendNetwork{routes: map[string]string{
			"10.0.1.1:8080": lost.Listener.Addr().String(),
			"10.0.1.2:8080": lost.Listener.Addr().String(),
			"10.0.1.3:8080": lost.Listener.Addr().String(),
		}}
		h := newForwardingServer(t, ServerOptions{AccountLookup: &routedLookup{}, Pools: pools}, network)
		rec := serveAdminRequest(t, h, "POST", "/admin/accounts?pool=pool-a", body)
		if rec.Code != http.StatusBadGateway {
			t.Errorf("answer %d %s, want 502", rec.Code, rec.Body)
		}
		mu.Lock()
		defer mu.Unlock()
		if got != 1 {
			t.Errorf("the account creation reached the backends %d times, want once", got)
		}
	})
}

// A pool with remote_tls = true is spoken to over TLS, its certificate checked as the
// proxies check it: against remote_tls_ca_file (else the system roots), for the name the
// backend is configured by.
func TestForwardAccountOverTLS(t *testing.T) {
	backend := httptest.NewTLSServer(newFakePoolAdminAPI(t))
	t.Cleanup(backend.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backend.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	// httptest's certificate is issued for example.com.
	network := &backendNetwork{routes: map[string]string{"example.com:8443": backend.Listener.Addr().String()}}
	pool := func(ca string) []config.PoolConfig {
		return []config.PoolConfig{{Name: "pool-a", Backends: []string{"example.com"}, Default: true, RemoteTLS: true, RemoteTLSCAFile: ca, RemotePorts: map[string]int{config.AdminAPIPortKey: 8443}}}
	}

	h := newForwardingServer(t, ServerOptions{AccountLookup: &routedLookup{}, Pools: pool(caFile)}, network)
	if rec := serveAdminRequest(t, h, "GET", "/admin/accounts/anna@example.com?pool=pool-a", nil); rec.Code != http.StatusOK {
		t.Errorf("with the pool's CA: answer %d %s, want 200", rec.Code, rec.Body)
	}

	h = newForwardingServer(t, ServerOptions{AccountLookup: &routedLookup{}, Pools: pool("")}, network)
	if rec := serveAdminRequest(t, h, "GET", "/admin/accounts/anna@example.com?pool=pool-a", nil); rec.Code != http.StatusBadGateway {
		t.Errorf("a certificate the system roots do not trust: answer %d %s, want 502", rec.Code, rec.Body)
	}
}

// Every pool needs a port for the Admin API on its backends: remote_ports.admin_api,
// else the server's (remote_port, or its own listening port).
func TestForwardingNeedsABackendPort(t *testing.T) {
	_, err := New(nil, ServerOptions{Name: "forwarding", APIKey: rwKey, Pools: []config.PoolConfig{{Name: "pool-a", Backends: []string{"10.0.1.1"}, Default: true}}})
	if err == nil || !strings.Contains(err.Error(), "remote_ports.admin_api") {
		t.Errorf("New = %v, want an error naming remote_ports.admin_api", err)
	}
}

// A forwarded account deletion ends the account's sessions on this node, as a local one
// does: under the ID a proxy here derives from the address the lookup answered.
func TestForwardedDeletionEndsSessionsHere(t *testing.T) {
	const alias, account = "alias@example.com", "anna@example.com"
	tracker := server.NewConnectionTracker("IMAP", "imap-proxy", "host", "node-1-imap-proxy", nil, 0, 0, 0, true)
	t.Cleanup(tracker.Stop)
	accountID := proxy.DeriveAccountIDFromEmail(account)
	if err := tracker.RegisterConnection(context.Background(), accountID, account, "IMAP", "192.0.2.1:50000"); err != nil {
		t.Fatal(err)
	}
	trackers := map[string]*server.ConnectionTracker{"IMAP-node-1-imap-proxy": tracker}
	lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{alias: {PoolName: "pool-b", ActualEmail: account}}}

	t.Run("refused deletion leaves the sessions", func(t *testing.T) {
		h, _, b := forwardingServer(t, lookup, trackers)
		b.status, b.body = http.StatusNotFound, `{"error":"Account not found"}`
		kicked := tracker.RegisterSession(accountID)
		defer tracker.UnregisterSession(accountID, kicked)
		if rec := serveAdminRequest(t, h, "DELETE", "/admin/accounts/"+alias, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("answer %d %s", rec.Code, rec.Body)
		}
		select {
		case <-kicked:
			t.Fatal("a refused deletion ended the account's sessions")
		case <-time.After(100 * time.Millisecond):
		}
	})

	t.Run("deletion ends the sessions", func(t *testing.T) {
		h, _, _ := forwardingServer(t, lookup, trackers)
		kicked := tracker.RegisterSession(accountID)
		if rec := serveAdminRequest(t, h, "DELETE", "/admin/accounts/"+alias, nil); rec.Code != http.StatusOK {
			t.Fatalf("answer %d %s", rec.Code, rec.Body)
		}
		select {
		case <-kicked:
		case <-time.After(2 * time.Second):
			t.Fatal("the session a proxy here keyed by the answered address was not ended")
		}
	})
}

// A read-only client reads through the forwarding as it reads locally, and writes
// nothing: the key check runs here, before any request reaches a backend, and the
// backend gets the same read-only key.
func TestForwardAccountReadOnlyKey(t *testing.T) {
	const roKey = "read-only-admin-api-key-0123"
	a := newFakePoolAdminAPI(t)
	s, err := New(nil, ServerOptions{
		Name: "forwarding", APIKey: rwKey, ReadOnlyAPIKey: roKey, BackendPort: 8080,
		Pools: []config.PoolConfig{{Name: "pool-a", Backends: []string{"10.0.1.1"}, Default: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.dialBackend = (&backendNetwork{routes: map[string]string{"10.0.1.1:8080": a.Listener.Addr().String()}}).dial
	h := s.setupRoutes()
	for _, tc := range []struct {
		method string
		status int
	}{{"GET", http.StatusOK}, {"DELETE", http.StatusForbidden}} {
		req := httptest.NewRequest(tc.method, "/admin/accounts/anna@example.com?pool=pool-a", nil)
		req.Header.Set("Authorization", "Bearer "+roKey)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s with the read-only key: %d %s, want %d", tc.method, rec.Code, rec.Body, tc.status)
		}
	}
	if got := a.got(); len(got) != 1 || got[0].method != "GET" || got[0].auth != "Bearer "+roKey {
		t.Errorf("the backend got %+v, want the GET alone, with the client's read-only key", got)
	}
}

// GET /admin/config on a node that forwards says the account endpoints are served,
// message restoration among them: they are, by the pool's backends. What needs this
// node's own database stays false.
func TestConfigInfoOfAForwardingNode(t *testing.T) {
	h, _, _ := forwardingServer(t, &routedLookup{}, nil)
	rec := serveAdminRequest(t, h, http.MethodGet, "/admin/config", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/config: %d %s", rec.Code, rec.Body)
	}
	var cfg struct {
		Features map[string]bool `json:"features_enabled"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	for feature, want := range map[string]bool{
		"account_management":  true,
		"message_restoration": true,
		"health_monitoring":   false,
		"uploader_monitoring": false,
	} {
		if got := cfg.Features[feature]; got != want {
			t.Errorf("features_enabled.%s = %v on a node that forwards account endpoints, want %v", feature, got, want)
		}
	}
}
