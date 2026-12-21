package adminapi

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

// fakePoolAdminAPI is the Admin API on one or more backends of a pool: it records the
// requests it gets and answers each with status and body, or with its answer in answers.
type fakePoolAdminAPI struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
	status   int
	body     string
	answers  map[string]fakeAnswer // "METHOD /escaped/path" -> its answer
}

type fakeAnswer struct {
	status int
	body   string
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
	if a, ok := f.answers[r.Method+" "+r.URL.EscapedPath()]; ok {
		status, answer = a.status, a.body
	}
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
		{"add routed credential to unrouted account in explicit pool", "POST", "/admin/accounts/unknown@example.com/credentials?pool=pool-b", map[string]string{"email": "anna@example.com", "password": "pw-123456"}, "b", "/admin/accounts/unknown@example.com/credentials", ""},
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
			if tt.method == http.MethodDelete && strings.HasPrefix(tt.wantPath, "/admin/accounts/") {
				// A deletion lists the account's addresses first, to end their sessions.
				if len(got) == 0 || got[0].method != http.MethodGet || got[0].rawPath != tt.wantPath+"/credentials" || got[0].auth != "Bearer "+key {
					t.Fatalf("pool %s got %v first, want GET %s/credentials", tt.wantPool, got, tt.wantPath)
				}
				got = got[1:]
			}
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
		{"add credential routed to another pool", "POST", "/admin/accounts/bob@example.com/credentials", map[string]string{"email": "anna@example.com", "password": "pw-123456"}, http.StatusBadRequest, "different pools"},
		{"add routed credential to unrouted account without pool", "POST", "/admin/accounts/unknown@example.com/credentials", map[string]string{"email": "anna@example.com", "password": "pw-123456"}, http.StatusBadRequest, "pool"},
		{"add routed credential to unrouted account in conflicting explicit pool", "POST", "/admin/accounts/unknown@example.com/credentials?pool=pool-a", map[string]string{"email": "anna@example.com", "password": "pw-123456"}, http.StatusBadRequest, "differs from the pool"},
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

	t.Run("a deletion passes over the backend its listing found down", func(t *testing.T) {
		live := newFakePoolAdminAPI(t)
		network := &backendNetwork{routes: map[string]string{
			"10.0.1.2:8080": live.Listener.Addr().String(),
			"10.0.1.3:8080": live.Listener.Addr().String(),
		}}
		lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{"anna@example.com": {ServerAddress: "10.0.1.1:143"}}}
		h := newForwardingServer(t, ServerOptions{AccountLookup: lookup, Pools: pools}, network)
		if rec := serveAdminRequest(t, h, "DELETE", "/admin/accounts/anna@example.com", nil); rec.Code != http.StatusOK {
			t.Fatalf("answer %d %s, want the live backend's 200", rec.Code, rec.Body)
		}
		if got := live.got(); len(got) != 2 || got[1].method != http.MethodDelete {
			t.Errorf("the live backends got %+v, want the listing and the deletion", got)
		}
		if dialed := network.attempts(); slices.Index(dialed, "10.0.1.1:8080") != 0 || slices.Index(dialed[1:], "10.0.1.1:8080") >= 0 {
			t.Errorf("dialed %v, want the pinned unreachable backend once, for the listing", dialed)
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

	// The account is deleted through an address the lookup does not know, so its answer
	// names no other: the pool's Admin API lists the account's addresses first.
	t.Run("deletion through another address ends the sessions of all", func(t *testing.T) {
		const other = "other@example.com"
		h, _, b := forwardingServer(t, lookup, trackers)
		b.answers = map[string]fakeAnswer{"GET /admin/accounts/" + other + "/credentials": {http.StatusOK,
			`{"email":"other@example.com","credentials":[{"Address":"anna@example.com","PrimaryIdentity":true},{"Address":"other@example.com","PrimaryIdentity":false}],"count":2}`}}
		kicked := tracker.RegisterSession(accountID)
		if rec := serveAdminRequest(t, h, "DELETE", "/admin/accounts/"+other+"?pool=pool-b", nil); rec.Code != http.StatusOK {
			t.Fatalf("answer %d %s", rec.Code, rec.Body)
		}
		select {
		case <-kicked:
		case <-time.After(2 * time.Second):
			t.Fatal("the session of the account's other address was not ended")
		}
		got := b.got()
		if len(got) != 2 || got[0].method != http.MethodGet || got[1].method != http.MethodDelete || got[0].auth != "Bearer "+poolBKey {
			t.Errorf("the pool got %+v, want the listing with its key, then the deletion", got)
		}
	})

	t.Run("a deletion goes ahead when the addresses cannot be listed", func(t *testing.T) {
		h, _, b := forwardingServer(t, lookup, trackers)
		b.answers = map[string]fakeAnswer{"GET /admin/accounts/" + alias + "/credentials": {http.StatusInternalServerError, `{"error":"Failed to list credentials"}`}}
		kicked := tracker.RegisterSession(accountID)
		if rec := serveAdminRequest(t, h, "DELETE", "/admin/accounts/"+alias, nil); rec.Code != http.StatusOK {
			t.Fatalf("answer %d %s, want the deletion's 200", rec.Code, rec.Body)
		}
		select {
		case <-kicked:
		case <-time.After(2 * time.Second):
			t.Fatal("the session a proxy here keyed by the answered address was not ended")
		}
		if got := b.got(); len(got) != 2 || got[1].method != http.MethodDelete {
			t.Errorf("the pool got %+v, want the deletion after the failed listing", got)
		}
	})
}

// A host may be in two pools on different mail ports, each pool with its own Admin API:
// a server the lookup pins is the backend written with its port, as for the proxies.
func TestForwardAccountPinnedToAHostInTwoPools(t *testing.T) {
	x, y := newFakePoolAdminAPI(t), newFakePoolAdminAPI(t)
	network := &backendNetwork{routes: map[string]string{
		"10.0.5.1:8081": x.Listener.Addr().String(),
		"10.0.5.1:8082": y.Listener.Addr().String(),
	}}
	pools := []config.PoolConfig{
		{Name: "pool-x", Backends: []string{"10.0.5.1:1143"}, RemotePorts: map[string]int{config.AdminAPIPortKey: 8081}},
		{Name: "pool-y", Backends: []string{"10.0.5.1:2143"}, RemotePorts: map[string]int{config.AdminAPIPortKey: 8082}},
	}
	lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{
		"anna@example.com": {ServerAddress: "10.0.5.1:02143"},
		"bob@example.com":  {ServerAddress: "10.0.5.1:3143"},
		"carl@example.com": {ServerAddress: "10.0.5.1"},
	}}
	h := newForwardingServer(t, ServerOptions{AccountLookup: lookup, Pools: pools}, network)
	if rec := serveAdminRequest(t, h, "GET", "/admin/accounts/anna@example.com", nil); rec.Code != http.StatusOK {
		t.Fatalf("answer %d %s", rec.Code, rec.Body)
	}
	if len(x.got()) != 0 || len(y.got()) != 1 {
		t.Errorf("pool-x got %d requests, pool-y %d: want the pinned backend's pool-y only", len(x.got()), len(y.got()))
	}
	// A port no pool's backend is written with, or none, does not tell the pools apart.
	for _, address := range []string{"bob@example.com", "carl@example.com"} {
		rec := serveAdminRequest(t, h, "GET", "/admin/accounts/"+address, nil)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(errorOf(t, rec.Body.Bytes()), "which is in 2 pools") {
			t.Errorf("%s: answer %d %s, want 503 naming both pools", address, rec.Code, rec.Body)
		}
	}
}

// Two pools never reach one Admin API: on a host in both, at the one port the server
// forwards both to, it serves one installation, which would get the other's requests.
func TestForwardingRefusesPoolsSharingAnAdminAPI(t *testing.T) {
	pools := []config.PoolConfig{
		{Name: "pool-x", Backends: []string{"10.0.5.1:1143"}},
		{Name: "pool-y", Backends: []string{"10.0.5.1:2143"}},
	}
	_, err := New(nil, ServerOptions{Name: "forwarding", APIKey: rwKey, BackendPort: 8080, Pools: pools})
	if err == nil || !strings.Contains(err.Error(), `Admin API at 10.0.5.1:8080 is pool "pool-x"'s too`) {
		t.Errorf("New = %v, want the shared Admin API refused", err)
	}
	pools[1].RemotePorts = map[string]int{config.AdminAPIPortKey: 8082}
	if _, err := New(nil, ServerOptions{Name: "forwarding", APIKey: rwKey, BackendPort: 8080, Pools: pools}); err != nil {
		t.Errorf("New = %v, want pools with their own Admin APIs accepted", err)
	}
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

func TestForwardedDeletionUsesLookupIDForInternationalDomain(t *testing.T) {
	const address = "anna@xn--bcher-kva.example"
	const answered = "anna@bücher.example"
	tracker, _ := cachingProxy(t, "IMAP")
	id := proxy.DeriveAccountIDFromEmail(answered)
	if err := tracker.RegisterConnection(context.Background(), id, answered, "IMAP", "192.0.2.1:50000"); err != nil {
		t.Fatal(err)
	}
	session := tracker.RegisterSession(id)
	lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{
		address: {PoolName: "pool-a", ActualEmail: answered},
	}}
	h, _, _ := forwardingServer(t, lookup, map[string]*server.ConnectionTracker{"IMAP-proxy": tracker})
	if rec := serveAdminRequest(t, h, http.MethodDelete, "/admin/accounts/"+address, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if !isClosed(session) {
		t.Error("session keyed by the address returned by the lookup stayed open")
	}
}

// A proxy keys a login by the address the lookup answered, as the lookup wrote it, and
// a lookup may write an internationalized domain as its U-label. A forwarded deletion
// ends the session under each spelling: the lookup's own, and the U-label of an address
// known only in its A-label form, as the database lists it.
func TestForwardedDeletionEndsSessionsUnderEverySpelling(t *testing.T) {
	const listed = "anna@xn--bcher-kva.example"
	tests := []struct {
		name, target, sessionAddress string
		routes                       map[string]proxy.UserRoutingInfo
		credentials                  string // the pool's answer to the listing, "" for its default
	}{
		{"the answer, written decomposed", "/admin/accounts/" + listed, "anna@bücher.example",
			map[string]proxy.UserRoutingInfo{listed: {PoolName: "pool-a", ActualEmail: "anna@bücher.example"}}, ""},
		{"a listed address, logged in under its U-label", "/admin/accounts/other@example.com?pool=pool-a", "anna@bücher.example",
			nil, `{"credentials":[{"Address":"` + listed + `"},{"Address":"other@example.com"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tracker, _ := cachingProxy(t, "IMAP")
			id := proxy.DeriveAccountIDFromEmail(tt.sessionAddress)
			if err := tracker.RegisterConnection(context.Background(), id, tt.sessionAddress, "IMAP", "192.0.2.1:50000"); err != nil {
				t.Fatal(err)
			}
			session := tracker.RegisterSession(id)
			h, a, _ := forwardingServer(t, &routedLookup{routes: tt.routes}, map[string]*server.ConnectionTracker{"IMAP-proxy": tracker})
			if tt.credentials != "" {
				a.answers = map[string]fakeAnswer{"GET /admin/accounts/other@example.com/credentials": {http.StatusOK, tt.credentials}}
			}
			if rec := serveAdminRequest(t, h, http.MethodDelete, tt.target, nil); rec.Code != http.StatusOK {
				t.Fatalf("delete: %d %s", rec.Code, rec.Body)
			}
			if !isClosed(session) {
				t.Errorf("the session under %q stayed open", tt.sessionAddress)
			}
		})
	}
}

// Like TestAdminAPI_Kick_ResolvesRemoteIDsOnPrimary, simulate a replica that
// has not yet received a new alias. The proxy has already accepted a login.
func TestForwardedDeletionResolvesCredentialsOnPrimary(t *testing.T) {
	ctx := context.Background()
	rdb := setupAdminAPITestDatabase(t)
	primary := fmt.Sprintf("forward-primary-%d@example.com", time.Now().UnixNano())
	alias := "alias-" + primary
	id, err := rdb.CreateAccountWithRetry(ctx, db.CreateAccountRequest{Email: primary, Password: "primary-password-1", HashType: "bcrypt", IsPrimary: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := rdb.AddCredentialWithRetry(ctx, db.AddCredentialRequest{AccountID: id, NewEmail: alias, NewPassword: "alias-password-2", NewHashType: "bcrypt"}); err != nil {
		t.Fatal(err)
	}

	database := rdb.GetDatabase()
	schema := pgx.Identifier{fmt.Sprintf("forward_replica_%d", time.Now().UnixNano())}.Sanitize()
	if _, err := database.WritePool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = database.WritePool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE") })
	if _, err := database.WritePool.Exec(ctx, "CREATE TABLE "+schema+".credentials AS SELECT * FROM public.credentials WHERE address <> $1", alias); err != nil {
		t.Fatal(err)
	}
	replicaConfig := database.WritePool.Config().Copy()
	replicaConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET search_path TO "+schema+", public")
		return err
	}
	replica, err := pgxpool.NewWithConfig(ctx, replicaConfig)
	if err != nil {
		t.Fatal(err)
	}
	originalRead := database.ReadPool
	t.Cleanup(originalRead.Close)
	database.ReadPool = replica // set before the HTTP server starts; health polling is off
	_, stale, err := rdb.GetAccountAddressesWithRetry(ctx, primary)
	if err != nil || slices.Contains(stale, alias) {
		t.Fatalf("lag fixture: addresses %v, err %v; want the alias absent", stale, err)
	}

	backend, err := New(rdb, ServerOptions{Name: "backend", APIKey: rwKey})
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(backend.setupRoutes())
	t.Cleanup(api.Close)
	network := &backendNetwork{routes: map[string]string{
		"10.0.1.1:8080": api.Listener.Addr().String(),
		"10.0.1.2:8080": api.Listener.Addr().String(),
	}}
	tracker, _ := cachingProxy(t, "IMAP")
	aliasID := proxy.DeriveAccountIDFromEmail(alias)
	if err := tracker.RegisterConnection(ctx, aliasID, alias, "IMAP", "192.0.2.1:50000"); err != nil {
		t.Fatal(err)
	}
	session := tracker.RegisterSession(aliasID)
	h := newForwardingServer(t, ServerOptions{
		Pools: testPools(),
		AccountLookup: &routedLookup{routes: map[string]proxy.UserRoutingInfo{
			primary: {PoolName: "pool-a"}, alias: {PoolName: "pool-a"},
		}},
		ConnectionTrackers: func() map[string]*server.ConnectionTracker {
			return map[string]*server.ConnectionTracker{"IMAP-proxy": tracker}
		},
	}, network)
	if rec := serveAdminRequest(t, h, http.MethodDelete, "/admin/accounts/"+primary, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if !isClosed(session) {
		t.Error("successful forwarded deletion left the newly added alias session open")
	}
}
