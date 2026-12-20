package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

// fakePoolAdminAPI is the Admin API of one installation behind a pool: it records the
// requests it gets and answers each with status and body.
type fakePoolAdminAPI struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
	status   int
	body     string
}

type recordedRequest struct {
	method, rawPath, query, auth, contentType, body string
}

func newFakePoolAdminAPI(t *testing.T) *fakePoolAdminAPI {
	t.Helper()
	f := &fakePoolAdminAPI{status: http.StatusOK, body: `{"message":"ok"}`}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests = append(f.requests, recordedRequest{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(body)})
		status, answer := f.status, f.body
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakePoolAdminAPI) got() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedRequest(nil), f.requests...)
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

const (
	poolAKey = "pool-a-admin-api-key-0123"
	poolBKey = "pool-b-admin-api-key-0123"
)

// forwardingServer is an Admin API without a database in front of pool-a (the default)
// and pool-b, each with its own fake Admin API.
func forwardingServer(t *testing.T, lookup AccountLookup, trackers map[string]*server.ConnectionTracker) (http.Handler, *fakePoolAdminAPI, *fakePoolAdminAPI) {
	t.Helper()
	a, b := newFakePoolAdminAPI(t), newFakePoolAdminAPI(t)
	s, err := New(nil, ServerOptions{
		Name:          "forwarding",
		APIKey:        rwKey,
		AccountLookup: lookup,
		Pools: []config.PoolConfig{
			{Name: "pool-a", Backends: []string{"10.0.1.1", "10.0.1.2:143"}, Default: true, AdminAPIURL: a.URL + "/", AdminAPIKey: poolAKey},
			{Name: "pool-b", Backends: []string{"10.0.2.1"}, AdminAPIURL: b.URL, AdminAPIKey: poolBKey},
			{Name: "pool-c", Backends: []string{"10.0.3.1"}},
		},
		ConnectionTrackers: func() map[string]*server.ConnectionTracker { return trackers },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s.setupRoutes(), a, b
}

func errorOf(t *testing.T, body []byte) string {
	t.Helper()
	var e map[string]string
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("answer %q is not a JSON error: %v", body, err)
	}
	return e["error"]
}

// Without a database the account endpoints reach the Admin API of the account's pool:
// the pool the remote lookup routes the account to, the pool holding the server it
// pins, or the default pool; for an account the lookup does not know (a new one), the
// pool the request names, else the default pool. The request goes as sent, with the
// pool's key in place of the client's and without the pool parameter, and its answer
// comes back as sent.
func TestForwardAccountRoutesToThePoolsAdminAPI(t *testing.T) {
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
		{"new account to the default pool", "POST", "/admin/accounts", map[string]string{"email": "new@example.com", "password": "pw-123456"}, "a", "/admin/accounts", ""},
		{"new account to the pool it names", "POST", "/admin/accounts?pool=pool-b", map[string]string{"email": "new@example.com", "password": "pw-123456"}, "b", "/admin/accounts", ""},
		{"new account with credentials", "POST", "/admin/accounts", map[string]any{"credentials": []map[string]any{{"email": "new@example.com", "password": "pw-123456", "is_primary": true}, {"email": "alias@example.com", "password": "pw-123456"}}}, "b", "/admin/accounts", ""},
		{"account in the pool the lookup names", "GET", "/admin/accounts/anna@example.com", nil, "b", "/admin/accounts/anna@example.com", ""},
		{"the pool named agrees with the lookup", "GET", "/admin/accounts/anna@example.com?pool=pool-b", nil, "b", "/admin/accounts/anna@example.com", ""},
		{"account pinned to a pool's server", "PUT", "/admin/accounts/pinned@example.com", map[string]string{"password": "pw-123456"}, "b", "/admin/accounts/pinned@example.com", ""},
		{"account the lookup routes without a pool", "GET", "/admin/accounts/plain@example.com/quota", nil, "a", "/admin/accounts/plain@example.com/quota", ""},
		{"alias", "GET", "/admin/credentials/alias@example.com", nil, "b", "/admin/credentials/alias@example.com", ""},
		{"other query parameters stay", "DELETE", "/admin/accounts/anna@example.com?purge=true&pool=pool-b", nil, "b", "/admin/accounts/anna@example.com", "purge=true"},
		{"escaped slash stays escaped", "GET", "/admin/accounts/a%2Fb@example.com/credentials", nil, "a", "/admin/accounts/a%2Fb@example.com/credentials", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, a, b := forwardingServer(t, lookup, nil)
			want, other, key := a, b, poolAKey
			if tt.wantPool == "b" {
				want, other, key = b, a, poolBKey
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
			if r.auth != "Bearer "+key {
				t.Errorf("forwarded Authorization %q, want the pool's key", r.auth)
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

// What cannot be routed is answered here, and reaches no pool.
func TestForwardAccountRefusals(t *testing.T) {
	lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{
		"anna@example.com":   {PoolName: "pool-b"},
		"bob@example.com":    {PoolName: "pool-a"},
		"carol@example.com":  {PoolName: "pool-c"},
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
		{"credentials in two pools", "POST", "/admin/accounts", map[string]any{"credentials": []map[string]string{{"email": "anna@example.com", "password": "pw-123456"}, {"email": "bob@example.com", "password": "pw-123456"}}}, http.StatusBadRequest, "different pools"},
		{"no address", "POST", "/admin/accounts", map[string]string{"password": "pw-123456"}, http.StatusBadRequest, "email is required"},
		{"bad JSON", "POST", "/admin/accounts", "{", http.StatusBadRequest, "Invalid JSON body"},
		{"bad address", "GET", "/admin/accounts/not-an-address", nil, http.StatusBadRequest, "invalid email address"},
		{"pool without admin_api_url", "GET", "/admin/accounts/carol@example.com", nil, http.StatusServiceUnavailable, `pool "pool-c" has no admin_api_url`},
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

// The pool's Admin API answers are passed on, except a refusal of this node's key or
// address, which is this node's misconfiguration and not the client's: 502.
func TestForwardAccountUpstreamAnswers(t *testing.T) {
	lookup := &routedLookup{routes: map[string]proxy.UserRoutingInfo{"anna@example.com": {PoolName: "pool-b"}}}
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
		t.Errorf("pool down: answer %d %s, want 502", rec.Code, rec.Body)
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
// nothing: the key check runs here, before any request reaches a pool.
func TestForwardAccountReadOnlyKey(t *testing.T) {
	const roKey = "read-only-admin-api-key-0123"
	a := newFakePoolAdminAPI(t)
	s, err := New(nil, ServerOptions{
		Name: "forwarding", APIKey: rwKey, ReadOnlyAPIKey: roKey,
		Pools: []config.PoolConfig{{Name: "pool-a", Backends: []string{"10.0.1.1"}, Default: true, AdminAPIURL: a.URL, AdminAPIKey: poolAKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := s.setupRoutes()
	for _, tc := range []struct {
		method string
		status int
	}{{"GET", http.StatusOK}, {"DELETE", http.StatusForbidden}} {
		req := httptest.NewRequest(tc.method, "/admin/accounts/anna@example.com", nil)
		req.Header.Set("Authorization", "Bearer "+roKey)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s with the read-only key: %d %s, want %d", tc.method, rec.Code, rec.Body, tc.status)
		}
	}
	if got := a.got(); len(got) != 1 || got[0].method != "GET" || got[0].auth != "Bearer "+poolAKey {
		t.Errorf("the pool got %+v, want the GET alone, with the pool's key", got)
	}
}

// GET /admin/config on a node that forwards says the account endpoints are served,
// message restoration among them: they are, by the pool's Admin API. What needs this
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
