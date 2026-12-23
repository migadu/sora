package userapiproxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/migadu/sora/config"
)

// The proxy gives a client 10 seconds for its request headers, as the User API does.
// Without ReadHeaderTimeout net/http allows them the whole ReadTimeout (30 seconds).
func TestStart_BoundsRequestHeaders(t *testing.T) {
	s, _ := newCORSTestProxy(t, deadBackend(t), nil)
	started := make(chan error, 1)
	go func() { started <- s.Start() }()
	defer func() {
		_ = s.Stop()
		if err := <-started; err != nil {
			t.Errorf("Start: %v", err)
		}
	}()

	var httpServer *http.Server
	for deadline := time.Now().Add(5 * time.Second); httpServer == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the HTTP server was not created")
		}
		s.shutdownMu.Lock()
		httpServer = s.httpServer
		s.shutdownMu.Unlock()
	}
	if got := httpServer.ReadHeaderTimeout; got != 10*time.Second {
		t.Errorf("ReadHeaderTimeout = %v, want 10s", got)
	}
}

// token_issuer on the proxy refuses a token another issuer signed with the same secret.
// Unset, the issuer is left to the backend: pools may each have their own.
func TestValidateToken_Issuer(t *testing.T) {
	for _, tc := range []struct {
		name, configured, tokenIssuer string
		valid                         bool
	}{
		{"matching", "mail.example.com", "mail.example.com", true},
		{"another issuer", "mail.example.com", "other.example.com", false},
		{"no iss claim", "mail.example.com", "", false},
		{"not configured", "", "other.example.com", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(t.Context(), ServerOptions{
				Name:        "issuer",
				RemoteAddrs: []string{deadBackend(t)},
				JWTSecret:   corsTestSecret,
				TokenIssuer: tc.configured,
			})
			if err != nil {
				t.Fatal(err)
			}
			token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, JWTClaims{
				Email:     "user@example.com",
				AccountID: 42,
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer:    tc.tokenIssuer,
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
				},
			}).SignedString([]byte(corsTestSecret))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.validateToken(token); (err == nil) != tc.valid {
				t.Fatalf("validateToken: %v, want valid %v", err, tc.valid)
			}
		})
	}
}

// allowed_hosts on the proxy refuses other clients with 403 on every path, logins and
// preflights included, and before a backend is asked. It matches the peer address (a
// PROXY header's client included), never X-Forwarded-For. A reload replaces it, and an
// empty list serves everyone.
func TestAllowedHosts(t *testing.T) {
	asked := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	s, m := newCORSTestProxy(t, strings.TrimPrefix(backend.URL, "http://"), nil)
	m.Set(nil)
	handler := s.setupHandler()

	do := func(clientIP, method, path string) *httptest.ResponseRecorder {
		var r *http.Request
		if path == "/user/auth/login" && method == http.MethodPost {
			r = httptest.NewRequest(method, path, strings.NewReader(`{"email":"user@example.com","password":"test-password"}`))
		} else {
			r = httptest.NewRequest(method, path, nil)
			r.Header.Set("Authorization", "Bearer "+corsTestToken(t, time.Hour))
		}
		if method == http.MethodOptions {
			r.Header.Set("Origin", corsTestOrigin)
			r.Header.Set("Access-Control-Request-Method", http.MethodGet)
		}
		r.Header.Set("X-Forwarded-For", "192.0.2.10")
		r.RemoteAddr = clientIP + ":50000"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	reload := func(hosts ...string) {
		t.Helper()
		if err := s.ReloadConfig(config.ServerConfig{Name: "cors-proxy", JWTSecret: corsTestSecret, AllowedHosts: hosts}); err != nil {
			t.Fatal(err)
		}
	}

	reload("192.0.2.0/24", "2001:db8::1", "not-an-address.example.com")
	for _, req := range []struct{ method, path string }{
		{http.MethodGet, "/user/mailboxes"},
		{http.MethodPost, "/user/auth/login"},
		{http.MethodOptions, "/user/mailboxes"},
	} {
		asked = 0
		w := do("198.51.100.7", req.method, req.path)
		if w.Code != http.StatusForbidden || asked != 0 {
			t.Errorf("%s %s from another host: status %d, backend asked %d times; want 403, 0", req.method, req.path, w.Code, asked)
			continue
		}
		if msg := errorBody(t, w); msg != "Host not allowed" {
			t.Errorf("%s %s from another host: error %q", req.method, req.path, msg)
		}
		if w := do("192.0.2.10", req.method, req.path); w.Code != http.StatusOK || asked != 1 {
			t.Errorf("%s %s from an allowed host: status %d, backend asked %d times; want 200, 1", req.method, req.path, w.Code, asked)
		}
	}
	if w := do("[2001:db8::1]", http.MethodGet, "/user/mailboxes"); w.Code != http.StatusOK {
		t.Errorf("allowed IPv6 host: status %d, want 200", w.Code)
	}

	reload()
	if w := do("198.51.100.7", http.MethodGet, "/user/mailboxes"); w.Code != http.StatusOK {
		t.Errorf("after allowed_hosts was removed: status %d, want 200", w.Code)
	}
}
