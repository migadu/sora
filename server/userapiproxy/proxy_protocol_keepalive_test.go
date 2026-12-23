package userapiproxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/migadu/sora/server"
)

// TestProxyProtocolKeepAliveDoesNotReuseClientIP verifies that when
// remote_use_proxy_protocol is enabled, user_api_proxy does not reuse a pooled
// keep-alive backend connection across requests from different client IPs, which
// would pin r.RemoteAddr on the backend (WrapProxyProtocolHTTP) to the first client's IP.
func TestProxyProtocolKeepAliveDoesNotReuseClientIP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ppReader, err := server.NewProxyProtocolReader("BACKEND-HTTP", server.ProxyProtocolConfig{
		Enabled:        true,
		Timeout:        "2s",
		TrustedProxies: []string{"127.0.0.0/8", "::1/128"},
	})
	if err != nil {
		t.Fatalf("NewProxyProtocolReader: %v", err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer rawLn.Close()
	ppLn := server.WrapProxyProtocolHTTP(rawLn, ppReader, "BACKEND-HTTP")

	backendSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, splitErr := net.SplitHostPort(r.RemoteAddr)
			if splitErr != nil {
				host = r.RemoteAddr
			}
			w.Header().Set("X-Backend-Seen-IP", host)
			w.WriteHeader(http.StatusOK)
		}),
	}
	go backendSrv.Serve(ppLn)
	defer backendSrv.Close()

	backendTCPAddr := rawLn.Addr().(*net.TCPAddr)
	proxySrv, err := New(ctx, ServerOptions{
		Name:                   "proxy-protocol-keepalive",
		Addr:                   "127.0.0.1:0",
		RemoteAddrs:            []string{"127.0.0.1"},
		RemotePort:             backendTCPAddr.Port,
		JWTSecret:              "proxy-protocol-test-secret-32b!!",
		ConnectTimeout:         2 * time.Second,
		TrustedProxies:         []string{"127.0.0.0/8", "::1/128"},
		RemoteUseProxyProtocol: true,
	})
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}
	defer proxySrv.Stop()

	mintToken := func(email string) string {
		claims := jwt.MapClaims{
			"email": email,
			"sub":   email,
			"exp":   time.Now().Add(time.Hour).Unix(),
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		signed, signErr := tok.SignedString([]byte("proxy-protocol-test-secret-32b!!"))
		if signErr != nil {
			t.Fatalf("SignedString: %v", signErr)
		}
		return signed
	}

	handler := proxySrv.setupHandler()
	sendFromClient := func(clientIP, email string) string {
		req := httptest.NewRequest(http.MethodGet, "/user/mailboxes", nil)
		req.RemoteAddr = clientIP + ":50000"
		req.Header.Set("Authorization", "Bearer "+mintToken(email))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK from proxied request, got %d: %s", rec.Code, rec.Body.String())
		}
		return rec.Header().Get("X-Backend-Seen-IP")
	}

	seen1 := sendFromClient("203.0.113.10", "alice@example.com")
	if seen1 != "203.0.113.10" {
		t.Fatalf("first client: backend saw %q, want 203.0.113.10", seen1)
	}

	seen2 := sendFromClient("198.51.100.99", "bob@example.com")
	if seen2 != "198.51.100.99" {
		t.Fatalf("second client: backend saw %q for client 198.51.100.99 (reused keep-alive connection pinned to first client %q)", seen2, seen1)
	}
}
