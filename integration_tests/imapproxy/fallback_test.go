//go:build integration

package imapproxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/imapproxy"
)

// TestIMAPProxyLookupFailureRejects: a remote lookup that fails (5xx) is no verdict on
// the user, and never a reason to ask the database: the login is refused.
func TestIMAPProxyLookupFailureRejects(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	// Create backend IMAP server
	backendServer, account := common.SetupIMAPServerWithPROXY(t)
	defer backendServer.Close()

	// Create a remotelookup server that always returns 500 (simulating service failure)
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "internal server error"})
	}))
	defer remotelookupServer.Close()

	// Set up IMAP proxy with remotelookup enabled
	proxyAddress := common.GetRandomAddress(t)
	proxy := setupIMAPProxyWithLookup(t, backendServer.ResilientDB, proxyAddress, []string{backendServer.Address}, remotelookupServer.URL)
	defer proxy.Close()

	// Test that authentication FAILS (service unavailable, regardless of setting)
	c, err := imapclient.DialInsecure(proxyAddress, nil)
	if err != nil {
		t.Fatalf("Failed to dial IMAP proxy: %v", err)
	}
	defer c.Logout()

	// Login should fail because 5xx errors always reject (setting doesn't matter)
	err = c.Login(account.Email, account.Password).Wait()
	if err == nil {
		t.Fatal("Expected login to fail with 5xx error (service unavailable), but it succeeded")
	}
	t.Logf("✓ Login correctly failed with 5xx error (service unavailable): %v", err)
}

// TestIMAPProxyUserNotFoundIsRefused: a user the remote lookup does not know (404) is
// refused, also one the database holds: the lookup answers for every user.
func TestIMAPProxyUserNotFoundIsRefused(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	// Create backend IMAP server
	backendServer, account := common.SetupIMAPServerWithPROXY(t)
	defer backendServer.Close()

	// Create a remotelookup server that returns 404 (user not found)
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "user not found"})
	}))
	defer remotelookupServer.Close()

	t.Run("Refused", func(t *testing.T) {
		// User-not-found (404) should reject (remotelookup is authoritative)
		proxyAddress := common.GetRandomAddress(t)
		proxy := setupIMAPProxyWithLookup(t, backendServer.ResilientDB, proxyAddress, []string{backendServer.Address}, remotelookupServer.URL)
		defer proxy.Close()

		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("Failed to dial IMAP proxy: %v", err)
		}
		defer c.Logout()

		// Login should fail because lookup is disabled and user not found in remotelookup
		err = c.Login(account.Email, account.Password).Wait()
		if err == nil {
			t.Fatal("Expected login to fail when user not found (404), but it succeeded")
		}
		t.Logf("✓ Login correctly failed when user not found (404): %v", err)
	})
}

// TestIMAPProxyFallback403Forbidden tests that HTTP 403 returns AuthFailed (no fallback)
func TestIMAPProxyFallback403Forbidden(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	// Create backend IMAP server
	backendServer, account := common.SetupIMAPServerWithPROXY(t)
	defer backendServer.Close()

	// Create a remotelookup server that returns 403 Forbidden
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"error": "access denied"})
	}))
	defer remotelookupServer.Close()

	proxyAddress := common.GetRandomAddress(t)
	proxy := setupIMAPProxyWithLookup(t, backendServer.ResilientDB, proxyAddress, []string{backendServer.Address}, remotelookupServer.URL)
	defer proxy.Close()

	c, err := imapclient.DialInsecure(proxyAddress, nil)
	if err != nil {
		t.Fatalf("Failed to dial IMAP proxy: %v", err)
	}
	defer c.Logout()

	// Login should fail because 403 means AuthFailed (no fallback)
	err = c.Login(account.Email, account.Password).Wait()
	if err == nil {
		t.Fatal("Expected login to fail with HTTP 403 Forbidden, but it succeeded")
	}
	t.Logf("✓ Login correctly failed with HTTP 403 Forbidden (AuthFailed): %v", err)
}

// TestIMAPProxyFallback401Unauthorized tests that HTTP 401 returns AuthFailed (no fallback)
func TestIMAPProxyFallback401Unauthorized(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	// Create backend IMAP server
	backendServer, account := common.SetupIMAPServerWithPROXY(t)
	defer backendServer.Close()

	// Create a remotelookup server that returns 401 Unauthorized
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
	}))
	defer remotelookupServer.Close()

	proxyAddress := common.GetRandomAddress(t)
	proxy := setupIMAPProxyWithLookup(t, backendServer.ResilientDB, proxyAddress, []string{backendServer.Address}, remotelookupServer.URL)
	defer proxy.Close()

	c, err := imapclient.DialInsecure(proxyAddress, nil)
	if err != nil {
		t.Fatalf("Failed to dial IMAP proxy: %v", err)
	}
	defer c.Logout()

	// Login should fail because 401 means AuthFailed (no fallback)
	err = c.Login(account.Email, account.Password).Wait()
	if err == nil {
		t.Fatal("Expected login to fail with HTTP 401 Unauthorized, but it succeeded")
	}
	t.Logf("✓ Login correctly failed with HTTP 401 Unauthorized (AuthFailed): %v", err)
}

// setupIMAPProxyWithLookup creates a IMAP proxy that asks the remote lookup at
// remotelookupURL, or authenticates against the database when it is "".
func setupIMAPProxyWithLookup(t *testing.T, rdb *resilient.ResilientDatabase, proxyAddr string, backendAddrs []string, remotelookupURL string) *common.TestServer {
	t.Helper()

	hostname := "test-proxy-fallback"
	masterUsername := "proxyuser"
	masterPassword := "proxypass"

	opts := imapproxy.ServerOptions{
		Name:                   "test-proxy-fallback",
		Addr:                   proxyAddr,
		RemoteAddrs:            backendAddrs,
		RemotePort:             143,
		MasterSASLUsername:     masterUsername,
		MasterSASLPassword:     masterPassword,
		TLS:                    false,
		TLSVerify:              false,
		RemoteTLS:              false,
		RemoteTLSVerify:        false,
		RemoteUseProxyProtocol: true,
		RemoteUseIDCommand:     false,
		ConnectTimeout:         10 * time.Second,
		AuthIdleTimeout:        30 * time.Minute,
		EnableAffinity:         true,
		AuthRateLimit: server.AuthRateLimiterConfig{
			Enabled: false,
		},
		TrustedProxies: []string{"127.0.0.0/8", "::1/128"},
		RemoteLookup: &config.RemoteLookupConfig{
			Enabled: true,
			URL:     remotelookupURL + "/?email=$email",
			Timeout: "5s",
		},
	}

	if remotelookupURL == "" {
		opts.RemoteLookup = nil
	}

	proxy, err := imapproxy.New(context.Background(), rdb, hostname, opts)
	if err != nil {
		t.Fatalf("Failed to create IMAP proxy: %v", err)
	}

	// Start proxy in background
	go func() {
		if err := proxy.Start(); err != nil && !strings.Contains(err.Error(), "use of closed network connection") {
			t.Logf("IMAP proxy error: %v", err)
		}
	}()

	// Wait for proxy to start
	time.Sleep(200 * time.Millisecond)

	return &common.TestServer{
		Address:     proxyAddr,
		Server:      proxy,
		ResilientDB: rdb,
	}
}
