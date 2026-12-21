//go:build integration

package managesieveproxy_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/managesieveproxy"
)

// TestManageSieveProxyLookupFailureRejects: a remote lookup that fails (5xx) is no verdict on
// the user, and never a reason to ask the database: the login is refused.
func TestManageSieveProxyLookupFailureRejects(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	// Create backend ManageSieve server
	backendServer, account := common.SetupManageSieveServerWithMaster(t)
	defer backendServer.Close()

	// Create a remotelookup server that always returns 500 (simulating failure)
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "internal server error"})
	}))
	defer remotelookupServer.Close()

	// Set up ManageSieve proxy with remotelookup enabled
	proxyAddress := common.GetRandomAddress(t)
	proxy := setupManageSieveProxyWithLookup(t, backendServer.ResilientDB, proxyAddress, []string{backendServer.Address}, remotelookupServer.URL)
	defer proxy.Close()

	// Test that authentication fails (no fallback allowed)
	client, err := NewManageSieveClient(proxyAddress)
	if err != nil {
		t.Fatalf("Failed to connect to ManageSieve proxy: %v", err)
	}
	defer client.Close()

	// Authenticate using PLAIN mechanism
	authString := fmt.Sprintf("\x00%s\x00%s", account.Email, account.Password)
	authBase64 := base64.StdEncoding.EncodeToString([]byte(authString))

	err = client.SendCommand(fmt.Sprintf("AUTHENTICATE \"PLAIN\" \"%s\"", authBase64))
	if err != nil {
		t.Fatalf("Failed to send AUTHENTICATE command: %v", err)
	}

	response, err := client.ReadResponse()
	if err != nil {
		t.Fatalf("Failed to read AUTHENTICATE response: %v", err)
	}

	if !strings.HasPrefix(response, "NO") && !strings.HasPrefix(response, "BYE") {
		t.Fatalf("Expected authentication to fail, but got: %s", response)
	}
	t.Logf("✓ Authentication correctly failed: %s", response)
}

// TestManageSieveProxyUserNotFoundIsRefused: a user the remote lookup does not know (404) is
// refused, also one the database holds: the lookup answers for every user.
func TestManageSieveProxyUserNotFoundIsRefused(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	// Create backend ManageSieve server
	backendServer, account := common.SetupManageSieveServerWithMaster(t)
	defer backendServer.Close()

	// Create a remotelookup server that returns 404 (user not found)
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "user not found"})
	}))
	defer remotelookupServer.Close()

	t.Run("Refused", func(t *testing.T) {
		proxyAddress := common.GetRandomAddress(t)
		proxy := setupManageSieveProxyWithLookup(t, backendServer.ResilientDB, proxyAddress, []string{backendServer.Address}, remotelookupServer.URL)
		defer proxy.Close()

		client, err := NewManageSieveClient(proxyAddress)
		if err != nil {
			t.Fatalf("Failed to connect to ManageSieve proxy: %v", err)
		}
		defer client.Close()

		// Authentication should fail: the lookup does not know the user
		authString := fmt.Sprintf("\x00%s\x00%s", account.Email, account.Password)
		authBase64 := base64.StdEncoding.EncodeToString([]byte(authString))

		err = client.SendCommand(fmt.Sprintf("AUTHENTICATE \"PLAIN\" \"%s\"", authBase64))
		if err != nil {
			t.Fatalf("Failed to send AUTHENTICATE command: %v", err)
		}

		response, err := client.ReadResponse()
		if err != nil {
			t.Fatalf("Failed to read AUTHENTICATE response: %v", err)
		}

		if strings.HasPrefix(response, "OK") {
			t.Fatal("Expected authentication to fail when user not found, but it succeeded")
		}
		t.Logf("✓ Authentication correctly failed when user not found: %s", response)
	})
}

// setupManageSieveProxyWithLookup creates a ManageSieve proxy that asks the remote lookup at
// remotelookupURL, or authenticates against the database when it is "".
func setupManageSieveProxyWithLookup(t *testing.T, rdb *resilient.ResilientDatabase, proxyAddr string, backendAddrs []string, remotelookupURL string) *common.TestServer {
	t.Helper()

	hostname := "test-proxy-fallback"
	// These MUST match what the backend server expects (from common.SetupManageSieveServerWithMaster)
	masterSASLUsername := "master_sasl"
	masterSASLPassword := "master_sasl_secret"

	opts := managesieveproxy.ServerOptions{
		Name:               "test-proxy-fallback",
		Addr:               proxyAddr,
		RemoteAddrs:        backendAddrs,
		RemotePort:         4190,
		MasterSASLUsername: masterSASLUsername,
		MasterSASLPassword: masterSASLPassword,
		TLS:                false,
		TLSVerify:          false,
		RemoteTLS:          false,
		RemoteTLSVerify:    false,
		InsecureAuth:       true, // Allow authentication over non-TLS for testing
		ConnectTimeout:     10 * time.Second,
		AuthIdleTimeout:    30 * time.Minute,
		CommandTimeout:     5 * time.Minute,
		EnableAffinity:     true,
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

	proxy, err := managesieveproxy.New(context.Background(), rdb, hostname, opts)
	if err != nil {
		t.Fatalf("Failed to create ManageSieve proxy: %v", err)
	}

	// Start proxy in background
	go func() {
		if err := proxy.Start(); err != nil && !strings.Contains(err.Error(), "use of closed network connection") {
			t.Logf("ManageSieve proxy error: %v", err)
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
