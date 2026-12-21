//go:build integration

package pop3proxy_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/pop3proxy"
)

// TestPOP3ProxyLookupFailureRejects: a remote lookup that fails (5xx) is no verdict on
// the user, and never a reason to ask the database: the login is refused.
func TestPOP3ProxyLookupFailureRejects(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			if strings.Contains(fmt.Sprintf("%v", r), "WaitGroup") {
				t.Log("Ignoring WaitGroup race condition during test cleanup")
				return
			}
			panic(r)
		}
	}()

	common.SkipIfDatabaseUnavailable(t)

	// Create backend POP3 server
	backendServer, account := common.SetupPOP3ServerWithPROXY(t)
	defer backendServer.Close()

	// Create a remotelookup server that always returns 500 (simulating failure)
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "internal server error"})
	}))
	defer remotelookupServer.Close()

	// Set up POP3 proxy with remotelookup enabled
	proxyAddress := common.GetRandomAddress(t)
	proxy := setupPOP3ProxyWithLookup(t, backendServer.ResilientDB, proxyAddress, []string{backendServer.Address}, remotelookupServer.URL)
	defer proxy.Close()

	// Test that authentication fails (no fallback allowed)
	conn, err := net.Dial("tcp", proxyAddress)
	if err != nil {
		t.Fatalf("Failed to dial POP3 proxy: %v", err)
	}
	defer conn.Close()

	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)

	// Read greeting
	greeting, _, err := reader.ReadLine()
	if err != nil {
		t.Fatalf("Failed to read greeting: %v", err)
	}
	if !strings.HasPrefix(string(greeting), "+OK") {
		t.Fatalf("Invalid greeting: %s", greeting)
	}

	// Test login through proxy - should fail
	fmt.Fprintf(writer, "USER %s\r\n", account.Email)
	writer.Flush()

	response, _, err := reader.ReadLine()
	if err != nil {
		t.Fatalf("Failed to read USER response: %v", err)
	}
	if !strings.HasPrefix(string(response), "+OK") {
		t.Fatalf("USER command failed: %s", response)
	}

	fmt.Fprintf(writer, "PASS %s\r\n", account.Password)
	writer.Flush()

	response, _, err = reader.ReadLine()
	if err != nil {
		t.Fatalf("Failed to read PASS response: %v", err)
	}
	if !strings.HasPrefix(string(response), "-ERR") {
		t.Fatalf("Expected login to fail, but got: %s", response)
	}
	t.Logf("✓ Login correctly failed: %s", response)
}

// TestPOP3ProxyUserNotFoundIsRefused: a user the remote lookup does not know (404) is
// refused, also one the database holds: the lookup answers for every user.
func TestPOP3ProxyUserNotFoundIsRefused(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			if strings.Contains(fmt.Sprintf("%v", r), "WaitGroup") {
				t.Log("Ignoring WaitGroup race condition during test cleanup")
				return
			}
			panic(r)
		}
	}()

	common.SkipIfDatabaseUnavailable(t)

	// Create backend POP3 server
	backendServer, account := common.SetupPOP3ServerWithPROXY(t)
	defer backendServer.Close()

	// Create a remotelookup server that returns 404 (user not found)
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "user not found"})
	}))
	defer remotelookupServer.Close()

	t.Run("Refused", func(t *testing.T) {
		proxyAddress := common.GetRandomAddress(t)
		proxy := setupPOP3ProxyWithLookup(t, backendServer.ResilientDB, proxyAddress, []string{backendServer.Address}, remotelookupServer.URL)
		defer proxy.Close()

		conn, err := net.Dial("tcp", proxyAddress)
		if err != nil {
			t.Fatalf("Failed to dial POP3 proxy: %v", err)
		}
		defer conn.Close()

		reader := bufio.NewReader(conn)
		writer := bufio.NewWriter(conn)

		// Read greeting
		reader.ReadLine()

		// Login should fail: the lookup does not know the user
		fmt.Fprintf(writer, "USER %s\r\n", account.Email)
		writer.Flush()
		reader.ReadLine()

		fmt.Fprintf(writer, "PASS %s\r\n", account.Password)
		writer.Flush()
		response, _, _ := reader.ReadLine()

		if strings.HasPrefix(string(response), "+OK") {
			t.Fatal("Expected login to fail when user not found, but it succeeded")
		}
		t.Logf("✓ Login correctly failed when user not found: %s", response)
	})
}

// setupPOP3ProxyWithLookup creates a POP3 proxy that asks the remote lookup at
// remotelookupURL, or authenticates against the database when it is "".
func setupPOP3ProxyWithLookup(t *testing.T, rdb *resilient.ResilientDatabase, proxyAddr string, backendAddrs []string, remotelookupURL string) *common.TestServer {
	t.Helper()

	hostname := "test-proxy-fallback"
	masterUsername := "proxyuser"
	masterPassword := "proxypass"

	opts := pop3proxy.POP3ProxyServerOptions{
		Name:                   "test-proxy-fallback",
		RemoteAddrs:            backendAddrs,
		RemotePort:             110,
		MasterSASLUsername:     masterUsername,
		MasterSASLPassword:     masterPassword,
		TLS:                    false,
		TLSVerify:              false,
		RemoteTLS:              false,
		RemoteTLSVerify:        false,
		RemoteUseProxyProtocol: true,
		RemoteUseXCLIENT:       false,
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

	proxy, err := pop3proxy.New(context.Background(), hostname, proxyAddr, rdb, opts)
	if err != nil {
		t.Fatalf("Failed to create POP3 proxy: %v", err)
	}

	// Start proxy in background
	go func() {
		if err := proxy.Start(); err != nil && !strings.Contains(err.Error(), "use of closed network connection") {
			t.Logf("POP3 proxy error: %v", err)
		}
	}()

	// Wait for proxy to start
	time.Sleep(200 * time.Millisecond)

	// Create a wrapper that handles shutdown gracefully
	wrapper := &POP3ProxyWrapper{
		proxy: proxy,
		addr:  proxyAddr,
		rdb:   rdb,
	}

	return &common.TestServer{
		Address:     proxyAddr,
		Server:      wrapper,
		ResilientDB: rdb,
	}
}
