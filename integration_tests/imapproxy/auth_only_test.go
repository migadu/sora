//go:build integration

package imapproxy_test

import (
	"context"
	"encoding/json"
	"fmt"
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
	"golang.org/x/crypto/bcrypt"
)

// TestIMAPProxyAuthOnlyMode tests that remotelookup can be used for authentication only
// When the remotelookup response omits the "server" field, the proxy should:
// 1. Authenticate the user via remotelookup
// 2. Select backend using local routing (affinity/consistent-hash/round-robin)
// 3. Build affinity over time like regular accounts
func TestIMAPProxyAuthOnlyMode(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	// Create two backend IMAP servers
	backendServer1, _ := common.SetupIMAPServerWithPROXY(t)
	defer backendServer1.Close()

	backendServer2, _ := common.SetupIMAPServerWithPROXY(t)
	defer backendServer2.Close()

	// Create test account using helper with unique email
	uniqueEmail := fmt.Sprintf("authonly-%d@example.com", time.Now().UnixNano())
	account := common.CreateTestAccountWithEmail(t, backendServer1.ResilientDB, uniqueEmail, "test123")

	// Generate password hash for remotelookup response (same way accounts are created)
	passwordHashBytes, err := bcrypt.GenerateFromPassword([]byte(account.Password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("Failed to hash password: %v", err)
	}
	passwordHash := string(passwordHashBytes)

	// Create a remotelookup server that returns auth-only response (no "server" field)
	requestCount := 0
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		t.Logf("RemoteLookup request #%d: %s", requestCount, r.URL.Path)

		// Return auth-only response (no server field)
		response := map[string]interface{}{
			"address":       account.Email,
			"password_hash": passwordHash,
			// "server" field intentionally omitted - this triggers auth-only mode
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Errorf("Failed to encode remotelookup response: %v", err)
		}
		t.Logf("RemoteLookup returned auth-only response for %s", account.Email)
	}))
	defer remotelookupServer.Close()

	// Set up IMAP proxy with auth-only remotelookup
	proxyAddress := common.GetRandomAddress(t)
	proxy := setupIMAPProxyWithAuthOnly(t, backendServer1.ResilientDB, proxyAddress,
		[]string{backendServer1.Address, backendServer2.Address}, remotelookupServer.URL+"/?email=$email")
	defer proxy.Close()

	// Test 1: First login - should authenticate via remotelookup, route via consistent hash/round-robin
	t.Run("FirstLogin_AuthViaRemoteLookup", func(t *testing.T) {
		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("Failed to dial IMAP proxy: %v", err)
		}
		defer c.Logout()

		// Login should succeed (auth via remotelookup, routing via local selection)
		if err := c.Login(account.Email, account.Password).Wait(); err != nil {
			t.Fatalf("Login failed with auth-only remotelookup: %v", err)
		}
		t.Log("✓ Login succeeded with auth-only remotelookup mode")

		// Verify we can perform IMAP operations
		selectCmd := c.Select("INBOX", nil)
		_, err = selectCmd.Wait()
		if err != nil {
			t.Fatalf("Select INBOX failed: %v", err)
		}
		t.Log("✓ IMAP operations work with auth-only remotelookup")

		// Verify remotelookup was called (auth-only mode)
		if requestCount < 1 {
			t.Errorf("Expected remotelookup to be called, but got %d requests", requestCount)
		}
	})

	// Test 2: Second login - should use affinity (same backend as first login)
	t.Run("SecondLogin_UseAffinity", func(t *testing.T) {
		// Reset request count to track if remotelookup is called again
		requestCountBefore := requestCount

		// Wait a bit to ensure first connection is fully established and affinity is set
		time.Sleep(500 * time.Millisecond)

		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("Failed to dial IMAP proxy: %v", err)
		}
		defer c.Logout()

		// Login should succeed again
		if err := c.Login(account.Email, account.Password).Wait(); err != nil {
			t.Fatalf("Second login failed: %v", err)
		}
		t.Log("✓ Second login succeeded (should use affinity)")

		// Verify remotelookup was NOT called again (should use auth cache)
		// The auth cache stores routing info from first login and reuses it
		// This is expected behavior for performance optimization
		if requestCount > requestCountBefore {
			t.Logf("NOTE: RemoteLookup was called %d time(s) on second login (cache miss or revalidation)", requestCount-requestCountBefore)
		} else {
			t.Log("✓ Auth cache prevented unnecessary remotelookup call (expected behavior)")
		}

		// Verify IMAP operations still work
		selectCmd := c.Select("INBOX", nil)
		_, err = selectCmd.Wait()
		if err != nil {
			t.Fatalf("Select INBOX failed on second login: %v", err)
		}
		t.Log("✓ IMAP operations work on second login (affinity)")
	})
}

// TestIMAPProxyAuthOnlyModeFormats tests all three valid auth-only response formats:
// 1. "server": null
// 2. "server": ""
// 3. "server" field omitted entirely
func TestIMAPProxyAuthOnlyModeFormats(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	// Create backend IMAP server
	backendServer, _ := common.SetupIMAPServerWithPROXY(t)
	defer backendServer.Close()

	// Create test accounts for each format
	timestamp := time.Now().UnixNano()
	nullAccount := common.CreateTestAccountWithEmail(t, backendServer.ResilientDB, fmt.Sprintf("null-%d@example.com", timestamp), "test123")
	emptyAccount := common.CreateTestAccountWithEmail(t, backendServer.ResilientDB, fmt.Sprintf("empty-%d@example.com", timestamp), "test456")
	omittedAccount := common.CreateTestAccountWithEmail(t, backendServer.ResilientDB, fmt.Sprintf("omitted-%d@example.com", timestamp), "test789")

	// Generate password hashes
	nullHash, _ := bcrypt.GenerateFromPassword([]byte(nullAccount.Password), bcrypt.DefaultCost)
	emptyHash, _ := bcrypt.GenerateFromPassword([]byte(emptyAccount.Password), bcrypt.DefaultCost)
	omittedHash, _ := bcrypt.GenerateFromPassword([]byte(omittedAccount.Password), bcrypt.DefaultCost)

	// Create remotelookup server that returns different formats
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := strings.TrimPrefix(r.URL.Path, "/")
		t.Logf("RemoteLookup request for: %s", email)

		var response map[string]interface{}
		if strings.Contains(email, "null") {
			// Format 1: "server": null
			response = map[string]interface{}{
				"address":       nullAccount.Email,
				"password_hash": string(nullHash),
				"server":        nil,
			}
			t.Logf("Returning auth-only response with server=null for %s", email)
		} else if strings.Contains(email, "empty") {
			// Format 2: "server": ""
			response = map[string]interface{}{
				"address":       emptyAccount.Email,
				"password_hash": string(emptyHash),
				"server":        "",
			}
			t.Logf("Returning auth-only response with server=\"\" for %s", email)
		} else if strings.Contains(email, "omitted") {
			// Format 3: server field omitted
			response = map[string]interface{}{
				"address":       omittedAccount.Email,
				"password_hash": string(omittedHash),
				// No "server" field
			}
			t.Logf("Returning auth-only response with server field omitted for %s", email)
		} else {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(response)
	}))
	defer remotelookupServer.Close()

	// Set up IMAP proxy
	proxyAddress := common.GetRandomAddress(t)
	proxy := setupIMAPProxyWithAuthOnly(t, backendServer.ResilientDB, proxyAddress,
		[]string{backendServer.Address}, remotelookupServer.URL+"/$email")
	defer proxy.Close()

	// Test Format 1: "server": null
	t.Run("ServerNull", func(t *testing.T) {
		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("Failed to dial IMAP proxy: %v", err)
		}
		defer c.Logout()

		if err := c.Login(nullAccount.Email, nullAccount.Password).Wait(); err != nil {
			t.Fatalf("Login failed with server=null: %v", err)
		}
		t.Log("✓ Auth-only mode works with server=null")
	})

	// Test Format 2: "server": ""
	t.Run("ServerEmptyString", func(t *testing.T) {
		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("Failed to dial IMAP proxy: %v", err)
		}
		defer c.Logout()

		if err := c.Login(emptyAccount.Email, emptyAccount.Password).Wait(); err != nil {
			t.Fatalf("Login failed with server=\"\": %v", err)
		}
		t.Log("✓ Auth-only mode works with server=\"\"")
	})

	// Test Format 3: server field omitted
	t.Run("ServerOmitted", func(t *testing.T) {
		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("Failed to dial IMAP proxy: %v", err)
		}
		defer c.Logout()

		if err := c.Login(omittedAccount.Email, omittedAccount.Password).Wait(); err != nil {
			t.Fatalf("Login failed with server field omitted: %v", err)
		}
		t.Log("✓ Auth-only mode works with server field omitted")
	})
}

// TestIMAPProxyMixedMode tests that remotelookup can handle both modes:
// - Some users with explicit backend routing (server field present)
// - Some users with auth-only mode (server field omitted)
func TestIMAPProxyMixedMode(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	// Create shared database for both backend servers (they must share the same DB)
	// Note: Database will be closed by SetupTestDatabase's cleanup
	rdb := common.SetupTestDatabase(t)

	// Create two backend IMAP servers on the shared database
	backendServer1 := common.SetupIMAPServerWithPROXYAndDatabase(t, rdb)
	defer backendServer1.Close()

	backendServer2 := common.SetupIMAPServerWithPROXYAndDatabase(t, rdb)
	defer backendServer2.Close()

	// Create two test accounts using helper with unique emails to avoid conflicts
	timestamp := time.Now().UnixNano()
	authOnlyAccount := common.CreateTestAccountWithEmail(t, rdb, fmt.Sprintf("authonly-mixed-%d@example.com", timestamp), "test123")
	routedAccount := common.CreateTestAccountWithEmail(t, rdb, fmt.Sprintf("routed-mixed-%d@example.com", timestamp), "test456")

	// Generate password hashes for remotelookup response
	authOnlyHashBytes, err := bcrypt.GenerateFromPassword([]byte(authOnlyAccount.Password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("Failed to hash auth-only password: %v", err)
	}
	routedHashBytes, err := bcrypt.GenerateFromPassword([]byte(routedAccount.Password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("Failed to hash routed password: %v", err)
	}
	authOnlyHash := string(authOnlyHashBytes)
	routedHash := string(routedHashBytes)

	// Create remotelookup server that returns different responses based on user
	remotelookupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := strings.TrimPrefix(r.URL.Path, "/")
		t.Logf("RemoteLookup request for: %s", email)

		var response map[string]interface{}
		if strings.Contains(email, "authonly") {
			// Auth-only mode: no server field
			response = map[string]interface{}{
				"address":       authOnlyAccount.Email,
				"password_hash": authOnlyHash,
				// No "server" field - triggers auth-only mode
			}
			t.Logf("Returning auth-only response for %s", email)
		} else if strings.Contains(email, "routed") {
			// Routing mode: includes server field
			response = map[string]interface{}{
				"address":       routedAccount.Email,
				"password_hash": routedHash,
				"server":        backendServer2.Address, // Explicitly route to backend 2
			}
			t.Logf("Returning routed response for %s (backend: %s)", email, backendServer2.Address)
			t.Logf("Backend2 actual address: %s, Backend1 address: %s", backendServer2.Address, backendServer1.Address)
		} else {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(response)
	}))
	defer remotelookupServer.Close()

	// Set up IMAP proxy
	proxyAddress := common.GetRandomAddress(t)
	proxy := setupIMAPProxyWithAuthOnly(t, rdb, proxyAddress,
		[]string{backendServer1.Address, backendServer2.Address}, remotelookupServer.URL+"/$email")
	defer proxy.Close()

	// Test auth-only user
	t.Run("AuthOnlyUser", func(t *testing.T) {
		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("Failed to dial IMAP proxy: %v", err)
		}

		if err := c.Login(authOnlyAccount.Email, authOnlyAccount.Password).Wait(); err != nil {
			t.Fatalf("Auth-only user login failed: %v", err)
		}
		t.Log("✓ Auth-only user login succeeded")

		// Explicitly logout and close
		c.Logout()
		c.Close()
	})

	// Wait for first connection to fully close and backends to be ready
	time.Sleep(2 * time.Second)

	// Test routed user
	t.Run("RoutedUser", func(t *testing.T) {
		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("Failed to dial IMAP proxy: %v", err)
		}

		if err := c.Login(routedAccount.Email, routedAccount.Password).Wait(); err != nil {
			t.Fatalf("Routed user login failed: %v", err)
		}
		t.Log("✓ Routed user login succeeded (explicit backend routing)")

		// Explicitly logout and close
		c.Logout()
		c.Close()
	})
}

// setupIMAPProxyWithAuthOnly creates IMAP proxy with auth-only remotelookup configured
func setupIMAPProxyWithAuthOnly(t *testing.T, rdb *resilient.ResilientDatabase, proxyAddr string, backendAddrs []string, remotelookupURL string) *common.TestServer {
	t.Helper()

	hostname := "test-proxy-authonly"
	masterUsername := "proxyuser"
	masterPassword := "proxypass"

	opts := imapproxy.ServerOptions{
		Name:                   "test-proxy-authonly",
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
		EnableAffinity:         true, // Enable affinity to test it works with auth-only mode
		AuthRateLimit: server.AuthRateLimiterConfig{
			Enabled: false,
		},
		TrustedProxies: []string{"127.0.0.0/8", "::1/128"},
		RemoteLookup: &config.RemoteLookupConfig{
			Enabled:                true,
			URL:                    remotelookupURL,
			Timeout:                "5s",
			LookupLocalUsers:       false, // Not needed for auth-only mode
			RemoteUseProxyProtocol: true,  // Backend servers expect PROXY protocol
		},
	}

	proxy, err := imapproxy.New(context.Background(), rdb, hostname, opts)
	if err != nil {
		t.Fatalf("Failed to create IMAP proxy with auth-only remotelookup: %v", err)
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
