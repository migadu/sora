//go:build integration

package pools_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server/adminapi"
	"golang.org/x/crypto/bcrypt"
)

const (
	forwardNodeKey = "forward-node-admin-api-key-0123"
	poolBAdminKey  = "pool-b-backend-admin-key-0123"
)

// TestSoraNodeAdminAPIWithoutDatabase starts the real sora binary as a proxy node with no
// database: an IMAP proxy and an Admin API that both ask the same remote lookup, and two
// pools whose backends each run an Admin API on the database. pool-a's takes the node's
// own key, which the node passes through; pool-b's takes another, the pool's
// admin_api_key. From the outside it checks the whole path:
//
//   - an account provisioned through the node's Admin API is created by the Admin API on
//     the backend of the pool the request names (each pool gives new accounts its own
//     default quota), never in the default pool unnamed, and a user then signs in
//     through the node's IMAP proxy to the pool's IMAP backend;
//   - the node lists and kicks a session signed in through an alias the lookup resolves;
//   - a deletion forwarded through the node ends the account's session on the node's proxy,
//     and the backend refuses the account afterwards;
//   - a pool the lookup contradicts is refused, a pool whose backend's Admin API cannot be
//     reached is a 502, and an endpoint that is not account-scoped answers 503.
func TestSoraNodeAdminAPIWithoutDatabase(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	bin := common.GetSoraBinary(t)

	imapBackend, _ := common.SetupIMAPServerWithPROXY(t)
	defer imapBackend.Close()
	rdb := imapBackend.ResilientDB

	adminA := startBackendAdminAPI(t, rdb, forwardNodeKey, "1gb")
	adminB := startBackendAdminAPI(t, rdb, poolBAdminKey, "2gb")
	quotaA, quotaB := quotaBytes(t, "1gb"), quotaBytes(t, "2gb")

	lookup := newMutableLookup()
	lookupServer := httptest.NewServer(lookup)
	defer lookupServer.Close()
	lookupURL := lookupServer.URL + "/lookup?email=$email"

	imapAddr := common.GetRandomAddress(t)
	adminAddr := common.GetRandomAddress(t)
	clusterAddr := common.GetRandomAddress(t)
	cfg := fmt.Sprintf(`
[logging]
output = "stdout"
format = "console"
level = "info"

[servers]
trusted_networks = ["127.0.0.0/8", "::1/128"]

# One node of its own cluster: the IMAP proxy tracks sessions only in cluster mode.
[cluster]
enabled = true
addr = %q
node_id = "forward-node"
secret_key = %q

# The port written on a backend is its IMAP port; its Admin API is at remote_ports.admin_api.
[[pool]]
name = "pool-a"
backends = [%q]
default = true
remote_use_proxy_protocol = true
remote_ports = { admin_api = %d }

[[pool]]
name = "pool-b"
backends = ["127.0.0.1:1"]
remote_use_proxy_protocol = true
remote_ports = { admin_api = %d }
admin_api_key = %q

[[server]]
type = "imap_proxy"
name = "imap-proxy"
addr = %q
remote_port = 143
master_sasl_username = "proxyuser"
master_sasl_password = "proxypass"
[server.remote_lookup]
enabled = true
url = %q
timeout = "5s"
[server.auth_rate_limit]
enabled = false

[[server]]
type = "http_admin_api"
name = "admin"
addr = %q
api_key = %q
[server.remote_lookup]
enabled = true
url = %q
timeout = "5s"
`,
		clusterAddr, clusterSecret(t),
		imapBackend.Address, adminA.port,
		adminB.port, poolBAdminKey,
		imapAddr, lookupURL,
		adminAddr, forwardNodeKey, lookupURL,
	)
	cfgPath := filepath.Join(t.TempDir(), "sora.toml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	node := startNode(t, bin, cfgPath, imapAddr, adminAddr)
	defer node.stop()
	admin := nodeAdminClient{t: t, base: "http://" + adminAddr}

	stamp := time.Now().UnixNano()
	anna := fmt.Sprintf("fwd-anna-%d@example.com", stamp)
	alias := fmt.Sprintf("fwd-alias-%d@example.com", stamp)
	bob := fmt.Sprintf("fwd-bob-%d@example.com", stamp)
	const password = "forwarded-password-1"

	t.Run("node runs without a database", func(t *testing.T) {
		var cfg struct {
			Features map[string]bool `json:"features_enabled"`
		}
		admin.expect(http.MethodGet, "/admin/config", nil, http.StatusOK, &cfg)
		// The account endpoints are served, by forwarding; what needs a database here is not.
		if !cfg.Features["account_management"] {
			t.Error("features_enabled.account_management = false on a node that forwards account endpoints")
		}
		if cfg.Features["health_monitoring"] {
			t.Error("features_enabled.health_monitoring = true on a node without a database")
		}
		admin.expect(http.MethodGet, "/admin/usage/accounts", nil, http.StatusServiceUnavailable, nil)
	})

	t.Run("provisioning goes to the pool the request names", func(t *testing.T) {
		// A new account names its pool: never the default one unnamed.
		admin.expect(http.MethodPost, "/admin/accounts", map[string]string{"email": anna, "password": password}, http.StatusBadRequest, nil)
		admin.expect(http.MethodPost, "/admin/accounts?pool=pool-a", map[string]string{"email": anna, "password": password}, http.StatusCreated, nil)
		admin.expect(http.MethodPost, "/admin/accounts?pool=pool-b", map[string]string{"email": bob, "password": password}, http.StatusCreated, nil)

		var quota struct {
			StorageQuota *int64 `json:"storage_quota"`
		}
		// Unknown to the lookup still: the pool is named on every request.
		admin.expect(http.MethodGet, "/admin/accounts/"+anna+"/quota", nil, http.StatusBadRequest, nil)
		admin.expect(http.MethodGet, "/admin/accounts/"+anna+"/quota?pool=pool-a", nil, http.StatusOK, &quota)
		if quota.StorageQuota == nil || *quota.StorageQuota != quotaA {
			t.Errorf("%s was created with quota %v, want pool-a's %d", anna, quota.StorageQuota, quotaA)
		}
		admin.expect(http.MethodGet, "/admin/accounts/"+bob+"/quota?pool=pool-b", nil, http.StatusOK, &quota)
		if quota.StorageQuota == nil || *quota.StorageQuota != quotaB {
			t.Errorf("%s was created with quota %v, want pool-b's %d", bob, quota.StorageQuota, quotaB)
		}
	})

	// The lookup service learns the accounts, as the operator's provisioning would add them.
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	lookup.set(anna, map[string]any{"address": anna, "password_hash": string(hash), "pool": "pool-a"})
	lookup.set(alias, map[string]any{"address": anna, "password_hash": string(hash), "pool": "pool-a"})
	lookup.set(bob, map[string]any{"address": bob, "password_hash": string(hash), "pool": "pool-b"})

	t.Run("a pool the lookup contradicts is refused", func(t *testing.T) {
		admin.expect(http.MethodGet, "/admin/accounts/"+bob+"?pool=pool-a", nil, http.StatusBadRequest, nil)
		admin.expect(http.MethodGet, "/admin/accounts/"+bob, nil, http.StatusOK, nil)
	})

	t.Run("credentials are managed through the node", func(t *testing.T) {
		second := "second-" + anna
		admin.expect(http.MethodPost, "/admin/accounts/"+anna+"/credentials", map[string]string{"email": second, "password": password}, http.StatusCreated, nil)
		var creds struct {
			Count int `json:"count"`
		}
		admin.expect(http.MethodGet, "/admin/accounts/"+anna+"/credentials", nil, http.StatusOK, &creds)
		if creds.Count != 2 {
			t.Errorf("%s has %d credentials, want 2", anna, creds.Count)
		}
	})

	t.Run("the provisioned account signs in through the proxy, by an alias, and is kicked", func(t *testing.T) {
		c := imapSession(t, imapAddr, alias, password)
		defer c.Close()

		var listed struct {
			Count       int `json:"count"`
			Connections []struct {
				Email string `json:"email"`
			} `json:"connections"`
		}
		admin.expect(http.MethodGet, "/admin/connections/user/"+alias, nil, http.StatusOK, &listed)
		if listed.Count == 0 {
			t.Fatalf("the node lists no session for %s", alias)
		}
		admin.expect(http.MethodPost, "/admin/connections/kick", map[string]string{"user_email": alias}, http.StatusOK, nil)
		waitClosed(t, c, "the session signed in through the alias")
	})

	t.Run("a forwarded deletion ends the session here and the backend refuses the account", func(t *testing.T) {
		c := imapSession(t, imapAddr, anna, password)
		defer c.Close()
		admin.expect(http.MethodDelete, "/admin/accounts/"+anna, nil, http.StatusOK, nil)
		waitClosed(t, c, "the deleted account's session")

		again, err := imapclient.DialInsecure(imapAddr, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer again.Close()
		if err := again.Login(anna, password).Wait(); err == nil {
			t.Error("the deleted account signed in again through the proxy")
		}
	})

	t.Run("deletion by a secondary credential ends the primary session", func(t *testing.T) {
		primary := "primary-" + anna
		secondary := "other-" + anna
		admin.expect(http.MethodPost, "/admin/accounts?pool=pool-a", map[string]string{"email": primary, "password": password}, http.StatusCreated, nil)
		lookup.set(primary, map[string]any{"address": primary, "password_hash": string(hash), "pool": "pool-a"})
		admin.expect(http.MethodPost, "/admin/accounts/"+primary+"/credentials", map[string]string{"email": secondary, "password": password}, http.StatusCreated, nil)

		c := imapSession(t, imapAddr, primary, password)
		defer c.Close()
		// The lookup knows only the primary. The database accepts either credential.
		admin.expect(http.MethodDelete, "/admin/accounts/"+secondary+"?pool=pool-a", nil, http.StatusOK, nil)
		waitClosed(t, c, "the primary session after deletion by secondary credential")
	})

	t.Run("a pool whose backend's Admin API cannot be reached is a 502", func(t *testing.T) {
		adminB.stop()
		admin.expect(http.MethodGet, "/admin/accounts/"+bob, nil, http.StatusBadGateway, nil)
	})
}

// backendAdminAPI is the Admin API on the backend of a pool, on the database.
type backendAdminAPI struct {
	port int
	stop func()
}

func startBackendAdminAPI(t *testing.T, rdb *resilient.ResilientDatabase, key, defaultQuota string) *backendAdminAPI {
	t.Helper()
	addr := common.GetRandomAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	errChan := make(chan error, 1)
	go adminapi.Start(ctx, rdb, adminapi.ServerOptions{
		Name: "backend-" + key[:6], Addr: addr, APIKey: key,
		Quota: config.QuotaConfig{DefaultStorageQuota: defaultQuota},
	}, errChan)
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case err := <-errChan:
			cancel()
			t.Fatalf("backend Admin API: %v", err)
		default:
		}
		if conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("backend Admin API did not listen on %s", addr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	api := &backendAdminAPI{}
	if api.port, err = strconv.Atoi(port); err != nil {
		t.Fatal(err)
	}
	api.stop = func() {
		once.Do(func() {
			cancel()
			// Wait until the port refuses connections, so the next request sees it down.
			for i := 0; i < 100; i++ {
				conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
				if err != nil {
					return
				}
				conn.Close()
				time.Sleep(50 * time.Millisecond)
			}
		})
	}
	t.Cleanup(api.stop)
	return api
}

func quotaBytes(t *testing.T, size string) int64 {
	t.Helper()
	q, err := config.QuotaConfig{DefaultStorageQuota: size}.DefaultStorage()
	if err != nil || q == nil {
		t.Fatalf("quota %q: %v", size, err)
	}
	return *q
}

func clusterSecret(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key)
}

// mutableLookup is the remote lookup service: it answers what the test has set, else 404.
type mutableLookup struct {
	mu      sync.Mutex
	answers map[string]map[string]any
}

func newMutableLookup() *mutableLookup {
	return &mutableLookup{answers: map[string]map[string]any{}}
}

func (l *mutableLookup) set(email string, answer map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.answers[email] = answer
}

func (l *mutableLookup) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	answer, ok := l.answers[r.URL.Query().Get("email")]
	l.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

// nodeAdminClient calls the node's Admin API.
type nodeAdminClient struct {
	t    *testing.T
	base string
}

func (c nodeAdminClient) expect(method, path string, body any, status int, out any) {
	c.t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+forwardNodeKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != status {
		c.t.Fatalf("%s %s: %d %s, want %d", method, path, resp.StatusCode, raw, status)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: answer %s: %v", method, path, raw, err)
		}
	}
}

// imapSession signs in through the proxy and selects INBOX, leaving the session open.
func imapSession(t *testing.T, addr, user, password string) *imapclient.Client {
	t.Helper()
	c, err := imapclient.DialInsecure(addr, nil)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	if err := c.Login(user, password).Wait(); err != nil {
		c.Close()
		t.Fatalf("login as %s: %v", user, err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		c.Close()
		t.Fatalf("select as %s: %v", user, err)
	}
	return c
}

// waitClosed waits until the server has ended the session: a NOOP fails.
func waitClosed(t *testing.T, c *imapclient.Client, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if err := c.Noop().Wait(); err != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Errorf("%s stayed open", what)
}
