//go:build integration

package imapproxy_test

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/imapproxy"
	"github.com/migadu/sora/server/proxy"
)

// A [[pool]] whose backend is written without a port reaches it at the pool's
// remote_ports.imap, not at the proxy's remote_port: the config goes through the same
// PoolSpecsFromConfig the server uses, and the proxy's remote_port points at nothing.
func TestIMAPProxyPoolRemotePorts(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	backend, _ := common.SetupIMAPServerWithPROXY(t)
	defer backend.Close()
	host, portStr, err := net.SplitHostPort(backend.Address)
	if err != nil {
		t.Fatalf("backend address %q: %v", backend.Address, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("backend port %q: %v", portStr, err)
	}
	// A port nothing listens on: dialing the backend there would fail the login.
	unused, err := strconv.Atoi(mustPort(t, common.GetRandomAddress(t)))
	if err != nil {
		t.Fatal(err)
	}

	account := common.CreateTestAccountWithEmail(t, backend.ResilientDB,
		fmt.Sprintf("pool-remote-ports-%d@example.com", time.Now().UnixNano()), "pw-remote-ports")
	lookup, lookupURL := newPoolLookup(t)
	lookup.set(account.Email, map[string]any{"address": account.Email, "password_hash": hashOf(t, account.Password), "pool": "older"})

	pools := []config.PoolConfig{{
		Name:                   "older",
		Backends:               []string{host},
		RemoteUseProxyProtocol: true,
		RemotePorts:            map[string]int{"imap": port, "pop3": unused},
	}}
	proxyAddr := common.GetRandomAddress(t)
	proxyServer, err := imapproxy.New(context.Background(), backend.ResilientDB, "test-proxy-pool-ports", imapproxy.ServerOptions{
		Name:               "test-proxy-pool-ports",
		Addr:               proxyAddr,
		Pools:              proxy.PoolSpecsFromConfig(pools, config.PoolProtocol("imap_proxy")),
		RemotePort:         unused,
		MasterSASLUsername: "proxyuser",
		MasterSASLPassword: "proxypass",
		ConnectTimeout:     5 * time.Second,
		AuthIdleTimeout:    30 * time.Second,
		AuthRateLimit:      server.AuthRateLimiterConfig{Enabled: false},
		TrustedProxies:     []string{"127.0.0.0/8", "::1/128"},
		RemoteLookup: &config.RemoteLookupConfig{
			Enabled:                true,
			URL:                    lookupURL,
			Timeout:                "5s",
			RemoteUseProxyProtocol: true,
		},
	})
	if err != nil {
		t.Fatalf("imapproxy.New: %v", err)
	}
	cm := proxyServer.GetConnectionManager()
	go func() {
		if err := proxyServer.Start(); err != nil {
			t.Logf("proxy: %v", err)
		}
	}()
	defer proxyServer.Stop()
	time.Sleep(200 * time.Millisecond)

	if _, pool := lastSuccess(t, cm, backend.Address); pool != "older" {
		t.Fatalf("backend %s reported in pool %q, want older (remote_ports.imap not applied?)", backend.Address, pool)
	}
	t0 := time.Now()
	if err := imapLogin(t, proxyAddr, account); err != nil {
		t.Fatalf("login into a pool reached through remote_ports.imap: %v", err)
	}
	if ts, _ := lastSuccess(t, cm, backend.Address); !ts.After(t0) {
		t.Fatalf("backend %s did not serve the login (last success %v, login at %v)", backend.Address, ts, t0)
	}
}

func mustPort(t *testing.T, addr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("address %q: %v", addr, err)
	}
	return port
}
