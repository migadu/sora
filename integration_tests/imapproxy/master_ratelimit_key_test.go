//go:build integration

package imapproxy_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/imapproxy"
)

// setupIMAPProxyWithMasterAuthAndRateLimit is setupIMAPProxyWithMasterAuth with the auth
// rate limiter turned on, so the accounting of master attempts is observable.
func setupIMAPProxyWithMasterAuthAndRateLimit(t *testing.T, rdb *common.TestServer, proxyAddr string, backendAddrs []string, rateLimit server.AuthRateLimiterConfig) *common.TestServer {
	t.Helper()

	opts := imapproxy.ServerOptions{
		Name:               "test-proxy-master-ratelimit",
		Addr:               proxyAddr,
		RemoteAddrs:        backendAddrs,
		RemotePort:         143,
		MasterUsername:     proxyMasterUsername,
		MasterPassword:     proxyMasterPassword,
		MasterSASLUsername: backendMasterSASLUsername,
		MasterSASLPassword: backendMasterSASLPassword,
		ConnectTimeout:     10 * time.Second,
		AuthIdleTimeout:    30 * time.Minute,
		EnableAffinity:     true,
		AuthRateLimit:      rateLimit,
		// TrustedProxies is deliberately EMPTY here. The proxy passes it to the auth
		// limiter as the exempt-network list, so trusting loopback - as the other proxy
		// harnesses do - exempts the test client from all IP-based rate limiting and
		// makes every assertion below vacuously pass. Verified with a control: with
		// loopback trusted, three wrong REGULAR passwords do not block either.
	}

	proxy, err := imapproxy.New(context.Background(), rdb.ResilientDB, "test-proxy-master-ratelimit", opts)
	if err != nil {
		t.Fatalf("Failed to create IMAP proxy: %v", err)
	}

	errChan := make(chan error, 1)
	go func() {
		if err := proxy.Start(); err != nil && !strings.Contains(err.Error(), "use of closed network connection") {
			errChan <- fmt.Errorf("IMAP proxy error: %w", err)
		}
	}()
	time.Sleep(200 * time.Millisecond)
	t.Cleanup(func() { proxy.Stop() })

	return &common.TestServer{Address: proxyAddr, Server: proxy, ResilientDB: rdb.ResilientDB}
}

// masterRateLimitConfig blocks an (ip, username) pair after 3 failures. Tier 2 is off so
// the assertions cannot be satisfied by a whole-IP block, which would hide the difference
// between "the victim's key was charged" and "this IP was charged".
func masterRateLimitConfig() server.AuthRateLimiterConfig {
	return server.AuthRateLimiterConfig{
		Enabled:                  true,
		MaxAttemptsPerIPUsername: 3,
		IPUsernameBlockDuration:  2 * time.Minute,
		IPUsernameWindowDuration: 5 * time.Minute,
		MaxAttemptsPerIP:         0,
		DelayStartThreshold:      100, // delays disabled so the test does not sleep
		CleanupInterval:          1 * time.Minute,
	}
}

// TestIMAPProxy_MasterFailuresCountLikeWrongPasswordsForTheNamedAccount: failures in the
// master username form naming an account count against that account exactly like wrong
// passwords for it, from the same IP. The proxy validates the master password itself;
// any other password in that form is the account's own login (#949).
//
// Since #949 the master username form with any password but the master password is the
// named account's own login: "user@domain.com@MASTERUSER" with a wrong password is a
// guess at the master password AND at that account's password. Its failure is counted
// under the account's key and the suffix's (server.AuthRateLimitKeys), like a failure
// under any other suffix. Charging the account only for suffixes other than the master
// username would make the grouping reveal the master username (an account holder fails
// a few times under a guessed suffix, then logs in plainly: refused only for a non-master
// suffix). So the named account is charged exactly as a wrong password for it is, which
// anyone could already do: no more, no less. Guesses at the master password are metered
// across targets by the suffix's key (the BruteForce/MeteredAcrossTargets test).
func TestIMAPProxy_MasterFailuresCountLikeWrongPasswordsForTheNamedAccount(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	backendServer, account := common.SetupIMAPServerWithMaster(t)
	defer backendServer.Close()
	plain := common.CreateTestAccount(t, backendServer.ResilientDB)

	proxyAddress := common.GetRandomAddress(t)
	proxy := setupIMAPProxyWithMasterAuthAndRateLimit(t, backendServer, proxyAddress,
		[]string{backendServer.Address}, masterRateLimitConfig())
	defer proxy.Close()

	login := func(username, password string) error {
		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		return c.Login(username, password).Wait()
	}

	for i := 0; i < 3; i++ {
		if err := login(account.Email+"@"+proxyMasterUsername, fmt.Sprintf("wrong-master-pw-%d", i)); err == nil {
			t.Fatalf("attempt %d: a wrong master password must not authenticate", i+1)
		}
		if err := login(plain.Email, fmt.Sprintf("wrong-pw-%d", i)); err == nil {
			t.Fatalf("attempt %d: a wrong password must not authenticate", i+1)
		}
	}

	named, wrong := login(account.Email, account.Password), login(plain.Email, plain.Password)
	if (named == nil) != (wrong == nil) {
		t.Errorf("after three failures, the account named in the master form: %v; the account with three wrong passwords: %v; want the same", named, wrong)
	}
}

// TestIMAPProxy_MasterBruteForceIsMeteredAcrossTargets is the other half: the master
// credential must have ONE bucket, so guesses cannot be spread across targets to stay
// under the threshold forever.
func TestIMAPProxy_MasterBruteForceIsMeteredAcrossTargets(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	backendServer, account := common.SetupIMAPServerWithMaster(t)
	defer backendServer.Close()

	proxyAddress := common.GetRandomAddress(t)
	proxy := setupIMAPProxyWithMasterAuthAndRateLimit(t, backendServer, proxyAddress,
		[]string{backendServer.Address}, masterRateLimitConfig())
	defer proxy.Close()

	masterLogin := func(target, password string) error {
		c, err := imapclient.DialInsecure(proxyAddress, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		return c.Login(target+"@"+proxyMasterUsername, password).Wait()
	}

	// Three guesses, each naming a DIFFERENT target - the shape that used to get a fresh
	// bucket every time.
	for i := 0; i < 3; i++ {
		target := fmt.Sprintf("ghost%d@example.com", i)
		if err := masterLogin(target, fmt.Sprintf("wrong-master-pw-%d", i)); err == nil {
			t.Fatalf("attempt %d: a wrong master password must not authenticate", i+1)
		}
	}

	// The master credential is now out of budget: even the CORRECT password must be
	// refused. That is only possible if all three guesses shared one bucket.
	if err := masterLogin(account.Email, proxyMasterPassword); err == nil {
		t.Error("the proxy's master password is still usable after 3 failed guesses spread across " +
			"different targets - each guess got its own Tier-1 bucket, so the tenant-wide credential " +
			"is not rate limited at all")
	}
}

// TestIMAPProxy_SuffixThrottlingDoesNotRevealMasterUsername: whether a suffix is the
// master username must not change how failed logins are throttled. When only the master
// username suffix shared one bucket across targets, a few failures naming different
// accounts under a guessed suffix, followed by a login that would otherwise succeed,
// were refused only if the guess was the master username.
func TestIMAPProxy_SuffixThrottlingDoesNotRevealMasterUsername(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	backendServer, account := common.SetupIMAPServerWithMaster(t)
	defer backendServer.Close()

	// The account's own password under the suffix after failures naming other accounts
	// under the same suffix. A fresh proxy per suffix, so each starts from no failures.
	ownLoginAfterSpray := func(suffix string) error {
		proxyAddress := common.GetRandomAddress(t)
		proxy := setupIMAPProxyWithMasterAuthAndRateLimit(t, backendServer, proxyAddress,
			[]string{backendServer.Address}, masterRateLimitConfig())
		defer proxy.Close()

		login := func(username, password string) error {
			c, err := imapclient.DialInsecure(proxyAddress, nil)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer c.Close()
			return c.Login(username, password).Wait()
		}
		for i := 0; i < 3; i++ {
			if err := login(fmt.Sprintf("ghost%d@example.com@%s", i, suffix), fmt.Sprintf("wrong-pw-%d", i)); err == nil {
				t.Fatalf("suffix %q, attempt %d: a wrong password must not authenticate", suffix, i+1)
			}
		}
		return login(account.Email+"@"+suffix, account.Password)
	}

	master := ownLoginAfterSpray(proxyMasterUsername)
	other := ownLoginAfterSpray("not-the-master-username")
	if (master == nil) != (other == nil) {
		t.Fatalf("after failures across different accounts, the account's own login under the master username suffix: %v, under another suffix: %v; the throttling confirms the master username", master, other)
	}
	if master == nil {
		t.Fatal("failures across different accounts under one suffix are not metered: varying the account gives every guess a fresh Tier-1 bucket")
	}
}
