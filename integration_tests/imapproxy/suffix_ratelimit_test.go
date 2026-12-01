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
	"github.com/migadu/sora/server/imapproxy"
	"golang.org/x/crypto/bcrypt"
)

// suffixLogin logs in to the proxy at addr with a fresh connection.
func suffixLogin(t *testing.T, addr, username, password string) error {
	t.Helper()
	c, err := imapclient.DialInsecure(addr, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	return c.Login(username, password).Wait()
}

// TestIMAPProxy_UnparseableNameDoesNotRevealMasterUsername: a login name that does not
// parse must not land in the bucket of suffixed logins. When an unparseable name was
// keyed on itself and the suffixed logins on "master:" + the configured master
// username, a failed login as "master:GUESS" pushed the suffixed logins over the
// threshold only when GUESS was the master username.
func TestIMAPProxy_UnparseableNameDoesNotRevealMasterUsername(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	backendServer, account := common.SetupIMAPServerWithMaster(t)
	defer backendServer.Close()

	probe := func(guess string) error {
		proxyAddress := common.GetRandomAddress(t)
		proxy := setupIMAPProxyWithMasterAuthAndRateLimit(t, backendServer, proxyAddress,
			[]string{backendServer.Address}, masterRateLimitConfig())
		defer proxy.Close()

		for i := 0; i < 2; i++ {
			if err := suffixLogin(t, proxyAddress, fmt.Sprintf("ghost%d@example.com@x", i), "wrong"); err == nil {
				t.Fatalf("attempt %d: a wrong password must not authenticate", i+1)
			}
		}
		if err := suffixLogin(t, proxyAddress, "master:"+guess, "wrong"); err == nil {
			t.Fatal("an unparseable name must not authenticate")
		}
		return suffixLogin(t, proxyAddress, account.Email+"@whatever", account.Password)
	}

	right := probe(strings.ToUpper(proxyMasterUsername))
	wrong := probe("not-the-master-username")
	if (right == nil) != (wrong == nil) {
		t.Fatalf("after a failed login as \"master:<master username>\" the account's own suffixed login: %v; after \"master:<other>\": %v; the throttling confirms the master username", right, wrong)
	}
	if right != nil {
		t.Fatalf("the account's own login under a suffix nobody failed under is refused: %v", right)
	}
}

// TestIMAPProxy_VaryingSuffixStillChargesTheAccount: wrong passwords for one account,
// each under a different suffix, are that account's failures. A suffix other than the
// master username is ignored on a proxy without remote lookup, so these are guesses at
// the account's own password, and a new suffix per guess must not escape its count.
func TestIMAPProxy_VaryingSuffixStillChargesTheAccount(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	backendServer, account := common.SetupIMAPServerWithMaster(t)
	defer backendServer.Close()

	proxyAddress := common.GetRandomAddress(t)
	proxy := setupIMAPProxyWithMasterAuthAndRateLimit(t, backendServer, proxyAddress,
		[]string{backendServer.Address}, masterRateLimitConfig())
	defer proxy.Close()

	for i := 0; i < 3; i++ {
		if err := suffixLogin(t, proxyAddress, fmt.Sprintf("%s@suffix%d", account.Email, i), "wrong-password"); err == nil {
			t.Fatalf("attempt %d: a wrong password must not authenticate", i+1)
		}
	}
	if err := suffixLogin(t, proxyAddress, account.Email, account.Password); err == nil {
		t.Fatal("three wrong passwords for the account, each under another suffix, did not block it: a new suffix per guess gives every guess a fresh bucket")
	}
}

// TestIMAPProxy_OwnPasswordInMasterFormDoesNotResetMasterCount: the account's own
// password in the master username form logs in (#949) but does not reset the count of
// failures under the master username, which are guesses at the master password. A
// master login does.
func TestIMAPProxy_OwnPasswordInMasterFormDoesNotResetMasterCount(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	backendServer, account := common.SetupIMAPServerWithMaster(t)
	defer backendServer.Close()
	masterForm := account.Email + "@" + proxyMasterUsername

	run := func(t *testing.T, successPassword string, failuresAfter int) error {
		proxyAddress := common.GetRandomAddress(t)
		proxy := setupIMAPProxyWithMasterAuthAndRateLimit(t, backendServer, proxyAddress,
			[]string{backendServer.Address}, masterRateLimitConfig())
		defer proxy.Close()

		guess := 0
		fail := func() {
			if err := suffixLogin(t, proxyAddress, fmt.Sprintf("ghost%d@example.com@%s", guess, proxyMasterUsername), "wrong-master-pw"); err == nil {
				t.Fatal("a wrong master password must not authenticate")
			}
			guess++
		}
		fail()
		fail()
		if err := suffixLogin(t, proxyAddress, masterForm, successPassword); err != nil {
			t.Fatalf("login in the master username form with %q: %v", successPassword, err)
		}
		for i := 0; i < failuresAfter; i++ {
			fail()
		}
		return suffixLogin(t, proxyAddress, masterForm, proxyMasterPassword)
	}

	t.Run("own password", func(t *testing.T) {
		if err := run(t, account.Password, 1); err == nil {
			t.Fatal("the account's own login in the master username form reset the count of failed guesses at the master password")
		}
	})
	t.Run("master password", func(t *testing.T) {
		if err := run(t, proxyMasterPassword, 2); err != nil {
			t.Fatalf("a master login did not reset the count of failures under the master username: %v", err)
		}
	})
}

// tokenLookup answers like a lookup service with per-domain tokens
// (mailbox@domain@TOKEN): the account under any valid token or without one, 403 for a
// disabled mailbox under a valid token, 401 for any other token, 404 otherwise.
type tokenLookup struct {
	account string
	hash    string
	tokens  map[string]bool
}

func (h *tokenLookup) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	parts := strings.SplitN(email, "@", 3)
	if len(parts) < 2 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	mailbox := parts[0] + "@" + parts[1]
	if len(parts) == 3 && !h.tokens[parts[2]] {
		http.Error(w, "bad token", http.StatusUnauthorized)
		return
	}
	switch {
	case mailbox == h.account:
	case len(parts) == 3 && strings.HasPrefix(mailbox, "disabled"):
		http.Error(w, "disabled", http.StatusForbidden)
		return
	default:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"address": h.account, "password_hash": h.hash})
}

// TestIMAPProxy_TokenFailuresDoNotBlockTokenLogins: production proxies run with a
// master username, a remote lookup with per-domain tokens and the auth rate limiter.
// A domain administrator migrating mailboxes from one IP hits a few disabled ones
// (refused by the lookup, counted as failures) between successful logins under the
// same token; tenants behind one NAT use tokens of their own. Neither may block token
// logins: successes under a token reset its count, and one token's failures do not
// count against another token or plain logins.
func TestIMAPProxy_TokenFailuresDoNotBlockTokenLogins(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	backendServer, account := common.SetupIMAPServerWithMaster(t)
	defer backendServer.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte(account.Password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	lookup := httptest.NewServer(&tokenLookup{
		account: account.Email,
		hash:    string(hash),
		tokens:  map[string]bool{"TOKEN1": true, "TOKEN2": true},
	})
	defer lookup.Close()

	proxyAddress := common.GetRandomAddress(t)
	opts := imapproxy.ServerOptions{
		Name:               "test-proxy-token-ratelimit",
		Addr:               proxyAddress,
		RemoteAddrs:        []string{backendServer.Address},
		RemotePort:         143,
		MasterUsername:     proxyMasterUsername,
		MasterPassword:     proxyMasterPassword,
		MasterSASLUsername: backendMasterSASLUsername,
		MasterSASLPassword: backendMasterSASLPassword,
		ConnectTimeout:     10 * time.Second,
		AuthIdleTimeout:    30 * time.Minute,
		EnableAffinity:     true,
		AuthRateLimit:      masterRateLimitConfig(),
		RemoteLookup: &config.RemoteLookupConfig{
			Enabled: true,
			URL:     lookup.URL + "/lookup?email=$email",
			Timeout: "5s",
		},
		LookupCache: &config.LookupCacheConfig{
			Enabled:         true,
			PositiveTTL:     "5m",
			NegativeTTL:     "1m",
			MaxSize:         1000,
			CleanupInterval: "5m",
		},
		// TrustedProxies empty: it is the limiter's exempt list (see
		// setupIMAPProxyWithMasterAuthAndRateLimit).
	}
	proxy, err := imapproxy.New(context.Background(), backendServer.ResilientDB, opts.Name, opts)
	if err != nil {
		t.Fatalf("Failed to create IMAP proxy: %v", err)
	}
	go func() { _ = proxy.Start() }()
	time.Sleep(200 * time.Millisecond)
	defer proxy.Stop()

	tokenLogin := func(token string) error {
		return suffixLogin(t, proxyAddress, account.Email+"@"+token, account.Password)
	}
	disabled := 0
	failUnder := func(token string) {
		if err := suffixLogin(t, proxyAddress, fmt.Sprintf("disabled%d@example.com@%s", disabled, token), "pw"); err == nil {
			t.Fatal("a disabled mailbox must not authenticate")
		}
		disabled++
	}

	// More failures than the threshold, each followed by a success under the same
	// token (the first from the lookup, the rest from the lookup cache).
	for i := 0; i < 4; i++ {
		failUnder("TOKEN1")
		if err := tokenLogin("TOKEN1"); err != nil {
			t.Fatalf("round %d: token login after one failure under the token: %v; successes under the token do not reset its count", i+1, err)
		}
	}

	// One tenant's token over the threshold blocks neither another token nor a plain login.
	for i := 0; i < 3; i++ {
		failUnder("TOKEN1")
	}
	if err := tokenLogin("TOKEN2"); err != nil {
		t.Errorf("failures under TOKEN1 blocked a login under TOKEN2: %v", err)
	}
	if err := suffixLogin(t, proxyAddress, account.Email, account.Password); err != nil {
		t.Errorf("failures under TOKEN1 blocked a plain login: %v", err)
	}
	// Failures across mailboxes under one token, with no success between them, are
	// still metered together.
	if err := tokenLogin("TOKEN1"); err == nil {
		t.Error("three failures under TOKEN1 across different mailboxes did not block TOKEN1")
	}
}
