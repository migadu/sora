//go:build integration

package managesieve

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/managesieve"
)

// startManageSieveWithMasterUsername starts a ManageSieve backend configured with
// the "user@domain.com@MASTERUSER" master form (master_username/master_password).
// That form names the impersonation target INSIDE the authentication identity, so
// its canonical rate-limit key (server.AuthRateLimitKey) is the TARGET's address —
// which is exactly the key a master-credential attempt must not use.
func startManageSieveWithMasterUsername(t *testing.T, rdb *resilient.ResilientDatabase, rateLimit server.AuthRateLimiterConfig, masterUser, masterPass string) string {
	t.Helper()

	address := common.GetRandomAddress(t)
	srv, err := managesieve.New(
		context.Background(),
		"test-master-username-ratelimit-key",
		"localhost",
		address,
		rdb,
		managesieve.ManageSieveServerOptions{
			Config:         &config.Config{},
			InsecureAuth:   true, // Allow authentication over non-TLS connection for testing
			AuthRateLimit:  rateLimit,
			MasterUsername: masterUser,
			MasterPassword: masterPass,
		},
	)
	if err != nil {
		t.Fatalf("Failed to create ManageSieve server: %v", err)
	}

	errChan := make(chan error, 1)
	go func() { srv.Start(errChan) }()
	time.Sleep(100 * time.Millisecond)
	t.Cleanup(func() { srv.Close() })

	return address
}

// msLogin performs one LOGIN exchange on a fresh connection and returns the
// verbatim response line.
func msLogin(t *testing.T, address, username, password string) string {
	t.Helper()

	client, err := NewManageSieveClient(address)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	if err := client.SendCommand(fmt.Sprintf("LOGIN %q %q", username, password)); err != nil {
		t.Fatalf("LOGIN: %v", err)
	}
	resp, err := client.ReadResponse()
	if err != nil {
		t.Fatalf("LOGIN read: %v", err)
	}
	return resp
}

// masterUsernameVerbs are the two commands that reach the master form. They are
// handled by DIFFERENT functions (AuthenticatePlain and Login), each deriving its
// own rate-limit key, so both must be probed.
var masterUsernameVerbs = []struct {
	name  string
	probe func(t *testing.T, address, username, password string) string
}{
	{"AUTHENTICATE_PLAIN", func(t *testing.T, address, username, password string) string {
		t.Helper()
		return msAuthPlain(t, address, "", username, password)
	}},
	{"LOGIN", msLogin},
}

// masterUsernameRateLimit is Tier 1 only: Tier 2 (IP-only) and the progressive
// delays are disabled so the assertions are on the IP+username bucket alone.
func masterUsernameRateLimit() server.AuthRateLimiterConfig {
	return server.AuthRateLimiterConfig{
		Enabled:                  true,
		MaxAttemptsPerIPUsername: 3,
		IPUsernameBlockDuration:  2 * time.Minute,
		IPUsernameWindowDuration: 5 * time.Minute,
		MaxAttemptsPerIP:         0,   // Tier 2 disabled
		DelayStartThreshold:      100, // delays disabled
		CleanupInterval:          1 * time.Minute,
	}
}

// TestManageSieve_MasterUsername_FailuresCountLikeWrongPasswordsForTheTarget: failures
// in the master username form naming an account count against that account exactly like
// wrong passwords for it, from the same IP.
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
func TestManageSieve_MasterUsername_FailuresCountLikeWrongPasswordsForTheTarget(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	rdb := common.SetupTestDatabase(t)
	named := common.CreateTestAccount(t, rdb)
	plain := common.CreateTestAccount(t, rdb)

	masterUser := fmt.Sprintf("masteruser-%d", time.Now().UnixNano())
	const masterPass = "master_secret_pw"

	for _, verb := range masterUsernameVerbs {
		t.Run(verb.name, func(t *testing.T) {
			address := startManageSieveWithMasterUsername(t, rdb, masterUsernameRateLimit(), masterUser, masterPass)

			for i := 0; i < 3; i++ {
				if resp := verb.probe(t, address, named.Email+"@"+masterUser, fmt.Sprintf("wrong-master-pw-%d", i)); strings.HasPrefix(resp, "OK") {
					t.Fatalf("attempt %d: a wrong master password must not authenticate, got %q", i+1, resp)
				}
				if resp := verb.probe(t, address, plain.Email, fmt.Sprintf("wrong-pw-%d", i)); strings.HasPrefix(resp, "OK") {
					t.Fatalf("attempt %d: a wrong password must not authenticate, got %q", i+1, resp)
				}
			}

			namedResp := msAuthPlain(t, address, "", named.Email, named.Password)
			plainResp := msAuthPlain(t, address, "", plain.Email, plain.Password)
			if strings.HasPrefix(namedResp, "OK") != strings.HasPrefix(plainResp, "OK") {
				t.Fatalf("after three failures, the account named in the master form: %q; the account with three wrong passwords: %q; want the same", namedResp, plainResp)
			}
		})
	}
}

// TestManageSieve_MasterUsername_BruteForceIsMeteredAcrossTargets proves the
// other half of the same key defect: because the key follows the named target, an
// attacker gets a FRESH Tier-1 bucket for every target, so the tenant-wide master
// password is never metered no matter how many guesses are made from one IP.
func TestManageSieve_MasterUsername_BruteForceIsMeteredAcrossTargets(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	rdb := common.SetupTestDatabase(t)
	account := common.CreateTestAccount(t, rdb)

	masterUser := fmt.Sprintf("masteruser-%d", time.Now().UnixNano())
	const masterPass = "master_secret_pw"

	for _, verb := range masterUsernameVerbs {
		t.Run(verb.name, func(t *testing.T) {
			// Control: on an untouched server the master credential authenticates,
			// so the assertion below cannot pass merely because master login is
			// broken.
			control := startManageSieveWithMasterUsername(t, rdb, masterUsernameRateLimit(), masterUser, masterPass)
			if resp := verb.probe(t, control, account.Email+"@"+masterUser, masterPass); !strings.HasPrefix(resp, "OK") {
				t.Fatalf("control: master username login must work, got %q", resp)
			}

			probed := startManageSieveWithMasterUsername(t, rdb, masterUsernameRateLimit(), masterUser, masterPass)

			// Three guesses at the master password, each naming a DIFFERENT target.
			for i := 0; i < 3; i++ {
				target := fmt.Sprintf("nobody-%d-%d@example.com", time.Now().UnixNano(), i)
				resp := verb.probe(t, probed, target+"@"+masterUser, fmt.Sprintf("wrong-master-pw-%d", i))
				if strings.HasPrefix(resp, "OK") {
					t.Fatalf("attempt %d: a wrong master password must not authenticate, got %q", i+1, resp)
				}
			}

			// The master credential must now be blocked — even the CORRECT password
			// must be refused, which is only possible if all three guesses landed in
			// ONE bucket.
			if resp := verb.probe(t, probed, account.Email+"@"+masterUser, masterPass); strings.HasPrefix(resp, "OK") {
				t.Fatalf("master password still usable after 3 recorded failures: varying the impersonation target hands every guess a fresh Tier-1 bucket, so the tenant-wide master password is never metered (got %q)", resp)
			} else {
				t.Logf("✓ master credential blocked after 3 guesses across different targets: %s", resp)
			}
		})
	}
}

// TestManageSieve_MasterUsername_AccountPasswordLogsInWithoutClearingMasterFailures
// (#949): the account's own password in the master form logs in as that account, as it
// does under any other suffix. Refused under the master suffix alone, it confirmed the
// master username to any account holder. That login is the account's own, so its success
// is recorded under the account's key: recorded under the master credential's, every
// account holder could clear the failed guesses at the master password.
func TestManageSieve_MasterUsername_AccountPasswordLogsInWithoutClearingMasterFailures(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	rdb := common.SetupTestDatabase(t)
	account := common.CreateTestAccount(t, rdb)

	masterUser := fmt.Sprintf("masteruser-%d", time.Now().UnixNano())
	const masterPass = "master_secret_pw"

	for _, verb := range masterUsernameVerbs {
		t.Run(verb.name, func(t *testing.T) {
			address := startManageSieveWithMasterUsername(t, rdb, masterUsernameRateLimit(), masterUser, masterPass)

			// Control: the master password logs in, so the block asserted at the end cannot
			// come from a broken master login.
			if resp := verb.probe(t, address, account.Email+"@"+masterUser, masterPass); !strings.HasPrefix(resp, "OK") {
				t.Fatalf("control: master username login must work, got %q", resp)
			}
			other := verb.probe(t, address, account.Email+"@other", account.Password)
			if !strings.HasPrefix(other, "OK") {
				t.Fatalf("the account's own password under another suffix: %q, want a login", other)
			}

			// Two wrong master passwords, one short of the master credential's block.
			for i := 0; i < 2; i++ {
				if resp := verb.probe(t, address, account.Email+"@"+masterUser, fmt.Sprintf("wrong-master-pw-%d", i)); strings.HasPrefix(resp, "OK") {
					t.Fatalf("attempt %d: a wrong master password must not authenticate, got %q", i+1, resp)
				}
			}

			if own := verb.probe(t, address, account.Email+"@"+masterUser, account.Password); own != other {
				t.Errorf("the account's own password under the master suffix: %q, under another suffix: %q: the reply confirms the master username", own, other)
			}

			// The third wrong master password blocks the master credential, unless the
			// account's own login above cleared its failures.
			if resp := verb.probe(t, address, account.Email+"@"+masterUser, "wrong-master-pw-2"); strings.HasPrefix(resp, "OK") {
				t.Fatalf("attempt 3: a wrong master password must not authenticate, got %q", resp)
			}
			if resp := verb.probe(t, address, account.Email+"@"+masterUser, masterPass); strings.HasPrefix(resp, "OK") {
				t.Errorf("the master password still logs in after 3 failed guesses: the account's own login between them cleared the master credential's failures (got %q)", resp)
			}
		})
	}
}
