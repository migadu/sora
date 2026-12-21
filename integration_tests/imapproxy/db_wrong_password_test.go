//go:build integration

package imapproxy_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/integration_tests/common"
)

// TestIMAPProxyDBWrongPasswordCachedForEveryHashScheme covers #342: when the proxy
// authenticates against PostgreSQL (no remote lookup), a wrong password is logged as invalid_password and cached
// as a negative lookup-cache entry whatever scheme the stored hash uses. An SSHA512 or
// SHA512 mismatch used to be taken for a transient database error: logged as
// transient_error and never cached, so every retry went to the database again.
func TestIMAPProxyDBWrongPasswordCachedForEveryHashScheme(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	rdb := common.SetupTestDatabase(t)

	for _, hashType := range []string{"bcrypt", "ssha512", "sha512"} {
		t.Run(hashType, func(t *testing.T) {
			email := fmt.Sprintf("wrong-pw-%s-%d@example.com", hashType, time.Now().UnixNano())
			req := db.CreateAccountRequest{Email: email, Password: "right-password", HashType: hashType, IsPrimary: true}
			if hashType == "sha512" {
				// New passwords are no longer hashed with unsalted SHA-512 (#446): a
				// legacy credential arrives pre-computed.
				req = db.CreateAccountRequest{Email: email, PasswordHash: db.GenerateSHA512Hash("right-password"), IsPrimary: true}
			}
			if _, err := rdb.CreateAccountWithRetry(context.Background(), req); err != nil {
				t.Fatalf("Failed to create %s account: %v", hashType, err)
			}

			logs := common.CaptureLogs(t)
			proxyAddress := common.GetRandomAddress(t)
			// No remote lookup: the database authenticates. No login gets past
			// authentication, so the backend is never dialed.
			proxy := setupIMAPProxyWithLookup(t, rdb, proxyAddress, []string{"127.0.0.1:1"}, "")
			defer proxy.Close()

			for attempt := 1; attempt <= 2; attempt++ {
				c, err := imapclient.DialInsecure(proxyAddress, nil)
				if err != nil {
					t.Fatalf("Failed to dial IMAP proxy: %v", err)
				}
				err = c.Login(email, "wrong-password").Wait()
				c.Close()
				if err == nil {
					t.Fatalf("attempt %d: login with a wrong password succeeded", attempt)
				}
			}

			line := logs.WaitForLine(t, "authentication failed", "method=main_db")
			if !strings.Contains(line, "reason=invalid_password") {
				t.Errorf("wrong password logged as %q, want reason=invalid_password", line)
			}
			// Each refusal is logged before its reply. The second login is answered from the
			// lookup cache, which logs no refusal at this level.
			if lines := logs.Lines("authentication failed", "method=main_db"); len(lines) != 1 {
				t.Errorf("two logins with the same wrong password were refused by the database %d times, want once: the second was not answered from the lookup cache", len(lines))
			}
		})
	}
}
