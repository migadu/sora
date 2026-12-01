//go:build integration

package userapi

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/server/userapi"
)

// signTestToken signs a token with the test server's own secret and issuer, as a
// server sharing them would (named pools share one jwt_secret and token_issuer).
func signTestToken(t *testing.T, email string, accountID int64) string {
	t.Helper()
	now := time.Now()
	claims := userapi.JWTClaims{
		Email:     email,
		AccountID: accountID,
		AuthEpoch: now.Unix(),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "test-issuer",
			Subject:   email,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("test-secret-key-for-testing-only"))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return token
}

// withToken sends one request carrying token and returns the status and the body.
func (tc *TestContext) withToken(t *testing.T, token, method, path, body string) (int, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, tc.Server.URL+path, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := tc.HTTPClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

// TestTokenBoundToLocalAccount covers every protected route's use of a token's
// account_id: account IDs are local to one database, so a token is honoured only when
// its address is a credential of that same account in this server's database. A token
// from another pool's database (same secret and issuer, its own numbering) names the
// user by address and some account by number; here the number is another local
// account's. It must be refused 401, and must neither read nor write that account.
func TestTokenBoundToLocalAccount(t *testing.T) {
	tc := setupTestServer(t)
	ctx := context.Background()

	acctA := common.CreateTestAccount(t, tc.RDB)
	acctB := common.CreateTestAccount(t, tc.RDB)
	idA, err := tc.RDB.GetAccountIDByAddressWithRetry(ctx, acctA.Email)
	if err != nil {
		t.Fatalf("account A id: %v", err)
	}
	idB, err := tc.RDB.GetAccountIDByAddressWithRetry(ctx, acctB.Email)
	if err != nil {
		t.Fatalf("account B id: %v", err)
	}
	if idA == idB {
		t.Fatalf("accounts A and B share id %d", idA)
	}
	secretB := fmt.Sprintf("PrivateToB-%d", time.Now().UnixNano())
	if err := tc.RDB.CreateMailboxWithRetry(ctx, idB, secretB, nil); err != nil {
		t.Fatalf("create mailbox on B: %v", err)
	}

	assertRefused := func(t *testing.T, token string) {
		t.Helper()
		status, body := tc.withToken(t, token, "GET", "/user/mailboxes", "")
		if status != http.StatusUnauthorized || strings.Contains(body, secretB) {
			t.Fatalf("GET /user/mailboxes: status %d, body %s; want 401 without B's mailboxes", status, body)
		}
		planted := fmt.Sprintf("Planted-%d", time.Now().UnixNano())
		status, body = tc.withToken(t, token, "POST", "/user/mailboxes", fmt.Sprintf(`{"name":%q}`, planted))
		if status != http.StatusUnauthorized {
			t.Fatalf("POST /user/mailboxes: status %d, body %s; want 401", status, body)
		}
		if _, err := tc.RDB.GetMailboxByNameWithRetry(ctx, idB, planted); err == nil {
			t.Fatalf("POST /user/mailboxes created %q in account B", planted)
		}
	}

	t.Run("AddressOfAWithIDOfB", func(t *testing.T) {
		assertRefused(t, signTestToken(t, acctA.Email, idB))
	})

	t.Run("UnknownAddressWithIDOfB", func(t *testing.T) {
		assertRefused(t, signTestToken(t, fmt.Sprintf("moved-%d@example.com", time.Now().UnixNano()), idB))
	})

	t.Run("NonPositiveAccountID", func(t *testing.T) {
		assertRefused(t, signTestToken(t, acctB.Email, 0))
	})

	t.Run("BoundTokenStillWorks", func(t *testing.T) {
		for name, token := range map[string]string{
			"signed": signTestToken(t, acctB.Email, idB),
			"login":  tc.loginFor(t, acctB.Email, acctB.Password),
		} {
			status, body := tc.withToken(t, token, "GET", "/user/mailboxes", "")
			if status != http.StatusOK || !strings.Contains(body, secretB) {
				t.Fatalf("%s token of B: status %d, body %s; want 200 listing %s", name, status, body, secretB)
			}
		}
	})

	t.Run("DeletedAccount", func(t *testing.T) {
		acctC := common.CreateTestAccount(t, tc.RDB)
		token := tc.loginFor(t, acctC.Email, acctC.Password)
		if status, body := tc.withToken(t, token, "GET", "/user/mailboxes", ""); status != http.StatusOK {
			t.Fatalf("before delete: status %d, body %s; want 200", status, body)
		}
		if err := tc.RDB.DeleteAccountWithRetry(ctx, acctC.Email); err != nil {
			t.Fatalf("delete account C: %v", err)
		}
		if status, body := tc.withToken(t, token, "GET", "/user/mailboxes", ""); status != http.StatusUnauthorized {
			t.Fatalf("after delete: status %d, body %s; want 401", status, body)
		}
	})
}
