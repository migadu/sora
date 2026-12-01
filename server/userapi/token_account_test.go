package userapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/consts"
)

// acceptTokensFor makes s, built without a database, resolve email to accountID as
// its database would, so that a token for that account passes jwtAuthMiddleware. Any
// other address is unknown.
func acceptTokensFor(s *Server, email string, accountID int64) {
	s.credentialEpoch = func(_ context.Context, address string) (int64, time.Time, error) {
		if address != email {
			return 0, time.Time{}, consts.ErrUserNotFound
		}
		return accountID, time.Unix(1, 0), nil
	}
}

// jwtAuthMiddleware binds every token to the account its address names in this
// server's database (tokenAccount): a token whose account ID is another account's, or
// whose address is unknown, is refused 401; a database that cannot answer, or no
// database at all, is 503 and never lets the token through unbound. The handler sees
// the canonical address and the verified account ID.
func TestJWTAuthMiddleware_BindsTokenToLocalAccount(t *testing.T) {
	s, err := New(nil, ServerOptions{Name: "token-account", JWTSecret: "token-account-test-secret-32-bytes!!"})
	if err != nil {
		t.Fatal(err)
	}

	type seen struct {
		email     string
		accountID int64
	}
	var got *seen
	handler := s.jwtAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := getAccountIDFromContext(r.Context())
		email, _ := r.Context().Value(contextKeyEmail).(string)
		got = &seen{email: email, accountID: id}
		w.WriteHeader(http.StatusOK)
	}))
	do := func(email string, accountID int64) int {
		t.Helper()
		token, _, err := s.generateToken(email, accountID, 1)
		if err != nil {
			t.Fatal(err)
		}
		got = nil
		r := httptest.NewRequest(http.MethodGet, "/user/mailboxes", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK && got != nil {
			t.Fatalf("handler ran for a refused token (status %d)", w.Code)
		}
		if w.Code == http.StatusUnauthorized && !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Errorf("401 without the invalid_token challenge: %q", w.Header().Get("WWW-Authenticate"))
		}
		return w.Code
	}

	// No database: fail closed, never skip the binding.
	if code := do("user@example.com", 7); code != http.StatusServiceUnavailable {
		t.Fatalf("no database: status %d, want 503", code)
	}

	acceptTokensFor(s, "user@example.com", 7)
	if code := do(" User@Example.com ", 7); code != http.StatusOK {
		t.Fatalf("bound token: status %d, want 200", code)
	}
	if got.email != "user@example.com" || got.accountID != 7 {
		t.Fatalf("handler saw %+v, want user@example.com / 7", *got)
	}

	for _, tc := range []struct {
		name      string
		email     string
		accountID int64
	}{
		{"another account's ID", "user@example.com", 8},
		{"unknown address", "other@example.com", 7},
		{"zero ID", "user@example.com", 0},
		{"negative ID", "user@example.com", -7},
		{"address with suffix", "user@example.com@admin", 7},
		{"not an address", "user", 7},
	} {
		if code := do(tc.email, tc.accountID); code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", tc.name, code)
		}
	}

	s.credentialEpoch = func(context.Context, string) (int64, time.Time, error) {
		return 0, time.Time{}, errors.New("database unavailable")
	}
	if code := do("user@example.com", 7); code != http.StatusServiceUnavailable {
		t.Fatalf("database error: status %d, want 503", code)
	}
}
