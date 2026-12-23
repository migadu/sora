package userapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/consts"
)

// acceptTokensFor makes s, built without a database, resolve email to accountID as
// its database would, in both lookups (the read pool for requests, the primary for
// refresh), so that a token for that account passes jwtAuthMiddleware and refresh when
// its auth_epoch is 1 or later. Any other address is unknown.
func acceptTokensFor(s *Server, email string, accountID int64) {
	lookup := func(_ context.Context, address string) (int64, time.Time, error) {
		if address != email {
			return 0, time.Time{}, consts.ErrUserNotFound
		}
		return accountID, time.Unix(1, 0), nil
	}
	s.activeAccountID, s.credentialEpoch = lookup, lookup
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

	s.activeAccountID = func(context.Context, string) (int64, time.Time, error) {
		return 0, time.Time{}, errors.New("database unavailable")
	}
	if code := do("user@example.com", 7); code != http.StatusServiceUnavailable {
		t.Fatalf("database error: status %d, want 503", code)
	}
}

// The per-request binding reads the read pool (activeAccountID, a replica when one is
// configured) so that requests do not depend on the primary; refresh, the revocation
// gate, reads the primary (credentialEpoch). Each path must use its own lookup and
// never the other's, and both must bound the lookup by tokenAccountTimeout, below the
// server's writeTimeout, so that a hung database is a 503 the client still receives.
func TestTokenAccount_RequestReadsReplicaRefreshReadsPrimary(t *testing.T) {
	s, err := New(nil, ServerOptions{Name: "token-account-lookups", JWTSecret: "token-account-test-secret-32-bytes!!"})
	if err != nil {
		t.Fatal(err)
	}
	if tokenAccountTimeout >= writeTimeout {
		t.Fatalf("tokenAccountTimeout %v must stay below writeTimeout %v", tokenAccountTimeout, writeTimeout)
	}
	checkDeadline := func(ctx context.Context, path string) {
		t.Helper()
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > tokenAccountTimeout {
			t.Errorf("%s lookup ran without the tokenAccountTimeout bound (deadline %v, set %v)", path, deadline, ok)
		}
	}

	var replicaCalls, primaryCalls int
	s.activeAccountID = func(ctx context.Context, address string) (int64, time.Time, error) {
		replicaCalls++
		checkDeadline(ctx, "request")
		if address != "user@example.com" {
			return 0, time.Time{}, consts.ErrUserNotFound
		}
		return 7, time.Unix(100, 0), nil
	}
	s.credentialEpoch = func(ctx context.Context, address string) (int64, time.Time, error) {
		primaryCalls++
		checkDeadline(ctx, "refresh")
		if address != "user@example.com" {
			return 0, time.Time{}, consts.ErrUserNotFound
		}
		return 7, time.Unix(100, 0), nil
	}

	handlerRuns := 0
	handler := s.jwtAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerRuns++
		w.WriteHeader(http.StatusOK)
	}))
	request := func(ctx context.Context, email string, accountID int64) int {
		t.Helper()
		token, _, err := s.generateToken(email, accountID, 100)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "/user/mailboxes", nil).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	refresh := func(email string, accountID int64) int {
		t.Helper()
		token, _, err := s.generateToken(email, accountID, 100)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(RefreshTokenRequest{Token: token})
		r := httptest.NewRequest(http.MethodPost, "/user/auth/refresh", bytes.NewReader(body))
		w := httptest.NewRecorder()
		s.handleRefreshToken(w, r)
		return w.Code
	}

	// A protected request: the replica lookup only.
	if code := request(context.Background(), "user@example.com", 7); code != http.StatusOK {
		t.Fatalf("bound request: status %d, want 200", code)
	}
	if replicaCalls != 1 || primaryCalls != 0 || handlerRuns != 1 {
		t.Fatalf("bound request: replica %d, primary %d lookups, handler ran %d times; want 1, 0, 1", replicaCalls, primaryCalls, handlerRuns)
	}
	// Refused requests: 401, and the handler never runs.
	if code := request(context.Background(), "user@example.com", 8); code != http.StatusUnauthorized {
		t.Fatalf("another account's ID: status %d, want 401", code)
	}
	if code := request(context.Background(), "other@example.com", 7); code != http.StatusUnauthorized {
		t.Fatalf("unknown address: status %d, want 401", code)
	}
	if replicaCalls != 3 || primaryCalls != 0 || handlerRuns != 1 {
		t.Fatalf("refused requests: replica %d, primary %d lookups, handler ran %d times; want 3, 0, 1", replicaCalls, primaryCalls, handlerRuns)
	}

	// Refresh: the primary lookup only, and the same refusals.
	if code := refresh("user@example.com", 7); code != http.StatusOK {
		t.Fatalf("bound refresh: status %d, want 200", code)
	}
	if code := refresh("user@example.com", 8); code != http.StatusUnauthorized {
		t.Fatalf("refresh with another account's ID: status %d, want 401", code)
	}
	if replicaCalls != 3 || primaryCalls != 2 {
		t.Fatalf("refresh: replica %d, primary %d lookups; want 3, 2", replicaCalls, primaryCalls)
	}

	// A client that went away while the lookup ran: no handler, still no 200.
	ctx, cancel := context.WithCancel(context.Background())
	s.activeAccountID = func(context.Context, string) (int64, time.Time, error) {
		cancel()
		return 0, time.Time{}, context.Canceled
	}
	if code := request(ctx, "user@example.com", 7); code != http.StatusServiceUnavailable {
		t.Fatalf("canceled request: status %d, want 503", code)
	}
	if handlerRuns != 1 {
		t.Fatalf("handler ran for a canceled request")
	}
}

// A password change stops the tokens issued before it at their next request, not only at
// their next refresh. The request compares the token's auth_epoch with the epoch the read
// pool returns: an older token, or one without the claim, is refused as an expired one is,
// while a token newer than a lagging replica (its login read the primary) is accepted.
func TestJWTAuthMiddleware_RefusesTokenOlderThanPassword(t *testing.T) {
	s, err := New(nil, ServerOptions{Name: "token-epoch", JWTSecret: "token-epoch-test-secret-32-bytes-long"})
	if err != nil {
		t.Fatal(err)
	}
	s.activeAccountID = func(context.Context, string) (int64, time.Time, error) {
		return 7, time.Unix(200, 0), nil
	}
	s.credentialEpoch = func(context.Context, string) (int64, time.Time, error) {
		t.Error("a request read the credential from the primary")
		return 0, time.Time{}, errors.New("not for requests")
	}

	for _, tc := range []struct {
		name       string
		tokenEpoch int64
		want       int
	}{
		{"password changed since", 100, http.StatusUnauthorized},
		{"one second older", 199, http.StatusUnauthorized},
		{"no auth_epoch claim", 0, http.StatusUnauthorized},
		{"current password", 200, http.StatusOK},
		{"newer than the replica", 300, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, _, err := s.generateToken("user@example.com", 7, tc.tokenEpoch)
			if err != nil {
				t.Fatal(err)
			}
			ran := false
			handler := s.jwtAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				ran = true
				w.WriteHeader(http.StatusOK)
			}))
			r := httptest.NewRequest(http.MethodGet, "/user/mailboxes", nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)

			if w.Code != tc.want || ran != (tc.want == http.StatusOK) {
				t.Fatalf("status %d (handler ran: %v), want %d", w.Code, ran, tc.want)
			}
			if tc.want == http.StatusUnauthorized && !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
				t.Errorf("401 without the invalid_token challenge: %q", w.Header().Get("WWW-Authenticate"))
			}
		})
	}
}
