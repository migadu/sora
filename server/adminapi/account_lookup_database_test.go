package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

func TestAdminAPIAccountLookupWithDatabase(t *testing.T) {
	rdb := setupAdminAPITestDatabase(t)
	ctx := context.Background()
	primary := fmt.Sprintf("lookup-%d@example.com", time.Now().UnixNano())
	credential := "second-" + primary
	alias := "remote-" + primary // Only the lookup knows this address.
	accountID, err := rdb.CreateAccountWithCredentialsWithRetry(ctx, db.CreateAccountWithCredentialsRequest{
		Credentials: []db.CredentialSpec{
			{Email: primary, Password: "primary-password-1", IsPrimary: true},
			{Email: credential, Password: "second-password-2"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rdb.DeleteAccountWithRetry(ctx, primary); err != nil {
			t.Error(err)
			return
		}
		if err := rdb.HardDeleteAccountWithRetry(ctx, accountID); err != nil {
			t.Error(err)
			return
		}
		if _, err := rdb.FinalizeAccountDeletionsWithRetry(ctx, []int64{accountID}); err != nil {
			t.Error(err)
		}
	})

	tracker := server.NewConnectionTracker("IMAP", "imap", "host", "node1", nil, 0, 0, 0, true)
	t.Cleanup(tracker.Stop)
	// A backend session and a proxy session under each of the database addresses.
	entries := map[int64]string{
		accountID:                                  primary,
		proxy.DeriveAccountIDFromEmail(primary):    primary,
		proxy.DeriveAccountIDFromEmail(credential): credential,
	}
	for id, email := range entries {
		if err := tracker.RegisterConnection(ctx, id, email, "IMAP", "192.0.2.1:50123"); err != nil {
			t.Fatal(err)
		}
	}
	handler := func(t *testing.T, lookup AccountLookup, onSnapshot func()) http.Handler {
		t.Helper()
		s, err := New(rdb, ServerOptions{
			Name: "lookup-db", APIKey: rwKey, AccountLookup: lookup,
			ConnectionTrackers: func() map[string]*server.ConnectionTracker {
				if onSnapshot != nil {
					onSnapshot()
				}
				return map[string]*server.ConnectionTracker{"IMAP-node1": tracker}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return s.setupRoutes()
	}

	for _, tc := range []struct {
		name, address string
		lookup        *fakeAccountLookup
	}{
		{"remote alias resolves to database primary", alias, &fakeAccountLookup{answers: map[string]string{alias: primary}}},
		{"lookup outage falls back to database", primary, &fakeAccountLookup{err: errors.New("lookup down")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := handler(t, tc.lookup, nil)
			sessions := make(map[int64]<-chan struct{})
			for id := range entries {
				ch := tracker.RegisterSession(id)
				t.Cleanup(func() { tracker.UnregisterSession(id, ch) })
				sessions[id] = ch
			}
			rec := serveAdminRequest(t, h, http.MethodGet, "/admin/connections/user/"+tc.address, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("list: %d %s", rec.Code, rec.Body)
			}
			var got struct {
				Connections []ConnectionInfo `json:"connections"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			missing := maps.Clone(entries)
			for _, conn := range got.Connections {
				if want, ok := missing[conn.AccountID]; !ok || want != conn.Email {
					t.Errorf("unexpected connection for %s: %+v", tc.address, conn)
				}
				delete(missing, conn.AccountID)
			}
			if len(missing) > 0 {
				t.Errorf("listing %s missed %v", tc.address, missing)
			}

			rec = serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: tc.address})
			if rec.Code != http.StatusOK {
				t.Fatalf("kick: %d %s", rec.Code, rec.Body)
			}
			// KickUser closes local sessions before it returns.
			for id, ch := range sessions {
				select {
				case <-ch:
				default:
					t.Errorf("kick of %s left session %d (%s) open", tc.address, id, entries[id])
				}
			}
		})
	}

	t.Run("password change invalidates logins after client disconnect", func(t *testing.T) {
		cache := &recordedAdminLookupCache{}
		tracker.SetLookupCache(cache)
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		// The first tracker snapshot starts revocation after the password
		// transaction commits. Simulate a disconnect exactly at that point.
		lookup := &fakeAccountLookup{err: errors.New("lookup down")}
		h := handler(t, lookup, cancel)
		req := httptest.NewRequestWithContext(reqCtx, http.MethodPut, "/admin/accounts/"+primary, strings.NewReader(`{"password":"changed-password-3"}`))
		req.Header.Set("Authorization", "Bearer "+rwKey)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("password update: %d %s", rec.Code, rec.Body)
		}
		if reqCtx.Err() != context.Canceled {
			t.Fatal("request was not canceled during revocation")
		}
		if len(lookup.asked) != 0 {
			t.Errorf("password change waited for a remote lookup of %v", lookup.asked)
		}
		_, hash, err := rdb.GetCredentialForAuthWithRetry(ctx, primary)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.VerifyPassword(hash, "changed-password-3"); err != nil {
			t.Fatalf("password update did not commit: %v", err)
		}
		for id := range entries {
			if !cache.forgot(id) {
				t.Errorf("password changed but cached logins for ID %d were kept", id)
			}
		}
	})
}
