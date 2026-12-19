package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

// An address the database has as a credential of one account, while the remote lookup
// answers it with another account, belongs to two owners: a kick ending the sessions of
// both would end another user's, and one ending a part of them would report success with
// a listed session still open. Both the kick and the listing answer 409 and touch
// nothing. An answer that is a credential of the same account is no conflict.
func TestKickAddressTheDatabaseAndTheLookupGiveToDifferentAccounts(t *testing.T) {
	rdb := setupAdminAPITestDatabase(t)
	ctx := context.Background()
	suffix := time.Now().UnixNano()
	local := fmt.Sprintf("local-%d@example.com", suffix)
	localSecond := "second-" + local
	remote := fmt.Sprintf("remote-%d@example.com", suffix)
	create := func(credentials ...string) int64 {
		t.Helper()
		specs := []db.CredentialSpec{{Email: credentials[0], Password: "test-password-1", IsPrimary: true}}
		for _, c := range credentials[1:] {
			specs = append(specs, db.CredentialSpec{Email: c, Password: "test-password-1"})
		}
		id, err := rdb.CreateAccountWithCredentialsWithRetry(ctx, db.CreateAccountWithCredentialsRequest{Credentials: specs})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := rdb.DeleteAccountWithRetry(ctx, credentials[0]); err != nil {
				t.Error(err)
				return
			}
			if err := rdb.HardDeleteAccountWithRetry(ctx, id); err != nil {
				t.Error(err)
				return
			}
			if _, err := rdb.FinalizeAccountDeletionsWithRetry(ctx, []int64{id}); err != nil {
				t.Error(err)
			}
		})
		return id
	}
	localID, remoteID := create(local, localSecond), create(remote)

	tracker := server.NewConnectionTracker("IMAP", "imap", "host", "node1", nil, 0, 0, 0, true)
	t.Cleanup(tracker.Stop)
	sessions := map[string]<-chan struct{}{}
	for name, entry := range map[string]struct {
		id      int64
		address string
	}{
		"local backend":  {localID, local},
		"remote backend": {remoteID, remote},
		"remote proxy":   {proxy.DeriveAccountIDFromEmail(remote), remote},
	} {
		if err := tracker.RegisterConnection(ctx, entry.id, entry.address, "IMAP", "192.0.2.1:50123"); err != nil {
			t.Fatal(err)
		}
		sessions[name] = tracker.RegisterSession(entry.id)
	}
	handler := func(answer string) http.Handler {
		s, err := New(rdb, ServerOptions{
			Name: "conflict", APIKey: rwKey, AccountLookup: &fakeAccountLookup{answers: map[string]string{local: answer}},
			ConnectionTrackers: func() map[string]*server.ConnectionTracker {
				return map[string]*server.ConnectionTracker{"IMAP-node1": tracker}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return s.setupRoutes()
	}

	h := handler(remote)
	if rec := serveAdminRequest(t, h, http.MethodGet, "/admin/connections/user/"+local, nil); rec.Code != http.StatusConflict {
		t.Errorf("listing: %d %s, want 409", rec.Code, rec.Body)
	}
	if rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: local}); rec.Code != http.StatusConflict {
		t.Fatalf("kick: %d %s, want 409", rec.Code, rec.Body)
	}
	for name, session := range sessions {
		if isClosed(session) {
			t.Errorf("the conflicting kick ended the %s session", name)
		}
	}

	// The lookup answering another credential of the same account is one owner.
	h = handler(localSecond)
	if rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: local}); rec.Code != http.StatusOK {
		t.Fatalf("kick: %d %s, want 200", rec.Code, rec.Body)
	}
	if !isClosed(sessions["local backend"]) {
		t.Error("the account's backend session stayed open")
	}
	if isClosed(sessions["remote backend"]) || isClosed(sessions["remote proxy"]) {
		t.Error("another account's session was ended")
	}
}
