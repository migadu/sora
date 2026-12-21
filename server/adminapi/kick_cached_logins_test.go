package adminapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/migadu/sora/pkg/lookupcache"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

// cachingProxy is a proxy's tracker with its lookup cache, as a proxy server wires them.
func cachingProxy(t *testing.T, protocol string) (*server.ConnectionTracker, *lookupcache.LookupCache) {
	t.Helper()
	name := protocol + "-proxy"
	tracker := server.NewProxyConnectionTracker(protocol, name, "host", name, nil, 0, 0, 0, false)
	t.Cleanup(tracker.Stop)
	cache := lookupcache.New(protocol, name, 5*time.Minute, time.Minute, 100, time.Minute, 30*time.Second)
	t.Cleanup(func() { cache.Stop(context.Background()) })
	tracker.SetLookupCache(cache)
	return tracker, cache
}

func cachedLogin(account string) *lookupcache.CacheEntry {
	return &lookupcache.CacheEntry{
		AccountID: proxy.DeriveAccountIDFromEmail(account), ActualEmail: account, FromRemoteLookup: true,
		Result: lookupcache.AuthSuccess, PasswordDigest: lookupcache.NewPasswordDigest("previous-password"),
	}
}

func kickHandler(t *testing.T, lookup AccountLookup, trackers map[string]*server.ConnectionTracker) http.Handler {
	t.Helper()
	s, err := New(nil, ServerOptions{
		Name: "no-db", APIKey: rwKey, AccountLookup: lookup,
		ConnectionTrackers: func() map[string]*server.ConnectionTracker { return trackers },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s.setupRoutes()
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// A kick drops the cached logins of the address it names, whichever account they name:
// an alias the lookup service has moved to another account keeps no login to the old
// one through a proxy's cache. Its new owner's sessions end; the old owner, whose
// sessions cannot be told apart from those it opened under its own address, is kicked
// by its own address.
func TestKickDropsCachedLoginsOfAMovedAlias(t *testing.T) {
	const alias, anna, beth = "alias@example.org", "anna@example.org", "beth@example.org"
	tracker, cache := cachingProxy(t, "IMAP")
	cache.Set("IMAP-proxy", alias, cachedLogin(anna))
	cache.Set("IMAP-proxy", "alias+list@example.org", cachedLogin(anna))
	bethID := proxy.DeriveAccountIDFromEmail(beth)
	if err := tracker.RegisterConnection(context.Background(), bethID, beth, "IMAP", "192.0.2.1:50000"); err != nil {
		t.Fatal(err)
	}
	session := tracker.RegisterSession(bethID)

	h := kickHandler(t, &fakeAccountLookup{answers: map[string]string{alias: beth}}, map[string]*server.ConnectionTracker{"IMAP-proxy": tracker})
	if rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: alias}); rec.Code != http.StatusOK {
		t.Fatalf("kick: %d %s", rec.Code, rec.Body)
	}
	for _, login := range []string{alias, "alias+list@example.org"} {
		if _, found := cache.Get("IMAP-proxy", login); found {
			t.Errorf("the cached login of %s to the previous owner survived the kick", login)
		}
	}
	if !isClosed(session) {
		t.Error("the current owner's session stayed open")
	}
}

// A revoked account whose sessions have all ended can still be signed in to from a
// proxy's cache, under an alias. Kicking it by its own address finds it there and drops
// those logins.
func TestKickRevokedAccountWithoutSessionsDropsCachedAliasLogins(t *testing.T) {
	const alias, anna = "alias@example.org", "anna@example.org"
	tracker, cache := cachingProxy(t, "IMAP")
	cache.Set("IMAP-proxy", alias, cachedLogin(anna))

	h := kickHandler(t, &fakeAccountLookup{result: proxy.AuthFailed}, map[string]*server.ConnectionTracker{"IMAP-proxy": tracker})
	if rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: anna}); rec.Code != http.StatusOK {
		t.Fatalf("kick: %d %s", rec.Code, rec.Body)
	}
	if _, found := cache.Get("IMAP-proxy", alias); found {
		t.Error("a login cached for the revoked account survived the kick")
	}

	// With nothing cached and nothing tracked, there is still no account to kick.
	if rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: anna}); rec.Code != http.StatusInternalServerError {
		t.Errorf("kick of an unknown account: %d %s, want 500", rec.Code, rec.Body)
	}
}

// A login cached under a +detail spelling is the same login: the lookup is asked without
// the detail. A kick of the plain address, after the lookup refuses it, finds the account
// through that login and ends its session.
func TestKickRefusedAliasFindsDetailSpelling(t *testing.T) {
	const anna = "anna@example.org"
	tracker, cache := cachingProxy(t, "IMAP")
	cache.Set("IMAP-proxy", "alias+tag@example.org", cachedLogin(anna))
	id := proxy.DeriveAccountIDFromEmail(anna)
	if err := tracker.RegisterConnection(context.Background(), id, anna, "IMAP", "192.0.2.1:50000"); err != nil {
		t.Fatal(err)
	}
	session := tracker.RegisterSession(id)

	h := kickHandler(t, &fakeAccountLookup{result: proxy.AuthFailed}, map[string]*server.ConnectionTracker{"IMAP-proxy": tracker})
	if rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: "alias@example.org"}); rec.Code != http.StatusOK {
		t.Fatalf("kick: %d %s", rec.Code, rec.Body)
	}
	if !isClosed(session) {
		t.Error("the session signed in through alias+tag stayed open")
	}
	if _, found := cache.Get("IMAP-proxy", "alias+tag@example.org"); found {
		t.Error("the cached alias+tag login survived the kick")
	}
}

// Addresses compare in lower case, as account IDs are derived, never case-folded:
// "σ@example.org" and "ς@example.org" are two accounts. An alias cached for each on two
// proxies is ambiguous: 409, and neither is kicked.
func TestKickAliasCachedForTwoCaseFoldedAccountsIsAmbiguous(t *testing.T) {
	const alias = "alias@example.org"
	trackers := map[string]*server.ConnectionTracker{}
	var sessions []<-chan struct{}
	for protocol, account := range map[string]string{"IMAP": "σ@example.org", "POP3": "ς@example.org"} {
		tracker, cache := cachingProxy(t, protocol)
		trackers[protocol+"-proxy"] = tracker
		cache.Set(protocol+"-proxy", alias, cachedLogin(account))
		id := proxy.DeriveAccountIDFromEmail(account)
		if err := tracker.RegisterConnection(context.Background(), id, account, protocol, "192.0.2.1:50000"); err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, tracker.RegisterSession(id))
	}

	h := kickHandler(t, &fakeAccountLookup{result: proxy.AuthFailed}, trackers)
	if rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: alias}); rec.Code != http.StatusConflict {
		t.Fatalf("kick: %d %s, want 409", rec.Code, rec.Body)
	}
	for _, session := range sessions {
		if isClosed(session) {
			t.Error("an ambiguous alias ended a session")
		}
	}
	if rec := serveAdminRequest(t, h, http.MethodGet, "/admin/connections/user/"+alias, nil); rec.Code != http.StatusConflict {
		t.Errorf("listing: %d %s, want 409", rec.Code, rec.Body)
	}
}
