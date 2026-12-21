package lookupcache

import (
	"testing"
	"time"
)

// InvalidateLogin drops every entry a proxy cached for one submitted login, in any
// +detail spelling and whatever account it names, positive or negative: the login's
// owner may have changed at the lookup service, and its next login must ask again. It
// leaves another server's entries, another token's and another login's.
func TestInvalidateLogin(t *testing.T) {
	c := revocationTestCache(t)
	set := func(server, login string, entry *CacheEntry) { c.Set(server, login, entry) }
	positive := func(actual string, id int64) *CacheEntry {
		return &CacheEntry{AccountID: id, ActualEmail: actual, FromRemoteLookup: true, Result: AuthSuccess}
	}
	set("proxy", "alias@example.org", positive("anna@example.org", 1))
	set("proxy", "Alias+tag@example.org", positive("anna@example.org", 1))
	set("proxy", "alias+other@EXAMPLE.org", &CacheEntry{IsNegative: true, Result: AuthUserNotFound})
	set("proxy", "alias@example.org@Token", positive("token-user@example.org", 2))
	set("proxy", "aliasx@example.org", positive("other@example.org", 3))
	set("other-proxy", "alias@example.org", positive("anna@example.org", 1))

	c.InvalidateLogin("proxy", "ALIAS@example.org")

	for _, gone := range []string{"alias@example.org", "Alias+tag@example.org", "alias+other@EXAMPLE.org"} {
		if _, found := c.Get("proxy", gone); found {
			t.Errorf("%s is still cached", gone)
		}
	}
	for _, kept := range []struct{ server, login string }{
		{"proxy", "alias@example.org@Token"},
		{"proxy", "aliasx@example.org"},
		{"other-proxy", "alias@example.org"},
	} {
		if _, found := c.Get(kept.server, kept.login); !found {
			t.Errorf("%s on %s was dropped", kept.login, kept.server)
		}
	}
}

// CachesAccount tells whether an unexpired positive entry still signs the account in:
// the evidence of a revoked account whose sessions have all ended.
func TestCachesAccount(t *testing.T) {
	c := revocationTestCache(t)
	c.Set("proxy", "alias@example.org", &CacheEntry{AccountID: 7, ActualEmail: "anna@example.org", FromRemoteLookup: true, Result: AuthSuccess})
	c.Set("proxy", "gone@example.org", &CacheEntry{AccountID: 8, Result: AuthSuccess, ExpiresAt: time.Now().Add(-time.Second)})
	c.Set("proxy", "refused@example.org", &CacheEntry{AccountID: 9, Result: AuthFailed})
	for id, want := range map[int64]bool{7: true, 8: false, 9: false, 10: false, 0: false} {
		if got := c.CachesAccount(id); got != want {
			t.Errorf("CachesAccount(%d) = %v, want %v", id, got, want)
		}
	}
	var nilCache *LookupCache
	if nilCache.CachesAccount(7) {
		t.Error("a nil cache caches an account")
	}
}
