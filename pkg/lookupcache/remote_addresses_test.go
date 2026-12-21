package lookupcache

import (
	"slices"
	"testing"
	"time"

	"github.com/migadu/sora/server"
)

func TestCachedRemoteAddresses(t *testing.T) {
	c := revocationTestCache(t)
	tracker := server.NewProxyConnectionTracker("IMAP", "proxy", "host", "instance", nil, 0, 0, 0, false)
	t.Cleanup(tracker.Stop)
	const alias = "alias@example.org@Token@X"
	if got := tracker.CachedRemoteAddresses(alias); len(got) != 0 {
		t.Fatalf("addresses without a cache = %v", got)
	}
	tracker.SetLookupCache(c)

	// More than one spelling can be cached across a change at the lookup service.
	store := func(name, login, actual string) {
		c.Set(name, login, &CacheEntry{FromRemoteLookup: true, Result: AuthSuccess, ActualEmail: actual})
	}
	store("proxy", "Alias@EXAMPLE.org@Token@X", "first@example.org")
	store("proxy", " alias@example.org@Token@X ", "first@example.org")
	store("proxy", "ALIAS@example.org@Token@X", "second@example.org")
	store("other-proxy", alias, "elsewhere@example.org")
	store("proxy", "alias@example.org@Token@x", "different-token@example.org")
	store("proxy", "alias@example.org", "no-token@example.org")
	store("proxy", "alias+tag@example.org@Token@X", "detail@example.org")
	store("proxy", "alias@example.net@Token@X", "other-domain@example.org")
	store("proxy", "another@example.org@Token@X", "other-login@example.org")
	store("proxy", "aLias@example.org@Token@X", " ")
	c.Set("proxy", "Alias@example.org@Token@X", &CacheEntry{
		FromRemoteLookup: true, ActualEmail: "expired@example.org", ExpiresAt: time.Now().Add(-time.Second),
	})
	c.Set("proxy", "AlIas@example.org@Token@X", &CacheEntry{
		FromRemoteLookup: true, ActualEmail: "negative@example.org", IsNegative: true,
	})
	c.Set("proxy", "AliAs@example.org@Token@X", &CacheEntry{
		FromRemoteLookup: true, ActualEmail: "refused@example.org", Result: AuthFailed,
	})
	c.Set("proxy", alias, &CacheEntry{ActualEmail: "local@example.org"})

	generation := c.Generation()
	hits, misses, size, _ := c.GetStats()
	got := tracker.CachedRemoteAddresses(alias)
	slices.Sort(got)
	// A +detail spelling is the same login: the lookup is asked without it
	// (MasterAddress), so a proxy signs it in as the same user. A different token is not.
	if !slices.Equal(got, []string{"detail@example.org", "first@example.org", "second@example.org"}) {
		t.Errorf("cached addresses for %s = %v", alias, got)
	}
	if h, m, n, _ := c.GetStats(); hits != h || misses != m || size != n || c.Generation() != generation {
		t.Error("reading cached mappings changed cache statistics or invalidated a login")
	}

	store("proxy", "User@bücher.example", "account@example.org")
	if got := tracker.CachedRemoteAddresses("user@xn--bcher-kva.example"); !slices.Equal(got, []string{"account@example.org"}) {
		t.Errorf("cached addresses for international domain = %v", got)
	}
	c.Suspend()
	if got := tracker.CachedRemoteAddresses(alias); len(got) != 0 {
		t.Errorf("suspended cache returned %v", got)
	}
}
