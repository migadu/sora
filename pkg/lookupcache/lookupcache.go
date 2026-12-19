package lookupcache

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/server"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/singleflight"
)

// AuthResult represents the result of an authentication attempt
type AuthResult int

const (
	AuthSuccess AuthResult = iota
	AuthFailed
	AuthUserNotFound
	AuthInvalidPassword
	AuthUnavailable
)

// CacheEntry represents a cached authentication and routing result
type CacheEntry struct {
	// Authentication data
	AccountID      int64
	HashedPassword string // Stored password hash from database (for backend auth)
	// PasswordDigest identifies the password this entry was created with, so a
	// later login can tell "same password" from "different password" without a
	// database round trip. Keyed and salted - see PasswordDigest.
	PasswordDigest PasswordDigest
	ActualEmail    string // Resolved email address (different from cache key if token-based auth)

	// Routing data (for proxy)
	ServerAddress                         string
	PoolName                              string // Named backend pool the lookup answered with (empty = default pool)
	RemoteTLS                             bool
	RemoteTLSUseStartTLS                  bool
	RemoteTLSVerify                       bool
	RemoteUseProxyProtocol                bool
	RemoteUseIDCommand                    bool
	RemoteSkipForwardingWithProxyProtocol bool // Explicitly omit ID/XCLIENT only when this leg sends PROXY (IMAP/POP3).
	RemoteUseXCLIENT                      bool
	RemoteUseUTF8                         bool // POP3: mirror a client's pre-auth UTF8 to the backend

	// Metadata
	Result           AuthResult
	FromRemoteLookup bool // True if this came from remotelookup API
	CreatedAt        time.Time
	ExpiresAt        time.Time
	IsNegative       bool
}

// cacheItem is what the cache holds per key: its own copy of the entry and the
// entry's links in the expiry queue of its class.
type cacheItem struct {
	entry      CacheEntry
	key        string
	prev, next *cacheItem
}

// expiryQueue is a doubly linked list of cache items in ExpiresAt order,
// earliest first.
type expiryQueue struct {
	front, back *cacheItem
}

// push links it into the queue in ExpiresAt order. Entries stamped with the
// class TTL under the cache lock expire no earlier than any entry queued
// before them, so they go straight to the back; only an entry that brings its
// own ExpiresAt (Set, GetOrFetch) walks back from there to its place.
func (q *expiryQueue) push(it *cacheItem) {
	prev := q.back
	for prev != nil && it.entry.ExpiresAt.Before(prev.entry.ExpiresAt) {
		prev = prev.prev
	}
	it.prev = prev
	if prev != nil {
		it.next = prev.next
		prev.next = it
	} else {
		it.next = q.front
		q.front = it
	}
	if it.next != nil {
		it.next.prev = it
	} else {
		q.back = it
	}
}

// unlink removes it from the queue.
func (q *expiryQueue) unlink(it *cacheItem) {
	if it.prev != nil {
		it.prev.next = it.next
	} else {
		q.front = it.next
	}
	if it.next != nil {
		it.next.prev = it.prev
	} else {
		q.back = it.prev
	}
	it.prev, it.next = nil, nil
}

// LookupCache provides in-memory caching for authentication results
type LookupCache struct {
	mu         sync.RWMutex
	entries    map[string]*cacheItem
	generation uint64 // invalidation/suspension fence for in-flight fills
	suspended  bool
	// positive and negative queue the entries of each TTL class in expiry
	// order, so the entry that expires first is at one of their fronts.
	positive, negative expiryQueue

	positiveTTL     time.Duration
	negativeTTL     time.Duration
	maxSize         int
	cleanupInterval time.Duration
	stopCleanup     chan struct{}
	cleanupStopped  chan struct{}
	stopped         bool // Track if Stop() has been called

	// Revalidation window for password change detection
	positiveRevalidationWindow time.Duration

	// Singleflight prevents thundering herd on cache miss
	sfGroup singleflight.Group

	// Metrics
	hits   uint64
	misses uint64
	// This cache's series of the per-cache gauges.
	entriesGauge prometheus.Gauge
	hitRateGauge prometheus.Gauge

	// Cleanup counter for periodic memory reporting
	cleanupCounter uint64
}

// New creates a new authentication cache instance for the server named serverName
// of type protocol ("imap", "imap_proxy", "userapi", ...), which label its gauges.
func New(protocol, serverName string, positiveTTL, negativeTTL time.Duration, maxSize int, cleanupInterval time.Duration, positiveRevalidationWindow time.Duration) *LookupCache {
	if maxSize <= 0 {
		maxSize = 10000
	}
	if cleanupInterval <= 0 {
		cleanupInterval = 5 * time.Minute
	}
	if positiveRevalidationWindow <= 0 {
		positiveRevalidationWindow = 30 * time.Second
	}

	cache := &LookupCache{
		entries:                    make(map[string]*cacheItem),
		positiveTTL:                positiveTTL,
		negativeTTL:                negativeTTL,
		maxSize:                    maxSize,
		cleanupInterval:            cleanupInterval,
		positiveRevalidationWindow: positiveRevalidationWindow,
		stopCleanup:                make(chan struct{}),
		cleanupStopped:             make(chan struct{}),
		entriesGauge:               metrics.LookupCacheEntriesTotal.WithLabelValues(protocol, serverName),
		hitRateGauge:               metrics.LookupCacheHitRate.WithLabelValues(protocol, serverName),
	}

	// Start background cleanup goroutine
	go cache.cleanupLoop()

	// Note: Logging is handled by the caller (server) for better context
	return cache
}

// verifyPassword is a seam so tests can drive the verification step; production
// always uses db.VerifyPassword (bcrypt/SSHA512).
var verifyPassword = db.VerifyPassword

// IsOld checks if a cache entry is older than the given duration
func (e *CacheEntry) IsOld(duration time.Duration) bool {
	return time.Since(e.CreatedAt) > duration
}

// Authenticate attempts to authenticate using cached data
// Returns:
//   - (accountID, true, nil) on cache hit with successful authentication
//   - (0, false, nil) if not in cache or needs revalidation (caller should check database);
//     a fresh positive entry the password does not match is dropped first
//   - (0, false, error) on cached authentication failure (caller should NOT check database)
//
// Uses password-aware revalidation to detect password changes while preventing rapid brute force attempts
func (c *LookupCache) Authenticate(address, password string) (accountID int64, found bool, err error) {
	if c == nil {
		return 0, false, nil
	}
	// Copy the entry and release the lock before doing any expensive work, the same
	// way Get/GetOrFetch do. Password verification below is bcrypt (~180ms at cost
	// 12); holding the read lock across it makes every cache write wait it out, and
	// Go's RWMutex parks new readers behind a waiting writer - convoying the whole
	// auth path on exactly the reconnect storm this cache exists to absorb.
	c.mu.RLock()
	cached, exists := c.entries[address]
	exists = exists && !c.suspended
	generation := c.generation
	var entry CacheEntry
	if exists {
		entry = cached.entry
	}
	c.mu.RUnlock()

	if !exists {
		atomic.AddUint64(&c.misses, 1)
		metrics.LookupCacheMissesTotal.Inc()
		return 0, false, nil
	}

	// Check if expired
	if time.Now().After(entry.ExpiresAt) {
		atomic.AddUint64(&c.misses, 1)
		metrics.LookupCacheMissesTotal.Inc()
		return 0, false, nil
	}

	atomic.AddUint64(&c.hits, 1)
	metrics.LookupCacheHitsTotal.Inc()

	// Handle negative cache entries (failed authentication)
	if entry.Result != AuthSuccess {
		// ALWAYS allow revalidation for negative entries, regardless of password match
		// This is critical because:
		// 1. User might not have existed when first cached, but could be created later
		// 2. User's password might have been wrong, but could be changed to match what they tried
		// 3. We rely on the negative TTL (typically 1 minute) to expire stale failures
		// 4. Brute force protection is handled by protocol-level rate limiting
		//
		// Because the outcome is unconditional, negative entries carry no password
		// digest at all (see SetFailure).
		logger.Debug("Auth cache: negative entry revalidation allowed", "address", address, "age", time.Since(entry.CreatedAt))
		return 0, false, nil
	}

	// Positive cache entry - successful authentication previously cached.
	// The age check comes first because an old entry revalidates whatever the
	// password is, so there is no point deriving a digest for it.
	if entry.IsOld(c.positiveRevalidationWindow) {
		// Entry is old - revalidate with database to detect password changes
		logger.Debug("Auth cache: positive entry revalidation needed (entry too old)", "address", address, "age", time.Since(entry.CreatedAt))
		return 0, false, nil
	}

	if !entry.PasswordDigest.Matches(password) {
		// Different password on positive entry - ALWAYS allow revalidation
		// User might have changed their password, or they're trying a wrong password.
		// Either way, we need to check with the database to verify.
		// Brute force protection is handled by protocol-level rate limiting, not by the cache.
		//
		// The database decides this password, so drop the entry before the caller
		// asks: a verdict writes a new entry anyway (SetSuccess or SetFailure). An
		// outage gives none, and the login is answered as a temporary failure that the
		// rate limiter does not count. Kept, the entry would still sign in its
		// password, so every guess during the outage would be checked against it,
		// unseen by the rate limiter, until the entry was older than the revalidation
		// window. The SQLite auth cache and the proxies drop a missed entry the same way.
		logger.Debug("Auth cache: positive entry dropped for revalidation (different password)", "address", address, "age", time.Since(entry.CreatedAt))
		c.Invalidate(address)
		return 0, false, nil
	}

	// Entry is fresh and the password is the one it was created with - verify
	// against the cached bcrypt hash and return success
	if err := verifyPassword(entry.HashedPassword, password); err != nil {
		// Bcrypt verification failed even though the password digest matched
		// This shouldn't happen, but handle it by invalidating the cache
		c.Invalidate(address)
		return 0, false, nil
	}
	c.mu.RLock()
	current := !c.suspended && generation == c.generation
	c.mu.RUnlock()
	if !current {
		return 0, false, nil
	}
	return entry.AccountID, true, nil
}

// SetSuccess caches a successful authentication result
func (c *LookupCache) SetSuccess(address string, accountID int64, hashedPassword string, password string) {
	c.SetSuccessIfGeneration(c.Generation(), address, accountID, hashedPassword, password)
}

// SetSuccessIfGeneration stores a verdict only if no invalidation crossed its read.
func (c *LookupCache) SetSuccessIfGeneration(generation uint64, address string, accountID int64, hashedPassword string, password string) bool {
	if c == nil {
		return false
	}
	digest := NewPasswordDigest(password)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.suspended || c.generation != generation {
		return false
	}

	now := time.Now()
	c.store(address, &CacheEntry{
		AccountID:      accountID,
		HashedPassword: hashedPassword,
		PasswordDigest: digest,
		Result:         AuthSuccess,
		CreatedAt:      now,
		ExpiresAt:      now.Add(c.positiveTTL),
	})
	return true
}

// SetFailure caches a failed authentication result (user not found or invalid password)
// result parameter: 0 = success (ignored), 1 = user not found, 2 = invalid password
//
// No password digest is recorded: Authenticate revalidates every negative entry
// against the database regardless of which password is presented, so retaining
// anything derived from a failed guess (frequently a real password with a typo)
// would buy nothing and only widen what a memory disclosure yields.
func (c *LookupCache) SetFailure(address string, result int) {
	c.SetFailureIfGeneration(c.Generation(), address, result)
}

func (c *LookupCache) SetFailureIfGeneration(generation uint64, address string, result int) bool {
	if c == nil {
		return false
	}
	authResult := AuthResult(result)
	if authResult == AuthSuccess {
		return false // Don't cache success as failure
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.suspended || c.generation != generation {
		return false
	}

	now := time.Now()
	c.store(address, &CacheEntry{
		Result:     authResult,
		CreatedAt:  now,
		ExpiresAt:  now.Add(c.negativeTTL),
		IsNegative: true,
	})
	return true
}

// Invalidate removes a specific entry from the cache (e.g., after password change).
// Safe to call on a nil receiver (no-op when the cache is disabled).
func (c *LookupCache) Invalidate(address string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++

	if it, exists := c.entries[address]; exists {
		c.remove(it)
	}
	c.entriesGauge.Set(float64(len(c.entries)))
}

// InvalidateUser removes the entry for a serverName/username pair, using the
// same key derivation as Get/Set. Prefer this over Invalidate with a
// hand-built key so key formats can never drift apart.
// Safe to call on a nil receiver (no-op when the cache is disabled).
func (c *LookupCache) InvalidateUser(serverName, username string) {
	if c == nil {
		return
	}
	c.Invalidate(makeKey(serverName, username))
}

// InvalidateAccount removes every entry that lets accountID sign in, under any
// address and whatever the key format (backend or proxy), so that a deleted
// account, credential or password stops working at once. Negative entries name
// no account and are left alone: they never let anyone in.
// Safe to call on a nil receiver (no-op when the cache is disabled).
func (c *LookupCache) InvalidateAccount(accountID int64) {
	c.InvalidateAccounts([]int64{accountID})
}

// InvalidateAccounts drops positive entries for the supplied accounts in one pass.
// Negative entries cannot authorize a login and remain untouched. A nil cache is safe.
func (c *LookupCache) InvalidateAccounts(accountIDs []int64) {
	if c == nil || len(accountIDs) == 0 {
		return
	}
	drop := make(map[int64]struct{}, len(accountIDs))
	for _, id := range accountIDs {
		if id != 0 {
			drop[id] = struct{}{}
		}
	}
	if len(drop) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	for _, it := range c.entries {
		if _, changed := drop[it.entry.AccountID]; changed && !it.entry.IsNegative {
			c.remove(it)
		}
	}
	c.entriesGauge.Set(float64(len(c.entries)))
}

// queue returns the expiry queue of an entry's TTL class.
func (c *LookupCache) queue(e *CacheEntry) *expiryQueue {
	if e.IsNegative {
		return &c.negative
	}
	return &c.positive
}

// store caches a copy of entry under key, replacing the key's entry if it has
// one. Only a new key grows the cache, so only a new key in a full cache
// evicts another entry first.
// Caller must hold the write lock.
func (c *LookupCache) store(key string, entry *CacheEntry) {
	if c.suspended {
		return
	}
	it, exists := c.entries[key]
	if exists {
		c.queue(&it.entry).unlink(it)
	} else {
		if len(c.entries) >= c.maxSize {
			c.evict()
		}
		it = &cacheItem{key: key}
		c.entries[key] = it
	}
	it.entry = *entry
	c.queue(&it.entry).push(it)
	c.entriesGauge.Set(float64(len(c.entries)))
}

// remove deletes it from the cache.
// Caller must hold the write lock.
func (c *LookupCache) remove(it *cacheItem) {
	c.queue(&it.entry).unlink(it)
	delete(c.entries, it.key)
}

// evict makes room for one entry by removing the entry that expires first: an
// expired one if there is any, otherwise the live entry with the least time
// left. That keeps the positive entries of recent logins when a spray of
// failed logins fills the cache with short-lived negative ones. Each queue is
// in expiry order, so the victim is the earlier of the two fronts.
// Caller must hold the write lock.
func (c *LookupCache) evict() {
	victim := c.negative.front
	if p := c.positive.front; p != nil && (victim == nil || p.entry.ExpiresAt.Before(victim.entry.ExpiresAt)) {
		victim = p
	}
	if victim != nil {
		c.remove(victim)
	}
}

// cleanupLoop periodically removes expired entries
func (c *LookupCache) cleanupLoop() {
	defer close(c.cleanupStopped)

	ticker := time.NewTicker(c.cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			c.cleanup()
		case <-c.stopCleanup:
			return
		}
	}
}

// cleanup removes expired entries
func (c *LookupCache) cleanup() {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	removed := 0

	for _, q := range []*expiryQueue{&c.positive, &c.negative} {
		for q.front != nil && now.After(q.front.entry.ExpiresAt) {
			c.remove(q.front)
			removed++
		}
	}

	if removed > 0 {
		logger.Info("LookupCache: Cleanup removed expired entries", "removed", removed, "remaining", len(c.entries))
		c.entriesGauge.Set(float64(len(c.entries)))
	}

	// Update hit rate metric
	c.updateHitRateMetric()

	// Calculate positive vs negative entry counts
	successEntries := 0
	userNotFoundEntries := 0
	invalidPasswordEntries := 0
	for _, it := range c.entries {
		switch it.entry.Result {
		case AuthSuccess:
			successEntries++
		case AuthUserNotFound:
			userNotFoundEntries++
		case AuthInvalidPassword:
			invalidPasswordEntries++
		}
	}

	// Log memory usage stats every 10 cleanup cycles (~50 minutes with 5min cleanup interval)
	counter := atomic.AddUint64(&c.cleanupCounter, 1)
	if counter%10 == 0 {
		hits := atomic.LoadUint64(&c.hits)
		misses := atomic.LoadUint64(&c.misses)
		total := hits + misses
		var hitRate float64
		if total > 0 {
			hitRate = float64(hits) / float64(total) * 100
		}

		logger.Info("LookupCache stats",
			"total_entries", len(c.entries),
			"success_entries", successEntries,
			"user_not_found", userNotFoundEntries,
			"invalid_password", invalidPasswordEntries,
			"max_size", c.maxSize,
			"hit_rate_pct", roundToTwoDecimals(hitRate),
			"removed_this_cycle", removed)
	}
}

// updateHitRateMetric updates the Prometheus hit rate gauge
// No lock required - uses atomic operations
func (c *LookupCache) updateHitRateMetric() {
	hits := atomic.LoadUint64(&c.hits)
	misses := atomic.LoadUint64(&c.misses)
	total := hits + misses
	if total > 0 {
		hitRate := float64(hits) / float64(total) * 100
		c.hitRateGauge.Set(hitRate)
	}
}

// Stop stops the cleanup goroutine
func (c *LookupCache) Stop(ctx context.Context) error {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return nil // Already stopped
	}
	c.stopped = true
	c.mu.Unlock()

	close(c.stopCleanup)

	// Wait for cleanup to stop with timeout
	select {
	case <-c.cleanupStopped:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// GetStats returns cache statistics
func (c *LookupCache) GetStats() (hits, misses uint64, size int, hitRate float64) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	hits = atomic.LoadUint64(&c.hits)
	misses = atomic.LoadUint64(&c.misses)
	total := hits + misses
	var rate float64
	if total > 0 {
		rate = float64(hits) / float64(total) * 100
	}

	return hits, misses, len(c.entries), rate
}

// Clear removes all entries from the cache
func (c *LookupCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++

	c.entries = make(map[string]*cacheItem)
	c.positive, c.negative = expiryQueue{}, expiryQueue{}
	c.entriesGauge.Set(0)
	atomic.StoreUint64(&c.hits, 0)
	atomic.StoreUint64(&c.misses, 0)

	logger.Info("LookupCache: Cache cleared")
}

// roundToTwoDecimals rounds a float to 2 decimal places
func roundToTwoDecimals(val float64) float64 {
	return float64(int(val*100+0.5)) / 100
}

// --- Methods for Proxy Usage ---

// sameLogin reports whether a cache key's submitted login names the same user as want:
// the same address once +detail is dropped, as the remote lookup is asked it
// (Address.MasterAddress). A token after a second @ is kept: another token can name
// another user.
func sameLogin(login string, want server.Address) bool {
	addr, err := server.NewAddress(login)
	return err == nil && addr.MasterAddress() == want.MasterAddress()
}

// CachedRemoteAddresses returns the addresses a proxy can still use to sign in
// this submitted login from its cache, under any +detail spelling of it. The lookup
// service may since have refused the login. Reading the mappings neither counts a
// login nor refreshes a TTL.
func (c *LookupCache) CachedRemoteAddresses(serverName, username string) []string {
	if c == nil {
		return nil
	}
	want, err := server.NewAddress(username)
	if err != nil {
		return nil
	}

	// Proxies key by the submitted spelling. Copy just the candidates with the
	// same local part, leaving address parsing and IDNA conversion outside the lock.
	type candidate struct{ login, actual string }
	var candidates []candidate
	prefix := makeKey(serverName, "")
	c.mu.RLock()
	now := time.Now()
	for it := c.positive.back; it != nil && now.Before(it.entry.ExpiresAt); it = it.prev {
		if !it.entry.FromRemoteLookup || it.entry.Result != AuthSuccess || it.entry.ActualEmail == "" {
			continue
		}
		login, ok := strings.CutPrefix(it.key, prefix)
		if !ok {
			continue
		}
		if sameLocalPart(login, want) {
			candidates = append(candidates, candidate{login, it.entry.ActualEmail})
		}
	}
	c.mu.RUnlock()

	var addresses []string
	seen := make(map[string]bool)
	for _, entry := range candidates {
		if !sameLogin(entry.login, want) {
			continue
		}
		// Addresses compare in the lower case DeriveAccountIDFromEmail keys them by,
		// never case-folded: σ and ς are two addresses with two account IDs.
		actual := strings.TrimSpace(entry.actual)
		key := strings.ToLower(actual)
		if actual != "" && !seen[key] {
			seen[key] = true
			addresses = append(addresses, actual)
		}
	}
	return addresses
}

// sameLocalPart is the cheap test done under the lock before sameLogin parses a key:
// whether the login's local part, without +detail, is want's.
func sameLocalPart(login string, want server.Address) bool {
	local, _, _ := strings.Cut(strings.TrimSpace(login), "@")
	base, _, _ := strings.Cut(strings.ToLower(local), "+")
	return base == want.BaseLocalPart()
}

// InvalidateLogin removes every entry a proxy cached for a submitted login under
// serverName, in any +detail spelling of it (sameLogin), positive or negative, so
// that its next login asks the remote lookup again. It is for a login whose owner
// may have changed: the entries may name any account. Safe on a nil receiver.
func (c *LookupCache) InvalidateLogin(serverName, username string) {
	if c == nil {
		return
	}
	want, err := server.NewAddress(username)
	if err != nil {
		c.InvalidateUser(serverName, username)
		return
	}
	prefix := makeKey(serverName, "")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	for key, it := range c.entries {
		login, ok := strings.CutPrefix(key, prefix)
		if ok && sameLocalPart(login, want) && sameLogin(login, want) {
			c.remove(it)
		}
	}
	c.entriesGauge.Set(float64(len(c.entries)))
}

// CachesAccount reports whether an unexpired positive entry still lets accountID
// sign in: evidence that the account exists, after its sessions have ended.
func (c *LookupCache) CachesAccount(accountID int64) bool {
	if c == nil || accountID == 0 {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now()
	for it := c.positive.back; it != nil && now.Before(it.entry.ExpiresAt); it = it.prev {
		if it.entry.AccountID == accountID && it.entry.Result == AuthSuccess {
			return true
		}
	}
	return false
}

// Get retrieves a cached entry
// serverName should be the unique server name (e.g., "imap-proxy-1", "imap-backend")
// Returns the entry and whether it was found (and not expired).
// Safe to call on a nil receiver (always a miss when the cache is disabled).
func (c *LookupCache) Get(serverName, username string) (*CacheEntry, bool) {
	if c == nil {
		return nil, false
	}
	key := makeKey(serverName, username)

	c.mu.RLock()
	it, exists := c.entries[key]
	exists = exists && !c.suspended
	var entryCopy CacheEntry
	if exists {
		entryCopy = it.entry
	}
	c.mu.RUnlock()

	if !exists {
		atomic.AddUint64(&c.misses, 1)
		metrics.LookupCacheMissesTotal.Inc()
		return nil, false
	}

	// Check if expired
	if time.Now().After(entryCopy.ExpiresAt) {
		atomic.AddUint64(&c.misses, 1)
		metrics.LookupCacheMissesTotal.Inc()
		return nil, false
	}

	atomic.AddUint64(&c.hits, 1)
	metrics.LookupCacheHitsTotal.Inc()
	return &entryCopy, true
}

// Set stores an entry in the cache.
// Safe to call on a nil receiver (no-op when the cache is disabled).
func (c *LookupCache) Set(serverName, username string, entry *CacheEntry) {
	c.SetIfGeneration(c.Generation(), serverName, username, entry)
}

// SetIfGeneration stores a lookup result only if its read predates no invalidation.
func (c *LookupCache) SetIfGeneration(generation uint64, serverName, username string, entry *CacheEntry) bool {
	if c == nil {
		return false
	}
	key := makeKey(serverName, username)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.suspended || c.generation != generation {
		return false
	}

	// Determine TTL based on result type if not already set
	if entry.ExpiresAt.IsZero() {
		var ttl time.Duration
		if entry.IsNegative {
			ttl = c.negativeTTL
		} else {
			ttl = c.positiveTTL
		}
		entry.CreatedAt = time.Now()
		entry.ExpiresAt = time.Now().Add(ttl)
	}

	c.store(key, entry)
	return true
}

// Refresh extends the TTL of an existing cache entry
// DO NOT USE. Use natural TTL expiration instead.
func (c *LookupCache) Refresh(serverName, username string) bool {
	key := makeKey(serverName, username)

	c.mu.Lock()
	defer c.mu.Unlock()

	it, exists := c.entries[key]
	if !exists {
		return false
	}

	// Extend TTL based on entry type
	var ttl time.Duration
	if it.entry.IsNegative {
		ttl = c.negativeTTL
	} else {
		ttl = c.positiveTTL
	}

	q := c.queue(&it.entry)
	q.unlink(it)
	it.entry.ExpiresAt = time.Now().Add(ttl)
	q.push(it)
	return true
}

// makeKey creates a cache key from server name and username
func makeKey(serverName, username string) string {
	// If serverName is empty, just use username (backward compatibility for backend)
	if serverName == "" {
		return username
	}
	return fmt.Sprintf("%s:%s", serverName, username)
}

// GetOrFetch retrieves a cached entry, or if not found/expired, executes the fetchFn
// using singleflight to prevent thundering herd on cache misses.
//
// The fetchFn should return a *CacheEntry that will be cached automatically.
// Multiple concurrent requests for the same key will share the same fetchFn execution.
//
// This method is useful for both backends and proxies to prevent multiple simultaneous
// database/API queries when cache is cold or expired.
//
// Returns:
//   - entry: The cached or freshly fetched entry
//   - fromCache: true if retrieved from cache, false if fetched
//   - err: Any error from fetchFn
func (c *LookupCache) GetOrFetch(serverName, username string, fetchFn func() (*CacheEntry, error)) (*CacheEntry, bool, error) {
	key := makeKey(serverName, username)

	// Try cache first
	c.mu.RLock()
	it, exists := c.entries[key]
	exists = exists && !c.suspended
	generation := c.generation
	var entryCopy CacheEntry
	if exists {
		entryCopy = it.entry
	}
	c.mu.RUnlock()

	if exists && !time.Now().After(entryCopy.ExpiresAt) {
		// Cache hit
		atomic.AddUint64(&c.hits, 1)
		metrics.LookupCacheHitsTotal.Inc()
		return &entryCopy, true, nil
	}

	// Cache miss or expired - use singleflight to prevent thundering herd
	atomic.AddUint64(&c.misses, 1)
	metrics.LookupCacheMissesTotal.Inc()

	// Use singleflight to ensure only one fetch per key
	result, err, shared := c.sfGroup.Do(fmt.Sprintf("%d:%s", generation, key), func() (interface{}, error) {
		// Execute the fetch function
		fetchedEntry, fetchErr := fetchFn()
		if fetchErr != nil {
			return nil, fetchErr
		}

		// Keep GetOrFetch's existing entry/TTL contract; only publication is fenced.
		c.mu.Lock()
		if !c.suspended && c.generation == generation {
			c.store(key, fetchedEntry)
		}
		c.mu.Unlock()

		return fetchedEntry, nil
	})

	if err != nil {
		return nil, false, err
	}

	entryCopy = *result.(*CacheEntry)

	// Log if this was a shared fetch (thundering herd prevented)
	if shared {
		logger.Debug("LookupCache: prevented thundering herd", "key", key)
		metrics.LookupCacheSharedFetchesTotal.Inc()
	}

	return &entryCopy, false, nil
}

// Generation is captured before an external lookup, then passed to a guarded fill.
func (c *LookupCache) Generation() uint64 {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.generation
}

// Suspend disables hits and fills until a successful feed synchronization.
func (c *LookupCache) Suspend() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.suspended {
		return
	}
	c.generation++
	c.suspended = true
	c.entries = make(map[string]*cacheItem)
	c.positive, c.negative = expiryQueue{}, expiryQueue{}
	c.entriesGauge.Set(0)
}

// Resume clears a suspended cache once. Healthy synchronization ticks are no-ops,
// preserving warm entries; late fills from before either boundary stay fenced.
func (c *LookupCache) Resume() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.suspended {
		return
	}
	c.generation++
	c.entries = make(map[string]*cacheItem)
	c.positive, c.negative = expiryQueue{}, expiryQueue{}
	c.entriesGauge.Set(0)
	c.suspended = false
}
