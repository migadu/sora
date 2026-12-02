package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/metrics"
)

// ErrRateLimitExceeded is returned when rate limit is exceeded
// This sentinel error allows protocol handlers to provide appropriate responses (e.g., IMAP BYE with ALERT)
var ErrRateLimitExceeded = errors.New("rate limit exceeded")

// ErrIPBlocked is the refusal of a connection from a client whose IP the auth rate
// limiter blocks (Tier 2, IsIPBlocked / IsIPBlockedWithProxy).
var ErrIPBlocked = errors.New("IP blocked by auth rate limiter")

// RateLimitError contains details about why rate limiting was triggered
type RateLimitError struct {
	Reason       string // "ip_blocked" or "ip_username_blocked"
	IP           string
	Username     string
	FailureCount int
	BlockedUntil time.Time
	BaseError    error
}

func (e *RateLimitError) Error() string {
	if e.BaseError != nil {
		return e.BaseError.Error()
	}
	if e.Reason == "ip_username_blocked" {
		return fmt.Sprintf("authentication temporarily blocked for user %s from IP %s until %v (%d failed attempts)",
			e.Username, e.IP, e.BlockedUntil.Format("15:04:05"), e.FailureCount)
	}
	return fmt.Sprintf("IP %s is temporarily blocked until %v (failed %d times)",
		e.IP, e.BlockedUntil.Format("15:04:05"), e.FailureCount)
}

func (e *RateLimitError) Unwrap() error {
	return ErrRateLimitExceeded
}

// StringAddr implements net.Addr interface for string addresses
type StringAddr struct {
	Addr string
}

func (s *StringAddr) String() string {
	return s.Addr
}

func (s *StringAddr) Network() string {
	return "tcp"
}

// AuthRateLimiterConfig is an alias for config.AuthRateLimiterConfig for compatibility
type AuthRateLimiterConfig = config.AuthRateLimiterConfig

// DefaultAuthRateLimiterConfig returns sensible defaults for authentication rate limiting
func DefaultAuthRateLimiterConfig() AuthRateLimiterConfig {
	return config.DefaultAuthRateLimiterConfig()
}

// AuthLimiter interface that both AuthRateLimiter and EnhancedAuthRateLimiter implement
type AuthLimiter interface {
	CanAttemptAuth(ctx context.Context, remoteAddr net.Addr, username string) error
	RecordAuthAttempt(ctx context.Context, remoteAddr net.Addr, username string, success bool)
	// New methods with proxy awareness
	CanAttemptAuthWithProxy(ctx context.Context, conn net.Conn, proxyInfo *ProxyProtocolInfo, username string) error
	RecordAuthAttemptWithProxy(ctx context.Context, conn net.Conn, proxyInfo *ProxyProtocolInfo, username string, success bool)
	// TCP-level IP blocking checks (for connection rejection before TLS handshake)
	IsIPBlocked(remoteAddr net.Addr) bool
	IsIPBlockedWithProxy(conn net.Conn, proxyInfo *ProxyProtocolInfo) bool
	GetStats(ctx context.Context, windowDuration time.Duration) map[string]any
	Stop()
}

// AuthRateLimiter provides two-tier rate limiting: IP+username and IP-only blocking
type AuthRateLimiter struct {
	config     AuthRateLimiterConfig
	protocol   string // keys the cluster gossip; the metrics use metricsProtocol
	serverName string
	hostname   string

	metricsProtocol string // the protocol label of the limiter's metrics

	// Networks exempt from IP-based rate limiting. Resolved from config.ExemptNetworks,
	// falling back to the trusted_networks passed at construction when unset. Deliberately
	// decoupled from PROXY/XCLIENT source-IP trust. (security-audit M2)
	exemptNetworks []string

	// Addresses are keyed by clientIPOf, so one client spelled several ways
	// (::ffff:192.0.2.1, 2001:0DB8::1) has one set of counters and blocks.

	// Tier 1: IP+username blocking (fast, protects shared IPs). Failure counters and
	// blocks are kept apart, each bounded by max_ip_username_entries, so that neither
	// the window cleanup nor making room for a counter can end a block early.
	ipUsernameFailureCounts map[string]*IPUsernameFailureInfo
	ipUsernameQueue         evictionQueue[*IPUsernameFailureInfo] // the counters, by FirstFailure
	blockedIPUsernames      map[string]*BlockedIPUsernameInfo
	ipUsernameBlockQueue    evictionQueue[*BlockedIPUsernameInfo] // the blocks, by BlockedUntil
	ipUsernameMu            sync.RWMutex

	// Tier 2: IP-only blocking (slow, catches distributed attacks)
	blockedIPs      map[string]*BlockedIPInfo
	ipFailureCounts map[string]*IPFailureInfo
	ipMu            sync.RWMutex
	// The counters of ipFailureCounts are queued by FirstFailure in ipQueue, except
	// those that evictOldestIP found at its front while their address was blocked:
	// they wait in ipParked, ordered by the end of the block, until the block ends.
	ipQueue  evictionQueue[*IPFailureInfo]
	ipParked evictionQueue[*IPFailureInfo]

	// Username failure tracking (statistics only, cluster-synchronized)
	usernameFailureCounts map[string]*UsernameFailureInfo
	usernameQueue         evictionQueue[*UsernameFailureInfo] // the counters, by FirstFailure
	usernameMu            sync.RWMutex

	// Cluster integration (optional)
	clusterLimiter *ClusterRateLimiter

	stopCleanup chan struct{}
	stopOnce    sync.Once

	// Cleanup counter for periodic memory reporting
	cleanupCounter uint64
}

// BlockedIPUsernameInfo tracks specific IP+username combinations that are temporarily blocked
type BlockedIPUsernameInfo struct {
	BlockedUntil time.Time
	FailureCount int
	FirstFailure time.Time
	LastFailure  time.Time
	Protocol     string
	IP           string
	Username     string
	counterSlot
}

func (i *BlockedIPUsernameInfo) evictionTime() time.Time { return i.BlockedUntil }

// BlockedIPInfo tracks IPs that are temporarily blocked
type BlockedIPInfo struct {
	BlockedUntil time.Time
	FailureCount int
	FirstFailure time.Time
	LastFailure  time.Time
	Protocol     string
}

// IPUsernameFailureInfo counts the failures of an IP+username combination that is not blocked
type IPUsernameFailureInfo struct {
	FailureCount int
	FirstFailure time.Time
	LastFailure  time.Time
	counterSlot
}

func (i *IPUsernameFailureInfo) evictionTime() time.Time { return i.FirstFailure }

// IPFailureInfo tracks failure counts and delays for progressive delays
type IPFailureInfo struct {
	FailureCount int
	FirstFailure time.Time
	LastFailure  time.Time
	LastDelay    time.Duration
	counterSlot
	parkedUntil time.Time // while in ipParked: the end of the address's block

	// The count reached the protocol's other listeners: it got to
	// delay_start_threshold here, from where each failure is sent, or a peer's
	// count was merged into it. Only then does a success clear it there too.
	shared bool

	// The last local count or merged count, ordered at the point it was recorded.
	// LastFailure remains the authentication attempt time for window/block metadata.
	lastCounted time.Time
}

func (i *IPFailureInfo) evictionTime() time.Time {
	if !i.parkedUntil.IsZero() {
		return i.parkedUntil
	}
	return i.FirstFailure
}

// UsernameFailureInfo tracks failure counts per username (cluster-synchronized)
type UsernameFailureInfo struct {
	FailureCount int
	FirstFailure time.Time
	LastFailure  time.Time
	counterSlot
}

func (i *UsernameFailureInfo) evictionTime() time.Time { return i.FirstFailure }

// NewAuthRateLimiter creates a new authentication rate limiter.
func NewAuthRateLimiter(protocol, serverName, hostname string, config AuthRateLimiterConfig) *AuthRateLimiter {
	return NewAuthRateLimiterWithTrustedNetworks(protocol, serverName, hostname, config, nil)
}

// NewAuthRateLimiterWithTrustedNetworks creates a new authentication rate limiter with trusted networks exemption.
func NewAuthRateLimiterWithTrustedNetworks(protocol, serverName, hostname string, config AuthRateLimiterConfig, trustedNetworks []string) *AuthRateLimiter {
	if !config.Enabled {
		return nil
	}

	// Resolve the rate-limit exemption list. An explicitly configured exempt_networks
	// (even an empty list) decouples rate-limit exemption from PROXY/XCLIENT trust; when
	// unset (nil) it falls back to the trusted_networks passed in (backward-compatible). (M2)
	exemptNetworks := trustedNetworks
	if config.ExemptNetworks != nil {
		exemptNetworks = config.ExemptNetworks
		logger.Debug("Auth limiter: using decoupled exempt_networks", "protocol", protocol, "count", len(exemptNetworks))
	}

	limiter := &AuthRateLimiter{
		config:                  config,
		protocol:                protocol,
		metricsProtocol:         metricsProtocol(protocol),
		serverName:              serverName,
		hostname:                hostname,
		exemptNetworks:          exemptNetworks,
		ipUsernameFailureCounts: make(map[string]*IPUsernameFailureInfo),
		blockedIPUsernames:      make(map[string]*BlockedIPUsernameInfo),
		blockedIPs:              make(map[string]*BlockedIPInfo),
		ipFailureCounts:         make(map[string]*IPFailureInfo),
		usernameFailureCounts:   make(map[string]*UsernameFailureInfo),
		stopCleanup:             make(chan struct{}),
	}

	// Initialize metrics to zero so they appear immediately in Prometheus
	metrics.AuthRateLimiterIPUsernameEntries.WithLabelValues(limiter.metricsProtocol, serverName, hostname).Set(0)
	metrics.AuthRateLimiterIPEntries.WithLabelValues(limiter.metricsProtocol, serverName, hostname).Set(0)
	metrics.AuthRateLimiterUsernameEntries.WithLabelValues(limiter.metricsProtocol, serverName, hostname).Set(0)
	metrics.AuthRateLimiterBlockedIPs.WithLabelValues(limiter.metricsProtocol, serverName, hostname).Set(0)

	// Start background cleanup routine
	go limiter.cleanupRoutine(config.CleanupInterval)

	logger.Debug("Auth limiter: Initialized", "protocol", protocol,
		"max_attempts_per_ip_username", config.MaxAttemptsPerIPUsername, "ip_username_block_duration", config.IPUsernameBlockDuration,
		"max_attempts_per_ip", config.MaxAttemptsPerIP, "ip_block_duration", config.IPBlockDuration)

	return limiter
}

// SetClusterLimiter sets the cluster rate limiter for cluster-wide synchronization
func (a *AuthRateLimiter) SetClusterLimiter(clusterLimiter *ClusterRateLimiter) {
	if a == nil {
		return
	}
	a.clusterLimiter = clusterLimiter
}

// CanAttemptAuth checks if authentication can be attempted using two-tier blocking
func (a *AuthRateLimiter) CanAttemptAuth(ctx context.Context, remoteAddr net.Addr, username string) error {
	if a == nil {
		return nil
	}

	ip := clientIPOf(remoteAddr.String())

	// Exempt networks are never rate limited (decoupled from PROXY/XCLIENT trust)
	if a.isRateLimitExempt(ip) {
		return nil
	}

	// TIER 1: Check if IP+username combination is blocked (fast, strict)
	// This protects shared IPs (corporate gateways) by blocking specific users
	if username != "" && a.config.MaxAttemptsPerIPUsername > 0 {
		ipUsernameKey := ip + "|" + username
		a.ipUsernameMu.RLock()
		if blocked, exists := a.blockedIPUsernames[ipUsernameKey]; exists {
			if time.Now().Before(blocked.BlockedUntil) {
				failureCount, blockedUntil := blocked.FailureCount, blocked.BlockedUntil // a failure renews the block in place
				a.ipUsernameMu.RUnlock()
				logger.Info("Auth rate limiter: Rejecting authentication (IP+username blocked)",
					"protocol", a.protocol,
					"ip", ip,
					"username", username,
					"failure_count", failureCount,
					"blocked_until", blockedUntil.Format(time.RFC3339))
				return &RateLimitError{
					Reason:       "ip_username_blocked",
					IP:           ip,
					Username:     username,
					FailureCount: failureCount,
					BlockedUntil: blockedUntil,
					BaseError:    ErrRateLimitExceeded,
				}
			}
			// Block has expired, remove it - must upgrade to write lock, and look again
			// under it: a failure recorded in between may have blocked the pair anew.
			a.ipUsernameMu.RUnlock()
			a.ipUsernameMu.Lock()
			if blocked, exists := a.blockedIPUsernames[ipUsernameKey]; exists && !time.Now().Before(blocked.BlockedUntil) {
				a.dropIPUsernameBlock(ipUsernameKey)
			}
			a.ipUsernameMu.Unlock()
		} else {
			a.ipUsernameMu.RUnlock()
		}
	}

	// TIER 2: Check if entire IP is blocked (slow, lenient)
	// This catches distributed attacks trying many users from same IP
	if a.config.MaxAttemptsPerIP > 0 {
		a.ipMu.RLock()
		if blocked, exists := a.blockedIPs[ip]; exists {
			if time.Now().Before(blocked.BlockedUntil) {
				a.ipMu.RUnlock()
				logger.Info("Auth rate limiter: Rejecting authentication (IP blocked)",
					"protocol", a.protocol,
					"ip", ip,
					"username", username,
					"failure_count", blocked.FailureCount,
					"blocked_until", blocked.BlockedUntil.Format(time.RFC3339))
				return &RateLimitError{
					Reason:       "ip_blocked",
					IP:           ip,
					Username:     username,
					FailureCount: blocked.FailureCount,
					BlockedUntil: blocked.BlockedUntil,
					BaseError:    ErrRateLimitExceeded,
				}
			}
			// Block has expired, remove it - must upgrade to write lock, and look again
			// under it: a failure or a cluster block in between may have blocked the IP anew.
			a.ipMu.RUnlock()
			a.ipMu.Lock()
			if blocked, exists := a.blockedIPs[ip]; exists && !time.Now().Before(blocked.BlockedUntil) {
				delete(a.blockedIPs, ip)
			}
			a.ipMu.Unlock()
		} else {
			a.ipMu.RUnlock()
		}
	}

	// Username failure tracking is for statistics and monitoring only
	// DO NOT block based on username-only failures - this creates a DoS vector
	//
	// Username tracking is still useful for:
	// - Cluster-wide statistics
	// - Detecting compromised accounts (high failure rate from many IPs)
	// - Alerting/monitoring
	//
	// But we intentionally DO NOT block here because:
	// - An attacker could lock out any user by trying wrong passwords
	// - Legitimate users with correct passwords would be blocked
	// - The failure counter can never clear if auth is blocked before verification

	return nil
}

// IsIPBlocked checks if an IP is currently blocked (Tier 2 only - IP-level blocking).
// This is used for TCP-level connection rejection, before we know the username.
// Returns true if the IP should be rejected at the TCP accept level.
func (a *AuthRateLimiter) IsIPBlocked(remoteAddr net.Addr) bool {
	if a == nil || a.config.MaxAttemptsPerIP == 0 {
		return false // Rate limiting disabled or Tier 2 disabled
	}

	ip := clientIPOf(remoteAddr.String())

	// Exempt networks are never blocked (Tier 2)
	if a.isRateLimitExempt(ip) {
		return false
	}

	// Check Tier 2: IP-only blocking
	a.ipMu.RLock()
	defer a.ipMu.RUnlock()

	if blocked, exists := a.blockedIPs[ip]; exists {
		if time.Now().Before(blocked.BlockedUntil) {
			return true // IP is currently blocked
		}
	}

	return false // IP is not blocked
}

// IsIPBlockedWithProxy checks if an IP is currently blocked, supporting PROXY protocol.
// This is used for TCP-level connection rejection with proper proxy IP detection.
func (a *AuthRateLimiter) IsIPBlockedWithProxy(conn net.Conn, proxyInfo *ProxyProtocolInfo) bool {
	if a == nil || a.config.MaxAttemptsPerIP == 0 {
		return false // Rate limiting disabled or Tier 2 disabled
	}

	// Determine real client IP (with PROXY protocol support)
	var realClientIP string
	if proxyInfo != nil && proxyInfo.SrcIP != "" {
		realClientIP = clientIPOf(proxyInfo.SrcIP)
	} else {
		realClientIP = clientIPOf(conn.RemoteAddr().String())
	}

	// Exempt networks are never blocked (Tier 2)
	if a.isRateLimitExempt(realClientIP) {
		return false
	}

	// Check Tier 2: IP-only blocking
	a.ipMu.RLock()
	defer a.ipMu.RUnlock()

	if blocked, exists := a.blockedIPs[realClientIP]; exists {
		if time.Now().Before(blocked.BlockedUntil) {
			return true // IP is currently blocked
		}
	}

	return false // IP is not blocked
}

// CanAttemptAuthWithProxy checks if authentication can be attempted with proper proxy IP detection
func (a *AuthRateLimiter) CanAttemptAuthWithProxy(ctx context.Context, conn net.Conn, proxyInfo *ProxyProtocolInfo, username string) error {
	if a == nil {
		return nil
	}

	// Extract real client IP and proxy IP
	clientIP, proxyIP := GetConnectionIPs(conn, proxyInfo)

	// Exempt the real client IP from rate limiting if it is in the exempt networks
	if a.isRateLimitExempt(clientIP) {
		if proxyIP != "" {
			logger.Debug("Auth limiter: Skipping rate limiting for exempt client", "protocol", a.protocol, "client", clientIP, "proxy", proxyIP)
		} else {
			logger.Debug("Auth limiter: Skipping rate limiting for exempt client", "protocol", a.protocol, "client", clientIP)
		}
		return nil
	}

	// Use the real client IP for rate limiting
	clientAddr := &StringAddr{Addr: clientIP}
	return a.CanAttemptAuth(ctx, clientAddr, username)
}

// RecordAuthAttemptWithProxy records an authentication attempt with proper proxy IP detection
func (a *AuthRateLimiter) RecordAuthAttemptWithProxy(ctx context.Context, conn net.Conn, proxyInfo *ProxyProtocolInfo, username string, success bool) {
	a.RecordAuthAttemptKeysWithProxy(ctx, conn, proxyInfo, []string{username}, success)
}

// RecordAuthAttemptKeysWithProxy records ONE authentication attempt counted under
// several Tier 1 keys (see AuthRateLimitKeys): a failure is counted under each key and
// once for the IP (Tier 2); a success clears each key and the IP's count.
func (a *AuthRateLimiter) RecordAuthAttemptKeysWithProxy(ctx context.Context, conn net.Conn, proxyInfo *ProxyProtocolInfo, keys []string, success bool) {
	if a == nil {
		return
	}

	// Extract real client IP and proxy IP
	clientIP, proxyIP := GetConnectionIPs(conn, proxyInfo)
	clientIP = clientIPOf(clientIP)

	now := time.Now()
	isExempt := a.isRateLimitExempt(clientIP)

	if !success {
		// Failed authentication: track IP+username (Tier 1), IP-only (Tier 2), and username (statistics)

		// Tier 1 & 2: Skip IP-based tracking for exempt networks (no blocking)
		if !isExempt {
			for _, key := range keys {
				a.updateIPUsernameFailure(clientIP, key, now) // Tier 1: Fast IP+username blocking
			}
			a.updateFailureTracking(clientIP, now) // Tier 2: Slow IP-only blocking, once per attempt
		} else {
			if proxyIP != "" {
				logger.Debug("Auth limiter: Skipping IP-based tracking for exempt client (tracking username only)", "protocol", a.protocol, "client", clientIP, "proxy", proxyIP)
			} else {
				logger.Debug("Auth limiter: Skipping IP-based tracking for exempt client (tracking username only)", "protocol", a.protocol, "client", clientIP)
			}
		}

		// Username statistics: ALWAYS track (even from exempt networks)
		// This is critical for detecting attacks through webmail/exempt hosts
		for _, key := range keys {
			a.updateUsernameFailure(key, now) // Statistics only
		}
	} else {
		// Successful authentication: clear all tracking
		if !isExempt {
			for _, key := range keys {
				a.clearIPUsernameFailure(clientIP, key) // Clear Tier 1
			}
			a.clearFailureTracking(clientIP) // Clear Tier 2
		}
		for _, key := range keys {
			a.clearUsernameFailure(key) // Clear statistics (always, even for exempt networks)
		}
	}
}

// multiKeyAuthLimiter is the AuthLimiter that counts one attempt under several keys.
type multiKeyAuthLimiter interface {
	RecordAuthAttemptKeysWithProxy(ctx context.Context, conn net.Conn, proxyInfo *ProxyProtocolInfo, keys []string, success bool)
}

// CanAttemptAuthKeys checks a login counted under several Tier 1 keys (see
// AuthRateLimitKeys): it is refused if any of them, or the IP, is blocked. A nil
// limiter allows everything.
func CanAttemptAuthKeys(ctx context.Context, limiter AuthLimiter, conn net.Conn, proxyInfo *ProxyProtocolInfo, keys []string) error {
	if limiter == nil {
		return nil
	}
	for _, key := range keys {
		if err := limiter.CanAttemptAuthWithProxy(ctx, conn, proxyInfo, key); err != nil {
			return err
		}
	}
	return nil
}

// RecordAuthAttemptKeys records one attempt under keys: a failure under every key of
// the submitted name (AuthRateLimitKeys), a success under the keys it clears
// (AuthSuccessRateLimitKeys). The IP-wide count (Tier 2) sees one attempt however many
// keys there are. A limiter that only knows single keys is told about each key. A nil
// limiter records nothing.
func RecordAuthAttemptKeys(ctx context.Context, limiter AuthLimiter, conn net.Conn, proxyInfo *ProxyProtocolInfo, keys []string, success bool) {
	if limiter == nil {
		return
	}
	if len(keys) == 1 {
		limiter.RecordAuthAttemptWithProxy(ctx, conn, proxyInfo, keys[0], success)
		return
	}
	if m, ok := limiter.(multiKeyAuthLimiter); ok {
		m.RecordAuthAttemptKeysWithProxy(ctx, conn, proxyInfo, keys, success)
		return
	}
	for _, key := range keys {
		limiter.RecordAuthAttemptWithProxy(ctx, conn, proxyInfo, key, success)
	}
}

// isRateLimitExempt reports whether an IP is exempt from IP-based blocking (Tier 1 and
// Tier 2). Username statistics are tracked regardless. The exemption list is decoupled
// from PROXY/XCLIENT source-IP trust. (security-audit M2)
func (a *AuthRateLimiter) isRateLimitExempt(ipStr string) bool {
	if len(a.exemptNetworks) == 0 {
		return false
	}
	// Shared check so exempt lists accept bare IPs (e.g. "10.0.0.1") as well as CIDRs,
	// consistently with every other trust list (see IPInNetworks).
	return helpers.IPInNetworks(net.ParseIP(ipStr), a.exemptNetworks)
}

// RecordAuthAttempt records an authentication attempt with fast blocking and delays
func (a *AuthRateLimiter) RecordAuthAttempt(ctx context.Context, remoteAddr net.Addr, username string, success bool) {
	if a == nil {
		return
	}

	ip := clientIPOf(remoteAddr.String())

	now := time.Now()
	isExempt := a.isRateLimitExempt(ip)

	if !success {
		// Failed authentication: track IP+username (Tier 1), IP-only (Tier 2), and username (statistics)

		// Tier 1 & 2: Skip IP-based tracking for exempt networks (no blocking)
		if !isExempt {
			a.updateIPUsernameFailure(ip, username, now) // Tier 1: Fast IP+username blocking
			a.updateFailureTracking(ip, now)             // Tier 2: Slow IP-only blocking
		}

		// Username statistics: ALWAYS track (even from exempt networks)
		// This is critical for detecting attacks through webmail/exempt hosts
		a.updateUsernameFailure(username, now) // Statistics only
	} else {
		// Successful authentication: clear all tracking
		if !isExempt {
			a.clearIPUsernameFailure(ip, username) // Clear Tier 1
			a.clearFailureTracking(ip)             // Clear Tier 2
		}
		a.clearUsernameFailure(username) // Clear statistics (always, even for exempt networks)
	}
}

// GetAuthenticationDelay returns delay duration for progressive delays
func (a *AuthRateLimiter) GetAuthenticationDelay(remoteAddr net.Addr) time.Duration {
	if a == nil {
		return 0
	}

	ip := clientIPOf(remoteAddr.String())

	a.ipMu.RLock()
	defer a.ipMu.RUnlock()

	if info, exists := a.ipFailureCounts[ip]; exists && info.FailureCount >= a.config.DelayStartThreshold {
		return info.LastDelay
	}

	return 0
}

func (a *AuthRateLimiter) updateFailureTracking(ip string, failureTime time.Time) {
	if a.config.MaxAttemptsPerIP == 0 {
		return // Skip if IP-only blocking is disabled
	}

	failures, delay, firstFailure, blockedUntil, countedAt := a.countIPFailure(ip, failureTime)

	// The cluster is told with ipMu released: queueEvent applies the event to the
	// protocol's other limiters on this node under their locks, and any of them
	// may be handing this limiter an event of its own at the same time.
	if a.clusterLimiter == nil {
		return
	}
	if !blockedUntil.IsZero() {
		a.clusterLimiter.BroadcastBlockIP(ip, blockedUntil, failures, firstFailure)
	} else if failures >= a.config.DelayStartThreshold {
		// Failure count for progressive delays
		a.clusterLimiter.BroadcastFailureCount(ip, failures, delay, firstFailure, countedAt)
	}
}

// countIPFailure counts a failure of ip, moves its progressive delay and blocks
// it at max_attempts_per_ip. It returns the failure count, the delay, the first
// failure, the end of any block, and the time the count was recorded under ipMu.
func (a *AuthRateLimiter) countIPFailure(ip string, failureTime time.Time) (failures int, delay time.Duration, firstFailure, blockedUntil, countedAt time.Time) {
	a.ipMu.Lock()
	defer a.ipMu.Unlock()
	countedAt = time.Now()

	// Enforce size limit with LRU eviction (if configured)
	if _, exists := a.ipFailureCounts[ip]; !exists && a.config.MaxIPEntries > 0 && len(a.ipFailureCounts) >= a.config.MaxIPEntries {
		a.evictOldestIP()
	}

	info, exists := a.ipFailureCounts[ip]
	if !exists {
		info = &IPFailureInfo{FirstFailure: failureTime, LastDelay: 0}
		a.addIPCounter(ip, info)
	}

	info.FailureCount++
	if countedAt.After(info.lastCounted) {
		info.lastCounted = countedAt
	}
	if failureTime.After(info.LastFailure) {
		info.LastFailure = failureTime
	}

	if info.FailureCount >= a.config.DelayStartThreshold {
		info.shared = true
		if info.LastDelay == 0 {
			info.LastDelay = min(a.config.InitialDelay, a.config.MaxDelay)
		} else {
			// Cap in float64 and convert only a product below max_delay, which
			// always fits a time.Duration. Converting an out-of-range product is
			// implementation-defined (math.MinInt64 on amd64): that negative delay
			// slipped under the cap and callers skipped the delay altogether.
			next := float64(info.LastDelay) * a.config.DelayMultiplier
			if next < float64(a.config.MaxDelay) {
				info.LastDelay = time.Duration(next)
			} else {
				info.LastDelay = a.config.MaxDelay
			}
		}
	}

	if info.FailureCount >= a.config.MaxAttemptsPerIP {
		blockedUntil = failureTime.Add(a.config.IPBlockDuration)
		// failureTime was captured before ipMu: an earlier in-flight failure
		// must not shorten a block recorded by a later failure (or another node).
		if previous, exists := a.blockedIPs[ip]; exists && previous.BlockedUntil.After(blockedUntil) {
			blockedUntil = previous.BlockedUntil
		}
		a.blockedIPs[ip] = &BlockedIPInfo{
			BlockedUntil: blockedUntil,
			FailureCount: info.FailureCount,
			FirstFailure: info.FirstFailure,
			LastFailure:  info.LastFailure,
			Protocol:     a.protocol,
		}
		logger.Info("Auth rate limiter: IP blocked (Tier 2)",
			"protocol", a.protocol,
			"ip", ip,
			"failure_count", info.FailureCount,
			"blocked_until", blockedUntil.Format(time.RFC3339))
	} else if info.FailureCount >= a.config.DelayStartThreshold {
		logger.Debug("Auth limiter: Progressive delay for IP", "protocol", a.protocol, "ip", ip, "delay", info.LastDelay, "failures", info.FailureCount)
	}
	return info.FailureCount, info.LastDelay, info.FirstFailure, blockedUntil, countedAt
}

// clearFailureTracking clears the Tier 2 state of ip after a successful login, unless
// ip has an active block: a success only resets an address that was allowed to try.
// Callers check CanAttemptAuth first, so a success during a block comes from a path
// that skipped the check or from a login verified while concurrent failures blocked
// the address; neither may end the block before ip_block_duration.
//
// A shared count is cleared on the protocol's other listeners too. A count that
// never left this listener (below delay_start_threshold) costs no gossip.
func (a *AuthRateLimiter) clearFailureTracking(ip string) {
	a.ipMu.Lock()
	clearedAt := time.Now()
	if blocked, exists := a.blockedIPs[ip]; exists && clearedAt.Before(blocked.BlockedUntil) {
		a.ipMu.Unlock()
		return
	}
	info, tracked := a.ipFailureCounts[ip]
	shared := tracked && info.shared
	// Own-node events do not loop back through gossip. Record the local clear
	// under the same lock as counts, even when no known shared count needs gossip:
	// an older peer count may still be on its way here.
	if a.clusterLimiter != nil && a.clusterLimiter.syncFailureCounts {
		a.clusterLimiter.ipSucceeded.mark(ip, clearedAt)
	}
	a.dropIPCounter(ip)
	delete(a.blockedIPs, ip)
	a.ipMu.Unlock()
	logger.Debug("Auth limiter: Cleared failure tracking after successful login", "protocol", a.protocol, "ip", ip)

	// The cluster is told with ipMu released (see updateFailureTracking), and
	// the clear is stamped with the time taken under it: a failure this listener
	// counts after the clear is sent with a later time, so it survives the clear
	// on the other listeners.
	if shared && a.clusterLimiter != nil {
		a.clusterLimiter.BroadcastIPSuccess(ip, clearedAt)
	}
}

// updateIPUsernameFailure tracks IP+username authentication failures (Tier 1: fast blocking).
// A pair is counted in ipUsernameFailureCounts until it reaches max_attempts_per_ip_username,
// then moves to blockedIPUsernames until BlockedUntil. Each table is bounded by
// max_ip_username_entries on its own: making room for a counter drops another counter,
// and an active block is never dropped. When every block slot holds an active block, the
// pair stays at its threshold and is blocked by its next failure once a slot is free
// (Tier 2 keeps counting its address meanwhile).
func (a *AuthRateLimiter) updateIPUsernameFailure(ip, username string, failureTime time.Time) {
	if username == "" || a.config.MaxAttemptsPerIPUsername == 0 {
		return // Skip if username empty or feature disabled
	}

	ipUsernameKey := ip + "|" + username
	a.ipUsernameMu.Lock()
	defer a.ipUsernameMu.Unlock()

	if blocked, exists := a.blockedIPUsernames[ipUsernameKey]; exists {
		if failureTime.Before(blocked.BlockedUntil) {
			// A failure while blocked (recorded by an attempt checked before the block
			// was set) renews the block, as reaching the threshold again would.
			// failureTime was taken before the lock, so it can be earlier than the
			// failure that set the block: never shorten it.
			blocked.FailureCount++
			if renewed := failureTime.Add(a.config.IPUsernameBlockDuration); renewed.After(blocked.BlockedUntil) {
				blocked.LastFailure = failureTime
				blocked.BlockedUntil = renewed
				a.ipUsernameBlockQueue.fix(blocked)
			}
			return
		}
		a.dropIPUsernameBlock(ipUsernameKey) // expired: the pair starts over
	}

	info, exists := a.ipUsernameFailureCounts[ipUsernameKey]
	if !exists {
		if a.config.MaxIPUsernameEntries > 0 && len(a.ipUsernameFailureCounts) >= a.config.MaxIPUsernameEntries {
			a.evictOldestIPUsername()
		}
		info = &IPUsernameFailureInfo{FirstFailure: failureTime}
		a.addIPUsernameCounter(ipUsernameKey, info)
	}
	info.FailureCount++
	info.LastFailure = failureTime

	if info.FailureCount < a.config.MaxAttemptsPerIPUsername {
		return
	}

	if a.config.MaxIPUsernameEntries > 0 && len(a.blockedIPUsernames) >= a.config.MaxIPUsernameEntries &&
		!a.removeEndedIPUsernameBlock(failureTime) {
		logger.Warn("Auth rate limiter: IP+username block table full of active blocks, pair not blocked (Tier 1)",
			"protocol", a.protocol,
			"ip", ip,
			"username", username,
			"failure_count", info.FailureCount,
			"ip_username_limit", a.config.MaxIPUsernameEntries)
		return
	}

	blockedUntil := failureTime.Add(a.config.IPUsernameBlockDuration)
	a.addIPUsernameBlock(ipUsernameKey, &BlockedIPUsernameInfo{
		BlockedUntil: blockedUntil,
		FailureCount: info.FailureCount,
		FirstFailure: info.FirstFailure,
		LastFailure:  failureTime,
		Protocol:     a.protocol,
		IP:           ip,
		Username:     username,
	})
	a.dropIPUsernameCounter(ipUsernameKey)
	logger.Info("Auth rate limiter: IP+username blocked (Tier 1)",
		"protocol", a.protocol,
		"ip", ip,
		"username", username,
		"failure_count", info.FailureCount,
		"blocked_until", blockedUntil.Format(time.RFC3339))
	// TODO: Broadcast to cluster (future: a BroadcastBlockIPUsername method)
}

// clearIPUsernameFailure clears IP+username failure tracking after successful auth,
// unless the pair has an active block (see clearFailureTracking).
func (a *AuthRateLimiter) clearIPUsernameFailure(ip, username string) {
	if username == "" {
		return
	}

	ipUsernameKey := ip + "|" + username
	a.ipUsernameMu.Lock()
	defer a.ipUsernameMu.Unlock()
	if entry, exists := a.blockedIPUsernames[ipUsernameKey]; exists && time.Now().Before(entry.BlockedUntil) {
		return
	}
	a.dropIPUsernameBlock(ipUsernameKey)
	a.dropIPUsernameCounter(ipUsernameKey)
}

// updateUsernameFailure tracks username authentication failures (cluster-synchronized)
func (a *AuthRateLimiter) updateUsernameFailure(username string, failureTime time.Time) {
	if username == "" {
		return // Skip empty usernames
	}

	a.countUsernameFailure(username, failureTime)

	// Broadcast to cluster, with usernameMu released (see updateFailureTracking)
	if a.clusterLimiter != nil {
		a.clusterLimiter.BroadcastUsernameFailure(username)
	}
}

func (a *AuthRateLimiter) countUsernameFailure(username string, failureTime time.Time) {
	a.usernameMu.Lock()
	defer a.usernameMu.Unlock()

	// Enforce size limit with LRU eviction (if configured)
	if _, exists := a.usernameFailureCounts[username]; !exists && a.config.MaxUsernameEntries > 0 && len(a.usernameFailureCounts) >= a.config.MaxUsernameEntries {
		a.evictOldestUsername()
	}

	info, exists := a.usernameFailureCounts[username]
	if !exists {
		info = &UsernameFailureInfo{FirstFailure: failureTime}
		a.addUsernameCounter(username, info)
	}

	info.FailureCount++
	info.LastFailure = failureTime
}

// clearUsernameFailure clears username failure tracking (cluster-synchronized)
func (a *AuthRateLimiter) clearUsernameFailure(username string) {
	if username == "" {
		return // Skip empty usernames
	}

	a.usernameMu.Lock()
	_, tracked := a.usernameFailureCounts[username]
	a.dropUsernameCounter(username)
	a.usernameMu.Unlock()

	logger.Debug("Auth limiter: Cleared username failure tracking after successful login", "protocol", a.protocol, "username", username)

	// Every username failure is broadcast, so a peer holds failures for this
	// username only if one reached us too. With none here there is nothing for
	// the cluster to clear, and an ordinary login - the most frequent event a
	// proxy sees - costs no gossip. A failure still in flight stays counted on
	// the peer that saw it until its window ends; the count is statistics only.
	if tracked && a.clusterLimiter != nil {
		a.clusterLimiter.BroadcastUsernameSuccess(username)
	}
}

// getUsernameFailureCount returns the number of failures for a username
func (a *AuthRateLimiter) getUsernameFailureCount(username string) int {
	if username == "" {
		return 0
	}

	a.usernameMu.RLock()
	defer a.usernameMu.RUnlock()

	if info, exists := a.usernameFailureCounts[username]; exists {
		return info.FailureCount
	}
	return 0
}

func (a *AuthRateLimiter) cleanupRoutine(interval time.Duration) {
	// Handle zero or negative interval (skip cleanup)
	if interval <= 0 {
		interval = 10 * time.Minute // Default to 10 minutes if not set
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			a.cleanupExpiredEntries()
		case <-a.stopCleanup:
			return
		}
	}
}

func (a *AuthRateLimiter) cleanupExpiredEntries() {
	now := time.Now()

	// Clean up expired IP+username blocks and old IP+username failure tracking (Tier 1).
	// The window ages out counters only: a block lasts until BlockedUntil.
	a.ipUsernameMu.Lock()
	expiredIPUsernameBlocks := 0
	a.ipUsernameBlockQueue.removeIf(func(blocked *BlockedIPUsernameInfo) bool {
		if now.Before(blocked.BlockedUntil) {
			return false
		}
		delete(a.blockedIPUsernames, blocked.key)
		expiredIPUsernameBlocks++
		return true
	})
	expiredIPUsernameFailures := 0
	ipUsernameCutoff := now.Add(-a.config.IPUsernameWindowDuration)
	a.ipUsernameQueue.removeIf(func(info *IPUsernameFailureInfo) bool {
		if !info.LastFailure.Before(ipUsernameCutoff) {
			return false
		}
		delete(a.ipUsernameFailureCounts, info.key)
		expiredIPUsernameFailures++
		return true
	})
	a.ipUsernameMu.Unlock()

	// Clean up expired IP blocks (Tier 2)
	a.ipMu.Lock()
	expiredBlocks := 0
	for ip, blocked := range a.blockedIPs {
		if now.After(blocked.BlockedUntil) {
			delete(a.blockedIPs, ip)
			expiredBlocks++
		}
	}
	a.ipMu.Unlock()

	// Clean up old IP failure tracking (Tier 2)
	a.ipMu.Lock()
	expiredFailures := 0
	ipCutoff := now.Add(-a.config.IPWindowDuration)
	expiredIP := func(info *IPFailureInfo) bool {
		if !info.LastFailure.Before(ipCutoff) {
			return false
		}
		delete(a.ipFailureCounts, info.key)
		expiredFailures++
		return true
	}
	a.ipQueue.removeIf(expiredIP)
	a.ipParked.removeIf(expiredIP)
	a.ipMu.Unlock()

	// Clean up old username failure tracking (statistics only)
	a.usernameMu.Lock()
	expiredUsernames := 0
	usernameCutoff := now.Add(-a.config.UsernameWindowDuration)
	a.usernameQueue.removeIf(func(info *UsernameFailureInfo) bool {
		if !info.LastFailure.Before(usernameCutoff) {
			return false
		}
		delete(a.usernameFailureCounts, info.key)
		expiredUsernames++
		return true
	})
	a.usernameMu.Unlock()

	if expiredIPUsernameBlocks > 0 || expiredIPUsernameFailures > 0 || expiredBlocks > 0 || expiredFailures > 0 || expiredUsernames > 0 {
		logger.Debug("Auth limiter: Cleaned up expired entries", "protocol", a.protocol,
			"expired_ip_username_blocks", expiredIPUsernameBlocks,
			"expired_ip_username_failures", expiredIPUsernameFailures,
			"expired_ip_blocks", expiredBlocks,
			"expired_ip_failures", expiredFailures,
			"expired_username_failures", expiredUsernames)
	}

	// Update Prometheus metrics every cleanup cycle
	a.ipUsernameMu.RLock()
	totalIPUsernameBlocks := len(a.blockedIPUsernames)
	totalIPUsername := len(a.ipUsernameFailureCounts) + totalIPUsernameBlocks
	a.ipUsernameMu.RUnlock()

	a.ipMu.RLock()
	totalBlockedIPs := len(a.blockedIPs)
	totalIPFailures := len(a.ipFailureCounts)
	a.ipMu.RUnlock()

	a.usernameMu.RLock()
	totalUsernames := len(a.usernameFailureCounts)
	a.usernameMu.RUnlock()

	metrics.AuthRateLimiterIPUsernameEntries.WithLabelValues(a.metricsProtocol, a.serverName, a.hostname).Set(float64(totalIPUsername))
	metrics.AuthRateLimiterIPEntries.WithLabelValues(a.metricsProtocol, a.serverName, a.hostname).Set(float64(totalIPFailures))
	metrics.AuthRateLimiterUsernameEntries.WithLabelValues(a.metricsProtocol, a.serverName, a.hostname).Set(float64(totalUsernames))
	metrics.AuthRateLimiterBlockedIPs.WithLabelValues(a.metricsProtocol, a.serverName, a.hostname).Set(float64(totalBlockedIPs))

	// Log memory usage stats every 10 cleanup cycles (~50 minutes with 5min default cleanup interval)
	// This helps monitor for memory leaks and effectiveness of size caps
	a.cleanupCounter++
	if a.cleanupCounter%10 == 0 {
		logger.Info("Auth rate limiter stats", "protocol", a.protocol,
			"ip_username_entries", totalIPUsername,
			"ip_username_blocks", totalIPUsernameBlocks,
			"ip_username_limit", a.config.MaxIPUsernameEntries,
			"blocked_ips", totalBlockedIPs,
			"ip_failure_entries", totalIPFailures,
			"ip_limit", a.config.MaxIPEntries,
			"username_entries", totalUsernames,
			"username_limit", a.config.MaxUsernameEntries)
	}
}

func (a *AuthRateLimiter) GetStats(ctx context.Context, windowDuration time.Duration) map[string]any {
	if a == nil {
		return map[string]any{"enabled": false}
	}

	// Collect in-memory stats
	a.ipUsernameMu.RLock()
	ipUsernameCounters := len(a.ipUsernameFailureCounts)
	ipUsernameBlocks := len(a.blockedIPUsernames)
	a.ipUsernameMu.RUnlock()
	blockedIPUsernameCount := ipUsernameCounters + ipUsernameBlocks

	a.ipMu.RLock()
	blockedIPCount := len(a.blockedIPs)
	trackedIPs := len(a.ipFailureCounts)
	a.ipMu.RUnlock()

	a.usernameMu.RLock()
	trackedUsernames := len(a.usernameFailureCounts)
	a.usernameMu.RUnlock()

	stats := map[string]any{
		"enabled":              true,
		"blocked_ip_usernames": blockedIPUsernameCount, // Tier 1: IP+username entries (counters and blocks)
		"blocked_ips":          blockedIPCount,         // Tier 2: IP-only blocks
		"tracked_ips":          trackedIPs,
		"tracked_usernames":    trackedUsernames,
		"cluster_enabled":      a.clusterLimiter != nil,
		"memory_usage": map[string]any{
			"ip_username_entries":     blockedIPUsernameCount,
			"ip_username_limit":       a.config.MaxIPUsernameEntries,
			"ip_failure_entries":      trackedIPs,
			"ip_limit":                a.config.MaxIPEntries,
			"username_entries":        trackedUsernames,
			"username_limit":          a.config.MaxUsernameEntries,
			"ip_username_utilization": roundToTwoDecimals(float64(max(ipUsernameCounters, ipUsernameBlocks)) / float64(max(a.config.MaxIPUsernameEntries, 1)) * 100), // the limit bounds each table
			"ip_utilization":          roundToTwoDecimals(float64(trackedIPs) / float64(max(a.config.MaxIPEntries, 1)) * 100),
			"username_utilization":    roundToTwoDecimals(float64(trackedUsernames) / float64(max(a.config.MaxUsernameEntries, 1)) * 100),
		},
		"config": map[string]any{
			"max_attempts_per_ip_username": a.config.MaxAttemptsPerIPUsername,
			"ip_username_block_duration":   a.config.IPUsernameBlockDuration.String(),
			"ip_username_window_duration":  a.config.IPUsernameWindowDuration.String(),
			"max_attempts_per_ip":          a.config.MaxAttemptsPerIP,
			"ip_block_duration":            a.config.IPBlockDuration.String(),
			"ip_window_duration":           a.config.IPWindowDuration.String(),
			"max_attempts_per_username":    a.config.MaxAttemptsPerUsername,
			"username_window_duration":     a.config.UsernameWindowDuration.String(),
		},
	}

	return stats
}

// BlockedEntry represents a blocked IP or IP+username combination
type BlockedEntry struct {
	IP           string    `json:"ip"`
	Username     string    `json:"username,omitempty"` // Empty for IP-only blocks
	BlockedUntil time.Time `json:"blocked_until"`
	FailureCount int       `json:"failure_count"`
	FirstFailure time.Time `json:"first_failure"`
	LastFailure  time.Time `json:"last_failure"`
	Protocol     string    `json:"protocol"`
	Type         string    `json:"type"` // "ip_username" or "ip"
}

// GetBlockedEntries returns all currently blocked IPs and IP+username combinations
func (a *AuthRateLimiter) GetBlockedEntries() []BlockedEntry {
	if a == nil {
		return nil
	}

	var entries []BlockedEntry
	now := time.Now()

	// Get IP+username blocks (Tier 1)
	a.ipUsernameMu.RLock()
	for _, info := range a.blockedIPUsernames {
		// Skip if block has expired
		if info.BlockedUntil.Before(now) {
			continue
		}
		entries = append(entries, BlockedEntry{
			IP:           info.IP,
			Username:     info.Username,
			BlockedUntil: info.BlockedUntil,
			FailureCount: info.FailureCount,
			FirstFailure: info.FirstFailure,
			LastFailure:  info.LastFailure,
			Protocol:     info.Protocol,
			Type:         "ip_username",
		})
	}
	a.ipUsernameMu.RUnlock()

	// Get IP-only blocks (Tier 2)
	a.ipMu.RLock()
	for ip, info := range a.blockedIPs {
		// Skip if block has expired
		if info.BlockedUntil.Before(now) {
			continue
		}
		entries = append(entries, BlockedEntry{
			IP:           ip,
			BlockedUntil: info.BlockedUntil,
			FailureCount: info.FailureCount,
			FirstFailure: info.FirstFailure,
			LastFailure:  info.LastFailure,
			Protocol:     info.Protocol,
			Type:         "ip",
		})
	}
	a.ipMu.RUnlock()

	return entries
}

func (a *AuthRateLimiter) Stop() {
	if a == nil {
		return
	}
	a.stopOnce.Do(func() {
		if a.stopCleanup != nil {
			close(a.stopCleanup)
		}
	})
	if a.clusterLimiter != nil {
		a.clusterLimiter.Stop()
	}
}

// addIPUsernameCounter stores info as the failure counter of key.
// Caller must hold ipUsernameMu write lock
func (a *AuthRateLimiter) addIPUsernameCounter(key string, info *IPUsernameFailureInfo) {
	info.key = key
	a.ipUsernameFailureCounts[key] = info
	a.ipUsernameQueue.add(info)
}

// dropIPUsernameCounter deletes the failure counter of key, if there is one.
// Caller must hold ipUsernameMu write lock
func (a *AuthRateLimiter) dropIPUsernameCounter(key string) {
	if info, exists := a.ipUsernameFailureCounts[key]; exists {
		a.ipUsernameQueue.remove(info)
		delete(a.ipUsernameFailureCounts, key)
	}
}

// evictOldestIPUsername drops the IP+username failure counter with the oldest
// FirstFailure to make room in ipUsernameFailureCounts. Blocks live in blockedIPUsernames
// and are not touched.
// Caller must hold ipUsernameMu write lock
func (a *AuthRateLimiter) evictOldestIPUsername() {
	oldest, ok := a.ipUsernameQueue.front()
	if !ok {
		return
	}
	a.dropIPUsernameCounter(oldest.key)
	logger.Debug("Auth limiter: Evicted oldest IP+username entry (size limit)", "protocol", a.protocol, "key", oldest.key, "first_failure", oldest.FirstFailure)
}

// addIPUsernameBlock stores blocked as the block of key.
// Caller must hold ipUsernameMu write lock
func (a *AuthRateLimiter) addIPUsernameBlock(key string, blocked *BlockedIPUsernameInfo) {
	blocked.key = key
	a.blockedIPUsernames[key] = blocked
	a.ipUsernameBlockQueue.add(blocked)
}

// dropIPUsernameBlock deletes the block of key, if there is one.
// Caller must hold ipUsernameMu write lock
func (a *AuthRateLimiter) dropIPUsernameBlock(key string) {
	if blocked, exists := a.blockedIPUsernames[key]; exists {
		a.ipUsernameBlockQueue.remove(blocked)
		delete(a.blockedIPUsernames, key)
	}
}

// removeEndedIPUsernameBlock deletes the IP+username block that ends first if it ended
// by now, and reports whether it did. The blocks are queued by BlockedUntil, so when
// that one has not ended, none has: making room never ends an active block. A full
// table of active blocks costs O(1) per failure and a block that has ended O(log n),
// where searching the table cost O(n) once per block end (#792).
// Caller must hold ipUsernameMu write lock
func (a *AuthRateLimiter) removeEndedIPUsernameBlock(now time.Time) bool {
	first, ok := a.ipUsernameBlockQueue.front()
	if !ok || now.Before(first.BlockedUntil) {
		return false
	}
	a.dropIPUsernameBlock(first.key)
	return true
}

// addIPCounter stores info as the failure counter of ip.
// Caller must hold ipMu write lock
func (a *AuthRateLimiter) addIPCounter(ip string, info *IPFailureInfo) {
	info.key = ip
	a.ipFailureCounts[ip] = info
	a.ipQueue.add(info)
}

// dropIPCounter deletes the failure counter of ip, if there is one.
// Caller must hold ipMu write lock
func (a *AuthRateLimiter) dropIPCounter(ip string) {
	if info, exists := a.ipFailureCounts[ip]; exists {
		a.ipQueue.remove(info)
		a.ipParked.remove(info)
		delete(a.ipFailureCounts, ip)
	}
}

// evictOldestIP drops the failure counter with the oldest FirstFailure to make room
// in ipFailureCounts. Counters of actively blocked addresses are passed over while any
// other is left, and the block itself is never touched: it lives in blockedIPs until
// cleanupExpiredEntries removes it after BlockedUntil. Deleting the block here ended it
// early, and the longest-blocked addresses, having the oldest first failures, went first.
// When every tracked address is blocked, the counter parked with the earliest block end
// goes anyway to keep the table bounded; its block still stands.
//
// A counter found at the front of ipQueue while its address is blocked moves to ipParked
// until the block ends, so that a block is passed over once and not by every eviction
// while it lasts. A block that a peer's UNBLOCK_IP lifts early keeps its counter parked
// until the end it had.
// Caller must hold ipMu write lock
func (a *AuthRateLimiter) evictOldestIP() {
	now := time.Now()
	// Counters whose block has ended go back in line. If the block was extended in the
	// meantime, the loop below parks them again once they reach the front.
	for parked, ok := a.ipParked.front(); ok && !now.Before(parked.parkedUntil); parked, ok = a.ipParked.front() {
		a.ipParked.remove(parked)
		parked.parkedUntil = time.Time{}
		a.ipQueue.add(parked)
	}
	for oldest, ok := a.ipQueue.front(); ok; oldest, ok = a.ipQueue.front() {
		blocked, exists := a.blockedIPs[oldest.key]
		if !exists || !now.Before(blocked.BlockedUntil) {
			break
		}
		a.ipQueue.remove(oldest)
		oldest.parkedUntil = blocked.BlockedUntil
		a.ipParked.add(oldest)
	}

	victim, ok := a.ipQueue.front()
	allBlocked := !ok
	if allBlocked {
		if victim, ok = a.ipParked.front(); !ok {
			return
		}
	}
	a.dropIPCounter(victim.key)
	logger.Debug("Auth limiter: Evicted oldest IP entry (size limit)", "protocol", a.protocol, "ip", victim.key, "first_failure", victim.FirstFailure, "blocked", allBlocked)
}

// addUsernameCounter stores info as the failure counter of username.
// Caller must hold usernameMu write lock
func (a *AuthRateLimiter) addUsernameCounter(username string, info *UsernameFailureInfo) {
	info.key = username
	a.usernameFailureCounts[username] = info
	a.usernameQueue.add(info)
}

// dropUsernameCounter deletes the failure counter of username, if there is one.
// Caller must hold usernameMu write lock
func (a *AuthRateLimiter) dropUsernameCounter(username string) {
	if info, exists := a.usernameFailureCounts[username]; exists {
		a.usernameQueue.remove(info)
		delete(a.usernameFailureCounts, username)
	}
}

// evictOldestUsername removes the oldest username entry by FirstFailure time
// Caller must hold usernameMu write lock
func (a *AuthRateLimiter) evictOldestUsername() {
	oldest, ok := a.usernameQueue.front()
	if !ok {
		return
	}
	a.dropUsernameCounter(oldest.key)
	logger.Debug("Auth limiter: Evicted oldest username entry (size limit)", "protocol", a.protocol, "username", oldest.key, "first_failure", oldest.FirstFailure)
}

// roundToTwoDecimals rounds a float to 2 decimal places
func roundToTwoDecimals(val float64) float64 {
	return float64(int(val*100+0.5)) / 100
}
