package userapi

import (
	"context"
	"net"
	"testing"

	"github.com/migadu/sora/config"
)

// TestAuthRateLimiterHonorsTrustedNetworks verifies that userapi.New passes
// options.TrustedNetworks to the authentication rate limiter so IPs within
// trusted_networks are exempt from IP-wide lockouts.
func TestAuthRateLimiterHonorsTrustedNetworks(t *testing.T) {
	rateCfg := config.DefaultAuthRateLimiterConfig()
	rateCfg.Enabled = true
	rateCfg.MaxAttemptsPerIP = 2
	rateCfg.MaxAttemptsPerUsername = 0

	s, err := New(nil, ServerOptions{
		Name:            "userapi-trusted-networks",
		JWTSecret:       "userapi-trusted-networks-secret!!",
		TrustedNetworks: []string{"10.0.0.0/8"},
		AuthRateLimit:   rateCfg,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s.authLimiter == nil {
		t.Fatal("expected authLimiter to be initialized")
	}

	ctx := context.Background()
	trustedAddr := &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 45678}

	s.authLimiter.RecordAuthAttempt(ctx, trustedAddr, "user1@example.com", false)
	s.authLimiter.RecordAuthAttempt(ctx, trustedAddr, "user2@example.com", false)

	if err := s.authLimiter.CanAttemptAuth(ctx, trustedAddr, "user3@example.com"); err != nil {
		t.Fatalf("trusted network IP 10.1.2.3 was blocked by userapi authLimiter: %v", err)
	}

	otherAddr := &net.TCPAddr{IP: net.ParseIP("192.0.2.3"), Port: 45678}
	s.authLimiter.RecordAuthAttempt(ctx, otherAddr, "user1@example.com", false)
	s.authLimiter.RecordAuthAttempt(ctx, otherAddr, "user2@example.com", false)
	if err := s.authLimiter.CanAttemptAuth(ctx, otherAddr, "user3@example.com"); err == nil {
		t.Fatal("an address outside trusted_networks was not blocked after max_attempts_per_ip failures")
	}
}
