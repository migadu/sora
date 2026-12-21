package userapiproxy

import (
	"context"
	"testing"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/pkg/resilient"
)

// An enabled remote lookup that cannot be built fails the start: the proxy never runs
// without the lookup it is configured with.
// TestPools_InvalidLookupFailsTheStart covers the named-pool proxy.
func TestNew_InvalidRemoteLookupFails(t *testing.T) {
	for name, lookup := range map[string]*config.RemoteLookupConfig{
		"plaintext_url":      {Enabled: true, URL: "http://lookup.example.com/lookup?email=$email"},
		"invalid_timeout":    {Enabled: true, URL: "http://127.0.0.1:1/lookup?email=$email", Timeout: "5"},
		"placeholder_host":   {Enabled: true, URL: "https://$email.lookup.example.com/lookup"},
		"missing_host":       {Enabled: true, URL: "https:///lookup?email=$email"},
		"unsupported_scheme": {Enabled: true, URL: "ftp://localhost/lookup?email=$email"},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := New(context.Background(), &resilient.ResilientDatabase{}, ServerOptions{
				Name: "test", Addr: "127.0.0.1:0", JWTSecret: "test-secret-key-at-least-32-bytes!!",
				RemoteAddrs:  []string{"127.0.0.1:8081"},
				RemoteLookup: lookup,
			})
			if err == nil {
				s.cancel()
				t.Fatal("User API proxy started without its remote lookup")
			}
		})
	}
}
