package lmtpproxy

import (
	"context"
	"testing"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/pkg/resilient"
)

// An enabled remote lookup that cannot be built fails the start: the proxy never runs
// without the lookup it is configured with, which would answer the lookup's users from
// the database (550 5.1.1, so their mail bounces).
func TestNew_InvalidRemoteLookupFails(t *testing.T) {
	for name, lookup := range map[string]*config.RemoteLookupConfig{
		"plaintext_url":      {Enabled: true, URL: "http://lookup.example.com/lookup?email=$email"},
		"invalid_timeout":    {Enabled: true, URL: "http://127.0.0.1:1/lookup?email=$email", Timeout: "5"},
		"placeholder_host":   {Enabled: true, URL: "https://$email.lookup.example.com/lookup"},
		"missing_host":       {Enabled: true, URL: "https:///lookup?email=$email"},
		"unsupported_scheme": {Enabled: true, URL: "ftp://localhost/lookup?email=$email"},
	} {
		t.Run(name, func(t *testing.T) {
			srv, err := New(context.Background(), &resilient.ResilientDatabase{}, "localhost", ServerOptions{
				Name: "test", Addr: "127.0.0.1:0", RemoteAddrs: []string{"127.0.0.1:1"},
				RemoteLookup: lookup,
			})
			if err == nil {
				srv.Stop()
				t.Fatal("LMTP proxy started without its remote lookup")
			}
		})
	}
}
