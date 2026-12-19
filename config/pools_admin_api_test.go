package config

import (
	"strings"
	"testing"
)

// A pool's admin_api_url is where an Admin API without a database forwards the account
// endpoints of the pool's accounts, with admin_api_key. The requests carry that key and
// account passwords, so the URL is held to the rules of a remote lookup URL: https://
// unless the host is a loopback address, and no credentials in it.
func TestPoolsConfig_AdminAPI(t *testing.T) {
	pool := func(keys string) string {
		return "[[pool]]\nname = \"sora0\"\nbackends = [\"10.0.0.1\"]\ndefault = true\n" + keys
	}
	tests := []struct {
		name, keys, wantErr string
	}{
		{"https with a key", "admin_api_url = \"https://admin.sora0.example:8080\"\nadmin_api_key = \"0123456789abcdef0123\"\n", ""},
		{"a path prefix", "admin_api_url = \"https://gw.example/sora0/\"\nadmin_api_key = \"0123456789abcdef0123\"\n", ""},
		{"plain http to loopback", "admin_api_url = \"http://127.0.0.1:8080\"\nadmin_api_key = \"0123456789abcdef0123\"\n", ""},
		{"a CA file", "admin_api_url = \"https://admin.sora0.example\"\nadmin_api_key = \"k\"\nadmin_api_ca_file = \"/etc/sora/ca.pem\"\n", ""},
		{"plain http elsewhere", "admin_api_url = \"http://admin.sora0.example:8080\"\nadmin_api_key = \"k\"\n", "admin_api_url must use https://"},
		{"no key", "admin_api_url = \"https://admin.sora0.example\"\n", "admin_api_url needs admin_api_key"},
		{"a key without a URL", "admin_api_key = \"k\"\n", "need admin_api_url"},
		{"a CA file without a URL", "admin_api_ca_file = \"/etc/sora/ca.pem\"\n", "need admin_api_url"},
		{"credentials in the URL", "admin_api_url = \"https://user:secret@admin.sora0.example\"\nadmin_api_key = \"k\"\n", "credentials belong in admin_api_key"},
		{"a query", "admin_api_url = \"https://admin.sora0.example/?x=1\"\nadmin_api_key = \"k\"\n", "no query or fragment"},
		{"no host", "admin_api_url = \"https:///admin\"\nadmin_api_key = \"k\"\n", "no host"},
		{"another scheme", "admin_api_url = \"ftp://admin.sora0.example\"\nadmin_api_key = \"k\"\n", "scheme must be http or https"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadPoolsConfig(t, pool(tt.keys))
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			err = cfg.ValidatePools()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("ValidatePools: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("ValidatePools = %v, want an error containing %q", err, tt.wantErr)
			case tt.wantErr != "" && strings.Contains(err.Error(), "secret"):
				t.Fatalf("the error shows the URL's password: %v", err)
			}
		})
	}
}

// admin_api_url is used only by an Admin API on a node without a database; anywhere
// else it is warned about.
func TestPoolsConfig_AdminAPIURLWarnings(t *testing.T) {
	const pool = "[[pool]]\nname = \"sora0\"\nbackends = [\"10.0.0.1\"]\ndefault = true\nadmin_api_url = \"https://admin.sora0.example\"\nadmin_api_key = \"0123456789abcdef0123\"\n"
	const lookup = "[server.remote_lookup]\nenabled = true\nurl = \"https://lookup.example.com/?email=$email\"\n"
	const admin = "\n[[server]]\ntype = \"http_admin_api\"\nname = \"admin\"\naddr = \"127.0.0.1:8080\"\napi_key = \"0123456789abcdef0123\"\n"
	const proxy = "\n[[server]]\ntype = \"imap_proxy\"\nname = \"imap-proxy\"\naddr = \"127.0.0.1:1143\"\n"
	tests := []struct {
		name, servers string
		warned        bool
	}{
		{"Admin API without a database", proxy + lookup + admin + lookup, false},
		{"Admin API with a database", proxy + lookup + admin, true},
		{"no Admin API", proxy + lookup, true},
		{"a proxy needs the database", proxy + admin + lookup, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadPoolsConfig(t, pool+tt.servers)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			warned := false
			for _, w := range cfg.poolWarnings() {
				warned = warned || strings.Contains(w, "'admin_api_url'")
			}
			if warned != tt.warned {
				t.Errorf("admin_api_url warned about = %v, want %v (%v)", warned, tt.warned, cfg.poolWarnings())
			}
		})
	}
}
