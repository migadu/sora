package config

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// loadPoolsConfig writes a TOML snippet to a temp file and runs it through the real loader,
// so the [[pool]] decoding is exercised the way sora does it, not by decoding a struct by hand.
func loadPoolsConfig(t *testing.T, content string) (Config, error) {
	t.Helper()
	tmp, err := os.CreateTemp(t.TempDir(), "pools-*.toml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	var cfg Config
	err = LoadConfigFromFile(tmp.Name(), &cfg)
	return cfg, err
}

const poolsBase = `
[[pool]]
name = "sora0"
backends = ["10.0.0.1", "10.0.0.2"]
default = true
remote_use_proxy_protocol = true
remote_use_id_command = true

[[pool]]
name = "dovecot1"
backends = ["10.0.2.1:143"]
remote_tls = true
remote_tls_verify = false
`

func TestPoolsConfig_LoadsBlocksAndDefaults(t *testing.T) {
	cfg, err := loadPoolsConfig(t, poolsBase+`
[[server]]
type = "imap_proxy"
name = "imap-proxy"
addr = ":1143"
remote_port = 143
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := cfg.ValidatePools(); err != nil {
		t.Fatalf("ValidatePools: %v", err)
	}
	if !cfg.HasPools() || len(cfg.Pools) != 2 {
		t.Fatalf("expected 2 pools, got %d", len(cfg.Pools))
	}
	sora0, dovecot1 := cfg.Pools[0], cfg.Pools[1]
	if sora0.Name != "sora0" || len(sora0.Backends) != 2 || !sora0.Default {
		t.Errorf("sora0 decoded wrong: %+v", sora0)
	}
	if !sora0.RemoteUseProxyProtocol || !sora0.RemoteUseIDCommand || sora0.RemoteTLS {
		t.Errorf("sora0 settings decoded wrong: %+v", sora0)
	}
	if !sora0.GetRemoteTLSVerify() {
		t.Errorf("remote_tls_verify must default to true when unset")
	}
	if dovecot1.Name != "dovecot1" || dovecot1.Default || !dovecot1.RemoteTLS || dovecot1.GetRemoteTLSVerify() {
		t.Errorf("dovecot1 decoded wrong: %+v", dovecot1)
	}
	if d := cfg.DefaultPool(); d == nil || d.Name != "sora0" {
		t.Errorf("DefaultPool = %v, want sora0", d)
	}
}

func TestPoolsConfig_NoPoolsIsLegacy(t *testing.T) {
	cfg, err := loadPoolsConfig(t, `
[[server]]
type = "imap_proxy"
name = "imap-proxy"
addr = ":1143"
remote_addrs = ["backend1:143"]
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.HasPools() || cfg.DefaultPool() != nil {
		t.Fatalf("no [[pool]] blocks must mean no pools")
	}
	if err := cfg.ValidatePools(); err != nil {
		t.Fatalf("legacy remote_addrs config must validate: %v", err)
	}
}

// twoPoolsNoDefault is two pools, neither of them the default.
const twoPoolsNoDefault = `
[[pool]]
name = "sora0"
backends = ["10.0.0.1"]
[[pool]]
name = "sora1"
backends = ["10.0.1.1"]
`

func TestPoolsConfig_Validation(t *testing.T) {
	cases := []struct {
		name string
		toml string
		want string // substring of the validation error; "" = must pass
	}{
		{
			name: "duplicate pool name",
			toml: poolsBase + `
[[pool]]
name = "sora0"
backends = ["10.0.9.1"]
`,
			want: "declared more than once",
		},
		{
			name: "missing name",
			toml: `
[[pool]]
backends = ["10.0.0.1"]
`,
			want: "name is required",
		},
		{
			name: "whitespace in name",
			toml: `
[[pool]]
name = "sora 0"
backends = ["10.0.0.1"]
`,
			want: "whitespace",
		},
		{
			name: "no backends",
			toml: `
[[pool]]
name = "empty"
backends = []
`,
			want: "at least one host",
		},
		{
			name: "same host in two pools",
			toml: poolsBase + `
[[pool]]
name = "sora1"
backends = ["10.0.0.2"]
`,
			want: `already belongs to pool "sora0"`,
		},
		{
			name: "same host differs only by case",
			toml: `
[[pool]]
name = "a"
backends = ["Backend1.internal"]
[[pool]]
name = "b"
backends = ["backend1.internal"]
`,
			want: "already belongs to pool",
		},
		{
			name: "two defaults",
			toml: poolsBase + `
[[pool]]
name = "sora1"
backends = ["10.0.1.1"]
default = true
`,
			want: "only one pool may be default",
		},
		{
			name: "proxy keeps remote_addrs next to pools",
			toml: poolsBase + `
[[server]]
type = "pop3_proxy"
name = "pop3-proxy"
addr = ":1110"
remote_addrs = ["backend1:110"]
`,
			want: "remote_addrs cannot be combined",
		},
		{
			name: "non-proxy server with remote_addrs is not the pools' business",
			toml: poolsBase + `
[[server]]
type = "imap"
name = "imap"
addr = ":143"
remote_addrs = ["stray:143"]
`,
			want: "",
		},
		{
			name: "lookup_local_users without a default pool",
			toml: `
[[pool]]
name = "sora0"
backends = ["10.0.0.1"]

[[server]]
type = "imap_proxy"
name = "imap-proxy"
addr = ":1143"
remote_port = 143
[server.remote_lookup]
enabled = true
url = "https://lookup.example.com/?email=$email"
lookup_local_users = true
`,
			want: "lookup_local_users = true needs a pool with default = true",
		},
		{
			name: "lookup_local_users with a default pool",
			toml: poolsBase + `
[[server]]
type = "imap_proxy"
name = "imap-proxy"
addr = ":1143"
remote_port = 143
[server.remote_lookup]
enabled = true
url = "https://lookup.example.com/?email=$email"
lookup_local_users = true
`,
			want: "",
		},
		{
			name: "no default pool and no local users is fine",
			toml: twoPoolsNoDefault + `
[[server]]
type = "lmtp_proxy"
name = "lmtp-proxy"
addr = ":24"
remote_port = 24
[server.remote_lookup]
enabled = true
url = "https://lookup.example.com/?email=$email"
`,
			want: "",
		},
		{
			// Without a remote lookup no user ever comes with a pool name: every login
			// would be refused.
			name: "no default pool and no remote lookup",
			toml: twoPoolsNoDefault + `
[[server]]
type = "lmtp_proxy"
name = "lmtp-proxy"
addr = ":24"
remote_port = 24
`,
			want: "without remote_lookup every user comes with no pool name",
		},
		{
			name: "disabled remote lookup counts as none",
			toml: twoPoolsNoDefault + `
[[server]]
type = "imap_proxy"
name = "imap-proxy"
addr = ":1143"
remote_port = 143
[server.remote_lookup]
enabled = false
url = "https://lookup.example.com/?email=$email"
`,
			want: "without remote_lookup every user comes with no pool name",
		},
		{
			// A bare host would be dialed without a port: every connection fails.
			name: "port-less backend and no remote_port",
			toml: poolsBase + `
[[server]]
type = "pop3_proxy"
name = "pop3-proxy"
addr = ":1110"
`,
			want: `server "pop3-proxy": remote_port is required`,
		},
		{
			name: "every backend has a port, no remote_port needed",
			toml: `
[[pool]]
name = "sora0"
backends = ["10.0.0.1:143", "[2001:db8::1]:143"]
default = true

[[server]]
type = "imap_proxy"
name = "imap-proxy"
addr = ":1143"
`,
			want: "",
		},
		{
			name: "same host in two pools, once with a port",
			toml: `
[[pool]]
name = "a"
backends = ["b1"]
[[pool]]
name = "b"
backends = ["B1:143"]
`,
			want: `already belongs to pool "a"`,
		},
		{
			// One pool per protocol on one machine: explicit, different ports.
			name: "same host in two pools on different explicit ports",
			toml: `
[[pool]]
name = "a"
backends = ["b1:143"]
default = true
[[pool]]
name = "b"
backends = ["b1:110"]
`,
			want: "",
		},
		{
			name: "same host and port in two pools",
			toml: `
[[pool]]
name = "a"
backends = ["10.0.0.1:143"]
[[pool]]
name = "b"
backends = ["10.0.0.1:0143"]
`,
			want: `already belongs to pool "a"`,
		},
		{
			// A port-less backend is that host on every proxy's remote_port.
			name: "port-less backend clashes with the same host on any port",
			toml: `
[[pool]]
name = "a"
backends = ["b1:110"]
[[pool]]
name = "b"
backends = ["b1"]
`,
			want: `already belongs to pool "a"`,
		},
		{
			name: "same IPv6 host in two spellings",
			toml: `
[[pool]]
name = "a"
backends = ["[2001:db8:0::1]:143"]
[[pool]]
name = "b"
backends = ["2001:db8::1"]
`,
			want: `already belongs to pool "a"`,
		},
		{
			name: "host listed twice in one pool",
			toml: `
[[pool]]
name = "a"
backends = ["10.0.0.1:143", "10.0.0.1"]
`,
			want: "listed more than once",
		},
		{
			// The loader trims the ends of every string; whitespace inside a backend was
			// kept, and the proxy dialed a name that never resolves (#1322).
			name: "space before the port",
			toml: `
[[pool]]
name = "sora0"
default = true
backends = ["192.0.2.10", "192.0.2.11 :143"]
`,
			want: `[[pool]] "sora0": backend "192.0.2.11 :143" contains whitespace`,
		},
		{
			name: "space inside a host name",
			toml: `
[[pool]]
name = "sora0"
backends = ["backend .example.com"]
`,
			want: `[[pool]] "sora0": backend "backend .example.com" contains whitespace`,
		},
		{
			name: "tab inside a backend",
			toml: `
[[pool]]
name = "sora0"
backends = ["192.0.2.10:\t143"]
`,
			want: `[[pool]] "sora0": backend "192.0.2.10:\t143" contains whitespace`,
		},
		{
			// Trimmed at load: " 192.0.2.10" is "192.0.2.10".
			name: "same host once with a leading space",
			toml: `
[[pool]]
name = "sora0"
backends = ["192.0.2.10", " 192.0.2.10"]
`,
			want: `[[pool]] "sora0": backend "192.0.2.10" is listed more than once`,
		},
		{
			// The IMAP proxy dials the port-less backend at remote_ports.imap, so it
			// needs no remote_port of its own.
			name: "remote_ports covers the proxy's protocol, no remote_port needed",
			toml: `
[[pool]]
name = "dovecot1"
backends = ["10.0.2.1"]
default = true
remote_ports = { imap = 993 }
[[server]]
type = "imap_proxy"
name = "imap-proxy"
addr = ":1143"
`,
			want: "",
		},
		{
			name: "remote_ports misses the proxy's protocol",
			toml: `
[[pool]]
name = "dovecot1"
backends = ["10.0.2.1"]
default = true
remote_ports = { imap = 993 }
[[server]]
type = "pop3_proxy"
name = "pop3-proxy"
addr = ":1110"
`,
			want: `server "pop3-proxy": remote_port is required, since pool backend "10.0.2.1" has no port and pool "dovecot1" has no remote_ports.pop3`,
		},
		{
			// Every port-less backend counts, not just the first one listed.
			name: "a second pool's port-less backend still needs remote_port",
			toml: `
[[pool]]
name = "dovecot1"
backends = ["10.0.2.1"]
default = true
remote_ports = { user_api = 8443 }
[[pool]]
name = "sora0"
backends = ["10.0.0.1"]
[[server]]
type = "user_api_proxy"
name = "user-api-proxy"
addr = ":8080"
`,
			want: `pool backend "10.0.0.1" has no port and pool "sora0" has no remote_ports.user_api`,
		},
		{
			name: "remote_ports with an unknown protocol",
			toml: `
[[pool]]
name = "a"
backends = ["10.0.0.1"]
remote_ports = { imap = 993, smtp = 25 }
`,
			want: `[[pool]] "a": remote_ports: unknown protocol "smtp"`,
		},
		{
			name: "remote_ports with port 0",
			toml: `
[[pool]]
name = "a"
backends = ["10.0.0.1"]
remote_ports = { pop3 = 0 }
`,
			want: `[[pool]] "a": remote_ports.pop3 = 0 is not a port`,
		},
		{
			name: "remote_ports above 65535",
			toml: `
[[pool]]
name = "a"
backends = ["10.0.0.1"]
remote_ports = { lmtp = 70000 }
`,
			want: `[[pool]] "a": remote_ports.lmtp = 70000 is not a port`,
		},
		{
			// A port-less backend is its host on every port, whichever remote_ports gives.
			name: "port-less backend with remote_ports still clashes with the same host",
			toml: `
[[pool]]
name = "a"
backends = ["10.0.0.1"]
remote_ports = { imap = 993 }
[[pool]]
name = "b"
backends = ["10.0.0.1:143"]
`,
			want: `already belongs to pool "a"`,
		},
		{
			name: "STARTTLS without TLS",
			toml: `
[[pool]]
name = "a"
backends = ["10.0.0.1"]
remote_tls_use_starttls = true
`,
			want: "remote_tls_use_starttls = true needs remote_tls = true",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadPoolsConfig(t, tc.toml)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			err = cfg.ValidatePools()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("expected valid, got: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got: %v", tc.want, err)
			}
		})
	}
}

// A pool's backends can be verified against a CA of its own (private-CA or self-signed
// backends), declared in the pool block like every other backend-leg setting. It only means
// something with remote_tls.
func TestPoolsConfig_CAFile(t *testing.T) {
	cfg, err := loadPoolsConfig(t, `
[[pool]]
name = "private"
backends = ["10.0.0.1"]
default = true
remote_tls = true
remote_tls_ca_file = "/etc/sora/private-ca.pem"

[[pool]]
name = "public"
backends = ["10.0.1.1"]
remote_tls = true
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := cfg.Pools[0].RemoteTLSCAFile; got != "/etc/sora/private-ca.pem" {
		t.Errorf("private pool CA file = %q", got)
	}
	if got := cfg.Pools[1].RemoteTLSCAFile; got != "" {
		t.Errorf("public pool CA file = %q, want none", got)
	}
	if err := cfg.ValidatePools(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	cfg, err = loadPoolsConfig(t, `
[[pool]]
name = "plain"
backends = ["10.0.0.1"]
default = true
remote_tls_ca_file = "/etc/sora/private-ca.pem"
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := cfg.ValidatePools(); err == nil || !strings.Contains(err.Error(), "remote_tls_ca_file needs remote_tls = true") {
		t.Fatalf("CA file without TLS: err = %v", err)
	}
}

// remote_ports gives a pool's port-less backends a port per protocol: one block can then
// describe backends on ports other than the proxies' remote_port, for every proxy at once.
func TestPoolsConfig_RemotePorts(t *testing.T) {
	cfg, err := loadPoolsConfig(t, `
[[pool]]
name = "dovecot1"
backends = ["Mail1.example.com", "10.0.2.2:10143", "2001:db8::1", "[2001:db8::2]"]
default = true
remote_tls = true
remote_ports = { imap = 993, pop3 = 995, managesieve = 4190 }
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := cfg.ValidatePools(); err != nil {
		t.Fatalf("ValidatePools: %v", err)
	}
	pool := &cfg.Pools[0]
	cases := []struct {
		protocol string
		want     []string
	}{
		// A port written on a backend wins; a bare IPv6 literal is one host.
		{"imap", []string{"Mail1.example.com:993", "10.0.2.2:10143", "[2001:db8::1]:993", "[2001:db8::2]:993"}},
		{"pop3", []string{"Mail1.example.com:995", "10.0.2.2:10143", "[2001:db8::1]:995", "[2001:db8::2]:995"}},
		{"managesieve", []string{"Mail1.example.com:4190", "10.0.2.2:10143", "[2001:db8::1]:4190", "[2001:db8::2]:4190"}},
		// Not named: left as written, for the proxy's remote_port to complete.
		{"lmtp", []string{"Mail1.example.com", "10.0.2.2:10143", "2001:db8::1", "[2001:db8::2]"}},
	}
	for _, tc := range cases {
		if got := pool.BackendsFor(tc.protocol); !slices.Equal(got, tc.want) {
			t.Errorf("BackendsFor(%q) = %q, want %q", tc.protocol, got, tc.want)
		}
	}
	if !slices.Equal(pool.Backends, []string{"Mail1.example.com", "10.0.2.2:10143", "2001:db8::1", "[2001:db8::2]"}) {
		t.Errorf("BackendsFor modified the configured backends: %q", pool.Backends)
	}
}

func TestPoolProtocol(t *testing.T) {
	for serverType, want := range map[string]string{
		"imap_proxy":        "imap",
		"pop3_proxy":        "pop3",
		"managesieve_proxy": "managesieve",
		"lmtp_proxy":        "lmtp",
		"user_api_proxy":    "user_api",
		"imap":              "",
		"http_user_api":     "",
		"metrics":           "",
	} {
		if got := PoolProtocol(serverType); got != want {
			t.Errorf("PoolProtocol(%q) = %q, want %q", serverType, got, want)
		}
	}
	// Every proxy server type has a remote_ports key.
	for _, serverType := range ServerTypes {
		if strings.HasSuffix(serverType, "_proxy") && PoolProtocol(serverType) == "" {
			t.Errorf("proxy server type %q has no remote_ports key", serverType)
		}
	}
}
