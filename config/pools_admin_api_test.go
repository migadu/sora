package config

import (
	"strings"
	"testing"
)

const (
	adminAPILookup = "[server.remote_lookup]\nenabled = true\nurl = \"https://lookup.example.com/?email=$email\"\n"
	adminAPIServer = "\n[[server]]\ntype = \"http_admin_api\"\nname = \"admin\"\naddr = \"127.0.0.1:8080\"\napi_key = \"0123456789abcdef0123\"\n"
	imapProxyNode  = "\n[[server]]\ntype = \"imap_proxy\"\nname = \"imap-proxy\"\naddr = \"127.0.0.1:1143\"\nremote_port = 143\n"
)

// remote_ports.admin_api is the port of the Admin API on a pool's backends, where an
// Admin API without a database forwards the pool's account requests.
func TestPoolsConfig_AdminAPIPort(t *testing.T) {
	pool := func(keys string) string {
		return "[[pool]]\nname = \"sora0\"\nbackends = [\"10.0.0.1\"]\ndefault = true\n" + keys
	}
	tests := []struct {
		name, keys, wantErr string
	}{
		{"a port", "remote_ports = { admin_api = 8080 }\n", ""},
		{"with a key", "remote_ports = { admin_api = 8080, imap = 993 }\nadmin_api_key = \"0123456789abcdef0123\"\n", ""},
		{"not a port", "remote_ports = { admin_api = 70000 }\n", "remote_ports.admin_api = 70000 is not a port"},
		{"an unknown key", "remote_ports = { admin = 8080 }\n", "one of imap, pop3, managesieve, lmtp, user_api, admin_api"},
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
			}
		})
	}
}

// Without remote_ports.admin_api the Admin API forwards to its remote_port, else to the
// port it listens on itself: the backends run the same Admin API. One that has neither
// is refused when it forwards.
func TestAdminAPIBackendPort(t *testing.T) {
	for _, tt := range []struct {
		addr       string
		remotePort any
		want       int
		wantErr    bool
	}{
		{"127.0.0.1:8080", nil, 8080, false},
		{":9090", nil, 9090, false},
		{"127.0.0.1:8080", 18080, 18080, false},
		{"127.0.0.1:8080", "18080", 18080, false},
		{"127.0.0.1:0", nil, 0, true},
		{"127.0.0.1", nil, 0, true},
		{"127.0.0.1:8080", "eighty", 0, true},
	} {
		s := ServerConfig{Type: "http_admin_api", Addr: tt.addr, RemotePort: tt.remotePort}
		got, err := s.AdminAPIBackendPort()
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("addr %q, remote_port %v: AdminAPIBackendPort = %d, %v; want %d (error: %v)", tt.addr, tt.remotePort, got, err, tt.want, tt.wantErr)
		}
	}

	const pool = "[[pool]]\nname = \"sora0\"\nbackends = [\"10.0.0.1\"]\ndefault = true\n"
	const noPort = "\n[[server]]\ntype = \"http_admin_api\"\nname = \"admin\"\naddr = \"127.0.0.1:0\"\napi_key = \"0123456789abcdef0123\"\n"
	cfg, err := loadPoolsConfig(t, pool+noPort+adminAPILookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ValidatePools(); err == nil || !strings.Contains(err.Error(), "set remote_port to the port of the Admin API on the pools' backends") {
		t.Errorf("ValidatePools = %v, want the missing backend port refused", err)
	}
	cfg, err = loadPoolsConfig(t, pool+"remote_ports = { admin_api = 8080 }\n"+noPort+adminAPILookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ValidatePools(); err != nil {
		t.Errorf("ValidatePools with remote_ports.admin_api: %v", err)
	}
}

// admin_api_key and remote_ports.admin_api are used only by an Admin API on a node
// without a database; anywhere else they are warned about. On a node that forwards, a
// pool spoken to in plaintext off this machine is warned about: the requests carry the
// Admin API key and the passwords they set.
func TestPoolsConfig_AdminAPIWarnings(t *testing.T) {
	const keyed = "[[pool]]\nname = \"sora0\"\nbackends = [\"10.0.0.1\"]\ndefault = true\nremote_ports = { admin_api = 8080 }\nadmin_api_key = \"0123456789abcdef0123\"\nremote_tls = true\n"
	const plaintext = "[[pool]]\nname = \"sora0\"\nbackends = [\"10.0.0.1\"]\ndefault = true\n"
	const loopback = "[[pool]]\nname = \"sora0\"\nbackends = [\"127.0.0.1:1143\", \"localhost\"]\ndefault = true\n"
	tests := []struct {
		name, content       string
		unused, inPlaintext bool
	}{
		{"keys on a node that forwards", keyed + imapProxyNode + adminAPILookup + adminAPIServer + adminAPILookup, false, false},
		{"keys with a database", keyed + imapProxyNode + adminAPILookup + adminAPIServer, true, false},
		{"keys without an Admin API", keyed + imapProxyNode + adminAPILookup, true, false},
		{"keys when a proxy needs the database", keyed + imapProxyNode + adminAPIServer + adminAPILookup, true, false},
		{"plaintext on a node that forwards", plaintext + imapProxyNode + adminAPILookup + adminAPIServer + adminAPILookup, false, true},
		{"plaintext to loopback", loopback + imapProxyNode + adminAPILookup + adminAPIServer + adminAPILookup, false, false},
		{"plaintext with a database", plaintext + imapProxyNode + adminAPILookup + adminAPIServer, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadPoolsConfig(t, tt.content)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			unused, inPlaintext := false, false
			for _, w := range cfg.poolWarnings() {
				unused = unused || strings.Contains(w, "'admin_api_key' and 'remote_ports.admin_api' configured, but no Admin API")
				inPlaintext = inPlaintext || strings.Contains(w, "remote_tls = false")
				if strings.Contains(w, "'remote_ports' configured") {
					t.Errorf("remote_ports.admin_api reported as without effect: %s", w)
				}
			}
			if unused != tt.unused || inPlaintext != tt.inPlaintext {
				t.Errorf("warned unused = %v, plaintext = %v; want %v, %v (%v)", unused, inPlaintext, tt.unused, tt.inPlaintext, cfg.poolWarnings())
			}
		})
	}
}

// remote_ports.admin_api applies when every backend has a port of its own: that port is
// the backend's mail port, never its Admin API's.
func TestPoolsConfig_AdminAPIPortWithPortedBackends(t *testing.T) {
	p := PoolConfig{Name: "sora0", Backends: []string{"10.0.0.1:143"}, RemotePorts: map[string]int{AdminAPIPortKey: 8080}}
	p.WarnUnusedConfigOptions(func(format string, args ...any) {
		t.Errorf("warned: "+format, args...)
	})
}

// An Admin API reads remote_port: the port of the Admin API on the pools' backends.
func TestAdminAPIRemotePortIsRead(t *testing.T) {
	s := ServerConfig{Type: "http_admin_api", Name: "admin", Addr: "127.0.0.1:8080", RemotePort: 9090}
	s.WarnUnusedConfigOptions(func(format string, args ...any) {
		if strings.Contains(format, "has '%s' configured") && len(args) > 2 && args[2] == "remote_port" {
			t.Errorf("remote_port on an Admin API warned about as unused")
		}
	})
	s.RemotePort = "not a port"
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "invalid remote_port") {
		t.Errorf("Validate = %v, want an invalid remote_port refused", err)
	}
}

func TestForwardingPoolsWithSameAdminEndpoint(t *testing.T) {
	const pools = `
[[pool]]
name = "a"
backends = ["10.0.0.1:1143"]
[[pool]]
name = "b"
backends = ["10.0.0.1:2143"]
`
	cfg, err := loadPoolsConfig(t, pools+adminAPIServer+adminAPILookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ValidatePools(); err == nil {
		t.Error("both pools forward to 10.0.0.1:8080 without a distinct Admin API port")
	} else if !strings.Contains(err.Error(), `pools "a" and "b" would both forward Admin API requests to 10.0.0.1:8080`) {
		t.Errorf("ValidatePools = %v, want an error naming both pools and the endpoint", err)
	}

	// Each pool's own Admin API port tells them apart; one port of the Admin API's may
	// stay for one of them.
	for _, ports := range [][2]string{{"8081", "8082"}, {"", "8082"}} {
		pools := "[[pool]]\nname = \"a\"\nbackends = [\"10.0.0.1:1143\"]\n"
		if ports[0] != "" {
			pools += "remote_ports = { admin_api = " + ports[0] + " }\n"
		}
		pools += "[[pool]]\nname = \"b\"\nbackends = [\"10.0.0.1:2143\"]\nremote_ports = { admin_api = " + ports[1] + " }\n"
		cfg, err := loadPoolsConfig(t, pools+adminAPIServer+adminAPILookup)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ValidatePools(); err != nil {
			t.Errorf("admin_api ports %v: ValidatePools = %v, want the distinct Admin APIs accepted", ports, err)
		}
	}

	// Without an Admin API that forwards, the pools' backends may share a host.
	cfg, err = loadPoolsConfig(t, pools+imapProxyNode+adminAPILookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ValidatePools(); err != nil {
		t.Errorf("proxies only: ValidatePools = %v, want one pool per mail port on one host accepted", err)
	}
}
