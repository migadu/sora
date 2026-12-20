package config

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// PoolConfig is one named group of backend hosts, declared once per node as a `[[pool]]`
// block and shared by every proxy server in the file. The remote-lookup API names a pool
// in its answer ("pool": "sora1") and the proxy picks a member with the same
// affinity → consistent-hash → round-robin logic it applies to a flat remote_addrs list,
// confined to that pool. A one-member pool therefore behaves like an explicit server.
//
// Every block repeats the full backend-leg settings for its hosts; nothing is inherited
// from the [[server]] that dials them. A backend written without a port gets the pool's
// remote_ports entry for the dialing proxy's protocol, else that proxy's remote_port,
// which is what lets one block serve the IMAP, POP3, ManageSieve, LMTP and User API
// proxies alike.
type PoolConfig struct {
	Name     string   `toml:"name"`
	Backends []string `toml:"backends"`

	// Default marks the pool an answer WITHOUT a pool name is routed into: an auth-only
	// lookup answer, or a user found locally through lookup_local_users. At most one pool
	// may be the default. Without one such an answer is refused, so a lookup API that names
	// a pool for every user runs without any fallback at all.
	Default bool `toml:"default"`

	RemoteTLS                             bool  `toml:"remote_tls"`
	RemoteTLSUseStartTLS                  bool  `toml:"remote_tls_use_starttls"` // IMAP/POP3/LMTP/ManageSieve; the User API proxy has no STARTTLS
	RemoteTLSVerify                       *bool `toml:"remote_tls_verify"`       // default true
	RemoteUseProxyProtocol                bool  `toml:"remote_use_proxy_protocol"`
	RemoteUseIDCommand                    bool  `toml:"remote_use_id_command"`                      // IMAP only
	RemoteSkipForwardingWithProxyProtocol bool  `toml:"remote_skip_forwarding_with_proxy_protocol"` // Explicitly omit ID/XCLIENT only when this leg sends PROXY (IMAP/POP3).
	RemoteUseXCLIENT                      bool  `toml:"remote_use_xclient"`                         // POP3/LMTP only
	RemoteUseUTF8                         bool  `toml:"remote_use_utf8"`                            // POP3 only; sora backends only
	// RemoteTLSCAFile is a PEM file of CA certificates this pool's backends are verified
	// against (private-CA or self-signed backends), on every proxy; empty = system roots.
	RemoteTLSCAFile string `toml:"remote_tls_ca_file"`

	// RemotePorts is the port each protocol's proxy dials this pool's port-less backends
	// at, keyed by PoolProtocols ({ imap = 993, pop3 = 995 }). It is for backends whose
	// ports differ from the proxies' remote_port, such as an older server on implicit-TLS
	// ports next to Sora pools on plaintext ones. A protocol it does not name keeps the
	// proxy's remote_port, and a port written on a backend always wins.
	RemotePorts map[string]int `toml:"remote_ports"`

	// AdminAPIURL is the Admin API of the installation behind this pool. An Admin API on a
	// node without a database forwards the account endpoints of the pool's accounts there,
	// with AdminAPIKey as its bearer token; AdminAPICAFile, a PEM file of CA certificates,
	// verifies its certificate in place of the system roots.
	AdminAPIURL    string `toml:"admin_api_url"`
	AdminAPIKey    string `toml:"admin_api_key" secret:"true"`
	AdminAPICAFile string `toml:"admin_api_ca_file"`
}

// BackendHost is the host of a pool backend or of a backend a remote lookup names, in
// the spelling pools compare hosts in: lower case, IP addresses canonical, no brackets
// and no port. "" for an empty address.
func BackendHost(addr string) string {
	host, _ := poolBackendHost(addr)
	return host
}

// validateAdminAPIURL checks a pool's admin_api_url: an absolute http(s) URL with a host
// and no credentials, query or fragment, on https:// unless the host is a loopback
// address. The requests carry the pool's admin_api_key and account passwords.
func validateAdminAPIURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid admin_api_url: %w", MaskURLError(err))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("invalid admin_api_url: scheme must be http or https (got %q)", u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("invalid admin_api_url: no host")
	}
	if u.User != nil {
		return fmt.Errorf("invalid admin_api_url: credentials belong in admin_api_key, not in the URL")
	}
	if u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(rawURL, "?") || strings.HasSuffix(rawURL, "#") {
		return fmt.Errorf("invalid admin_api_url: no query or fragment allowed; the request path and query are appended")
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("admin_api_url must use https:// for non-loopback hosts (got scheme %q); plaintext exposes the Admin API key and account passwords", u.Scheme)
}

// PoolProtocols are the keys of a pool's remote_ports: the protocol of each proxy server
// type, its type without the "_proxy" suffix (see PoolProtocol).
var PoolProtocols = []string{"imap", "pop3", "managesieve", "lmtp", "user_api"}

// PoolProtocol is the remote_ports key of a proxy server type ("imap_proxy" -> "imap",
// "user_api_proxy" -> "user_api"); "" for a server type that is not a proxy.
func PoolProtocol(serverType string) string {
	protocol, ok := strings.CutSuffix(serverType, "_proxy")
	if !ok || !slices.Contains(PoolProtocols, protocol) {
		return ""
	}
	return protocol
}

// BackendsFor returns the pool's backends as the proxy of protocol (a PoolProtocols key)
// dials them: a backend written without a port gets remote_ports[protocol] when the pool
// sets one, and is otherwise returned as written, for the proxy's remote_port to complete.
func (p *PoolConfig) BackendsFor(protocol string) []string {
	backends := append([]string(nil), p.Backends...)
	port := p.RemotePorts[protocol]
	if port <= 0 {
		return backends
	}
	for i, b := range backends {
		b = strings.TrimSpace(b)
		if _, hasPort := poolBackendHost(b); hasPort != "" {
			continue
		}
		// A bare IPv6 literal is one host; JoinHostPort brackets it.
		host := strings.TrimSuffix(strings.TrimPrefix(b, "["), "]")
		backends[i] = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return backends
}

// hasPortlessBackend reports whether a backend of the pool is written without a port.
func (p *PoolConfig) hasPortlessBackend() bool {
	for _, b := range p.Backends {
		if _, port := poolBackendHost(b); port == "" {
			return true
		}
	}
	return false
}

// GetRemoteTLSVerify returns whether backend certificates are verified (default true).
func (p *PoolConfig) GetRemoteTLSVerify() bool {
	return p.RemoteTLSVerify == nil || *p.RemoteTLSVerify
}

// WarnUnusedConfigOptions logs warnings for [[pool]] options that have no effect.
func (p *PoolConfig) WarnUnusedConfigOptions(logger func(format string, args ...any)) {
	if len(p.RemotePorts) > 0 && !p.hasPortlessBackend() {
		logger("WARNING: [[pool]] %q has 'remote_ports' configured, but every backend has a port of its own, so it has no effect", p.Name)
	}
	if !p.RemoteSkipForwardingWithProxyProtocol {
		return
	}
	var missing []string
	if !p.RemoteUseProxyProtocol {
		missing = append(missing, "'remote_use_proxy_protocol'")
	}
	if !p.RemoteUseIDCommand && !p.RemoteUseXCLIENT {
		missing = append(missing, "'remote_use_id_command' or 'remote_use_xclient'")
	}
	if len(missing) > 0 {
		logger("WARNING: [[pool]] %q has 'remote_skip_forwarding_with_proxy_protocol' configured without %s, so it has no effect", p.Name, strings.Join(missing, " and "))
	}
}

func (c *Config) poolWarnings() []string {
	var warnings []string
	for i := range c.Pools {
		c.Pools[i].WarnUnusedConfigOptions(func(format string, args ...any) {
			warnings = append(warnings, fmt.Sprintf(format, args...))
		})
	}
	// Only an Admin API on a node without a database forwards account endpoints. The
	// servers are read here directly: GetAllServers calls this function.
	adminAPI, database := false, false
	for i := range c.DynamicServers {
		if s := &c.DynamicServers[i]; s.IsEnabled() {
			adminAPI = adminAPI || s.Type == "http_admin_api"
			database = database || s.NeedsDatabase()
		}
	}
	if !adminAPI || database {
		for i := range c.Pools {
			if c.Pools[i].AdminAPIURL != "" {
				warnings = append(warnings, fmt.Sprintf("WARNING: [[pool]] %q has 'admin_api_url' configured, but no Admin API on this node forwards to it: only an http_admin_api server on a node without a database does", c.Pools[i].Name))
			}
		}
	}
	return warnings
}

// AdminAPIPools returns the names of the pools that name an Admin API (admin_api_url):
// the pools an Admin API without a database forwards account endpoints to.
func (c *Config) AdminAPIPools() []string {
	var names []string
	for i := range c.Pools {
		if c.Pools[i].AdminAPIURL != "" {
			names = append(names, c.Pools[i].Name)
		}
	}
	return names
}

// HasPools reports whether the file declares named backend pools.
func (c *Config) HasPools() bool {
	return len(c.Pools) > 0
}

// DefaultPool returns the pool marked default = true, or nil when there is none.
func (c *Config) DefaultPool() *PoolConfig {
	for i := range c.Pools {
		if c.Pools[i].Default {
			return &c.Pools[i]
		}
	}
	return nil
}

// ValidatePools checks the [[pool]] blocks and how the proxy servers relate to them:
//   - every pool has a name without whitespace, unique among pools, and at least one backend;
//   - no backend is empty or contains whitespace;
//   - a backend belongs to exactly one pool and appears once, whatever letter case or IP
//     spelling it is written with. A backend without a port stands for its host on every
//     proxy's remote_port (or its pool's remote_ports), so it clashes with any other entry
//     for that host; entries with explicit, different ports may share a host (one pool
//     per protocol on one machine);
//   - remote_ports names only PoolProtocols, with ports from 1 to 65535;
//   - remote_tls_use_starttls only comes with remote_tls;
//   - at most one pool is the default;
//   - a proxy server lists remote_addrs OR the file declares pools, never both;
//   - a proxy server has a remote_port when a pool backend is written without a port and
//     its pool's remote_ports does not name the server's protocol;
//   - a proxy that routes users without a pool name has a default pool to route them
//     into: one that falls back to local users (lookup_local_users), and one without a
//     remote lookup at all, whose every user comes with no pool name.
func (c *Config) ValidatePools() error {
	if !c.HasPools() {
		return nil
	}

	names := make(map[string]bool, len(c.Pools))
	bareHosts := make(map[string]string)   // host -> pool, for backends written without a port
	portedHosts := make(map[string]string) // host -> first pool listing it with a port
	ported := make(map[string]string)      // host:port -> pool
	var portless []portlessBackend         // backends written without a port: remote_ports or each proxy's remote_port completes them
	defaults := 0
	for i := range c.Pools {
		p := &c.Pools[i]
		if p.Name == "" {
			return fmt.Errorf("[[pool]] #%d: name is required", i+1)
		}
		if strings.ContainsAny(p.Name, " \t\r\n") {
			return fmt.Errorf("[[pool]] %q: name must not contain whitespace", p.Name)
		}
		if names[p.Name] {
			return fmt.Errorf("[[pool]] %q: declared more than once", p.Name)
		}
		names[p.Name] = true
		if len(p.Backends) == 0 {
			return fmt.Errorf("[[pool]] %q: backends is required (at least one host)", p.Name)
		}
		for _, b := range p.Backends {
			host, port := poolBackendHost(b)
			if host == "" {
				return fmt.Errorf("[[pool]] %q: empty backend address", p.Name)
			}
			// The loader trims the ends, and the proxy dials what is left as is: whitespace
			// inside ("192.0.2.10 :143") is a name that never resolves.
			if strings.ContainsFunc(b, unicode.IsSpace) {
				return fmt.Errorf("[[pool]] %q: backend %q contains whitespace", p.Name, b)
			}
			other, clash := bareHosts[host]
			if !clash {
				if port == "" {
					other, clash = portedHosts[host]
				} else {
					other, clash = ported[net.JoinHostPort(host, port)]
				}
			}
			if clash {
				if other == p.Name {
					return fmt.Errorf("[[pool]] %q: backend %q is listed more than once", p.Name, b)
				}
				return fmt.Errorf("[[pool]] %q: backend %q already belongs to pool %q", p.Name, b, other)
			}
			if port == "" {
				bareHosts[host] = p.Name
				portless = append(portless, portlessBackend{pool: p, addr: b})
			} else {
				ported[net.JoinHostPort(host, port)] = p.Name
				if _, seen := portedHosts[host]; !seen {
					portedHosts[host] = p.Name
				}
			}
		}
		for _, protocol := range slices.Sorted(maps.Keys(p.RemotePorts)) {
			if !slices.Contains(PoolProtocols, protocol) {
				return fmt.Errorf("[[pool]] %q: remote_ports: unknown protocol %q (one of %s)", p.Name, protocol, strings.Join(PoolProtocols, ", "))
			}
			if port := p.RemotePorts[protocol]; port < 1 || port > 65535 {
				return fmt.Errorf("[[pool]] %q: remote_ports.%s = %d is not a port (1-65535)", p.Name, protocol, port)
			}
		}
		if p.RemoteTLSUseStartTLS && !p.RemoteTLS {
			return fmt.Errorf("[[pool]] %q: remote_tls_use_starttls = true needs remote_tls = true", p.Name)
		}
		if p.RemoteTLSCAFile != "" && !p.RemoteTLS {
			return fmt.Errorf("[[pool]] %q: remote_tls_ca_file needs remote_tls = true", p.Name)
		}
		if p.AdminAPIURL != "" {
			if err := validateAdminAPIURL(p.AdminAPIURL); err != nil {
				return fmt.Errorf("[[pool]] %q: %w", p.Name, err)
			}
			if p.AdminAPIKey == "" {
				return fmt.Errorf("[[pool]] %q: admin_api_url needs admin_api_key, the api_key of that Admin API", p.Name)
			}
		} else if p.AdminAPIKey != "" || p.AdminAPICAFile != "" {
			return fmt.Errorf("[[pool]] %q: admin_api_key and admin_api_ca_file need admin_api_url", p.Name)
		}
		if p.Default {
			defaults++
			if defaults > 1 {
				return fmt.Errorf("[[pool]] %q: only one pool may be default = true", p.Name)
			}
		}
	}

	// Match the startup path: stanzas with enabled = false are retained in the file,
	// but do not constrain the backend pools used by the servers that will run.
	for _, s := range c.GetAllServers() {
		if !strings.HasSuffix(s.Type, "_proxy") {
			continue
		}
		if len(s.RemoteAddrs) > 0 {
			return fmt.Errorf("server %q: remote_addrs cannot be combined with [[pool]] blocks; list its backends in a pool instead", s.Name)
		}
		if port, err := s.GetRemotePort(); err == nil && port == 0 {
			protocol := PoolProtocol(s.Type)
			for _, b := range portless {
				if b.pool.RemotePorts[protocol] == 0 {
					return fmt.Errorf("server %q: remote_port is required, since pool backend %q has no port and pool %q has no remote_ports.%s", s.Name, b.addr, b.pool.Name, protocol)
				}
			}
		}
		if defaults == 0 {
			if s.RemoteLookup == nil || !s.RemoteLookup.Enabled {
				return fmt.Errorf("server %q: without remote_lookup every user comes with no pool name, which needs a pool with default = true", s.Name)
			}
			if s.RemoteLookup.ShouldLookupLocalUsers() {
				return fmt.Errorf("server %q: lookup_local_users = true needs a pool with default = true to route local users into", s.Name)
			}
		}
	}
	return nil
}

// portlessBackend is a pool backend written without a port, with the pool it is in.
type portlessBackend struct {
	pool *PoolConfig
	addr string
}

// poolBackendHost splits a pool backend address for the one-pool-per-backend check: the
// host lowercase, an IP in canonical form, without brackets; and the port, "" when none
// was given. A bare IPv6 literal is one host, not host:port.
func poolBackendHost(addr string) (host, port string) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if addr == "" {
		return "", ""
	}
	host = addr
	if h, p, err := net.SplitHostPort(addr); err == nil {
		host, port = h, p
		if n, err := strconv.Atoi(p); err == nil {
			port = strconv.Itoa(n) // "0143" is port 143
		}
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	return host, port
}
