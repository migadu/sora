package config

import (
	"fmt"
	"maps"
	"net"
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
	//
	// The admin_api key is the port of the Admin API on this pool's backends, where an
	// Admin API on a node without a database forwards the pool's account requests. A port
	// written on a backend is its mail port and does not apply there; without the key the
	// Admin API's remote_port is used, else the port it listens on itself
	// (ServerConfig.AdminAPIBackendPort).
	RemotePorts map[string]int `toml:"remote_ports"`

	// AdminAPIKey is the bearer token those forwarded requests carry, for an installation
	// whose Admin APIs take another api_key than this node's. Empty, the client's own key
	// goes through: the backends run the same Admin API with the same keys.
	AdminAPIKey string `toml:"admin_api_key" secret:"true"`
}

// AdminAPIPortKey is the remote_ports key of the Admin API on a pool's backends.
const AdminAPIPortKey = "admin_api"

// poolPortKeys are the keys remote_ports accepts: the proxies' protocols and the Admin API.
var poolPortKeys = append(slices.Clone(PoolProtocols), AdminAPIPortKey)

// BackendHost is the host of a pool backend or of a backend a remote lookup names, in
// the spelling pools compare hosts in: lower case, IP addresses canonical, no brackets
// and no port. "" for an empty address.
func BackendHost(addr string) string {
	host, _ := poolBackendHost(addr)
	return host
}

// BackendHostPort is BackendHost with the port the address is written with, in decimal
// without leading zeros; "" when it has none.
func BackendHostPort(addr string) (host, port string) {
	return poolBackendHost(addr)
}

// PoolProtocols are the keys of a pool's remote_ports for its proxies: the protocol of each
// proxy server type, its type without the "_proxy" suffix (see PoolProtocol).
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
	// A port written on a backend is a mail port: remote_ports.admin_api applies anyway.
	proxyPorts := slices.ContainsFunc(PoolProtocols, func(protocol string) bool { return p.RemotePorts[protocol] != 0 })
	if proxyPorts && !p.hasPortlessBackend() {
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
	forwards := c.AdminAPIForwards()
	for i := range c.Pools {
		p := &c.Pools[i]
		var unused []string
		if p.AdminAPIKey != "" {
			unused = append(unused, "'admin_api_key'")
		}
		if p.RemotePorts[AdminAPIPortKey] != 0 {
			unused = append(unused, "'remote_ports.admin_api'")
		}
		switch {
		case !forwards && len(unused) > 0:
			warnings = append(warnings, fmt.Sprintf("WARNING: [[pool]] %q has %s configured, but no Admin API on this node forwards to the pool's backends: only an http_admin_api server on a node without a database does", p.Name, strings.Join(unused, " and ")))
		case forwards && !p.RemoteTLS && !allLoopback(p.Backends):
			warnings = append(warnings, fmt.Sprintf("WARNING: [[pool]] %q has remote_tls = false: the Admin API on this node forwards account requests to the Admin API of its backends in plaintext, with the Admin API key and the passwords they set", p.Name))
		}
	}
	return warnings
}

// AdminAPIForwards reports whether an Admin API on this node forwards the account
// endpoints to the Admin API of the pools' backends: the file declares [[pool]] blocks,
// an enabled http_admin_api server, and no server that needs the database. The servers
// are read here directly: GetAllServers calls poolWarnings.
func (c *Config) AdminAPIForwards() bool {
	adminAPI := false
	for i := range c.DynamicServers {
		if s := &c.DynamicServers[i]; s.IsEnabled() {
			if s.NeedsDatabase() {
				return false
			}
			adminAPI = adminAPI || s.Type == "http_admin_api"
		}
	}
	return adminAPI && c.HasPools()
}

// PoolNames returns the names of the [[pool]] blocks, in file order.
func (c *Config) PoolNames() []string {
	names := make([]string, 0, len(c.Pools))
	for i := range c.Pools {
		names = append(names, c.Pools[i].Name)
	}
	return names
}

// allLoopback reports whether every backend is a loopback address or localhost.
func allLoopback(backends []string) bool {
	for _, b := range backends {
		host := BackendHost(b)
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return false
		}
	}
	return true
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
//   - remote_ports names only PoolProtocols and admin_api, with ports from 1 to 65535;
//   - remote_tls_use_starttls only comes with remote_tls;
//   - at most one pool is the default;
//   - an Admin API that forwards (AdminAPIForwards) has a port for every pool's Admin API,
//     and no two pools reach one Admin API (checkAdminAPIEndpoints);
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
			if !slices.Contains(poolPortKeys, protocol) {
				return fmt.Errorf("[[pool]] %q: remote_ports: unknown protocol %q (one of %s)", p.Name, protocol, strings.Join(poolPortKeys, ", "))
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
		if p.Default {
			defaults++
			if defaults > 1 {
				return fmt.Errorf("[[pool]] %q: only one pool may be default = true", p.Name)
			}
		}
	}

	// Match the startup path: stanzas with enabled = false are retained in the file,
	// but do not constrain the backend pools used by the servers that will run.
	forwards := c.AdminAPIForwards()
	for _, s := range c.GetAllServers() {
		if s.Type == "http_admin_api" && forwards {
			port, err := s.AdminAPIBackendPort()
			if err != nil {
				for i := range c.Pools {
					if c.Pools[i].RemotePorts[AdminAPIPortKey] == 0 {
						return fmt.Errorf("server %q: %w, and pool %q has no remote_ports.admin_api: set remote_port to the port of the Admin API on the pools' backends", s.Name, err, c.Pools[i].Name)
					}
				}
			}
			if err := c.checkAdminAPIEndpoints(port); err != nil {
				return fmt.Errorf("server %q: %w", s.Name, err)
			}
		}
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

// checkAdminAPIEndpoints refuses two pools whose account requests an Admin API on this
// node would forward to one Admin API: a backend host in both pools (with different mail
// ports) at the same Admin API port, the pools' remote_ports.admin_api, else port. That
// Admin API serves one installation, so the other pool's requests would change accounts
// in it.
func (c *Config) checkAdminAPIEndpoints(port int) error {
	endpoints := make(map[string]string) // host:port -> pool
	for i := range c.Pools {
		p := &c.Pools[i]
		adminPort := p.RemotePorts[AdminAPIPortKey]
		if adminPort == 0 {
			adminPort = port
		}
		for _, b := range p.Backends {
			endpoint := net.JoinHostPort(BackendHost(b), strconv.Itoa(adminPort))
			if other, clash := endpoints[endpoint]; clash && other != p.Name {
				return fmt.Errorf("pools %q and %q would both forward Admin API requests to %s: give each pool remote_ports.admin_api, the port of its own backends' Admin API", other, p.Name, endpoint)
			}
			endpoints[endpoint] = p.Name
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
