package proxy

import (
	"testing"

	"github.com/migadu/sora/config"
)

// One [[pool]] block serves every proxy of a node. remote_ports gives each protocol's proxy
// its own port for the pool's port-less backends, so a pool of servers on implicit-TLS ports
// sits next to a pool completed by the proxies' remote_port.
func TestPools_RemotePortsPerProtocol(t *testing.T) {
	pools := []config.PoolConfig{
		{Name: "sora0", Backends: []string{"10.0.0.1"}, Default: true},
		{Name: "dovecot1", Backends: []string{"192.0.2.10", "192.0.2.11:10143"}, RemoteTLS: true,
			RemotePorts: map[string]int{"imap": 993, "pop3": 995}},
	}
	cases := []struct {
		protocol   string
		remotePort int
		members    map[string][]string // pool -> its members as this proxy dials them
		notMember  string              // the dovecot host at this proxy's remote_port
	}{
		{"imap", 143, map[string][]string{"sora0": {"10.0.0.1:143"}, "dovecot1": {"192.0.2.10:993", "192.0.2.11:10143"}}, "192.0.2.10:143"},
		{"pop3", 110, map[string][]string{"sora0": {"10.0.0.1:110"}, "dovecot1": {"192.0.2.10:995", "192.0.2.11:10143"}}, "192.0.2.10:110"},
		// No remote_ports.lmtp: the LMTP proxy's remote_port completes the dovecot host too.
		{"lmtp", 24, map[string][]string{"sora0": {"10.0.0.1:24"}, "dovecot1": {"192.0.2.10:24", "192.0.2.11:10143"}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.protocol, func(t *testing.T) {
			cm, err := NewConnectionManagerWithPools(PoolSpecsFromConfig(pools, tc.protocol), tc.remotePort, 0, nil, "remote-ports-"+tc.protocol, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := cm.ResolveAddresses(); err != nil {
				t.Fatal(err)
			}
			for pool, members := range tc.members {
				for _, addr := range members {
					if !cm.PoolHasBackend(pool, addr) {
						t.Errorf("pool %s lacks %s; backends %v", pool, addr, cm.remoteAddrs)
					}
					// A lookup pin to the member's address is known as that pool's
					// backend (maintenance detours, health tracking).
					if got := cm.PoolOfBackend(addr); got != pool {
						t.Errorf("PoolOfBackend(%s) = %q, want %q", addr, got, pool)
					}
				}
			}
			if tc.notMember != "" && cm.PoolOfBackend(tc.notMember) != "" {
				t.Errorf("%s is in pool %q; remote_ports.%s should have replaced the proxy's remote_port", tc.notMember, cm.PoolOfBackend(tc.notMember), tc.protocol)
			}
		})
	}
}
