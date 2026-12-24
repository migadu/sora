//go:build integration

package common

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/pkg/resilient"
	soraserver "github.com/migadu/sora/server"
)

// DBOutage is a TCP relay between one ResilientDatabase and the test PostgreSQL. While
// an outage is on, every relayed connection is dropped and new ones are closed as soon
// as they are accepted, as when PostgreSQL goes down behind a pooler, or, during a
// stall, held open and never answered, as when it hangs; the other connections to the
// test database are not affected.
type DBOutage struct {
	ln     net.Listener
	target string

	mu    sync.Mutex
	down  bool
	stall bool
	conns map[net.Conn]struct{}
}

// SetupTestDatabaseWithOutage returns a ResilientDatabase on the test database that
// connects through a relay the returned DBOutage controls.
func SetupTestDatabaseWithOutage(t *testing.T) (*resilient.ResilientDatabase, *DBOutage) {
	t.Helper()

	dbName := os.Getenv("SORA_TEST_DB_NAME")
	if dbName == "" {
		dbName = "sora_test_db"
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("database relay listen: %v", err)
	}
	o := &DBOutage{ln: ln, target: "localhost:5432", conns: make(map[net.Conn]struct{})}
	go o.serve()

	cfg := &config.DatabaseConfig{
		// The timeout logins run into while the database stalls.
		WriteTimeout: "1s",
		Write: &config.DatabaseEndpointConfig{
			Hosts: []string{ln.Addr().String()},
			User:  "postgres",
			Name:  dbName,
		},
	}
	rdb, err := resilient.NewResilientDatabase(context.Background(), cfg, false, true)
	if err != nil {
		o.close()
		t.Fatalf("Failed to set up test database through the relay: %v", err)
	}
	t.Cleanup(func() {
		rdb.Close()
		o.close()
	})
	return rdb, o
}

// Begin makes the database unreachable.
func (o *DBOutage) Begin() { o.begin(false) }

// Stall makes the database hang: it drops the relayed connections and leaves new ones
// unanswered, so every query runs into its timeout.
func (o *DBOutage) Stall() { o.begin(true) }

func (o *DBOutage) begin(stall bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.down = true
	o.stall = stall
	for c := range o.conns {
		c.Close()
		delete(o.conns, c)
	}
}

// End makes the database reachable again, and drops the connections a stall held.
func (o *DBOutage) End() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.down = false
	o.stall = false
	for c := range o.conns {
		c.Close()
		delete(o.conns, c)
	}
}

// Reset drops the relayed connections with a TCP reset, as a relay or a firewall does
// that lost its state in a restart; new connections work.
func (o *DBOutage) Reset() {
	o.mu.Lock()
	defer o.mu.Unlock()
	for c := range o.conns {
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		c.Close()
		delete(o.conns, c)
	}
}

// UseAllPoolConnections fills both pools of rdb and returns their backends' PIDs. For the
// next second pgxpool hands these connections out without a ping.
func UseAllPoolConnections(t *testing.T, rdb *resilient.ResilientDatabase) []int32 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var pids []int32
	var conns []*pgxpool.Conn
	for _, pool := range []*pgxpool.Pool{rdb.GetDatabase().WritePool, rdb.GetDatabase().ReadPool} {
		for range pool.Config().MaxConns - pool.Stat().AcquiredConns() {
			conn, err := pool.Acquire(ctx)
			if err != nil {
				t.Fatalf("fill the database pool: %v", err)
			}
			conns = append(conns, conn)
			pids = append(pids, int32(conn.Conn().PgConn().PID()))
		}
	}
	for _, conn := range conns {
		conn.Release()
	}
	return pids
}

// EndPoolConnections has PostgreSQL end every connection in the pools of rdb right after
// its last use, as a restart does: each client is sent FATAL 57P01.
func EndPoolConnections(t *testing.T, rdb *resilient.ResilientDatabase) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgx.ConnectConfig(ctx, rdb.GetDatabase().WritePool.Config().ConnConfig)
	if err != nil {
		t.Fatalf("connect to end the pool's connections: %v", err)
	}
	defer admin.Close(ctx)
	pids := UseAllPoolConnections(t, rdb)
	if _, err := admin.Exec(ctx, "SELECT pg_terminate_backend(pid) FROM unnest($1::int[]) pid", pids); err != nil {
		t.Fatalf("end the pool's connections: %v", err)
	}
	// Not pg_terminate_backend's own wait: it takes 100 ms per backend, and pgxpool pings
	// connections again once they have been idle for a second.
	for left := 1; left > 0; {
		if err := admin.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE pid = ANY($1::int[])", pids).Scan(&left); err != nil {
			t.Fatalf("wait for the pool's connections to end: %v", err)
		}
	}
}

func (o *DBOutage) serve() {
	for {
		client, err := o.ln.Accept()
		if err != nil {
			return
		}
		go o.relay(client)
	}
}

func (o *DBOutage) relay(client net.Conn) {
	if o.hold(client) {
		return
	}
	if !o.track(client) {
		client.Close()
		return
	}
	defer o.untrackAndClose(client)
	upstream, err := net.DialTimeout("tcp", o.target, 5*time.Second)
	if err != nil {
		return
	}
	if !o.track(upstream) {
		upstream.Close()
		return
	}
	defer o.untrackAndClose(upstream)

	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, client)
		upstream.Close()
		close(done)
	}()
	_, _ = io.Copy(client, upstream)
	client.Close()
	<-done
}

// hold keeps c open and unanswered during a stall (End drops it); it reports whether
// it did.
func (o *DBOutage) hold(c net.Conn) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.down || !o.stall {
		return false
	}
	o.conns[c] = struct{}{}
	return true
}

// track registers c so Begin can drop it; it reports false during an outage.
func (o *DBOutage) track(c net.Conn) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.down {
		return false
	}
	o.conns[c] = struct{}{}
	return true
}

func (o *DBOutage) untrackAndClose(c net.Conn) {
	o.mu.Lock()
	delete(o.conns, c)
	o.mu.Unlock()
	c.Close()
}

func (o *DBOutage) close() {
	o.ln.Close()
	o.Begin()
}

// DBOutageAuthRateLimit is an auth rate limit that blocks a user from an address after
// two failed logins (Tier 1 only, no IP blocks or delays): a test that logs in more
// often than that during a database outage, and then logs in after it, fails if the
// outage was counted as failed logins.
func DBOutageAuthRateLimit() soraserver.AuthRateLimiterConfig {
	return soraserver.AuthRateLimiterConfig{
		Enabled:                  true,
		MaxAttemptsPerIPUsername: 2,
		IPUsernameBlockDuration:  5 * time.Minute,
		IPUsernameWindowDuration: 5 * time.Minute,
		MaxAttemptsPerIP:         0,   // Tier 2 disabled
		DelayStartThreshold:      100, // delays disabled
		CleanupInterval:          time.Minute,
	}
}
