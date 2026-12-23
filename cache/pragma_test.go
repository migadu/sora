package cache

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// busy_timeout and synchronous are settings of one SQLite connection, and each shard
// index's *sql.DB is a pool: set by an Exec after sql.Open it configured only the connection that ran it, and
// every further connection the pool opened (PurgeOrphanedContentHashes still iterates its
// rows when a Put on the shard takes another one) failed at once on a lock, such as
// sora-admin's cache purge, instead of waiting. synchronous is NORMAL (1): FULL syncs the
// index to disk on every commit, which a cache does not need.
func TestEveryPooledShardConnectionHasItsSettings(t *testing.T) {
	c, _ := newTestCache(t, 1024*NumShards, 1024)
	ctx := context.Background()
	var wrong []string
	for i, shard := range c.shards {
		var conns []*sql.Conn
		for n := 1; n <= 2; n++ {
			conn, err := shard.db.Conn(ctx) // the earlier one is still held: a new connection
			require.NoError(t, err)
			conns = append(conns, conn)
			var busyTimeout, synchronous int
			require.NoError(t, conn.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyTimeout))
			require.NoError(t, conn.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&synchronous))
			if busyTimeout != 5000 || synchronous != 1 {
				wrong = append(wrong, fmt.Sprintf("shard %02x connection %d: busy_timeout=%d synchronous=%d", i, n, busyTimeout, synchronous))
			}
		}
		for _, conn := range conns {
			conn.Close()
		}
	}
	if len(wrong) > 0 {
		t.Errorf("%d of %d shard connections lack busy_timeout=5000 or synchronous=1 (NORMAL), first: %s", len(wrong), 2*NumShards, wrong[0])
	}
}

// The cleanups read a shard index without holding the shard lock, some of them checking a
// file for each row, so a write must not wait for them: with one connection per index it
// would, while it holds the lock and with it every other reader and writer of the shard.
func TestWriteDoesNotWaitForAnIndexReader(t *testing.T) {
	c, _ := newTestCache(t, 1024*NumShards, 1024)
	first, firstHash := randomDataAndHash(t, 128)
	require.NoError(t, c.Put(firstHash, first))
	shard := c.getShard(firstHash)

	rows, err := shard.db.Query(`SELECT path FROM cache_index`)
	require.NoError(t, err)
	defer rows.Close()
	require.True(t, rows.Next())

	done := make(chan error, 1)
	go func() { done <- c.trackFile(shard, c.GetPathForContentHash(firstHash)) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		rows.Close() // lets the write finish, so that the cache can be closed
		<-done
		t.Fatal("a write waited for a reader of the index")
	}

	require.Equal(t, shardMaxConns, shard.db.Stats().MaxOpenConnections)
}
