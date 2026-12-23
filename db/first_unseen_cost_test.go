package db

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// With no indexed unseen candidate, a missing state row near the start
// must not turn SELECT into a scan of every message in the mailbox.
func TestFirstUnseenLegacyEarlyExit(t *testing.T) {
	d, account, _ := setupSearchTestDatabase(t)
	defer d.Close()
	ctx := context.Background()
	const size = 4096
	mailbox := seedDenseMailbox(t, d, account, "LegacyUnseen", size)
	_, err := d.GetWritePool().Exec(ctx, "DELETE FROM message_state WHERE mailbox_id = $1", mailbox)
	require.NoError(t, err)
	_, err = d.GetWritePool().Exec(ctx, "ANALYZE messages, message_state")
	require.NoError(t, err)

	tracer := &queryCapturingTracer{}
	pool := newCapturingPool(t, ctx, d.GetReadPool(), tracer)
	defer pool.Close()
	traced := &Database{WritePool: d.GetWritePool(), ReadPool: pool}
	seq, err := traced.GetFirstUnseenSeqNum(ctx, mailbox)
	require.NoError(t, err)
	require.Equal(t, uint32(1), seq)
	queries := tracer.captured()
	require.Len(t, queries, 1)
	for node, rows := range explainRowsPerNode(t, ctx, pool, queries[0]) {
		require.Less(t, rows, float64(size/8), "%s read too many rows for a missing first state", node)
	}
}

// Exercise the transition from individual state checks to the aggregate.
// A missing row must win over a later indexed candidate on either side.
func TestFirstUnseenLegacyPrefixBoundary(t *testing.T) {
	d, account, _ := setupSearchTestDatabase(t)
	defer d.Close()
	ctx := context.Background()
	mailbox := seedDenseMailbox(t, d, account, "LegacyBoundary", 40)
	_, err := d.GetWritePool().Exec(ctx, `
		UPDATE message_state s SET flags = 1 FROM messages m
		WHERE s.message_id = m.id AND m.mailbox_id = $1 AND m.uid < 40`, mailbox)
	require.NoError(t, err)
	check := func(view context.Context, want uint32) {
		t.Helper()
		seq, err := d.GetFirstUnseenSeqNum(view, mailbox)
		require.NoError(t, err)
		require.Equal(t, want, seq)
	}
	check(ctx, 40)
	check(WithSeqView(ctx, 39), 0)
	for _, uid := range []uint32{17, 16, 1} {
		_, err := d.GetWritePool().Exec(ctx, `
			DELETE FROM message_state s USING messages m
			WHERE s.message_id = m.id AND m.mailbox_id = $1 AND m.uid = $2`, mailbox, uid)
		require.NoError(t, err)
		check(ctx, uid)
		check(WithSeqView(ctx, 39), uid)
	}
}

// When all recorded states are seen, the partial index has no candidate.
// Only the short early probe should number rows individually, even if the
// first missing state is thousands of messages into the mailbox.
func TestFirstUnseenLegacyLateMissingState(t *testing.T) {
	d, account, _ := setupSearchTestDatabase(t)
	defer d.Close()
	ctx := context.Background()
	const missing = 3800
	mailbox := seedDenseMailbox(t, d, account, "LegacyLate", 4096)
	_, err := d.GetWritePool().Exec(ctx, "UPDATE message_state SET flags = 1 WHERE mailbox_id = $1", mailbox)
	require.NoError(t, err)
	_, err = d.GetWritePool().Exec(ctx, `
		DELETE FROM message_state s USING messages m
		WHERE s.message_id = m.id AND m.mailbox_id = $1 AND m.uid = $2`, mailbox, missing)
	require.NoError(t, err)
	_, err = d.GetWritePool().Exec(ctx, "ANALYZE messages, message_state")
	require.NoError(t, err)

	tracer := &queryCapturingTracer{}
	pool := newCapturingPool(t, ctx, d.GetReadPool(), tracer)
	defer pool.Close()
	traced := &Database{WritePool: d.GetWritePool(), ReadPool: pool}
	seq, err := traced.GetFirstUnseenSeqNum(ctx, mailbox)
	require.NoError(t, err)
	require.Equal(t, uint32(missing), seq)
	queries := tracer.captured()
	require.Len(t, queries, 1)
	var numbered float64
	for node, rows := range explainRowsPerNode(t, ctx, pool, queries[0]) {
		if strings.HasSuffix(node, ":WindowAgg") {
			numbered += rows
		}
	}
	require.Positive(t, numbered, "expected the UID-ordered early probe")
	require.LessOrEqual(t, numbered, float64(16), "the early probe must stay bounded without a candidate")
}
