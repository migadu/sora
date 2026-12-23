package db

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/go-imap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFlagsBatchReturnsFlagsFromTheUpdate checks that the flags a batch update
// reports are those it stored, and that they come from the UPDATE itself: every
// STORE and every implicit \Seen runs one while it holds the mailbox lock, so a
// SELECT after the UPDATE would hold that lock for another round trip.
func TestFlagsBatchReturnsFlagsFromTheUpdate(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration test in short mode")
	}

	db, _, mailboxID, uids := setupBatchFlagTestDatabase(t, 3)
	defer db.Close()
	ctx := context.Background()

	tracer := &queryCapturingTracer{}
	pool := newCapturingPool(t, ctx, db.GetWritePool(), tracer)
	defer pool.Close()
	traced := &Database{WritePool: pool, ReadPool: pool}

	steps := []struct {
		name string
		run  func(tx pgx.Tx) ([]BatchFlagUpdateResult, error)
		want map[imap.UID][]imap.Flag // the messages the step changes
	}{
		{
			name: "add to one message",
			run: func(tx pgx.Tx) ([]BatchFlagUpdateResult, error) {
				return traced.AddMessageFlagsBatch(ctx, tx, uids[:1], mailboxID, []imap.Flag{imap.FlagSeen, "Work"})
			},
			want: map[imap.UID][]imap.Flag{uids[0]: {imap.FlagSeen, "Work"}},
		},
		{
			name: "add to all, one has it already",
			run: func(tx pgx.Tx) ([]BatchFlagUpdateResult, error) {
				return traced.AddMessageFlagsBatch(ctx, tx, uids, mailboxID, []imap.Flag{imap.FlagSeen})
			},
			want: map[imap.UID][]imap.Flag{uids[1]: {imap.FlagSeen}, uids[2]: {imap.FlagSeen}},
		},
		{
			name: "add merges with the flags of each message",
			run: func(tx pgx.Tx) ([]BatchFlagUpdateResult, error) {
				return traced.AddMessageFlagsBatch(ctx, tx, uids, mailboxID, []imap.Flag{imap.FlagFlagged, "Home"})
			},
			want: map[imap.UID][]imap.Flag{
				uids[0]: {imap.FlagSeen, imap.FlagFlagged, "Work", "Home"},
				uids[1]: {imap.FlagSeen, imap.FlagFlagged, "Home"},
				uids[2]: {imap.FlagSeen, imap.FlagFlagged, "Home"},
			},
		},
		{
			name: "remove",
			run: func(tx pgx.Tx) ([]BatchFlagUpdateResult, error) {
				return traced.RemoveMessageFlagsBatch(ctx, tx, uids[:2], mailboxID, []imap.Flag{imap.FlagSeen, "home"})
			},
			want: map[imap.UID][]imap.Flag{
				uids[0]: {imap.FlagFlagged, "Work"},
				uids[1]: {imap.FlagFlagged},
			},
		},
		{
			name: "replace",
			run: func(tx pgx.Tx) ([]BatchFlagUpdateResult, error) {
				return traced.SetMessageFlagsBatch(ctx, tx, uids[:2], mailboxID, []imap.Flag{imap.FlagAnswered, "Done"})
			},
			want: map[imap.UID][]imap.Flag{
				uids[0]: {imap.FlagAnswered, "Done"},
				uids[1]: {imap.FlagAnswered, "Done"},
			},
		},
		{
			name: "replace without the right to change keywords",
			run: func(tx pgx.Tx) ([]BatchFlagUpdateResult, error) {
				return traced.SetMessageFlagsBatchWithRights(ctx, tx, uids[:1], mailboxID, []imap.Flag{imap.FlagSeen}, "lrs")
			},
			want: map[imap.UID][]imap.Flag{uids[0]: {imap.FlagSeen, imap.FlagAnswered, "Done"}},
		},
	}

	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			tx, err := traced.GetWritePool().Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)

			before := len(tracer.captured())
			results, err := step.run(tx)
			require.NoError(t, err)
			statements := tracer.captured()[before:]
			require.NoError(t, tx.Commit(ctx))

			require.NotEmpty(t, statements)
			last := statements[len(statements)-1].SQL
			assert.Contains(t, last, "UPDATE message_state", "the UPDATE must be the last statement of the batch")

			got := make(map[imap.UID][]imap.Flag)
			for _, r := range results {
				got[r.UID] = r.Flags
			}
			require.Len(t, got, len(step.want))
			for uid, want := range step.want {
				assert.ElementsMatch(t, want, got[uid], "reported flags of UID %d", uid)

				var bitwise int
				var custom []string
				require.NoError(t, db.GetWritePool().QueryRow(ctx, `
					SELECT ms.flags, ms.custom_flags FROM message_state ms
					JOIN messages m ON m.id = ms.message_id
					WHERE m.mailbox_id = $1 AND m.uid = $2`, mailboxID, int64(uid)).Scan(&bitwise, &custom))
				stored := BitwiseToFlags(bitwise)
				for _, kw := range custom {
					stored = append(stored, imap.Flag(kw))
				}
				assert.ElementsMatch(t, stored, got[uid], "stored flags of UID %d", uid)
			}
		})
	}
}
