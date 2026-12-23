package db

import (
	"context"
	"testing"

	"github.com/migadu/go-imap"
	"github.com/stretchr/testify/require"
)

func TestFetchFieldsMatchFullMessages(t *testing.T) {
	d, account, mailbox := setupSearchTestDatabase(t)
	defer d.Close()
	ctx := context.Background()
	tx, err := d.GetWritePool().Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	insertTestMessageWithUID(t, d, ctx, tx, account, mailbox, "INBOX", 10, []imap.Flag{imap.FlagSeen, "custom"})
	insertTestMessageWithUID(t, d, ctx, tx, account, mailbox, "INBOX", 30, nil)
	_, err = tx.Exec(ctx, `DELETE FROM message_state WHERE mailbox_id=$1 AND message_id IN
		(SELECT id FROM messages WHERE mailbox_id=$1 AND uid=30)`, mailbox)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))

	run := func(ctx context.Context, step func(context.Context, *Database) error) error {
		return step(ctx, d)
	}
	for _, set := range []imap.NumSet{imap.UIDSet{{Start: 10, Stop: 30}}, imap.SeqSet{{Start: 1, Stop: 0}}} {
		full, err := d.GetMessagesByNumSet(ctx, mailbox, set)
		require.NoError(t, err)
		require.Len(t, full, 2)
		for _, fields := range []FetchFields{FetchBasic, FetchState} {
			var got []Message
			err := StreamFetchWithRunner(ctx, run, mailbox, set, func(chunk []Message) error {
				got = append(got, chunk...)
				return nil
			}, fields)
			require.NoError(t, err)
			require.Len(t, got, len(full))
			for i, want := range full {
				m := got[i]
				require.Equal(t, want.UID, m.UID)
				require.Equal(t, want.Seq, m.Seq)
				require.Equal(t, want.InternalDate, m.InternalDate)
				require.Equal(t, want.Size, m.Size)
				require.Empty(t, m.ContentHash)
				require.Empty(t, m.RecipientsJSON)
				if fields == FetchState {
					require.Equal(t, want.BitwiseFlags, m.BitwiseFlags)
					require.Equal(t, want.CustomFlags, m.CustomFlags)
					require.Equal(t, want.CreatedModSeq, m.CreatedModSeq)
					require.Equal(t, want.UpdatedModSeq, m.UpdatedModSeq)
					require.Equal(t, want.ExpungedModSeq, m.ExpungedModSeq)
				}
			}
		}
	}
}

func TestFetchMalformedKeywordsContinueChunk(t *testing.T) {
	d, account, _ := setupSearchTestDatabase(t)
	defer d.Close()
	ctx := context.Background()
	mailbox := seedDenseMailbox(t, d, account, "MalformedKeywords", 2)
	_, err := d.GetWritePool().Exec(ctx, `
		UPDATE message_state s SET flags = 1,
			custom_flags = CASE WHEN m.uid = 1 THEN '[42]'::jsonb ELSE '["valid"]'::jsonb END
		FROM messages m WHERE s.message_id = m.id AND m.mailbox_id = $1`, mailbox)
	require.NoError(t, err)
	run := func(ctx context.Context, step func(context.Context, *Database) error) error {
		return step(ctx, d)
	}
	for _, fields := range []FetchFields{FetchState, FetchFull} {
		var got []Message
		err := StreamFetchWithRunner(ctx, run, mailbox, imap.UIDSet{{Start: 1, Stop: 2}}, func(chunk []Message) error {
			got = append(got, chunk...)
			return nil
		}, fields)
		require.NoError(t, err)
		require.Len(t, got, 2)
		require.Empty(t, got[0].CustomFlags)
		require.Equal(t, 1, got[0].BitwiseFlags)
		require.Equal(t, []string{"valid"}, got[1].CustomFlags)
	}
}
