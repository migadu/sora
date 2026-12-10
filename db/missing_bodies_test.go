package db

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// missingBodyExpunged reports whether the message with uid in mailboxID is expunged the
// way an IMAP EXPUNGE leaves it: expunged_at and expunged_modseq set.
func missingBodyExpunged(t *testing.T, ctx context.Context, db *Database, mailboxID, uid int64) bool {
	t.Helper()
	var expungedAt *time.Time
	var expungedModSeq *int64
	require.NoError(t, db.GetWritePool().QueryRow(ctx,
		`SELECT expunged_at, expunged_modseq FROM messages WHERE mailbox_id = $1 AND uid = $2`,
		mailboxID, uid).Scan(&expungedAt, &expungedModSeq))
	require.Equal(t, expungedAt == nil, expungedModSeq == nil, "expunged_at and expunged_modseq disagree")
	return expungedAt != nil
}

// A reader's record of a body missing from S3 lists the account's live messages that
// use it, and the guarded expunge removes exactly those while the object is absent.
func TestMissingBodies(t *testing.T) {
	db, _, accountID, inboxID := setupCleanerTestDatabase(t)
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	hash := fmt.Sprintf("missing_%d", time.Now().UnixNano())
	obj := ContentObject{S3Domain: "domain", S3Localpart: "part", ContentHash: hash}
	archiveID := createRestageMailbox(t, ctx, db, accountID, "Archive")
	insertRestageFixture(t, ctx, db.GetWritePool(), accountID, inboxID, 1121, hash, false)
	insertRestageFixture(t, ctx, db.GetWritePool(), accountID, archiveID, 7, hash, false)

	// Each miss is counted on one row.
	require.NoError(t, db.RecordMissingBody(ctx, accountID, obj))
	require.NoError(t, db.RecordMissingBody(ctx, accountID, obj))
	bodies, err := db.ListMissingBodies(ctx, accountID)
	require.NoError(t, err)
	require.Len(t, bodies, 1)
	require.Equal(t, obj, bodies[0].Object)
	require.EqualValues(t, 2, bodies[0].SeenCount)
	require.Len(t, bodies[0].Messages, 2, "both copies of the message use the body")
	require.ElementsMatch(t, []string{"INBOX", "Archive"}, []string{bodies[0].Messages[0].Mailbox, bodies[0].Messages[1].Mailbox})

	absent := func(context.Context) (bool, error) { return false, nil }
	present := func(context.Context) (bool, error) { return true, nil }

	t.Run("present object is left alone", func(t *testing.T) {
		r, err := db.ExpungeMessagesIfAbsent(ctx, accountID, obj, present)
		require.NoError(t, err)
		require.Equal(t, AbsentObjectRepair{Present: true}, r)
		require.False(t, missingBodyExpunged(t, ctx, db, inboxID, 1121))
	})

	t.Run("pending upload is left alone", func(t *testing.T) {
		_, err := db.GetWritePool().Exec(ctx, `
			INSERT INTO pending_uploads (account_id, content_hash, size, instance_id)
			VALUES ($1, $2, 100, 'test-instance')`, accountID, hash)
		require.NoError(t, err)
		r, err := db.ExpungeMessagesIfAbsent(ctx, accountID, obj, absent)
		require.NoError(t, err)
		require.Equal(t, AbsentObjectRepair{Pending: true}, r)
		require.False(t, missingBodyExpunged(t, ctx, db, inboxID, 1121))
		_, err = db.GetWritePool().Exec(ctx, `DELETE FROM pending_uploads WHERE content_hash = $1`, hash)
		require.NoError(t, err)
	})

	t.Run("absent object expunges the account's messages", func(t *testing.T) {
		r, err := db.ExpungeMessagesIfAbsent(ctx, accountID, obj, absent)
		require.NoError(t, err)
		require.Equal(t, AbsentObjectRepair{Changed: 2}, r)
		require.True(t, missingBodyExpunged(t, ctx, db, inboxID, 1121))
		require.True(t, missingBodyExpunged(t, ctx, db, archiveID, 7))

		// The record stays until it is dropped, and lists no messages any more.
		bodies, err := db.ListMissingBodies(ctx, accountID)
		require.NoError(t, err)
		require.Len(t, bodies, 1)
		require.Empty(t, bodies[0].Messages)
		require.NoError(t, db.DeleteMissingBody(ctx, accountID, obj))
		bodies, err = db.ListMissingBodies(ctx, accountID)
		require.NoError(t, err)
		require.Empty(t, bodies)

		// Running it again changes nothing.
		r, err = db.ExpungeMessagesIfAbsent(ctx, accountID, obj, absent)
		require.NoError(t, err)
		require.Equal(t, AbsentObjectRepair{}, r)
	})
}

// The expunge is scoped to the account the record names: another account's message of
// the same key is left alone.
func TestExpungeMessagesIfAbsentOtherAccount(t *testing.T) {
	db, _, accountID, inboxID := setupCleanerTestDatabase(t)
	defer db.Close()
	otherDB, _, otherAccountID, otherInboxID := setupCleanerTestDatabase(t)
	otherDB.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	hash := fmt.Sprintf("missing_other_%d", time.Now().UnixNano())
	obj := ContentObject{S3Domain: "domain", S3Localpart: "part", ContentHash: hash}
	insertRestageFixture(t, ctx, db.GetWritePool(), accountID, inboxID, 1, hash, false)
	insertRestageFixture(t, ctx, db.GetWritePool(), otherAccountID, otherInboxID, 1, hash, false)

	r, err := db.ExpungeMessagesIfAbsent(ctx, accountID, obj, func(context.Context) (bool, error) { return false, nil })
	require.NoError(t, err)
	require.Equal(t, AbsentObjectRepair{Changed: 1}, r)
	require.True(t, missingBodyExpunged(t, ctx, db, inboxID, 1))
	require.False(t, missingBodyExpunged(t, ctx, db, otherInboxID, 1))
}
