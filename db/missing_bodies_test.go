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

// OldestOtherUploadedObject is the cleaner's proof that S3 still serves the account: it
// must name a live, uploaded body of that account in a mailbox that is not deleted, never
// the missing body itself or another body recorded missing.
func TestOldestOtherUploadedObject(t *testing.T) {
	db, _, accountID, inboxID := setupCleanerTestDatabase(t)
	defer db.Close()
	otherDB, _, otherAccountID, otherInboxID := setupCleanerTestDatabase(t)
	otherDB.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	object := func(name string) ContentObject {
		return ContentObject{S3Domain: "domain", S3Localpart: "part", ContentHash: name + "_" + suffix}
	}
	lost, older, archived, recorded := object("lost"), object("older"), object("archived"), object("recorded")
	archiveID := createRestageMailbox(t, ctx, db, accountID, "Archive")
	insertRestageFixture(t, ctx, db.GetWritePool(), accountID, inboxID, 1, older.ContentHash, false)
	insertRestageFixture(t, ctx, db.GetWritePool(), accountID, inboxID, 2, lost.ContentHash, false)
	insertRestageFixture(t, ctx, db.GetWritePool(), accountID, inboxID, 3, recorded.ContentHash, false)
	insertRestageFixture(t, ctx, db.GetWritePool(), accountID, archiveID, 1, archived.ContentHash, false)
	// Another account's body, the oldest of all: never proof for this account.
	insertRestageFixture(t, ctx, db.GetWritePool(), otherAccountID, otherInboxID, 1, object("foreign").ContentHash, false)
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := db.GetWritePool().Exec(ctx, sql, args...)
		require.NoError(t, err)
	}
	age := func(obj ContentObject, d time.Duration) {
		exec(`UPDATE messages SET created_at = now() - $2::interval WHERE content_hash = $1`, obj.ContentHash, d.String())
	}
	age(object("foreign"), 100*24*time.Hour)
	age(recorded, 10*24*time.Hour)
	age(older, 3*24*time.Hour)
	age(archived, 2*24*time.Hour)
	age(lost, 24*time.Hour)
	require.NoError(t, db.RecordMissingBody(ctx, accountID, recorded))
	t.Cleanup(func() { _ = db.DeleteMissingBody(context.Background(), accountID, recorded) })

	want := func(expected *ContentObject) {
		t.Helper()
		got, found, err := db.OldestOtherUploadedObject(ctx, accountID, lost)
		require.NoError(t, err)
		if expected == nil {
			require.False(t, found, "found %v", got)
			return
		}
		require.True(t, found)
		require.Equal(t, *expected, got)
	}

	// The oldest body that is neither lost nor recorded missing, across mailboxes.
	want(&older)
	// Expunged messages are not proof.
	exec(`UPDATE messages SET expunged_at = now(), expunged_modseq = nextval('messages_modseq') WHERE content_hash = $1`, older.ContentHash)
	want(&archived)
	// Nor are messages whose body was never uploaded.
	exec(`UPDATE messages SET uploaded = FALSE WHERE content_hash = $1`, archived.ContentHash)
	want(nil)
	// Nor messages of a deleted mailbox.
	exec(`UPDATE messages SET uploaded = TRUE WHERE content_hash = $1`, archived.ContentHash)
	want(&archived)
	exec(`UPDATE mailboxes SET deleted_at = now() WHERE id = $1`, archiveID)
	want(nil)
}

// The cleaner acts only on records first seen before its cutoff, oldest first, and asks
// for at most limit of them.
func TestListMissingBodiesFirstSeenBefore(t *testing.T) {
	db, _, accountID, _ := setupCleanerTestDatabase(t)
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	firstSeen := map[string]time.Time{
		"ancient_" + suffix: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC),
		"old_" + suffix:     time.Now().Add(-5 * 24 * time.Hour),
		"fresh_" + suffix:   time.Now(),
	}
	for hash, at := range firstSeen {
		obj := ContentObject{S3Domain: "domain", S3Localpart: "part", ContentHash: hash}
		require.NoError(t, db.RecordMissingBody(ctx, accountID, obj))
		t.Cleanup(func() { _ = db.DeleteMissingBody(context.Background(), accountID, obj) })
		_, err := db.GetWritePool().Exec(ctx, `UPDATE missing_bodies SET first_seen_at = $3 WHERE account_id = $1 AND content_hash = $2`, accountID, hash, at)
		require.NoError(t, err)
	}
	mine := func(bodies []MissingBody) []string {
		var hashes []string
		for _, b := range bodies {
			if b.AccountID == accountID {
				hashes = append(hashes, b.Object.ContentHash)
			}
		}
		return hashes
	}

	due, err := db.ListMissingBodiesFirstSeenBefore(ctx, time.Now().Add(-24*time.Hour), 1000)
	require.NoError(t, err)
	require.Equal(t, []string{"ancient_" + suffix, "old_" + suffix}, mine(due), "fresh records are not due; oldest first")

	due, err = db.ListMissingBodiesFirstSeenBefore(ctx, time.Now().Add(-24*time.Hour), 1)
	require.NoError(t, err)
	require.Len(t, due, 1)
	require.Equal(t, "ancient_"+suffix, due[0].Object.ContentHash)
	require.EqualValues(t, 1, due[0].SeenCount)
}
