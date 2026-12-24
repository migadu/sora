package db

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// cleanupLostUploads deletes, in tx, every message whose upload has failed for good, as
// the cleaner does when S3 has none of their bodies. It takes no body lock. It returns how
// many messages it deleted.
func cleanupLostUploads(ctx context.Context, db *Database, tx pgx.Tx, gracePeriod time.Duration, maxAttempts int, instanceLiveness time.Duration) (int64, error) {
	objects, err := db.ListFailedUploads(ctx, gracePeriod, maxAttempts, instanceLiveness, UserScopedObjectForCleanup{}, 1_000_000)
	if err != nil {
		return 0, err
	}
	args, err := failedUploadArgs(gracePeriod, maxAttempts, instanceLiveness)
	if err != nil {
		return 0, err
	}
	var reaped int64
	for _, object := range objects {
		n, err := reapFailedUpload(ctx, tx, object, args)
		if err != nil {
			return reaped, err
		}
		reaped += n
	}
	return reaped, nil
}

const (
	failedUploadGrace       = 24 * time.Hour
	failedUploadMaxAttempts = 5
	failedUploadLiveness    = time.Hour
)

// failedUploadFixture is an old message that is not uploaded, whose pending upload is
// parked.
type failedUploadFixture struct {
	db        *Database
	accountID int64
	object    UserScopedObjectForCleanup
}

func newFailedUploadFixture(t *testing.T) failedUploadFixture {
	t.Helper()
	db, _, accountID, mailboxID := setupCleanerTestDatabase(t)
	ctx := context.Background()
	hash := fmt.Sprintf("failed_upload_%d", time.Now().UnixNano())
	insertKeyedMessage(t, db, accountID, mailboxID, 970, hash, "user", false, time.Time{})
	_, err := db.GetWritePool().Exec(ctx,
		`UPDATE messages SET created_at = now() - interval '25 hours' WHERE account_id = $1 AND content_hash = $2`, accountID, hash)
	require.NoError(t, err)
	createPendingUpload(t, db, accountID, "failed-upload-instance", hash, failedUploadMaxAttempts, time.Time{}, 100)

	f := failedUploadFixture{db: db, accountID: accountID}
	require.NoError(t, db.GetWritePool().QueryRow(ctx,
		`SELECT account_id, s3_domain, s3_localpart, content_hash FROM messages WHERE account_id = $1 AND content_hash = $2`,
		accountID, hash).Scan(&f.object.AccountID, &f.object.S3Domain, &f.object.S3Localpart, &f.object.ContentHash))
	return f
}

func (f failedUploadFixture) settle(t *testing.T, exists func(context.Context) (bool, error)) FailedUploadCleanup {
	t.Helper()
	r, err := f.db.SettleFailedUpload(context.Background(), f.object, failedUploadGrace, failedUploadMaxAttempts, failedUploadLiveness, exists)
	require.NoError(t, err)
	return r
}

// state counts the messages of the body, those among them that are uploaded, and its
// pending uploads.
func (f failedUploadFixture) state(t *testing.T) (messages, uploaded, pending int) {
	t.Helper()
	require.NoError(t, f.db.GetWritePool().QueryRow(context.Background(), `
		SELECT count(*), count(*) FILTER (WHERE uploaded),
		       (SELECT count(*) FROM pending_uploads WHERE account_id = $1 AND content_hash = $2)
		FROM messages WHERE account_id = $1 AND content_hash = $2`,
		f.accountID, f.object.ContentHash).Scan(&messages, &uploaded, &pending))
	return
}

func inS3(present bool) func(context.Context) (bool, error) {
	return func(context.Context) (bool, error) { return present, nil }
}

func TestListFailedUploads(t *testing.T) {
	f := newFailedUploadFixture(t)
	ctx := context.Background()
	list := func(after UserScopedObjectForCleanup) []UserScopedObjectForCleanup {
		t.Helper()
		objects, err := f.db.ListFailedUploads(ctx, failedUploadGrace, failedUploadMaxAttempts, failedUploadLiveness, after, 1_000_000)
		require.NoError(t, err)
		return objects
	}
	require.Contains(t, list(UserScopedObjectForCleanup{}), f.object)
	require.NotContains(t, list(f.object), f.object, "the list resumes after the given body")

	_, err := f.db.GetWritePool().Exec(ctx, `UPDATE pending_uploads SET attempts = 0 WHERE account_id = $1`, f.accountID)
	require.NoError(t, err)
	require.NotContains(t, list(UserScopedObjectForCleanup{}), f.object, "an upload with attempts left can still deliver the body")
}

func TestSettleFailedUpload(t *testing.T) {
	ctx := context.Background()

	t.Run("S3 has the body", func(t *testing.T) {
		f := newFailedUploadFixture(t)
		require.Equal(t, FailedUploadCleanup{Repaired: 1}, f.settle(t, inS3(true)))
		messages, uploaded, pending := f.state(t)
		require.Equal(t, []int{1, 1, 0}, []int{messages, uploaded, pending},
			"the message is kept and marked uploaded, and its pending upload is done")
	})

	t.Run("S3 does not have the body", func(t *testing.T) {
		f := newFailedUploadFixture(t)
		require.Equal(t, FailedUploadCleanup{Reaped: 1}, f.settle(t, inS3(false)))
		messages, _, pending := f.state(t)
		require.Equal(t, []int{0, 0}, []int{messages, pending})
	})

	// Every case below must leave the message, its upload state and its pending upload.
	unchanged := func(t *testing.T, f failedUploadFixture) {
		t.Helper()
		messages, uploaded, pending := f.state(t)
		require.Equal(t, []int{1, 0, 1}, []int{messages, uploaded, pending})
	}
	unasked := func(t *testing.T) func(context.Context) (bool, error) {
		return func(context.Context) (bool, error) {
			t.Error("S3 must not be asked about a body that is being worked on")
			return false, nil
		}
	}

	t.Run("S3 cannot tell", func(t *testing.T) {
		f := newFailedUploadFixture(t)
		require.Equal(t, FailedUploadCleanup{Skipped: 1}, f.settle(t, func(context.Context) (bool, error) {
			return false, errors.New("S3 is down")
		}))
		unchanged(t, f)
	})

	t.Run("the body is locked", func(t *testing.T) {
		f := newFailedUploadFixture(t)
		lock, err := f.db.BeginAdvisoryLockTx(ctx)
		require.NoError(t, err)
		defer lock.Release()
		require.NoError(t, lock.LockS3ObjectsShared(ctx, f.accountID, []string{f.object.ContentHash}))

		require.Equal(t, FailedUploadCleanup{Skipped: 1}, f.settle(t, unasked(t)))
		unchanged(t, f)
	})

	t.Run("a delete of the body may still land", func(t *testing.T) {
		f := newFailedUploadFixture(t)
		_, err := f.db.GetWritePool().Exec(ctx, `
			INSERT INTO s3_body_delete_intents (content_hash, operation_id, object_keys, retire_snapshot)
			VALUES ($1, gen_random_uuid(), ARRAY['domain/user/hash'], '[]')`, f.object.ContentHash)
		require.NoError(t, err)

		require.Equal(t, FailedUploadCleanup{Skipped: 1}, f.settle(t, unasked(t)))
		unchanged(t, f)
	})

	t.Run("the upload is retried while S3 is asked", func(t *testing.T) {
		f := newFailedUploadFixture(t)
		require.Equal(t, FailedUploadCleanup{}, f.settle(t, func(ctx context.Context) (bool, error) {
			_, err := f.db.GetWritePool().Exec(ctx, `UPDATE pending_uploads SET attempts = 0 WHERE account_id = $1`, f.accountID)
			return false, err
		}))
		unchanged(t, f)
	})
}
