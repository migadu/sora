//go:build integration

package cleaner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/migadu/sora/db"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below age their messages past failedUploadTestGrace, far beyond what any
// other test does: the failed-upload cleanup works on the whole database, which test
// packages share, and must find only these messages.
const (
	failedUploadTestGrace = 400 * 24 * time.Hour
	failedUploadTestAge   = "500 days"
)

// memoryS3 is an S3 that holds the keys in objects. A HEAD of a key in headErr fails.
type memoryS3 struct {
	objects   map[string]bool
	headErr   map[string]error
	bucketErr error
}

func (s *memoryS3) IsHealthy() bool { return true }

func (s *memoryS3) ExistsWithRetry(_ context.Context, key string) (bool, error) {
	if err := s.headErr[key]; err != nil {
		return false, err
	}
	return s.objects[key], nil
}

func (s *memoryS3) ValidateBucket(context.Context) error { return s.bucketErr }

func (s *memoryS3) DeleteBulkWithRetry(_ context.Context, keys []string) map[string]error {
	for _, key := range keys {
		delete(s.objects, key)
	}
	return nil
}

func newFailedUploadWorker(o *sharedObject, s3 *memoryS3) *CleanupWorker {
	return &CleanupWorker{
		bodyDeletionProtocol: "global-hash-v1",
		rdb:                  o.rdb,
		s3:                   s3,
		bodies:               s3,
		missingBodies:        o.rdb,
		gracePeriod:          failedUploadTestGrace,
		uploadMaxAttempts:    5,
		instanceLiveness:     failedUploadTestGrace,
	}
}

// age moves the object's messages, and the expunge of the expunged ones, past the grace
// period.
func (o *sharedObject) age(t *testing.T) {
	t.Helper()
	_, err := o.rdb.ExecWithRetry(context.Background(), `
		UPDATE messages
		SET created_at = now() - $2::interval,
		    expunged_at = CASE WHEN expunged_at IS NULL THEN NULL ELSE now() - $2::interval END
		WHERE content_hash = $1`, o.hash, failedUploadTestAge)
	require.NoError(t, err)
}

// live counts the account's live rows of the object's hash that are, or are not, uploaded.
func (o *sharedObject) live(t *testing.T, accountID int64, uploaded bool) int {
	t.Helper()
	var n int
	require.NoError(t, o.rdb.QueryRowWithRetry(context.Background(), `
		SELECT count(*) FROM messages
		WHERE account_id = $1 AND content_hash = $2 AND expunged_at IS NULL AND uploaded = $3`,
		accountID, o.hash, uploaded).Scan(&n))
	return n
}

// A COPY that was open while the upload of its source finished could leave the copy not
// uploaded, with no pending upload, although its body is in S3 (fixed in 0dd697c0, but
// such rows remain). The source was then deleted, as a client's move by COPY and EXPUNGE
// does. The cleanup must keep the copy and the body: it used to delete the copy as a
// failed upload, and the S3 phase of the same cycle then deleted the body, which only the
// expunged source still used.
func TestFailedUploadCleanupKeepsAMessageWhoseBodyIsInS3(t *testing.T) {
	ctx := context.Background()
	o := newSharedObject(t)
	o.addRow(t, o.a, o.inboxA, o.localpart, true, time.Now()) // the source, uploaded and expunged
	o.addRow(t, o.a, o.inboxA, o.localpart, false, time.Time{})
	o.age(t)
	s3 := &memoryS3{objects: map[string]bool{o.key: true}}
	w := newFailedUploadWorker(o, s3)

	w.cleanupFailedUploads(ctx)
	_, err := w.deleteS3Objects(ctx, []db.UserScopedObjectForCleanup{o.candidate(o.a)})
	require.NoError(t, err)

	assert.Equal(t, 1, o.live(t, o.a, true), "the live copy must be kept, and marked uploaded")
	assert.True(t, s3.objects[o.key], "the body of a live message must stay in S3")
}

// Whatever keeps the cleanup from learning whether S3 has the body, the message stays.
func TestFailedUploadCleanupKeepsAMessageItCannotCheck(t *testing.T) {
	down := errors.New("S3 is down")
	for _, tc := range []struct {
		name  string
		fault func(o *sharedObject, other string, s3 *memoryS3)
	}{
		{"HEAD fails", func(o *sharedObject, _ string, s3 *memoryS3) {
			s3.headErr = map[string]error{o.key: down}
		}},
		{"S3 answers 404 for the account's other mail too", func(_ *sharedObject, other string, s3 *memoryS3) {
			delete(s3.objects, other)
		}},
		{"HEAD of the account's other mail fails", func(_ *sharedObject, other string, s3 *memoryS3) {
			s3.headErr = map[string]error{other: down}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newSharedObject(t)
			other := o.addOtherBody(t)
			o.addRow(t, o.a, o.inboxA, o.localpart, false, time.Time{})
			o.age(t)
			s3 := &memoryS3{objects: map[string]bool{other: true}}
			tc.fault(o, other, s3)

			newFailedUploadWorker(o, s3).cleanupFailedUploads(context.Background())
			require.Equal(t, 1, o.live(t, o.a, false), "the message must be left for a later cycle")
		})
	}

	t.Run("the bucket does not answer, and the account has no other mail", func(t *testing.T) {
		o := newSharedObject(t)
		o.addRow(t, o.a, o.inboxA, o.localpart, false, time.Time{})
		o.age(t)

		newFailedUploadWorker(o, &memoryS3{bucketErr: down}).cleanupFailedUploads(context.Background())
		require.Equal(t, 1, o.live(t, o.a, false), "the message must be left for a later cycle")
	})
}

// A body that is really lost is still cleaned up.
func TestFailedUploadCleanupDeletesAMessageWhoseBodyIsLost(t *testing.T) {
	t.Run("the account's other mail is in S3", func(t *testing.T) {
		o := newSharedObject(t)
		other := o.addOtherBody(t)
		o.addRow(t, o.a, o.inboxA, o.localpart, false, time.Time{})
		o.age(t)

		newFailedUploadWorker(o, &memoryS3{objects: map[string]bool{other: true}}).cleanupFailedUploads(context.Background())
		require.Zero(t, o.rows(t, o.a))
	})
	t.Run("the account has no other mail", func(t *testing.T) {
		o := newSharedObject(t)
		o.addRow(t, o.a, o.inboxA, o.localpart, false, time.Time{})
		o.age(t)

		newFailedUploadWorker(o, &memoryS3{}).cleanupFailedUploads(context.Background())
		require.Zero(t, o.rows(t, o.a))
	})
}

// addOtherBody stores another, uploaded message in account a's INBOX and returns its key.
func (o *sharedObject) addOtherBody(t *testing.T) string {
	t.Helper()
	other := *o
	other.hash = o.hash + "-other"
	other.addRow(t, o.a, o.inboxA, o.localpart, true, time.Time{})
	o.uid = other.uid
	return db.ContentObject{S3Domain: "example.com", S3Localpart: o.localpart, ContentHash: other.hash}.Key()
}
