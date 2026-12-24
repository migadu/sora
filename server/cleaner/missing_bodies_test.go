package cleaner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type fakeMissingBodies struct {
	records   []db.MissingBody
	listedBy  time.Time
	listLimit int
	other     map[int64]db.ContentObject // an account's oldest other stored body
	otherErr  error
	repair    map[string]db.AbsentObjectRepair
	repairErr error
	expunged  []string // keys ExpungeMessagesIfAbsent ran for
	deleted   []string
}

func (f *fakeMissingBodies) ListMissingBodiesFirstSeenBeforeWithRetry(_ context.Context, before time.Time, limit int) ([]db.MissingBody, error) {
	f.listedBy, f.listLimit = before, limit
	var due []db.MissingBody
	for _, b := range f.records {
		if b.FirstSeenAt.Before(before) && len(due) < limit {
			due = append(due, b)
		}
	}
	return due, nil
}

func (f *fakeMissingBodies) OldestOtherUploadedObjectWithRetry(_ context.Context, accountID int64, _ db.ContentObject) (db.ContentObject, bool, error) {
	if f.otherErr != nil {
		return db.ContentObject{}, false, f.otherErr
	}
	o, ok := f.other[accountID]
	return o, ok, nil
}

func (f *fakeMissingBodies) ExpungeMessagesIfAbsentWithRetry(ctx context.Context, _ int64, obj db.ContentObject, exists func(context.Context) (bool, error)) (db.AbsentObjectRepair, error) {
	f.expunged = append(f.expunged, obj.Key())
	if f.repairErr != nil {
		return db.AbsentObjectRepair{}, f.repairErr
	}
	r, ok := f.repair[obj.Key()]
	if !ok {
		// The real guard HEADs the object under the lock before it expunges.
		present, err := exists(ctx)
		if err != nil {
			return db.AbsentObjectRepair{}, err
		}
		r = db.AbsentObjectRepair{Present: present, Changed: 2}
		if present {
			r.Changed = 0
		}
	}
	return r, nil
}

func (f *fakeMissingBodies) DeleteMissingBodyWithRetry(_ context.Context, _ int64, obj db.ContentObject) error {
	f.deleted = append(f.deleted, obj.Key())
	return nil
}

type fakeExister struct {
	present map[string]bool
	errs    map[string]error
	heads   []string
}

func (f *fakeExister) ExistsWithRetry(_ context.Context, key string) (bool, error) {
	f.heads = append(f.heads, key)
	if err := f.errs[key]; err != nil {
		return false, err
	}
	return f.present[key], nil
}

func (f *fakeExister) ValidateBucket(context.Context) error { return nil }

func missingBodyFixture(now time.Time, hashes ...string) (*fakeMissingBodies, *fakeExister) {
	store := &fakeMissingBodies{
		other:  map[int64]db.ContentObject{4: {S3Domain: "example.com", S3Localpart: "user", ContentHash: "other"}},
		repair: map[string]db.AbsentObjectRepair{},
	}
	for _, h := range hashes {
		store.records = append(store.records, db.MissingBody{
			AccountID:   4,
			Object:      db.ContentObject{S3Domain: "example.com", S3Localpart: "user", ContentHash: h},
			FirstSeenAt: now.Add(-48 * time.Hour),
			SeenCount:   3,
		})
	}
	s3 := &fakeExister{
		present: map[string]bool{store.other[4].Key(): true},
		errs:    map[string]error{},
	}
	return store, s3
}

func missingKey(hash string) string {
	return db.ContentObject{S3Domain: "example.com", S3Localpart: "user", ContentHash: hash}.Key()
}

func TestExpungeMissingBodies(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	const after = 24 * time.Hour

	t.Run("expunges a body S3 lost while it serves the account's other mail", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "lost")
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Messages: 2, Expunged: 1}, r)
		assert.Equal(t, now.Add(-after), store.listedBy)
		assert.Equal(t, 11, store.listLimit, "one more than the limit, to tell a run over it")
		assert.Equal(t, []string{missingKey("lost")}, store.expunged)
		assert.Equal(t, []string{missingKey("lost")}, store.deleted)
		// HEAD the body, then the other body, then the body again under the guard.
		assert.Equal(t, []string{missingKey("lost"), missingKey("other"), missingKey("lost")}, s3.heads)
	})

	t.Run("leaves records younger than after", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "lost")
		store.records[0].FirstSeenAt = now.Add(-time.Hour)
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{}, r)
		assert.Empty(t, s3.heads)
		assert.Empty(t, store.expunged)
	})

	t.Run("refuses a run with more records due than the limit", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "a", "b", "c")
		refused := testutil.ToFloat64(metrics.MissingBodyExpunges.WithLabelValues("refused"))
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 2)

		assert.True(t, r.Refused)
		assert.Empty(t, s3.heads, "a refused run checks nothing")
		assert.Empty(t, store.expunged)
		assert.Empty(t, store.deleted)
		assert.Equal(t, refused+1, testutil.ToFloat64(metrics.MissingBodyExpunges.WithLabelValues("refused")))
	})

	t.Run("runs with exactly the limit due", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "a", "b")
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 2)

		assert.False(t, r.Refused)
		assert.Equal(t, 2, r.Expunged)
	})

	t.Run("drops the record of a body S3 has again", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "back")
		s3.present[missingKey("back")] = true
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Cleared: 1}, r)
		assert.Empty(t, store.expunged)
		assert.Equal(t, []string{missingKey("back")}, store.deleted)
	})

	t.Run("drops the record when the guarded check finds the body", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "raced")
		store.repair[missingKey("raced")] = db.AbsentObjectRepair{Present: true}
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Cleared: 1}, r)
		assert.Equal(t, []string{missingKey("raced")}, store.deleted)
	})

	t.Run("keeps the record while an upload is pending", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "pending")
		store.repair[missingKey("pending")] = db.AbsentObjectRepair{Pending: true}
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Skipped: 1}, r)
		assert.Empty(t, store.deleted)
	})

	t.Run("leaves an account with no other stored body to the operator", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "only")
		delete(store.other, 4)
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Skipped: 1}, r)
		assert.Empty(t, store.expunged)
		assert.Empty(t, store.deleted)
	})

	t.Run("does not expunge when the account's other body is missing too", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "lost")
		s3.present[missingKey("other")] = false
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Skipped: 1}, r)
		assert.Empty(t, store.expunged)
		assert.Empty(t, store.deleted)
	})

	t.Run("skips the record when the other body cannot be looked up", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "a", "b")
		store.otherErr = errors.New("db down")
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Skipped: 2}, r)
		assert.Empty(t, store.expunged)
	})

	t.Run("an S3 error ends the run", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "a", "b")
		s3.errs[missingKey("a")] = errors.New("503 slow down")
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Skipped: 1}, r)
		assert.Equal(t, []string{missingKey("a")}, s3.heads, "b is not checked")
		assert.Empty(t, store.expunged)
	})

	t.Run("an S3 error on the other body ends the run", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "a", "b")
		s3.errs[missingKey("other")] = errors.New("timeout")
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Skipped: 1}, r)
		assert.Empty(t, store.expunged)
	})

	t.Run("a failed guarded expunge keeps the record", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "a")
		store.repairErr = errors.New("lock timeout")
		r := expungeMissingBodies(context.Background(), store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{Skipped: 1}, r)
		assert.Empty(t, store.deleted)
	})

	t.Run("stops when the context ends", func(t *testing.T) {
		store, s3 := missingBodyFixture(now, "a")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := expungeMissingBodies(ctx, store, s3, now, after, 10)

		assert.Equal(t, missingBodyExpungeResult{}, r)
		require.Empty(t, s3.heads)
	})
}

// The cycle runs the expunge only when it is turned on and S3 is healthy.
func TestRunOnceMissingBodyExpunge(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name    string
		after   time.Duration
		healthy bool
		runs    bool
	}{
		{"off by default", 0, true, false},
		{"on with a healthy S3", time.Hour, true, true},
		{"held while S3 is unhealthy", time.Hour, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			rdb := new(mockDatabase)
			rdb.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
			rdb.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()
			rdb.On("CleanupOldVacationResponsesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
			rdb.On("CleanupOldRedirectsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
			rdb.On("CleanupOldHealthStatusesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
			rdb.On("GetUnusedFTSKeysWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.FTSKey{}, db.FTSKey{}, nil).Once()
			rdb.On("GetDanglingAccountsForFinalDeletionWithRetry", ctx, mock.Anything, mock.Anything).Return([]int64{}, nil).Once()

			store, objects := missingBodyFixture(now, "lost")
			w := &CleanupWorker{rdb: rdb, s3: &mockS3{healthy: tc.healthy}, healthStatusRetention: time.Hour,
				missingBodies: store, bodies: objects}
			w.SetMissingBodyExpunge(tc.after, 10)
			require.NoError(t, w.runOnce(ctx))
			rdb.AssertExpectations(t)

			if tc.runs {
				assert.Equal(t, []string{missingKey("lost")}, store.expunged)
			} else {
				assert.Empty(t, store.expunged)
				assert.Empty(t, objects.heads)
			}
		})
	}
}
