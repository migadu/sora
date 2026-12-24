package cleaner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/migadu/sora/db"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// --- Mocks ---

type mockDatabase struct {
	mock.Mock
}

func (m *mockDatabase) AcquireCleanupLockWithRetry(ctx context.Context) (bool, error) {
	args := m.Called(ctx)
	return args.Bool(0), args.Error(1)
}
func (m *mockDatabase) ReleaseCleanupLockWithRetry(ctx context.Context) error {
	args := m.Called(ctx)
	return args.Error(0)
}
func (m *mockDatabase) ExpungeOldMessagesWithRetry(ctx context.Context, maxAge time.Duration) (int64, error) {
	args := m.Called(ctx, maxAge)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) CleanupFailedUploadsWithRetry(ctx context.Context, gracePeriod time.Duration, _ int, _ time.Duration, _ func(context.Context, db.UserScopedObjectForCleanup) (bool, error)) (db.FailedUploadCleanup, error) {
	args := m.Called(ctx, gracePeriod)
	return db.FailedUploadCleanup{Reaped: args.Get(0).(int64)}, args.Error(1)
}

// GetStrandedUploadInstancesWithRetry is reporting-only. Tests that care about the
// report program it explicitly; the orchestration tests get an empty report without
// having to declare an expectation for it.
func (m *mockDatabase) GetStrandedUploadInstancesWithRetry(ctx context.Context, maxAttempts int, livenessThreshold time.Duration) ([]db.StrandedUploadInstance, error) {
	for _, c := range m.ExpectedCalls {
		if c.Method != "GetStrandedUploadInstancesWithRetry" {
			continue
		}
		args := m.Called(ctx, maxAttempts, livenessThreshold)
		instances, _ := args.Get(0).([]db.StrandedUploadInstance)
		return instances, args.Error(1)
	}
	return nil, nil
}
func (m *mockDatabase) CleanupSoftDeletedAccountsWithRetry(ctx context.Context, gracePeriod time.Duration) (int64, error) {
	args := m.Called(ctx, gracePeriod)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) PurgeSoftDeletedMailboxesWithRetry(ctx context.Context, gracePeriod time.Duration) (int64, error) {
	args := m.Called(ctx, gracePeriod)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) CleanupOldVacationResponsesWithRetry(ctx context.Context, gracePeriod time.Duration) (int64, error) {
	args := m.Called(ctx, gracePeriod)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) CleanupOldRedirectsWithRetry(ctx context.Context, gracePeriod time.Duration) (int64, error) {
	args := m.Called(ctx, gracePeriod)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) CleanupOldHealthStatusesWithRetry(ctx context.Context, retention time.Duration) (int64, error) {
	args := m.Called(ctx, retention)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) GetUserScopedObjectsForCleanupWithRetry(ctx context.Context, gracePeriod time.Duration, limit int) ([]db.UserScopedObjectForCleanup, error) {
	args := m.Called(ctx, gracePeriod, limit)
	return args.Get(0).([]db.UserScopedObjectForCleanup), args.Error(1)
}
func (m *mockDatabase) ExecuteWithLockedS3Orphans(ctx context.Context, objects []db.UserScopedObjectForCleanup, gracePeriod time.Duration, fn func(ctx context.Context, orphans []db.UserScopedObjectForCleanup) error) error {
	args := m.Called(ctx, objects, gracePeriod)
	orphans, _ := args.Get(0).([]db.UserScopedObjectForCleanup)
	if err := args.Error(1); err != nil {
		return err
	}
	return fn(ctx, orphans)
}
func (m *mockDatabase) DeleteExpungedMessagesByS3KeyPartsBatchWithRetry(ctx context.Context, objects []db.UserScopedObjectForCleanup) (int64, error) {
	args := m.Called(ctx, objects)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) PruneOldMessageVectorsWithRetry(ctx context.Context, retention time.Duration) (int64, error) {
	args := m.Called(ctx, retention)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) GetUnusedFTSKeysWithRetry(ctx context.Context, after db.FTSKey, limit int) ([]db.FTSKey, db.FTSKey, error) {
	args := m.Called(ctx, after, limit)
	return args.Get(0).([]db.FTSKey), args.Get(1).(db.FTSKey), args.Error(2)
}
func (m *mockDatabase) DeleteMessagesFTSByKeyBatchWithRetry(ctx context.Context, keys []db.FTSKey) (int64, error) {
	args := m.Called(ctx, keys)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) DeleteFTSRowsForAccountWithRetry(ctx context.Context, accountID int64, limit int) (int64, error) {
	args := m.Called(ctx, accountID, limit)
	return args.Get(0).(int64), args.Error(1)
}
func (m *mockDatabase) GetDanglingAccountsForFinalDeletionWithRetry(ctx context.Context, limit int, gracePeriod time.Duration) ([]int64, error) {
	args := m.Called(ctx, limit, gracePeriod)
	return args.Get(0).([]int64), args.Error(1)
}
func (m *mockDatabase) FinalizeAccountDeletionsWithRetry(ctx context.Context, accountIDs []int64) (int64, error) {
	args := m.Called(ctx, accountIDs)
	return args.Get(0).(int64), args.Error(1)
}

// ReconcileNegativeMailboxStatsWithRetry is a non-critical maintenance step run on
// every cleanup cycle. The orchestration tests don't assert on it, so this is a
// plain no-op (avoids requiring a per-test expectation); the real recompute/repair
// logic is covered by integration tests against a live database.
func (m *mockDatabase) ReconcileNegativeMailboxStatsWithRetry(ctx context.Context) (int64, error) {
	return 0, nil
}

type mockS3 struct {
	mock.Mock
	healthy bool
}

func (m *mockS3) IsHealthy() bool {
	return m.healthy
}

func (m *mockS3) DeleteBulkWithRetry(ctx context.Context, keys []string) map[string]error {
	args := m.Called(ctx, keys)
	failures, _ := args.Get(0).(map[string]error)
	return failures
}

type mockCache struct {
	mock.Mock
}

func (m *mockCache) Delete(contentHash string) error {
	args := m.Called(contentHash)
	return args.Error(0)
}

// --- Tests ---

func TestCleanupWorker_RunOnce_HappyPath(t *testing.T) {
	// Setup
	mockDB := new(mockDatabase)
	mockS3 := &mockS3{healthy: true}
	mockCache := new(mockCache)
	ctx := context.Background()

	gracePeriod := 14 * 24 * time.Hour
	maxAge := 365 * 24 * time.Hour
	ftsRetention := 0 * time.Hour // Don't prune vectors in this test
	healthRetention := 30 * 24 * time.Hour
	redirectRetention := time.Hour

	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1",
		rdb:                   mockDB,
		s3:                    mockS3,
		cache:                 mockCache,
		gracePeriod:           gracePeriod,
		maxAgeRestriction:     maxAge,
		ftsRetention:          ftsRetention,
		healthStatusRetention: healthRetention,
		redirectLogRetention:  redirectRetention,
	}

	// --- Mock expectations ---
	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
	mockDB.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()
	mockDB.On("ExpungeOldMessagesWithRetry", ctx, maxAge).Return(int64(5), nil).Once()
	mockDB.On("CleanupFailedUploadsWithRetry", ctx, gracePeriod).Return(int64(1), nil).Once()
	mockDB.On("CleanupSoftDeletedAccountsWithRetry", ctx, gracePeriod).Return(int64(1), nil).Once()
	mockDB.On("PurgeSoftDeletedMailboxesWithRetry", ctx, mock.Anything).Return(int64(3), nil).Once()
	mockDB.On("CleanupOldVacationResponsesWithRetry", ctx, vacationHistoryRetention).Return(int64(2), nil).Once()
	mockDB.On("CleanupOldRedirectsWithRetry", ctx, redirectRetention).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldHealthStatusesWithRetry", ctx, healthRetention).Return(int64(20), nil).Once()

	// Phase 1: User-scoped cleanup
	userScopedCandidates := []db.UserScopedObjectForCleanup{
		{ContentHash: "hash1", S3Domain: "example.com", S3Localpart: "user1"},
		{ContentHash: "hash2-not-found", S3Domain: "example.com", S3Localpart: "user2"},
	}
	mockDB.On("GetUserScopedObjectsForCleanupWithRetry", ctx, gracePeriod, db.BATCH_PURGE_SIZE).Return(userScopedCandidates, nil).Once()

	// Both candidates are still orphans under their advisory locks, and both bodies are
	// removed in a single DeleteObjects request (a key that is already gone counts as
	// deleted — DeleteObjects is idempotent).
	mockDB.On("ExecuteWithLockedS3Orphans", ctx, userScopedCandidates, gracePeriod).
		Return(userScopedCandidates, nil).Once()
	mockS3.On("DeleteBulkWithRetry", ctx, []string{"example.com/user1/hash1", "example.com/user2/hash2-not-found"}).
		Return(map[string]error(nil)).Once()

	mockDB.On("DeleteExpungedMessagesByS3KeyPartsBatchWithRetry", ctx, userScopedCandidates).Return(int64(2), nil).Once()

	// Phase 2a2: FTS vector pruning (skipped since ftsRetention = 0)

	// Phase 2b: Global resource cleanup (FTS)
	orphanKeys := []db.FTSKey{{ContentHash: "orphan1", AccountID: 1}, {ContentHash: "orphan2", AccountID: 2}}
	mockDB.On("GetUnusedFTSKeysWithRetry", ctx, db.FTSKey{}, db.BATCH_PURGE_SIZE).Return(orphanKeys, orphanKeys[1], nil).Once()
	mockDB.On("DeleteMessagesFTSByKeyBatchWithRetry", ctx, orphanKeys).Return(int64(2), nil).Once()

	// Phase 3: Final account deletion
	danglingAccounts := []int64{101, 102}
	mockDB.On("GetDanglingAccountsForFinalDeletionWithRetry", ctx, db.BATCH_PURGE_SIZE, mock.Anything).Return(danglingAccounts, nil).Once()
	// Each dangling account's FTS rows are drained in bounded batches before finalization,
	// so the finalize transaction never carries an unbounded DELETE. The loop runs until a
	// batch reports 0 rows.
	for _, id := range danglingAccounts {
		mockDB.On("DeleteFTSRowsForAccountWithRetry", ctx, id, db.BATCH_PURGE_SIZE).Return(int64(0), nil).Once()
	}
	mockDB.On("FinalizeAccountDeletionsWithRetry", ctx, danglingAccounts).Return(int64(2), nil).Once()

	// --- Run test ---
	err := worker.runOnce(ctx)

	// --- Assertions ---
	assert.NoError(t, err)
	mockDB.AssertExpectations(t)
	mockS3.AssertExpectations(t)
	mockCache.AssertExpectations(t)
}

func TestCleanupWorker_RunOnce_LockNotAcquired(t *testing.T) {
	mockDB := new(mockDatabase)
	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1", rdb: mockDB}
	ctx := context.Background()

	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(false, nil).Once()

	err := worker.runOnce(ctx)

	assert.NoError(t, err)
	mockDB.AssertExpectations(t)
	mockDB.AssertNotCalled(t, "ReleaseCleanupLockWithRetry", mock.Anything)
}

func TestCleanupWorker_RunOnce_PartialFailures(t *testing.T) {
	mockDB := new(mockDatabase)
	mockS3 := &mockS3{healthy: true}
	mockCache := new(mockCache)
	ctx := context.Background()
	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1",
		rdb:                   mockDB,
		s3:                    mockS3,
		cache:                 mockCache,
		maxAgeRestriction:     1 * time.Hour,
		ftsRetention:          0,
		healthStatusRetention: 1 * time.Hour,
	}

	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
	mockDB.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()

	// Expunge fails, but worker should continue
	mockDB.On("ExpungeOldMessagesWithRetry", ctx, mock.Anything).Return(int64(0), errors.New("db error expunge")).Once()

	// This one is critical and should stop the run
	criticalErr := errors.New("critical db error")
	mockDB.On("CleanupFailedUploadsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupSoftDeletedAccountsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("PurgeSoftDeletedMailboxesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldVacationResponsesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldRedirectsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldHealthStatusesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetUserScopedObjectsForCleanupWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.UserScopedObjectForCleanup{}, criticalErr).Once()

	err := worker.runOnce(ctx)

	assert.Error(t, err)
	assert.ErrorIs(t, err, criticalErr)
	mockDB.AssertExpectations(t)
	// Ensure later phases are not called
}

func TestCleanupWorker_RunOnce_S3DeleteFails(t *testing.T) {
	mockDB := new(mockDatabase)
	mockS3 := &mockS3{healthy: true}
	ctx := context.Background()
	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1",
		rdb:                   mockDB,
		s3:                    mockS3,
		maxAgeRestriction:     1 * time.Hour,
		ftsRetention:          0,
		healthStatusRetention: 1 * time.Hour,
	}

	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
	mockDB.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()
	mockDB.On("ExpungeOldMessagesWithRetry", ctx, mock.Anything).Return(int64(0), nil)
	mockDB.On("CleanupFailedUploadsWithRetry", ctx, mock.Anything).Return(int64(0), nil)
	mockDB.On("CleanupSoftDeletedAccountsWithRetry", ctx, mock.Anything).Return(int64(0), nil)
	mockDB.On("PurgeSoftDeletedMailboxesWithRetry", ctx, mock.Anything).Return(int64(0), nil)
	mockDB.On("CleanupOldVacationResponsesWithRetry", ctx, mock.Anything).Return(int64(0), nil)
	mockDB.On("CleanupOldRedirectsWithRetry", ctx, mock.Anything).Return(int64(0), nil)
	mockDB.On("CleanupOldHealthStatusesWithRetry", ctx, mock.Anything).Return(int64(0), nil)

	s3Err := errors.New("s3 is down")
	candidates := []db.UserScopedObjectForCleanup{{ContentHash: "hash1", S3Domain: "d", S3Localpart: "l"}}
	mockDB.On("GetUserScopedObjectsForCleanupWithRetry", ctx, mock.Anything, mock.Anything).Return(candidates, nil).Once()
	// The object is still an orphan, but S3 refuses to delete it.
	mockDB.On("ExecuteWithLockedS3Orphans", ctx, candidates, mock.Anything).Return(candidates, nil).Once()
	mockS3.On("DeleteBulkWithRetry", ctx, []string{"d/l/hash1"}).
		Return(map[string]error{"d/l/hash1": s3Err}).Once()

	// DB batch delete should not be called for the failed S3 key

	// The rest of the cleanup should proceed
	mockDB.On("GetUnusedFTSKeysWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.FTSKey{}, db.FTSKey{}, nil).Once()
	mockDB.On("GetDanglingAccountsForFinalDeletionWithRetry", ctx, mock.Anything, mock.Anything).Return([]int64{}, nil).Once()

	err := worker.runOnce(ctx)

	assert.NoError(t, err)
	mockDB.AssertExpectations(t)
	mockS3.AssertExpectations(t)
	mockDB.AssertNotCalled(t, "DeleteExpungedMessagesByS3KeyPartsBatchWithRetry", mock.Anything, mock.Anything)
}

func TestCleanupWorker_RunOnce_NoOp(t *testing.T) {
	mockDB := new(mockDatabase)
	mockCache := new(mockCache)
	ctx := context.Background()
	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1",
		rdb:                   mockDB,
		s3:                    &mockS3{healthy: true},
		cache:                 mockCache,
		healthStatusRetention: 1 * time.Hour,
	}

	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
	mockDB.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()
	mockDB.On("CleanupFailedUploadsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupSoftDeletedAccountsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("PurgeSoftDeletedMailboxesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldVacationResponsesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldRedirectsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldHealthStatusesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetUserScopedObjectsForCleanupWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.UserScopedObjectForCleanup{}, nil).Once()
	mockDB.On("GetUnusedFTSKeysWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.FTSKey{}, db.FTSKey{}, nil).Once()
	mockDB.On("GetDanglingAccountsForFinalDeletionWithRetry", ctx, mock.Anything, mock.Anything).Return([]int64{}, nil).Once()

	err := worker.runOnce(ctx)

	assert.NoError(t, err)
	mockDB.AssertExpectations(t)
	mockDB.AssertNotCalled(t, "ExpungeOldMessagesWithRetry")
	mockDB.AssertNotCalled(t, "PruneOldMessageVectorsWithRetry")
	mockCache.AssertNotCalled(t, "Delete")
}

func TestCleanupWorker_RunOnce_VectorPruning(t *testing.T) {
	// Test that vector pruning is called when ftsRetention > 0
	mockDB := new(mockDatabase)
	mockCache := new(mockCache)
	ctx := context.Background()

	ftsRetention := 1095 * 24 * time.Hour // 3 years

	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1",
		rdb:                   mockDB,
		s3:                    &mockS3{healthy: true},
		cache:                 mockCache,
		ftsRetention:          ftsRetention,
		healthStatusRetention: 1 * time.Hour,
	}

	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
	mockDB.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()
	mockDB.On("CleanupFailedUploadsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupSoftDeletedAccountsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("PurgeSoftDeletedMailboxesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldVacationResponsesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldRedirectsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldHealthStatusesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetUserScopedObjectsForCleanupWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.UserScopedObjectForCleanup{}, nil).Once()

	// Both pruning functions should be called
	mockDB.On("PruneOldMessageVectorsWithRetry", ctx, ftsRetention).Return(int64(5), nil).Once()

	mockDB.On("GetUnusedFTSKeysWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.FTSKey{}, db.FTSKey{}, nil).Once()
	mockDB.On("GetDanglingAccountsForFinalDeletionWithRetry", ctx, mock.Anything, mock.Anything).Return([]int64{}, nil).Once()

	err := worker.runOnce(ctx)

	assert.NoError(t, err)
	mockDB.AssertExpectations(t)
}

func TestCleanupWorker_RunOnce_NoFTSPruningWhenBothZero(t *testing.T) {
	// When ftsRetention is 0, no FTS vector pruning should occur
	mockDB := new(mockDatabase)
	mockCache := new(mockCache)
	ctx := context.Background()

	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1",
		rdb:                   mockDB,
		s3:                    &mockS3{healthy: true},
		cache:                 mockCache,
		ftsRetention:          0, // keep vectors forever
		healthStatusRetention: 1 * time.Hour,
	}

	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
	mockDB.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()
	mockDB.On("CleanupFailedUploadsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupSoftDeletedAccountsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("PurgeSoftDeletedMailboxesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldVacationResponsesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldRedirectsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldHealthStatusesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetUserScopedObjectsForCleanupWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.UserScopedObjectForCleanup{}, nil).Once()

	// PruneOldMessageVectorsWithRetry should not be called (ftsRetention = 0)
	// (no On() setup means test will fail if they're called)

	mockDB.On("GetUnusedFTSKeysWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.FTSKey{}, db.FTSKey{}, nil).Once()
	mockDB.On("GetDanglingAccountsForFinalDeletionWithRetry", ctx, mock.Anything, mock.Anything).Return([]int64{}, nil).Once()

	err := worker.runOnce(ctx)

	assert.NoError(t, err)
	mockDB.AssertExpectations(t)
	// Verify pruning was NOT called
	mockDB.AssertNotCalled(t, "PruneOldMessageVectorsWithRetry", mock.Anything, mock.Anything)
}

func TestCleanupWorker_RunOnce_NoFTSRetention(t *testing.T) {
	// ftsRetention is 0 — no FTS pruning should occur at all
	mockDB := new(mockDatabase)
	mockCache := new(mockCache)
	ctx := context.Background()

	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1",
		rdb:                   mockDB,
		s3:                    &mockS3{healthy: true},
		cache:                 mockCache,
		ftsRetention:          0, // keep vectors forever
		healthStatusRetention: 1 * time.Hour,
	}

	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
	mockDB.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()
	mockDB.On("CleanupFailedUploadsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupSoftDeletedAccountsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("PurgeSoftDeletedMailboxesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldVacationResponsesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldRedirectsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldHealthStatusesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetUserScopedObjectsForCleanupWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.UserScopedObjectForCleanup{}, nil).Once()

	// Vector pruning should NOT be called (ftsRetention = 0)

	mockDB.On("GetUnusedFTSKeysWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.FTSKey{}, db.FTSKey{}, nil).Once()
	mockDB.On("GetDanglingAccountsForFinalDeletionWithRetry", ctx, mock.Anything, mock.Anything).Return([]int64{}, nil).Once()

	err := worker.runOnce(ctx)

	assert.NoError(t, err)
	mockDB.AssertExpectations(t)
	mockDB.AssertNotCalled(t, "PruneOldMessageVectorsWithRetry", mock.Anything, mock.Anything)
}

func TestCleanupWorker_RunOnce_SkipsFailedUploadCleanupWhenS3Unhealthy(t *testing.T) {
	// CRITICAL SAFETY TEST: When S3 is down, CleanupFailedUploads must NOT run.
	// If it runs during S3 outage, it would delete messages that can't be uploaded,
	// causing permanent message loss.
	mockDB := new(mockDatabase)
	mockS3 := &mockS3{healthy: false} // S3 is DOWN
	mockCache := new(mockCache)
	ctx := context.Background()

	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1",
		rdb:                   mockDB,
		s3:                    mockS3,
		cache:                 mockCache,
		healthStatusRetention: 1 * time.Hour,
	}

	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
	mockDB.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()

	// CleanupFailedUploadsWithRetry should NOT be called when S3 is unhealthy
	// (no On() setup means test fails if it's called)

	// Other cleanup operations should still proceed
	mockDB.On("CleanupSoftDeletedAccountsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("PurgeSoftDeletedMailboxesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldVacationResponsesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldRedirectsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldHealthStatusesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetUserScopedObjectsForCleanupWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.UserScopedObjectForCleanup{}, nil).Once()
	mockDB.On("GetUnusedFTSKeysWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.FTSKey{}, db.FTSKey{}, nil).Once()
	mockDB.On("GetDanglingAccountsForFinalDeletionWithRetry", ctx, mock.Anything, mock.Anything).Return([]int64{}, nil).Once()

	err := worker.runOnce(ctx)

	assert.NoError(t, err)
	mockDB.AssertExpectations(t)
	// CRITICAL: Verify CleanupFailedUploads was NOT called
	mockDB.AssertNotCalled(t, "CleanupFailedUploadsWithRetry", mock.Anything, mock.Anything)
	t.Log("✓ CleanupFailedUploads correctly skipped when S3 is unhealthy — messages preserved")
}

func TestCleanupWorker_RunOnce_VectorOnlyPruning(t *testing.T) {
	// ftsRetention is set — vector pruning should be called
	mockDB := new(mockDatabase)
	mockCache := new(mockCache)
	ctx := context.Background()

	ftsRetention := 1095 * 24 * time.Hour // 3 years

	worker := &CleanupWorker{bodyDeletionProtocol: "global-hash-v1",
		rdb:                   mockDB,
		s3:                    &mockS3{healthy: true},
		cache:                 mockCache,
		ftsRetention:          ftsRetention,
		healthStatusRetention: 1 * time.Hour,
	}

	mockDB.On("AcquireCleanupLockWithRetry", ctx).Return(true, nil).Once()
	mockDB.On("ReleaseCleanupLockWithRetry", ctx).Return(nil).Once()
	mockDB.On("CleanupFailedUploadsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupSoftDeletedAccountsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("PurgeSoftDeletedMailboxesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldVacationResponsesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldRedirectsWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("CleanupOldHealthStatusesWithRetry", ctx, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetUserScopedObjectsForCleanupWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.UserScopedObjectForCleanup{}, nil).Once()

	// Vector pruning should be called when ftsRetention > 0
	mockDB.On("PruneOldMessageVectorsWithRetry", ctx, ftsRetention).Return(int64(8), nil).Once()

	mockDB.On("GetUnusedFTSKeysWithRetry", ctx, mock.Anything, mock.Anything).Return([]db.FTSKey{}, db.FTSKey{}, nil).Once()
	mockDB.On("GetDanglingAccountsForFinalDeletionWithRetry", ctx, mock.Anything, mock.Anything).Return([]int64{}, nil).Once()

	err := worker.runOnce(ctx)

	assert.NoError(t, err)
	mockDB.AssertExpectations(t)
}
