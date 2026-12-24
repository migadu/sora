package resilient

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/logger"
)

// --- Cleanup Worker Wrappers ---

// ExecuteWithLockedS3Orphans holds the per-object advisory locks for objects and runs
// fn with the subset that is still orphaned, or whose rows alone may go (see
// db.Database.ExecuteWithLockedS3Orphans). Deliberately not wrapped in a retry: fn
// performs the S3 deletion, which a database-level retry would replay.
func (rd *ResilientDatabase) ExecuteWithLockedS3Orphans(ctx context.Context, objects []db.UserScopedObjectForCleanup, gracePeriod time.Duration, fn func(ctx context.Context, orphans []db.UserScopedObjectForCleanup) error) error {
	return rd.getOperationalDatabaseForOperation(ctx, true).ExecuteWithLockedS3Orphans(ctx, objects, gracePeriod, fn)
}

// AcquireCleanupLockWithRetry takes the cluster-wide cleanup lock for the duration of a
// cleanup cycle, or reports false when another node holds it.
//
// It is held in a db.AdvisoryLockTx until ReleaseCleanupLockWithRetry: transaction-
// scoped, in a dedicated transaction that stays open (and is kept alive) for the whole
// cycle. It was once a transaction-level lock taken inside a wrapper that committed
// immediately — released before the cycle even started, so every node ran the full
// cycle every wake (N× the candidate scans, lock_timeout noise from contending on the
// same mailbox rows, duplicated reaping work) — and then a session-level lock on a
// pooled connection, which a transaction-pooling proxy strands on a backend the unlock
// never reaches (see db.AdvisoryLockTx).
func (rd *ResilientDatabase) AcquireCleanupLockWithRetry(ctx context.Context) (bool, error) {
	rd.cleanupLockMu.Lock()
	defer rd.cleanupLockMu.Unlock()
	if rd.cleanupLock != nil {
		return false, fmt.Errorf("cleanup lock is already held by this process")
	}

	lockCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	lock, err := rd.getOperationalDatabaseForOperation(ctx, true).BeginAdvisoryLockTx(lockCtx)
	if err != nil {
		return false, err
	}
	acquired, err := lock.TryLock(lockCtx, db.CLEANUP_ADVISORY_LOCK_ID)
	if err != nil {
		lock.Release()
		return false, fmt.Errorf("failed to try the cleanup advisory lock: %w", err)
	}
	if !acquired {
		lock.Release()
		return false, nil
	}
	rd.cleanupLock = lock
	return true, nil
}

// ReleaseCleanupLockWithRetry releases the cleanup lock taken by
// AcquireCleanupLockWithRetry and returns its connection to the pool. The release runs
// on a detached context, so it happens even when the cycle's context is gone.
func (rd *ResilientDatabase) ReleaseCleanupLockWithRetry(ctx context.Context) error {
	rd.cleanupLockMu.Lock()
	lock := rd.cleanupLock
	rd.cleanupLock = nil
	rd.cleanupLockMu.Unlock()
	if lock != nil {
		lock.Release()
	}
	return nil
}

func (rd *ResilientDatabase) GetStrandedUploadInstancesWithRetry(ctx context.Context, maxAttempts int, livenessThreshold time.Duration) ([]db.StrandedUploadInstance, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetStrandedUploadInstances(ctx, maxAttempts, livenessThreshold)
	}
	result, err := rd.executeReadWithRetry(ctx, cleanupRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, nil
	}
	return result.([]db.StrandedUploadInstance), nil
}

// failedUploadCleanupBudget bounds one run of CleanupFailedUploadsWithRetry, which asks S3
// about each body; the rest is left to the next cycle.
const failedUploadCleanupBudget = 2 * time.Minute

// CleanupFailedUploadsWithRetry settles the messages whose upload has failed for good
// (db.ListFailedUploads), one body at a time: it deletes those whose body is lost, and
// marks those uploaded whose body exists finds in S3 (db.SettleFailedUpload). A body that
// cannot be settled is left for the next cycle and does not hold up the others. Then it
// retires the instances that are gone (db.RetireGoneInstances).
func (rd *ResilientDatabase) CleanupFailedUploadsWithRetry(ctx context.Context, gracePeriod time.Duration, maxAttempts int, instanceLiveness time.Duration, exists func(context.Context, db.UserScopedObjectForCleanup) (bool, error)) (db.FailedUploadCleanup, error) {
	var total db.FailedUploadCleanup
	var after db.UserScopedObjectForCleanup
	deadline := time.Now().Add(failedUploadCleanupBudget)
	for more := true; more; {
		result, err := rd.executeReadWithRetry(ctx, cleanupRetryConfig, timeoutRead, func(ctx context.Context) (any, error) {
			return rd.getOperationalDatabaseForOperation(ctx, false).ListFailedUploads(ctx, gracePeriod, maxAttempts, instanceLiveness, after, db.BATCH_PURGE_SIZE)
		})
		if err != nil {
			return total, err
		}
		objects := result.([]db.UserScopedObjectForCleanup)
		more = len(objects) == db.BATCH_PURGE_SIZE
		for _, object := range objects {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			if time.Now().After(deadline) {
				more = false
				break
			}
			after = object
			result, err := rd.executeAutocommitWriteWithRetry(ctx, cleanupRetryConfig, timeoutWrite, func(opCtx context.Context) (any, error) {
				return rd.getOperationalDatabaseForOperation(opCtx, true).SettleFailedUpload(opCtx, object, gracePeriod, maxAttempts, instanceLiveness,
					func(ctx context.Context) (bool, error) { return exists(ctx, object) })
			})
			if err != nil {
				logger.Warn("Cleanup: failed to settle a failed upload; will retry next cycle",
					"component", "CLEANUP", "account_id", object.AccountID, "content_hash", object.ContentHash, "error", err)
				total.Skipped++
				continue
			}
			settled := result.(db.FailedUploadCleanup)
			total.Reaped += settled.Reaped
			total.Repaired += settled.Repaired
			total.Skipped += settled.Skipped
		}
	}

	_, err := rd.executeWriteInTxWithRetry(ctx, cleanupRetryConfig, timeoutWrite, func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).RetireGoneInstances(ctx, tx, instanceLiveness)
	})
	return total, err
}

func (rd *ResilientDatabase) ExpungeOldMessagesWithRetry(ctx context.Context, maxAge time.Duration) (int64, error) {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, true).ExpungeOldMessages(ctx, tx, maxAge)
	}
	result, err := rd.executeWriteInTxWithRetry(ctx, cleanupRetryConfig, timeoutWrite, op)
	if err != nil {
		return 0, err
	}
	return result.(int64), nil
}

func (rd *ResilientDatabase) GetMessagesForMailboxAndChildren(ctx context.Context, accountID int64, mailboxID int64, mailboxPath string) ([]db.Message, error) {
	return rd.getOperationalDatabaseForOperation(ctx, false).GetMessagesForMailboxAndChildren(ctx, accountID, mailboxID, mailboxPath)
}

func (rd *ResilientDatabase) PurgeMessagesByIDs(ctx context.Context, messageIDs []int64) (int64, error) {
	return rd.getOperationalDatabaseForOperation(ctx, true).PurgeMessagesByIDs(ctx, messageIDs)
}

func (rd *ResilientDatabase) GetMessagesForAccount(ctx context.Context, accountID int64) ([]db.Message, error) {
	return rd.getOperationalDatabaseForOperation(ctx, false).GetMessagesForAccount(ctx, accountID)
}

// ExpungeMessagesByIDsWithRetry marks message rows expunged for the cleaner to reclaim.
func (rd *ResilientDatabase) ExpungeMessagesByIDsWithRetry(ctx context.Context, messageIDs []int64) (int64, error) {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, true).ExpungeMessagesByIDs(ctx, tx, messageIDs)
	}
	result, err := rd.executeWriteInTxWithRetry(ctx, cleanupRetryConfig, timeoutWrite, op)
	if err != nil {
		return 0, err
	}
	return result.(int64), nil
}

// ExecuteWithS3BodyCleanup is not retried: its callback can have sent storage
// requests whose outcome is unknown. Durable intents retain that uncertainty.
func (rd *ResilientDatabase) ExecuteWithS3BodyCleanup(ctx context.Context, objects []db.UserScopedObjectForCleanup, grace time.Duration, fn func(context.Context, []db.UserScopedObjectForCleanup) (db.S3BodyCleanupResult, error)) (int64, error) {
	return rd.getOperationalDatabaseForOperation(ctx, true).ExecuteWithS3BodyCleanup(ctx, objects, grace, fn)
}

// Reconciliation must not replay storage work automatically after an unknown result.
func (rd *ResilientDatabase) ReconcileS3BodyDeleteIntent(ctx context.Context, hash, operationID string, drained bool, fn func(context.Context, db.S3BodyDeleteIntent, map[string]bool) error) error {
	return rd.getOperationalDatabaseForOperation(ctx, true).ReconcileS3BodyDeleteIntent(ctx, hash, operationID, drained, fn)
}
func (rd *ResilientDatabase) ListS3BodyDeleteIntents(ctx context.Context) ([]db.S3BodyDeleteIntent, error) {
	return rd.getOperationalDatabaseForOperation(ctx, true).ListS3BodyDeleteIntents(ctx)
}
