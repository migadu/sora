package cleaner

import (
	"context"
	"fmt"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/logger"
)

// bodyChecker asks S3 whether it has a body. *resilient.ResilientS3Storage implements it.
type bodyChecker interface {
	objectExister
	// ValidateBucket fails unless the configured bucket answers.
	ValidateBucket(ctx context.Context) error
}

// cleanupFailedUploads deletes the messages whose upload has failed for good and whose
// body is not in S3, and marks those uploaded whose body is (bodyInS3). An error ends only
// this phase: the other cleanup tasks can still proceed.
func (w *CleanupWorker) cleanupFailedUploads(ctx context.Context) db.FailedUploadCleanup {
	result, err := w.rdb.CleanupFailedUploadsWithRetry(ctx, w.gracePeriod, w.uploadMaxAttempts, w.instanceLiveness, w.bodyInS3)
	if err != nil {
		logger.Error("Cleanup: Failed to clean up failed uploads", "error", err)
	}
	if result.Reaped > 0 {
		logger.Info("Cleanup: Cleaned up failed upload messages", "count", result.Reaped)
	}
	if result.Skipped > 0 {
		logger.Warn("Cleanup: Left failed uploads for the next cycle", "count", result.Skipped)
	}
	return result
}

// bodyInS3 reports whether S3 has the body of object, and fails when S3 gives no answer
// that can be trusted: false makes the cleanup delete the messages for good.
//
// A 404 is not enough. S3 gives the same answer when the bucket is the wrong one, and
// some providers give it during an outage. So S3 must also have the oldest other stored
// body of the account, as for a body that readers found missing (expungeMissingBodies),
// or, if the account has none, at least the bucket must answer.
func (w *CleanupWorker) bodyInS3(ctx context.Context, object db.UserScopedObjectForCleanup) (bool, error) {
	body := db.ContentObject{S3Domain: object.S3Domain, S3Localpart: object.S3Localpart, ContentHash: object.ContentHash}
	present, err := w.bodies.ExistsWithRetry(ctx, body.Key())
	if err != nil || present {
		return present, err
	}
	other, found, err := w.missingBodies.OldestOtherUploadedObjectWithRetry(ctx, object.AccountID, body)
	if err != nil {
		return false, err
	}
	if !found {
		return false, w.bodies.ValidateBucket(ctx)
	}
	otherPresent, err := w.bodies.ExistsWithRetry(ctx, other.Key())
	if err != nil {
		return false, err
	}
	if !otherPresent {
		return false, fmt.Errorf("the account's oldest other body %s is missing from S3 too, which looks like an S3 fault", other.Key())
	}
	return false, nil
}
