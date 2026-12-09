package cleaner

import (
	"context"
	"time"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/metrics"
)

// missingBodyStore is the database side of the missing-body expunge.
// *resilient.ResilientDatabase implements it.
type missingBodyStore interface {
	ListMissingBodiesFirstSeenBeforeWithRetry(ctx context.Context, before time.Time, limit int) ([]db.MissingBody, error)
	OldestOtherUploadedObjectWithRetry(ctx context.Context, accountID int64, obj db.ContentObject) (db.ContentObject, bool, error)
	ExpungeMessagesIfAbsentWithRetry(ctx context.Context, accountID int64, obj db.ContentObject, exists func(context.Context) (bool, error)) (db.AbsentObjectRepair, error)
	DeleteMissingBodyWithRetry(ctx context.Context, accountID int64, obj db.ContentObject) error
}

// objectExister answers HEAD requests: false with no error only for a 404.
// *resilient.ResilientS3Storage implements it.
type objectExister interface {
	ExistsWithRetry(ctx context.Context, key string) (bool, error)
}

// missingBodyExpungeResult is what one run of the missing-body expunge did.
type missingBodyExpungeResult struct {
	Messages int64 // messages expunged
	Expunged int   // records whose messages were expunged
	Cleared  int   // records dropped because S3 has the object again
	Skipped  int   // records left for a later run or for sora-admin verify missing-bodies
	Refused  bool  // more records were due than the limit, so nothing was done
}

// expungeMissingBodies expunges the messages of the missing_bodies records first seen
// longer than after before now, at most limit of them. Readers record a body when S3
// answers NoSuchKey for a message marked uploaded; a record alone proves little, so a
// record is acted on only when all of this holds:
//
//   - It is older than after. Until then the body can still come back (an outage that
//     answered 404, a restore), and a client may still hold the message: an expunge
//     makes every device delete its copy.
//   - No more than limit records are due. A mass of them is more likely S3 serving the
//     wrong bucket, or answering 404 during an outage, than lost mail: the run refuses,
//     and an operator decides with sora-admin verify missing-bodies.
//   - A HEAD now answers 404 for the object, and one for the account's oldest other
//     stored body (db.OldestOtherUploadedObject) answers that it exists: S3 is serving
//     the account's mail and has lost this body. An account with no other body is left
//     for the operator.
//   - The guarded expunge (db.ExpungeMessagesIfAbsent) finds the object absent again
//     under the body's lock, and no upload of it pending.
//
// A body S3 has again loses its record and keeps its messages. An S3 error ends the run:
// the next one starts over.
func expungeMissingBodies(ctx context.Context, store missingBodyStore, s3 objectExister, now time.Time, after time.Duration, limit int) missingBodyExpungeResult {
	var r missingBodyExpungeResult
	due, err := store.ListMissingBodiesFirstSeenBeforeWithRetry(ctx, now.Add(-after), limit+1)
	if err != nil {
		logger.Error("Cleanup: failed to list missing bodies due for expunge", "error", err)
		return r
	}
	if len(due) > limit {
		r.Refused = true
		metrics.MissingBodyExpunges.WithLabelValues("refused").Inc()
		logger.Error("Cleanup: more missing bodies are due for expunge than expunge_missing_bodies_limit; none expunged. "+
			"So many at once is more likely an S3 fault than lost mail: check S3, then run sora-admin verify missing-bodies",
			"limit", limit, "first_seen_before", now.Add(-after))
		return r
	}

	skip := func(b db.MissingBody, reason string, args ...any) {
		r.Skipped++
		metrics.MissingBodyExpunges.WithLabelValues("skipped").Inc()
		logger.Warn("Cleanup: missing body not expunged: "+reason,
			append([]any{"account_id", b.AccountID, "key", b.Object.Key()}, args...)...)
	}
	drop := func(b db.MissingBody, outcome string) bool {
		if err := store.DeleteMissingBodyWithRetry(ctx, b.AccountID, b.Object); err != nil {
			logger.Error("Cleanup: failed to drop missing-body record", "account_id", b.AccountID, "key", b.Object.Key(), "error", err)
			return false
		}
		metrics.MissingBodyExpunges.WithLabelValues(outcome).Inc()
		return true
	}

	for _, b := range due {
		if ctx.Err() != nil {
			return r
		}
		key := b.Object.Key()
		present, err := s3.ExistsWithRetry(ctx, key)
		if err != nil {
			skip(b, "S3 HEAD failed; stopping until the next run", "error", err)
			return r
		}
		if present {
			if drop(b, "cleared") {
				r.Cleared++
				logger.Info("Cleanup: missing body is in S3 again; record dropped, messages kept", "account_id", b.AccountID, "key", key)
			}
			continue
		}

		other, found, err := store.OldestOtherUploadedObjectWithRetry(ctx, b.AccountID, b.Object)
		if err != nil {
			skip(b, "could not find another stored body of the account", "error", err)
			continue
		}
		if !found {
			skip(b, "the account has no other stored body to confirm S3 serves it; left for sora-admin verify missing-bodies")
			continue
		}
		otherPresent, err := s3.ExistsWithRetry(ctx, other.Key())
		if err != nil {
			skip(b, "S3 HEAD failed; stopping until the next run", "error", err)
			return r
		}
		if !otherPresent {
			skip(b, "the account's oldest other body is missing from S3 too, which looks like an S3 fault; check S3 and run sora-admin verify missing-bodies",
				"other_key", other.Key())
			continue
		}

		repair, err := store.ExpungeMessagesIfAbsentWithRetry(ctx, b.AccountID, b.Object, func(ctx context.Context) (bool, error) {
			return s3.ExistsWithRetry(ctx, key)
		})
		switch {
		case err != nil:
			skip(b, "guarded expunge failed", "error", err)
		case repair.Pending:
			skip(b, "an upload of the body is pending")
		case repair.Present:
			if drop(b, "cleared") {
				r.Cleared++
				logger.Info("Cleanup: missing body is in S3 again; record dropped, messages kept", "account_id", b.AccountID, "key", key)
			}
		default:
			r.Messages += repair.Changed
			if drop(b, "expunged") {
				r.Expunged++
			}
			logger.Warn("Cleanup: expunged messages whose body is missing from S3", "account_id", b.AccountID, "key", key,
				"messages", repair.Changed, "first_seen", b.FirstSeenAt, "seen", b.SeenCount)
		}
	}
	return r
}
