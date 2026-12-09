package resilient

import (
	"context"
	"time"

	"github.com/migadu/sora/db"
)

// RecordMissingBodyWithRetry notes a body a reader found missing from S3 (see
// db.RecordMissingBody).
func (rd *ResilientDatabase) RecordMissingBodyWithRetry(ctx context.Context, accountID int64, obj db.ContentObject) error {
	op := func(ctx context.Context) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).RecordMissingBody(ctx, accountID, obj)
	}
	_, err := rd.executeAutocommitWriteWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	return err
}

// ListMissingBodiesWithRetry lists the recorded missing bodies of accountID, or of every
// account when it is 0 (see db.ListMissingBodies).
func (rd *ResilientDatabase) ListMissingBodiesWithRetry(ctx context.Context, accountID int64) ([]db.MissingBody, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).ListMissingBodies(ctx, accountID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	bodies, _ := result.([]db.MissingBody)
	return bodies, nil
}

// DeleteMissingBodyWithRetry drops a recorded missing body (see db.DeleteMissingBody).
func (rd *ResilientDatabase) DeleteMissingBodyWithRetry(ctx context.Context, accountID int64, obj db.ContentObject) error {
	op := func(ctx context.Context) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).DeleteMissingBody(ctx, accountID, obj)
	}
	_, err := rd.executeAutocommitWriteWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	return err
}

// ExpungeMessagesIfAbsentWithRetry expunges the account's messages of an object that is
// still missing from S3 (see db.ExpungeMessagesIfAbsent).
func (rd *ResilientDatabase) ExpungeMessagesIfAbsentWithRetry(ctx context.Context, accountID int64, obj db.ContentObject, exists func(context.Context) (bool, error)) (db.AbsentObjectRepair, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, true).ExpungeMessagesIfAbsent(ctx, accountID, obj, exists)
	}
	result, err := rd.executeAutocommitWriteWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	if err != nil {
		return db.AbsentObjectRepair{}, err
	}
	return result.(db.AbsentObjectRepair), nil
}

// ListMissingBodiesFirstSeenBeforeWithRetry lists up to limit recorded missing bodies
// first seen before before (see db.ListMissingBodiesFirstSeenBefore).
func (rd *ResilientDatabase) ListMissingBodiesFirstSeenBeforeWithRetry(ctx context.Context, before time.Time, limit int) ([]db.MissingBody, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).ListMissingBodiesFirstSeenBefore(ctx, before, limit)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	bodies, _ := result.([]db.MissingBody)
	return bodies, nil
}

// oldestOtherObject is the result of OldestOtherUploadedObjectWithRetry.
type oldestOtherObject struct {
	obj   db.ContentObject
	found bool
}

// OldestOtherUploadedObjectWithRetry finds the account's oldest other stored body (see
// db.OldestOtherUploadedObject).
func (rd *ResilientDatabase) OldestOtherUploadedObjectWithRetry(ctx context.Context, accountID int64, obj db.ContentObject) (db.ContentObject, bool, error) {
	op := func(ctx context.Context) (any, error) {
		other, found, err := rd.getOperationalDatabaseForOperation(ctx, false).OldestOtherUploadedObject(ctx, accountID, obj)
		return oldestOtherObject{other, found}, err
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return db.ContentObject{}, false, err
	}
	r := result.(oldestOtherObject)
	return r.obj, r.found, nil
}
