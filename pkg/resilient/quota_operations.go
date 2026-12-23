package resilient

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
)

// GetAccountQuotaWithRetry is db.GetAccountQuota for IMAP sessions (GETQUOTA,
// GETQUOTAROOT): a session read, with the session read budget.
func (rd *ResilientDatabase) GetAccountQuotaWithRetry(ctx context.Context, accountID int64) (*db.AccountQuota, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetAccountQuota(ctx, accountID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrUserNotFound)
	if err != nil {
		return nil, err
	}
	return result.(*db.AccountQuota), nil
}

// SetQuotaEnforcement sets whether CheckQuotaWithRetry refuses anything. It is called once,
// before the database is used.
func (rd *ResilientDatabase) SetQuotaEnforcement(enforce bool) {
	rd.quotaEnforced = enforce
}

// QuotaEnforced reports whether CheckQuotaWithRetry refuses anything.
func (rd *ResilientDatabase) QuotaEnforced() bool {
	return rd != nil && rd.quotaEnforced
}

// CheckQuotaWithRetry returns consts.ErrQuotaExceeded if a message of size bytes would take
// accountID over its storage limit. With enforcement off, the default, or without a
// database, it returns nil without a query.
//
// The limit is a soft one: the check and the insert are separate, so messages that arrive
// at the same time can together take the account somewhat over it.
func (rd *ResilientDatabase) CheckQuotaWithRetry(ctx context.Context, accountID, size int64) error {
	if !rd.QuotaEnforced() {
		return nil
	}
	quota, err := rd.GetAccountQuotaWithRetry(ctx, accountID)
	if err != nil {
		return err
	}
	if quota.Exceeded(size) {
		return consts.ErrQuotaExceeded
	}
	return nil
}

// GetAccountQuotaByEmailWithRetry is db.GetAccountQuotaByEmail for the Admin API.
func (rd *ResilientDatabase) GetAccountQuotaByEmailWithRetry(ctx context.Context, email string) (*db.AccountQuota, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetAccountQuotaByEmail(ctx, email)
	}
	result, err := rd.executeReadWithRetry(ctx, adminRetryConfig, timeoutAdmin, op, consts.ErrUserNotFound)
	if err != nil {
		return nil, err
	}
	return result.(*db.AccountQuota), nil
}

// SetAccountStorageQuotaWithRetry is db.SetAccountStorageQuota for the Admin API.
func (rd *ResilientDatabase) SetAccountStorageQuotaWithRetry(ctx context.Context, email string, quota *int64) error {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).SetAccountStorageQuota(ctx, tx, email, quota)
	}
	_, err := rd.executeWriteInTxWithRetry(ctx, adminRetryConfig, timeoutAdmin, op)
	return err
}
