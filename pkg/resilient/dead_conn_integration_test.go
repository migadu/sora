//go:build integration

package resilient_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/circuitbreaker"
	"github.com/migadu/sora/pkg/resilient"
)

// When PostgreSQL has ended every pooled connection right after its last use, no read and
// no write fails for it, however many connections there were: a busy node has more of
// them than one operation tries, and an autocommit write is tried only once.
func TestNoStatementFailsOnConnectionsEndedByTheDatabase(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		drop func(t *testing.T) (run func() (readErr, writeErr error), state func() circuitbreaker.State)
	}{
		{"ended with FATAL 57P01", func(t *testing.T) (func() (error, error), func() circuitbreaker.State) {
			rdb := common.SetupTestDatabase(t)
			accountID := accountForDeadConnTest(t, rdb)
			common.EndPoolConnections(t, rdb)
			return statementsForDeadConnTest(ctx, rdb, accountID), rdb.GetWriteBreakerState
		}},
		{"reset", func(t *testing.T) (func() (error, error), func() circuitbreaker.State) {
			rdb, outage := common.SetupTestDatabaseWithOutage(t)
			accountID := accountForDeadConnTest(t, rdb)
			common.UseAllPoolConnections(t, rdb)
			outage.Reset()
			return statementsForDeadConnTest(ctx, rdb, accountID), rdb.GetWriteBreakerState
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, breaker := tc.drop(t)
			reads, writes := 0, 0
			const n = 10
			for range n {
				readErr, writeErr := run()
				if readErr != nil {
					reads++
					t.Logf("read: %v", readErr)
				}
				if writeErr != nil {
					writes++
					t.Logf("write: %v", writeErr)
				}
			}
			if reads != 0 || writes != 0 {
				t.Errorf("%d of %d reads and %d of %d writes failed", reads, n, writes, n)
			}
			if state := breaker(); state != circuitbreaker.StateClosed {
				t.Errorf("write breaker %s, want %s", state, circuitbreaker.StateClosed)
			}
		})
	}
}

func accountForDeadConnTest(t *testing.T, rdb *resilient.ResilientDatabase) int64 {
	t.Helper()
	account := common.CreateTestAccount(t, rdb)
	accountID, err := rdb.GetAccountIDByAddressWithRetry(context.Background(), account.Email)
	if err != nil {
		t.Fatalf("account ID: %v", err)
	}
	return accountID
}

// statementsForDeadConnTest returns a function that makes one read and two writes, one in
// a transaction and one autocommit.
func statementsForDeadConnTest(ctx context.Context, rdb *resilient.ResilientDatabase, accountID int64) func() (readErr, writeErr error) {
	return func() (error, error) {
		_, readErr := rdb.GetPrimaryEmailForAccountWithRetry(ctx, accountID)
		tx, writeErr := rdb.BeginTxWithRetry(ctx, pgx.TxOptions{})
		if writeErr == nil {
			_, writeErr = tx.Exec(ctx, "UPDATE accounts SET deleted_at = NULL WHERE id = $1", accountID)
			_ = tx.Rollback(ctx)
		}
		autocommitErr := rdb.DeleteMissingBodyWithRetry(ctx, accountID, db.ContentObject{ContentHash: "none"})
		return readErr, errors.Join(writeErr, autocommitErr)
	}
}
