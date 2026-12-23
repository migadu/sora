package db

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// InsertedRows identifies the message rows that one transaction inserted, for a caller that
// lost the acknowledgement of its COMMIT and has to find out whether it was applied
// (CountInsertedRows).
//
// The ids alone do not tell. A sequence value is durable only once a later commit is flushed,
// so after a crash or a failover PostgreSQL can give the ids of a lost transaction to another
// one. The rows of that one have another CreatedAt: it is the time the inserting transaction
// started, in microseconds.
type InsertedRows struct {
	IDs       []int64
	CreatedAt time.Time
}

// queryInsertedRows runs a statement that returns the id and created_at of each message row
// it inserts.
func queryInsertedRows(ctx context.Context, tx pgx.Tx, sql string, args ...any) (*InsertedRows, error) {
	var inserted InsertedRows
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	var id int64
	if _, err := pgx.ForEachRow(rows, []any{&id, &inserted.CreatedAt}, func() error {
		inserted.IDs = append(inserted.IDs, id)
		return nil
	}); err != nil {
		return nil, err
	}
	return &inserted, nil
}

// CountInsertedRows returns how many of the rows are in the messages table. A transaction is
// applied whole or not at all, so it is all of them if the transaction that inserted them
// committed, and none if it did not. A row of another transaction that got one of the ids
// does not count.
func (db *Database) CountInsertedRows(ctx context.Context, rows *InsertedRows) (int, error) {
	if rows == nil || len(rows.IDs) == 0 {
		return 0, nil
	}
	var count int
	err := db.GetReadPoolWithContext(ctx).QueryRow(ctx,
		`SELECT count(*) FROM messages WHERE id = ANY($1) AND created_at = $2`, rows.IDs, rows.CreatedAt).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count inserted messages: %w", err)
	}
	return count, nil
}
