package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/go-imap"
)

// MissingBody is a missing_bodies row: an S3 object a reader found missing (NoSuchKey)
// while messages of the account that point at it are marked uploaded.
type MissingBody struct {
	AccountID   int64
	Address     string // the account's primary address, empty if it has none
	Object      ContentObject
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	SeenCount   int64
	// Messages are the account's live messages that point at the object and are
	// marked uploaded: the ones ExpungeMessagesIfAbsent would expunge. None when they
	// are gone already.
	Messages []MissingBodyMessage
}

// MissingBodyMessage is a live message whose body is a MissingBody.
type MissingBodyMessage struct {
	Mailbox  string
	UID      imap.UID
	Subject  string
	SentDate time.Time
	Size     int
}

// RecordMissingBody notes that a reader found obj, the body of messages of accountID
// that are marked uploaded, missing from S3. It only records: the messages stay as they
// are until an operator runs sora-admin verify missing-bodies --fix, or the cleaner
// expunges them ([cleanup] expunge_missing_bodies_after).
func (d *Database) RecordMissingBody(ctx context.Context, accountID int64, obj ContentObject) error {
	_, err := d.GetWritePool().Exec(ctx, `
		INSERT INTO missing_bodies (account_id, s3_domain, s3_localpart, content_hash)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (account_id, s3_domain, s3_localpart, content_hash)
		DO UPDATE SET last_seen_at = now(), seen_count = missing_bodies.seen_count + 1
	`, accountID, obj.S3Domain, obj.S3Localpart, obj.ContentHash)
	if err != nil {
		return fmt.Errorf("failed to record missing body %s: %w", obj.Key(), err)
	}
	return nil
}

// ListMissingBodies returns the missing_bodies rows of accountID, or of every account
// when accountID is 0, each with the messages it would expunge, oldest first.
func (d *Database) ListMissingBodies(ctx context.Context, accountID int64) ([]MissingBody, error) {
	rows, err := d.GetReadPoolWithContext(ctx).Query(ctx, `
		SELECT mb.account_id, COALESCE(c.address, ''), mb.s3_domain, mb.s3_localpart, mb.content_hash,
		       mb.first_seen_at, mb.last_seen_at, mb.seen_count,
		       mbx.name, m.uid, COALESCE(m.subject, ''), m.sent_date, m.size
		FROM missing_bodies mb
		LEFT JOIN credentials c ON c.account_id = mb.account_id AND c.primary_identity
		LEFT JOIN messages m ON m.account_id = mb.account_id
		      AND m.s3_domain = mb.s3_domain AND m.s3_localpart = mb.s3_localpart
		      AND m.content_hash = mb.content_hash
		      AND m.uploaded = TRUE AND m.expunged_at IS NULL
		LEFT JOIN mailboxes mbx ON mbx.id = m.mailbox_id
		WHERE $1::bigint = 0 OR mb.account_id = $1
		ORDER BY mb.first_seen_at, mb.account_id, mb.s3_domain, mb.s3_localpart, mb.content_hash, mbx.name, m.uid
	`, accountID)
	if err != nil {
		return nil, fmt.Errorf("failed to list missing bodies: %w", err)
	}
	defer rows.Close()

	var out []MissingBody
	for rows.Next() {
		var b MissingBody
		var mailbox *string
		var uid *int64
		var subject string
		var sentDate *time.Time
		var size *int
		if err := rows.Scan(&b.AccountID, &b.Address, &b.Object.S3Domain, &b.Object.S3Localpart, &b.Object.ContentHash,
			&b.FirstSeenAt, &b.LastSeenAt, &b.SeenCount, &mailbox, &uid, &subject, &sentDate, &size); err != nil {
			return nil, fmt.Errorf("failed to scan missing body: %w", err)
		}
		// The rows come grouped by missing body, one per message (or one without a
		// message): start a new entry when the body changes.
		if n := len(out); n == 0 || out[n-1].AccountID != b.AccountID || out[n-1].Object != b.Object {
			out = append(out, b)
		}
		if uid != nil {
			msg := MissingBodyMessage{UID: imap.UID(*uid), Subject: subject}
			if mailbox != nil {
				msg.Mailbox = *mailbox
			}
			if sentDate != nil {
				msg.SentDate = *sentDate
			}
			if size != nil {
				msg.Size = *size
			}
			last := &out[len(out)-1]
			last.Messages = append(last.Messages, msg)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to list missing bodies: %w", err)
	}
	return out, nil
}

// ListMissingBodiesFirstSeenBefore returns up to limit missing_bodies rows first seen
// before before, oldest first, without their messages: the records the cleaner's
// missing-body expunge may act on.
func (d *Database) ListMissingBodiesFirstSeenBefore(ctx context.Context, before time.Time, limit int) ([]MissingBody, error) {
	rows, err := d.GetReadPoolWithContext(ctx).Query(ctx, `
		SELECT account_id, s3_domain, s3_localpart, content_hash, first_seen_at, last_seen_at, seen_count
		FROM missing_bodies
		WHERE first_seen_at < $1
		ORDER BY first_seen_at, account_id, s3_domain, s3_localpart, content_hash
		LIMIT $2
	`, before, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list missing bodies first seen before %s: %w", before, err)
	}
	defer rows.Close()
	var out []MissingBody
	for rows.Next() {
		var b MissingBody
		if err := rows.Scan(&b.AccountID, &b.Object.S3Domain, &b.Object.S3Localpart, &b.Object.ContentHash,
			&b.FirstSeenAt, &b.LastSeenAt, &b.SeenCount); err != nil {
			return nil, fmt.Errorf("failed to scan missing body: %w", err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to list missing bodies first seen before %s: %w", before, err)
	}
	return out, nil
}

// OldestOtherUploadedObject returns the S3 object of the oldest live message of
// accountID that is marked uploaded, is not a body recorded missing, and is not obj's
// body, and false when the account has none. The cleaner checks that it exists before
// it believes obj is lost: a body stored before any fault began, in the same prefix,
// tells an S3 that has lost obj from one that is not serving the account's mail at all
// (a wrong bucket, a provider answering 404). UIDs grow with arrival in each mailbox, so
// the oldest message is the first of one of the account's mailboxes.
func (d *Database) OldestOtherUploadedObject(ctx context.Context, accountID int64, obj ContentObject) (ContentObject, bool, error) {
	var other ContentObject
	err := d.GetReadPoolWithContext(ctx).QueryRow(ctx, `
		SELECT first.s3_domain, first.s3_localpart, first.content_hash
		FROM mailboxes mbx
		CROSS JOIN LATERAL (
			SELECT m.s3_domain, m.s3_localpart, m.content_hash, m.created_at
			FROM messages m
			WHERE m.mailbox_id = mbx.id AND m.account_id = $1
			  AND m.uploaded = TRUE AND m.expunged_at IS NULL
			  AND m.content_hash <> $2
			  AND NOT EXISTS (
				SELECT 1 FROM missing_bodies mb
				WHERE mb.account_id = m.account_id AND mb.s3_domain = m.s3_domain
				  AND mb.s3_localpart = m.s3_localpart AND mb.content_hash = m.content_hash
			  )
			ORDER BY m.uid
			LIMIT 1
		) first
		WHERE mbx.account_id = $1 AND mbx.deleted_at IS NULL
		ORDER BY first.created_at
		LIMIT 1
	`, accountID, obj.ContentHash).Scan(&other.S3Domain, &other.S3Localpart, &other.ContentHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return ContentObject{}, false, nil
	}
	if err != nil {
		return ContentObject{}, false, fmt.Errorf("failed to find another stored message of account %d: %w", accountID, err)
	}
	return other, true, nil
}

// DeleteMissingBody drops the missing_bodies row of accountID and obj, once its messages
// are expunged or the object turned out to exist.
func (d *Database) DeleteMissingBody(ctx context.Context, accountID int64, obj ContentObject) error {
	_, err := d.GetWritePool().Exec(ctx, `
		DELETE FROM missing_bodies
		WHERE account_id = $1 AND s3_domain = $2 AND s3_localpart = $3 AND content_hash = $4
	`, accountID, obj.S3Domain, obj.S3Localpart, obj.ContentHash)
	if err != nil {
		return fmt.Errorf("failed to delete missing body %s: %w", obj.Key(), err)
	}
	return nil
}

// ExpungeMessagesIfAbsent expunges the live messages of accountID that point at obj and
// are marked uploaded, while obj is missing from S3, under the guard of
// MarkMessagesAsNotUploadedIfAbsent (repairAbsentObject): it gives up while an upload of
// the body is pending, and does nothing if exists finds the object.
//
// The messages are expunged as an IMAP EXPUNGE does, mailboxes locked first
// (lockLiveMessageMailboxes), so sessions learn of it as of any expunge, QRESYNC
// included, and an operator can restore them with messages restore during the grace
// period. The cleaner deletes the rows after it; the object it would delete is gone
// already. The mailboxes are locked under the object lock, the order delivery and COPY
// take them in. A pass after the first, which only a concurrent COPY or MOVE of the
// body causes, may lock a mailbox below one it holds; should that deadlock, PostgreSQL
// aborts one side, and a failed repair can be run again.
func (d *Database) ExpungeMessagesIfAbsent(ctx context.Context, accountID int64, obj ContentObject, exists func(context.Context) (bool, error)) (AbsentObjectRepair, error) {
	cond := markedUploadedForKeys + ` AND m.account_id = $4`
	args := []any{[]string{obj.S3Domain}, []string{obj.S3Localpart}, []string{obj.ContentHash}, accountID}
	return d.repairAbsentObject(ctx, obj, exists, func(ctx context.Context, tx pgx.Tx) (int64, error) {
		locked, err := lockLiveMessageMailboxes(ctx, tx, cond, args...)
		if err != nil {
			return 0, fmt.Errorf("failed to expunge messages of missing body %s: %w", obj.Key(), err)
		}
		n, err := expungeLiveMessages(ctx, tx, locked, cond, args...)
		if err != nil {
			return 0, fmt.Errorf("failed to expunge messages of missing body %s: %w", obj.Key(), err)
		}
		return n, nil
	}, cond, args...)
}
