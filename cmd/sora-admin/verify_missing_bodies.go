package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/storage"
)

func handleVerifyMissingBodies(ctx context.Context) {
	fs := flag.NewFlagSet("verify missing-bodies", flag.ExitOnError)
	email := fs.String("email", "", "Only the bodies recorded for this account (default: every account)")
	fix := fs.Bool("fix", false, "Expunge the messages whose body is still missing, and drop the records of bodies found in S3")
	fs.Usage = func() {
		fmt.Print(`List the message bodies that IMAP, POP3 or the HTTP API found missing from S3
(NoSuchKey) for messages marked uploaded, and check each again (read-only by default).

Usage:
  sora-admin --config PATH verify missing-bodies [--email ADDRESS]
  sora-admin --config PATH verify missing-bodies [--email ADDRESS] --fix

Each recorded body is checked with a HEAD request and listed with the messages that
use it. With --fix, the messages of a body that is still missing are expunged as an
IMAP EXPUNGE does, so clients drop them; they can be restored with messages restore
during the grace period, and the cleaner deletes them after it. The record of a body
that S3 has again is dropped and its messages are left alone. A body whose upload is
pending is skipped. Run it while S3 is healthy: a HEAD that fails changes nothing.

Options:
  --email string   Only the bodies recorded for this account
  --fix            Expunge the messages whose body is still missing

Examples:
  # List every recorded missing body, checking each again
  sora-admin --config config.toml verify missing-bodies

  # Expunge one account's messages whose body is gone
  sora-admin --config config.toml verify missing-bodies --email user@example.com --fix
`)
	}
	if err := fs.Parse(os.Args[3:]); err != nil {
		return
	}
	if err := verifyMissingBodies(ctx, globalConfig, *email, *fix); err != nil {
		fmt.Fprintf(os.Stderr, "Missing body verification failed: %v\n", err)
		os.Exit(1)
	}
}

func verifyMissingBodies(ctx context.Context, cfg AdminConfig, email string, fix bool) error {
	rdb, err := newAdminDatabase(ctx, &cfg.Database)
	if err != nil {
		return fmt.Errorf("failed to initialize database: %w", err)
	}
	defer rdb.Close()

	var accountID int64
	if email != "" {
		localpart, domain, err := parseVerifyEmail(email)
		if err != nil {
			return err
		}
		if accountID, err = rdb.GetAccountIDByEmailWithRetry(ctx, localpart+"@"+domain); err != nil {
			return fmt.Errorf("failed to find account: %w", err)
		}
	}

	s3Timeout, err := cfg.S3.GetTimeout()
	if err != nil {
		return fmt.Errorf("invalid S3 timeout configuration: %w", err)
	}
	// Only HEAD requests are sent, so the encryption key is not needed.
	s3Storage, err := storage.New(cfg.S3.Endpoint, cfg.S3.AccessKey, cfg.S3.SecretKey, cfg.S3.Bucket,
		!cfg.S3.DisableTLS, false, s3Timeout, storage.WithRegion(cfg.S3.Region))
	if err != nil {
		return fmt.Errorf("failed to initialize S3 storage: %w", err)
	}

	return checkMissingBodies(ctx, os.Stdout, rdb, s3Storage, accountID, fix)
}

// missingBodyStore is the database side of verify missing-bodies.
type missingBodyStore interface {
	ListMissingBodiesWithRetry(ctx context.Context, accountID int64) ([]db.MissingBody, error)
	DeleteMissingBodyWithRetry(ctx context.Context, accountID int64, obj db.ContentObject) error
	ExpungeMessagesIfAbsentWithRetry(ctx context.Context, accountID int64, obj db.ContentObject, exists func(context.Context) (bool, error)) (db.AbsentObjectRepair, error)
}

// objectHeader answers HEAD requests (storage.S3Storage).
type objectHeader interface {
	ExistsContext(ctx context.Context, key string) (bool, string, error)
}

// checkMissingBodies checks the recorded missing bodies of accountID (every account when
// it is 0) against S3 and, with fix, expunges the messages of the ones still missing.
// It reports to w, and fails if a body could not be checked or repaired.
func checkMissingBodies(ctx context.Context, w io.Writer, store missingBodyStore, s3 objectHeader, accountID int64, fix bool) error {
	bodies, err := store.ListMissingBodiesWithRetry(ctx, accountID)
	if err != nil {
		return err
	}
	var missing, found, failed, pending, expunged, dropped int
	for _, b := range bodies {
		key := b.Object.Key()
		account := b.Address
		if account == "" {
			account = fmt.Sprintf("account %d", b.AccountID)
		}
		fmt.Fprintf(w, "%s %s first=%s last=%s seen=%d messages=%d: ", account, key,
			b.FirstSeenAt.UTC().Format(time.RFC3339), b.LastSeenAt.UTC().Format(time.RFC3339), b.SeenCount, len(b.Messages))

		exists, _, err := s3.ExistsContext(ctx, key)
		switch {
		case err != nil:
			failed++
			fmt.Fprintf(w, "HEAD failed, not checked: %v\n", err)
			continue
		case exists:
			found++
			fmt.Fprintln(w, "in S3 again")
		default:
			missing++
			fmt.Fprintln(w, "missing")
		}
		for _, m := range b.Messages {
			fmt.Fprintf(w, "  %s uid=%d %s %q (%d bytes)\n", m.Mailbox, m.UID, m.SentDate.UTC().Format("2006-01-02"), m.Subject, m.Size)
		}
		if !fix {
			continue
		}

		// The guarded repair asks S3 again under the object's lock, so an upload that
		// lands between the check above and the expunge leaves the messages alone.
		r, err := store.ExpungeMessagesIfAbsentWithRetry(ctx, b.AccountID, b.Object, func(ctx context.Context) (bool, error) {
			present, _, err := s3.ExistsContext(ctx, key)
			return present, err
		})
		if err != nil {
			failed++
			fmt.Fprintf(w, "  [FAIL] not repaired: %v\n", err)
			continue
		}
		if r.Pending {
			pending++
			fmt.Fprintln(w, "  [SKIP] an upload of this body is pending; record kept")
			continue
		}
		if r.Present {
			fmt.Fprintln(w, "  [OK] the object exists; messages left alone")
		} else {
			expunged += int(r.Changed)
			fmt.Fprintf(w, "  [OK] expunged %d message(s)\n", r.Changed)
		}
		if err := store.DeleteMissingBodyWithRetry(ctx, b.AccountID, b.Object); err != nil {
			failed++
			fmt.Fprintf(w, "  [FAIL] record not dropped: %v\n", err)
			continue
		}
		dropped++
	}

	fmt.Fprintf(w, "\n%d recorded missing bod%s: %d missing, %d in S3 again", len(bodies), plural(len(bodies), "y", "ies"), missing, found)
	if failed > 0 {
		fmt.Fprintf(w, ", %d failed", failed)
	}
	if fix {
		fmt.Fprintf(w, "; expunged %d message(s), dropped %d record(s)", expunged, dropped)
		if pending > 0 {
			fmt.Fprintf(w, ", skipped %d with an upload pending", pending)
		}
		fmt.Fprintln(w)
	} else {
		fmt.Fprintln(w, "; none modified")
		if missing > 0 || found > 0 {
			fmt.Fprintln(w, "Run with --fix to expunge the messages of the missing bodies and drop the records of the others.")
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d recorded bod%s could not be checked or repaired", failed, plural(failed, "y", "ies"))
	}
	return nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// Compile-time check that the real S3 client answers HEAD requests as checkMissingBodies expects.
var _ objectHeader = (*storage.S3Storage)(nil)
