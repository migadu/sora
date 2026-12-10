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
	allowAccountWideLoss := fs.Bool("allow-account-wide-loss", false, "With --fix and --email, repair even when no other body proves the account's bucket is healthy")
	fs.Usage = func() {
		fmt.Print(`List the message bodies that IMAP, POP3 or the HTTP API found missing from S3
(NoSuchKey) for messages marked uploaded, and check each again (read-only by default).

Usage:
  sora-admin --config PATH verify missing-bodies [--email ADDRESS]
  sora-admin --config PATH verify missing-bodies [--email ADDRESS] --fix [--allow-account-wide-loss]

Each recorded body is checked with a HEAD request and listed with the messages that
use it. With --fix, the configured bucket must first answer HeadBucket. A missing body
is then repaired only after another stored body of the same account answers HEAD as
present, proving that S3 serves that account's mail. Without that proof the record is
skipped; --allow-account-wide-loss overrides this for one --email after known loss of
all its bodies. It cannot be used for an all-account repair.

Messages of a body still missing are expunged as an IMAP EXPUNGE does, so clients drop
them; they can be restored with messages restore during the grace period, and the
cleaner deletes them after it. The record of a body that S3 has again is dropped and
its messages are left alone. A body whose upload is pending is skipped. Run it while
S3 is healthy: a HEAD that fails changes nothing.

Options:
  --email string   Only the bodies recorded for this account
  --fix            Expunge the messages whose body is still missing
  --allow-account-wide-loss
                   With --fix and one --email, do not require another body in S3

Examples:
  # List every recorded missing body, checking each again
  sora-admin --config config.toml verify missing-bodies

  # Expunge one account's messages whose body is gone
  sora-admin --config config.toml verify missing-bodies --email user@example.com --fix

  # Repair one account after confirming that all its bodies were lost
  sora-admin --config config.toml verify missing-bodies --email user@example.com --fix --allow-account-wide-loss
`)
	}
	if err := fs.Parse(os.Args[3:]); err != nil {
		return
	}
	if err := verifyMissingBodies(ctx, globalConfig, *email, *fix, *allowAccountWideLoss); err != nil {
		fmt.Fprintf(os.Stderr, "Missing body verification failed: %v\n", err)
		os.Exit(1)
	}
}

func verifyMissingBodies(ctx context.Context, cfg AdminConfig, email string, fix, allowAccountWideLoss bool) error {
	if allowAccountWideLoss && !fix {
		return fmt.Errorf("--allow-account-wide-loss requires --fix")
	}
	if allowAccountWideLoss && email == "" {
		return fmt.Errorf("--allow-account-wide-loss requires --email; repair accounts with account-wide loss one at a time")
	}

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

	return checkMissingBodies(ctx, os.Stdout, rdb, s3Storage, accountID, fix, allowAccountWideLoss)
}

// missingBodyStore is the database side of verify missing-bodies.
type missingBodyStore interface {
	ListMissingBodiesWithRetry(ctx context.Context, accountID int64) ([]db.MissingBody, error)
	OldestOtherUploadedObjectWithRetry(ctx context.Context, accountID int64, obj db.ContentObject) (db.ContentObject, bool, error)
	DeleteMissingBodyWithRetry(ctx context.Context, accountID int64, obj db.ContentObject) error
	ExpungeMessagesIfAbsentWithRetry(ctx context.Context, accountID int64, obj db.ContentObject, exists func(context.Context) (bool, error)) (db.AbsentObjectRepair, error)
}

// objectHeader answers bucket and object HEAD requests (storage.S3Storage).
type objectHeader interface {
	ValidateBucketContext(ctx context.Context) error
	ExistsContext(ctx context.Context, key string) (bool, string, error)
}

// checkMissingBodies checks the recorded missing bodies of accountID (every account when
// it is 0) against S3 and, with fix, expunges the messages of the ones still missing.
// A repair first validates the bucket, then requires a healthy other body per account;
// allowAccountWideLoss removes only the latter check and is restricted to one account by
// verifyMissingBodies. It reports to w, and fails if a body could not be checked or repaired.
func checkMissingBodies(ctx context.Context, w io.Writer, store missingBodyStore, s3 objectHeader, accountID int64, fix, allowAccountWideLoss bool) error {
	if fix {
		if err := s3.ValidateBucketContext(ctx); err != nil {
			return fmt.Errorf("refusing to repair missing bodies before validating the configured bucket: %w", err)
		}
	}

	bodies, err := store.ListMissingBodiesWithRetry(ctx, accountID)
	if err != nil {
		return err
	}
	var missing, found, failed, pending, unverified, expunged, dropped int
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

		// HEAD cannot distinguish a missing key from a wrong bucket. The HeadBucket above
		// excludes a nonexistent bucket; a present body belonging to the same account also
		// excludes an existing but incorrect bucket and a provider answering 404 for all of
		// the account's objects. Only an explicitly account-scoped repair may waive this.
		if !exists && !allowAccountWideLoss {
			other, otherFound, err := store.OldestOtherUploadedObjectWithRetry(ctx, b.AccountID, b.Object)
			if err != nil {
				failed++
				fmt.Fprintf(w, "  [FAIL] account health check failed: %v\n", err)
				continue
			}
			otherPresent := false
			if otherFound {
				otherPresent, _, err = s3.ExistsContext(ctx, other.Key())
				if err != nil {
					failed++
					fmt.Fprintf(w, "  [FAIL] HEAD of the account's other body failed: %v\n", err)
					continue
				}
			}
			if !otherPresent {
				unverified++
				fmt.Fprintln(w, "  [SKIP] no other stored body of this account is present in S3; for known account-wide loss, rerun with --email and --allow-account-wide-loss")
				continue
			}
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
		if unverified > 0 {
			fmt.Fprintf(w, ", skipped %d without proof that S3 serves the account", unverified)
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
