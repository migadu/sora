package delivery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server/sieveengine"
)

// insertMailboxRow inserts a top-level mailbox row named name as it is, without the
// name check db.CreateMailbox applies, and returns its id.
func insertMailboxRow(t *testing.T, rdb *resilient.ResilientDatabase, accountID int64, name string) int64 {
	t.Helper()
	ctx := context.Background()
	pool := rdb.GetDatabase().GetWritePool()
	var id int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO mailboxes (account_id, name, uid_validity, subscribed, path)
		VALUES ($1, $2, $3, TRUE, '')
		RETURNING id`, accountID, name, time.Now().Unix()).Scan(&id); err != nil {
		t.Fatalf("insert mailbox row %q: %v", name, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mailboxes SET path = $1 WHERE id = $2`,
		helpers.GetMailboxPath("", id), id); err != nil {
		t.Fatalf("set the path of mailbox row %q: %v", name, err)
	}
	return id
}

// A mailbox whose name no mailbox can have is not a fileinto target, even when a row
// of that name exists. Such rows were made before v1.1.0: Sieve fileinto :create,
// IMAP CREATE and RENAME created the name as given, so "" (from fileinto :create ""
// or CREATE "/lead"), "x/" and "x//y" became mailboxes. Creating them is refused
// since, but delivery looked the name up before it reached that check, found the row
// and filed into it: mail went into a mailbox no client can open, with no warning.
//
// The message is kept in INBOX instead, with the warning of any target that cannot
// be used, and mailboxexists (RFC 5490 §3.1) is false for such a name.
func TestFileintoNeverResolvesToMailboxWithInvalidName(t *testing.T) {
	rdb := setupDeliveryTestDatabase(t)
	ctx := context.WithValue(context.Background(), consts.UseMasterDBKey, true)
	var shared config.SharedMailboxesConfig

	newAccount := func(t *testing.T) int64 {
		t.Helper()
		email := fmt.Sprintf("fileinto-invalid-name-%d@example.com", time.Now().UnixNano())
		accountID, err := rdb.CreateAccountWithRetry(ctx, db.CreateAccountRequest{
			Email: email, Password: "testpassword123", IsPrimary: true, HashType: "bcrypt",
		})
		if err != nil {
			t.Fatalf("CreateAccountWithRetry: %v", err)
		}
		if err := rdb.CreateDefaultMailboxesWithRetry(ctx, accountID); err != nil {
			t.Fatalf("CreateDefaultMailboxesWithRetry: %v", err)
		}
		return accountID
	}

	for _, tc := range []struct {
		name    string
		mailbox string
	}{
		{name: "empty name", mailbox: ""},
		{name: "trailing delimiter", mailbox: "x/"},
		{name: "leading delimiter", mailbox: "/lead"},
		{name: "empty level", mailbox: "x//y"},
		{name: "trailing delimiter, capitalised", mailbox: "Foo/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accountID := newAccount(t)
			rowID := insertMailboxRow(t, rdb, accountID, tc.mailbox)

			// The row is live and a lookup by name finds it, as delivery's did.
			found, err := rdb.GetMailboxByNameWithRetry(ctx, accountID, tc.mailbox)
			if err != nil || found.ID != rowID {
				t.Fatalf("GetMailboxByName(%q) = %v, %v; the test needs it to find row %d", tc.mailbox, found, err, rowID)
			}

			if mbox, err := FileintoTarget(ctx, rdb, shared, accountID, tc.mailbox); !errors.Is(err, consts.ErrMailboxNotFound) {
				t.Errorf("FileintoTarget(%q) = %v, %v; want ErrMailboxNotFound", tc.mailbox, mbox, err)
			}
			if ok, err := CanFileInto(ctx, rdb, shared, accountID, tc.mailbox); err != nil || ok {
				t.Errorf("CanFileInto(%q) = %v, %v; want false, nil", tc.mailbox, ok, err)
			}

			for _, create := range []bool{false, true} {
				result := sieveengine.Result{Action: sieveengine.ActionFileInto, Mailboxes: []string{tc.mailbox}}
				// Without :create the message is kept in INBOX. With it, a name that
				// only carries a trailing delimiter names the mailbox without it
				// ("x" for "x/", RFC 3501 §6.3.3), which is created; any other
				// invalid name creates nothing and the message is kept in INBOX.
				want := consts.MailboxInbox
				if create {
					result.CreateMailboxes = []string{tc.mailbox}
					if created, err := helpers.MailboxNameToCreate(tc.mailbox); err == nil {
						want = created
					}
				}
				var lines []string
				dests, err := ResolveSieveDestinations(ctx, rdb, shared, accountID, result, false, "lmtp",
					func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) })
				if err != nil {
					t.Fatalf("ResolveSieveDestinations(create=%v): %v", create, err)
				}
				if len(dests) != 1 {
					t.Fatalf("ResolveSieveDestinations(create=%v) = %d destinations, want 1", create, len(dests))
				}
				if got := dests[0].Target; got.ID == rowID || got.Name != want {
					t.Errorf("fileinto %q (create=%v) resolved to mailbox %q (id %d), want %q and never row %d",
						tc.mailbox, create, got.Name, got.ID, want, rowID)
				}
				if want != consts.MailboxInbox {
					continue
				}
				warning := fmt.Sprintf("Sieve fileinto %q is unavailable or has no insert right; keeping in INBOX", tc.mailbox)
				if !slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, warning) }) {
					t.Errorf("fileinto %q (create=%v) logged %q, want a line starting with %q", tc.mailbox, create, lines, warning)
				}
			}
		})
	}

	// The check is on the name, not on where the row came from: a valid name
	// resolves to its mailbox as before.
	t.Run("a valid name still resolves", func(t *testing.T) {
		accountID := newAccount(t)
		created, err := rdb.GetOrCreateMailboxByNameWithRetry(ctx, accountID, "Projects/2026")
		if err != nil {
			t.Fatalf("create Projects/2026: %v", err)
		}
		mbox, err := FileintoTarget(ctx, rdb, shared, accountID, "Projects/2026")
		if err != nil || mbox.ID != created.ID {
			t.Errorf("FileintoTarget(Projects/2026) = %v, %v; want mailbox %d", mbox, err, created.ID)
		}
		if ok, err := CanFileInto(ctx, rdb, shared, accountID, "Projects/2026"); err != nil || !ok {
			t.Errorf("CanFileInto(Projects/2026) = %v, %v; want true, nil", ok, err)
		}
	})
}
