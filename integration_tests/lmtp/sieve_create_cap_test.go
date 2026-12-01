//go:build integration

package lmtp_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/server/delivery"
	lmtpserver "github.com/migadu/sora/server/lmtp"
	"github.com/migadu/sora/server/uploader"
	"github.com/migadu/sora/storage"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// TestLMTP_DefaultSieveCreateCapped: the built-in default script files mail for
// user+detail@domain with fileinto :create "${detail}", so any sender chooses the
// name of a mailbox created in the recipient's account. Delivery creates one only
// while the account has fewer than delivery.MaxMailboxesForFileintoCreate
// mailboxes; past that the message is kept in INBOX and nothing is created. A
// mailbox that already exists is still filed into. Each refusal is counted in
// sora_delivery_mailbox_create_capped_total{protocol="lmtp"} and logged in one
// warning line: an outside sender sets how often it happens.
func TestLMTP_DefaultSieveCreateCapped(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	logs := common.CaptureLogs(t)
	ctx := context.Background()
	rdb := common.SetupTestDatabase(t)

	up, err := uploader.NewWithS3Interface(
		t.TempDir(), 10, 2, 3, time.Second, 0, "test-instance", rdb,
		&common.NoopUploaderS3{}, &common.NoopUploaderCache{}, make(chan error, 1),
	)
	if err != nil {
		t.Fatalf("create uploader: %v", err)
	}
	lmtpAddr := common.GetRandomAddress(t)
	lmtpSrv, err := lmtpserver.New(ctx, "test-lmtp", "localhost", lmtpAddr,
		&storage.S3Storage{}, rdb, up, lmtpserver.LMTPServerOptions{})
	if err != nil {
		t.Fatalf("create LMTP server: %v", err)
	}
	defer lmtpSrv.Close()
	errChan := make(chan error, 1)
	go lmtpSrv.Start(errChan)
	waitForLMTPListener(t, lmtpAddr, errChan)

	account := common.CreateTestAccount(t, rdb)
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	if err != nil {
		t.Fatalf("lookup account: %v", err)
	}
	liveCount := func() int {
		var n int
		if err := rdb.QueryRowWithRetry(ctx,
			"SELECT COUNT(*) FROM mailboxes WHERE account_id = $1 AND deleted_at IS NULL", accountID).Scan(&n); err != nil {
			t.Fatalf("count mailboxes: %v", err)
		}
		return n
	}

	// Fill the account to one below the cap, in one transaction.
	dbLayer := rdb.GetOperationalDatabase()
	tx, err := dbLayer.GetWritePool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	for i := liveCount(); i < delivery.MaxMailboxesForFileintoCreate-1; i++ {
		if err := dbLayer.CreateMailbox(ctx, tx, accountID, fmt.Sprintf("fill-%04d", i), nil); err != nil {
			tx.Rollback(ctx)
			t.Fatalf("create filler mailbox: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	local, domain, _ := strings.Cut(account.Email, "@")
	deliver := func(detail string) []string {
		t.Helper()
		rcpt := local + "+" + detail + "@" + domain
		subject := fmt.Sprintf("create-cap-%s-%d", detail, time.Now().UnixNano())
		c, err := NewLMTPClient(lmtpAddr)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer c.Close()
		if err := c.SendCommand("LHLO test.example.com"); err != nil {
			t.Fatalf("LHLO: %v", err)
		}
		if _, err := c.ReadMultilineResponse(); err != nil {
			t.Fatalf("LHLO response: %v", err)
		}
		for _, cmd := range []string{"MAIL FROM:<sender@example.com>", "RCPT TO:<" + rcpt + ">", "DATA"} {
			if err := c.SendCommand(cmd); err != nil {
				t.Fatalf("%s: %v", cmd, err)
			}
			resp, err := c.ReadResponse()
			if err != nil {
				t.Fatalf("%s response: %v", cmd, err)
			}
			if !strings.HasPrefix(resp, "250") && !strings.HasPrefix(resp, "354") {
				t.Fatalf("%s: %s", cmd, resp)
			}
		}
		msg := strings.Join([]string{
			"From: sender@example.com",
			"To: " + rcpt,
			"Subject: " + subject,
			"Message-ID: <" + subject + "@example.com>",
			"Date: " + time.Now().Format(time.RFC1123Z),
			"", "body",
		}, "\r\n")
		if err := c.SendCommand(msg + "\r\n."); err != nil {
			t.Fatalf("send message: %v", err)
		}
		replies, err := c.ReadDataResponses(1)
		if err != nil {
			t.Fatalf("DATA replies: %v", err)
		}
		if !strings.HasPrefix(replies[0], "250") {
			t.Fatalf("delivery to %s answered %s, want 250", rcpt, replies[0])
		}

		rows, err := rdb.QueryWithRetry(ctx, `
			SELECT mb.name FROM messages m JOIN mailboxes mb ON m.mailbox_id = mb.id
			WHERE m.account_id = $1 AND m.subject = $2 AND m.expunged_at IS NULL`, accountID, subject)
		if err != nil {
			t.Fatalf("find delivered message: %v", err)
		}
		defer rows.Close()
		var stored []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatalf("scan: %v", err)
			}
			stored = append(stored, name)
		}
		return stored
	}

	if got := deliver("capped-one"); !slices.Equal(got, []string{"capped-one"}) {
		t.Fatalf("one below the cap: stored in %q, want [capped-one]", got)
	}
	if n := liveCount(); n != delivery.MaxMailboxesForFileintoCreate {
		t.Fatalf("account has %d mailboxes, want %d", n, delivery.MaxMailboxesForFileintoCreate)
	}

	cappedCounter := metrics.DeliveryMailboxCreateCapped.WithLabelValues("lmtp")
	for _, detail := range []string{"capped-two", "capped-three"} {
		before := testutil.ToFloat64(cappedCounter)
		if got := deliver(detail); !slices.Equal(got, []string{consts.MailboxInbox}) {
			t.Errorf("at the cap: +%s stored in %q, want [INBOX]", detail, got)
		}
		if _, err := rdb.GetMailboxByNameWithRetry(ctx, accountID, detail); err == nil {
			t.Errorf("at the cap: mailbox %q was created", detail)
		}
		if d := testutil.ToFloat64(cappedCounter) - before; d != 1 {
			t.Errorf("at the cap: +%s counted %v times in sora_delivery_mailbox_create_capped_total, want 1", detail, d)
		}

		// One line, the cap's, at warning level; nothing about a missing target or
		// an insert right, which would send an operator looking at ACLs.
		quoted := `\"` + detail + `\"`
		lines := logs.Lines("Sieve fileinto", quoted)
		if len(lines) != 1 {
			t.Errorf("at the cap: +%s logged %d Sieve fileinto lines, want 1:\n%s", detail, len(lines), strings.Join(lines, "\n"))
		} else if !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "not created, the account is at the mailbox cap") {
			t.Errorf("at the cap: +%s logged %s, want the cap line at warning level", detail, lines[0])
		}
		delivered := logs.Lines(`msg="message delivered"`)
		if len(delivered) == 0 || !strings.Contains(delivered[len(delivered)-1], "mailboxes=[INBOX]") {
			t.Errorf("at the cap: the delivery log must name the mailbox the message went to, INBOX; got %q", delivered)
		}
	}
	if n := liveCount(); n != delivery.MaxMailboxesForFileintoCreate {
		t.Errorf("account has %d mailboxes after deliveries at the cap, want %d", n, delivery.MaxMailboxesForFileintoCreate)
	}

	if got := deliver("capped-one"); !slices.Equal(got, []string{"capped-one"}) {
		t.Errorf("at the cap: an existing mailbox must still be filed into; stored in %q", got)
	}
}
