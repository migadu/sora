//go:build integration

package httpapi

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/server/delivery"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// TestAdminAPI_DeliverMail_SieveCreateCapped: /admin/mail/deliver applies the same
// cap on fileinto :create as LMTP. At the cap the default script's +detail filing
// creates nothing and keeps the message in INBOX. The Admin API logs its delivery
// details at debug level, so the refusal is counted in
// sora_delivery_mailbox_create_capped_total{protocol="http_delivery"}, and logged
// once, without the line about a missing target or an insert right.
func TestAdminAPI_DeliverMail_SieveCreateCapped(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	logs := common.CaptureLogsAt(t, slog.LevelDebug)
	server, _ := setupHTTPAPIServerWithUploader(t)
	defer server.Close()
	ctx := context.Background()

	local := fmt.Sprintf("apicreatecap-%d", time.Now().UnixNano())
	email := local + "@example.com"
	createDeliveryAccount(t, server, email)
	accountID, err := server.rdb.GetAccountIDByAddressWithRetry(ctx, email)
	if err != nil {
		t.Fatalf("lookup account: %v", err)
	}

	// Fill the account to the cap, in one transaction.
	var live int
	if err := server.rdb.QueryRowWithRetry(ctx,
		"SELECT COUNT(*) FROM mailboxes WHERE account_id = $1 AND deleted_at IS NULL", accountID).Scan(&live); err != nil {
		t.Fatalf("count mailboxes: %v", err)
	}
	dbLayer := server.rdb.GetOperationalDatabase()
	tx, err := dbLayer.GetWritePool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	for i := live; i < delivery.MaxMailboxesForFileintoCreate; i++ {
		if err := dbLayer.CreateMailbox(ctx, tx, accountID, fmt.Sprintf("fill-%04d", i), nil); err != nil {
			tx.Rollback(ctx)
			t.Fatalf("create filler mailbox: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	counter := metrics.DeliveryMailboxCreateCapped.WithLabelValues("http_delivery")
	before := testutil.ToFloat64(counter)

	const detail = "api-capped"
	rcpt := local + "+" + detail + "@example.com"
	subject := fmt.Sprintf("create-cap-%d", time.Now().UnixNano())
	msg := strings.Join([]string{"From: sender@example.com", "To: " + rcpt, "Subject: " + subject,
		"Message-ID: <" + subject + "@example.com>", "", "Body via API.", ""}, "\r\n")
	resp, body := server.makeRequest(t, "POST", "/admin/mail/deliver", map[string]any{
		"recipients": []string{rcpt},
		"from":       "sender@example.com",
		"message":    msg,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("deliver: %d %s", resp.StatusCode, string(body))
	}

	var mailbox string
	if err := server.rdb.QueryRowWithRetry(ctx, `
		SELECT mb.name FROM messages m JOIN mailboxes mb ON m.mailbox_id = mb.id
		WHERE m.account_id = $1 AND m.subject = $2 AND m.expunged_at IS NULL`,
		accountID, subject).Scan(&mailbox); err != nil {
		t.Fatalf("find delivered message: %v", err)
	}
	if mailbox != consts.MailboxInbox {
		t.Errorf("stored in %s, want INBOX", mailbox)
	}
	if _, err := server.rdb.GetMailboxByNameWithRetry(ctx, accountID, detail); err == nil {
		t.Errorf("mailbox %q was created at the cap", detail)
	}
	if d := testutil.ToFloat64(counter) - before; d != 1 {
		t.Errorf("counted %v times in sora_delivery_mailbox_create_capped_total{protocol=\"http_delivery\"}, want 1", d)
	}

	lines := logs.Lines("Sieve fileinto", `\"`+detail+`\"`)
	if len(lines) != 1 {
		t.Fatalf("logged %d Sieve fileinto lines for the capped delivery, want 1:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	if !strings.Contains(lines[0], "not created, the account is at the mailbox cap") {
		t.Errorf("logged %s, want the cap line", lines[0])
	}
}
