//go:build integration

package lmtp_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/migadu/sora/integration_tests/common"
)

// quotaDelivery runs one LMTP transaction and returns the first refusal, or the reply to
// the message.
func quotaDelivery(t *testing.T, addr, recipient string, bodySize int) string {
	t.Helper()
	c, err := NewLMTPClient(addr)
	if err != nil {
		t.Fatalf("lmtp dial: %v", err)
	}
	defer c.Close()
	if err := c.SendCommand("LHLO test.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadMultilineResponse(); err != nil {
		t.Fatalf("LHLO: %v", err)
	}
	reply := ""
	for _, step := range []struct{ cmd, want string }{
		{"MAIL FROM:<sender@example.com>", "250"},
		{"RCPT TO:<" + recipient + ">", "250"},
		{"DATA", "354"},
		{fmt.Sprintf("Subject: quota\r\nMessage-ID: <%d@example.com>\r\n\r\n%s\r\n.", common.GetTimestamp(), strings.Repeat("x", bodySize)), "250"},
	} {
		if err := c.SendCommand(step.cmd); err != nil {
			t.Fatal(err)
		}
		if reply, err = c.ReadResponse(); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(reply, step.want) {
			break
		}
	}
	return reply
}

// With [quota] enforce, LMTP refuses a recipient whose storage is used up at RCPT and a
// message there is no room for after DATA, both temporarily (RFC 3463 X.2.2). Without it,
// limits are only reported.
func TestLMTP_StorageQuota(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	imapSrv, account := common.SetupIMAPServer(t)
	defer imapSrv.Close()
	rdb := imapSrv.ResilientDB
	ctx := context.Background()
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	if err != nil {
		t.Fatal(err)
	}
	setQuota := func(quota *int64) {
		t.Helper()
		if err := rdb.SetAccountStorageQuotaWithRetry(ctx, account.Email, quota); err != nil {
			t.Fatal(err)
		}
	}
	limit := int64(4096)
	setQuota(&limit)

	check := func(name string, enforce bool, bodySize int, wantReply string, wantStored int) {
		t.Helper()
		rdb.SetQuotaEnforcement(enforce)
		addr := startTestLMTPServer(t, rdb)
		if reply := quotaDelivery(t, addr, account.Email, bodySize); !strings.HasPrefix(reply, wantReply) {
			t.Errorf("%s: reply %q, want %s", name, reply, wantReply)
		}
		if n := countInMailbox(t, rdb, accountID, "INBOX"); n != wantStored {
			t.Errorf("%s: %d messages stored, want %d", name, n, wantStored)
		}
	}
	check("message larger than the limit", true, 5000, "452 4.2.2", 0)
	check("message that fits", true, 2000, "250", 1)
	check("message that does not fit any more", true, 2000, "452 4.2.2", 1)
	check("not enforced", false, 5000, "250", 2)
	check("limit passed already", true, 1, "452 4.2.2", 2)
	setQuota(nil)
	check("unlimited", true, 5000, "250", 3)
}

// A recipient with room for a message must not lose it because the owner of the shared
// mailbox their Sieve script files it into has none: it is kept in INBOX.
func TestLMTP_FileintoSharedMailboxOverOwnersQuota(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	imapSrv, account := common.SetupIMAPServer(t)
	defer imapSrv.Close()
	rdb := imapSrv.ResilientDB
	ctx := context.Background()

	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	if err != nil {
		t.Fatal(err)
	}
	shared := fmt.Sprintf("Shared/Quota-%d", common.GetTimestamp())
	ownerID := createSharedMailbox(t, imapSrv, account.Email, shared, "lri")
	if _, err := rdb.ExecWithRetry(ctx, `
		INSERT INTO sieve_scripts (account_id, name, script, active, created_at, updated_at)
		VALUES ($1, 'quota', $2, true, NOW(), NOW())`, accountID, fmt.Sprintf("require \"fileinto\";\r\nfileinto %q;\r\n", shared)); err != nil {
		t.Fatal(err)
	}

	rdb.SetQuotaEnforcement(true)
	addr := startTestLMTPServer(t, rdb)
	limit := int64(1024)
	for _, tt := range []struct {
		quota             *int64
		shared, recipient int
	}{
		{nil, 1, 0},
		{&limit, 1, 1},
	} {
		if _, err := rdb.ExecWithRetry(ctx, "UPDATE accounts SET storage_quota = $2 WHERE id = $1", ownerID, tt.quota); err != nil {
			t.Fatal(err)
		}
		if reply := quotaDelivery(t, addr, account.Email, 2000); !strings.HasPrefix(reply, "250") {
			t.Fatalf("delivery refused: %q", reply)
		}
		if n := countInMailbox(t, rdb, ownerID, shared); n != tt.shared {
			t.Errorf("owner's quota %v: %d messages in the shared mailbox, want %d", tt.quota, n, tt.shared)
		}
		if n := countInMailbox(t, rdb, accountID, "INBOX"); n != tt.recipient {
			t.Errorf("owner's quota %v: %d messages in the recipient's INBOX, want %d", tt.quota, n, tt.recipient)
		}
	}
}
