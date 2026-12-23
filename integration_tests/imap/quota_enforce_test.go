//go:build integration

package imap_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/integration_tests/common"
)

// With [quota] enforce, messages that would take the mailbox owner's account over its
// storage limit are refused with OVERQUOTA (RFC 9208 section 4.3.1): APPEND, and COPY and
// MOVE into another account's mailbox. Within an account COPY and MOVE go on working, as
// clients delete with them.
func TestIMAP_QuotaEnforced(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	server, owner, _ := common.SetupIMAPServerWithRealS3(t)
	defer server.Close()
	ctx := context.Background()
	member := fmt.Sprintf("quotamember-%d@example.com", common.GetTimestamp())
	if _, err := server.ResilientDB.CreateAccountWithRetry(ctx, db.CreateAccountRequest{
		Email: member, Password: "password", HashType: "bcrypt", IsPrimary: true,
	}); err != nil {
		t.Fatal(err)
	}
	setQuota := func(email string, limit int64) {
		t.Helper()
		if err := server.ResilientDB.SetAccountStorageQuotaWithRetry(ctx, email, &limit); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(c *rawIMAP, cmd, want string) {
		t.Helper()
		if got := c.status(cmd); !strings.HasPrefix(got, want) {
			t.Errorf("%s: got %q, want %s", cmd, got, want)
		}
	}
	msg := "Subject: quota\r\n\r\n" + strings.Repeat("x", 1000) + "\r\n"
	appendCmd := func(mailbox string) string { return fmt.Sprintf("APPEND %s {%d+}\r\n%s", mailbox, len(msg), msg) }
	const over = "NO [OVERQUOTA]"

	ownerConn := dialRawIMAP(t, server.Address)
	ownerConn.do(fmt.Sprintf(`LOGIN "%s" "%s"`, owner.Email, owner.Password))
	ownerConn.do("CREATE Shared/Quota")
	ownerConn.do(fmt.Sprintf(`SETACL Shared/Quota "%s" lrswite`, member))
	memberConn := dialRawIMAP(t, server.Address)
	memberConn.do(fmt.Sprintf(`LOGIN "%s" "password"`, member))
	memberConn.appendMsg("INBOX", msg)
	memberConn.appendMsg("INBOX", msg)

	// Both accounts have room for one more message, but not for two.
	setQuota(owner.Email, 1500)
	setQuota(member, 3500)

	expect(memberConn, appendCmd("INBOX"), "OK")
	server.ResilientDB.SetQuotaEnforcement(true)
	expect(memberConn, appendCmd("INBOX"), over)
	expect(memberConn, appendCmd("Shared/Quota"), "OK")
	expect(memberConn, appendCmd("Shared/Quota"), over) // the owner's quota counts
	expect(ownerConn, appendCmd("INBOX"), over)

	memberConn.do("SELECT INBOX")
	expect(memberConn, "COPY 1 Shared/Quota", over)
	expect(memberConn, "MOVE 1 Shared/Quota", over)
	expect(memberConn, "COPY 1 Trash", "OK")
	expect(memberConn, "MOVE 1 Trash", "OK")

	// Out of the shared mailbox, the member's own quota counts.
	memberConn.do("SELECT Shared/Quota")
	expect(memberConn, "MOVE 1 INBOX", over)
	setQuota(member, 1<<20)
	expect(memberConn, "MOVE 1 INBOX", "OK")
	expect(ownerConn, appendCmd("INBOX"), "OK") // and the owner has room again

	server.ResilientDB.SetQuotaEnforcement(false)
	expect(ownerConn, appendCmd("INBOX"), "OK")
}
