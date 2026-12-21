//go:build integration

package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/migadu/sora/integration_tests/common"
)

// TestAdminAPI_DeliverMail_SieveFileintoNeverFilesIntoInvalidNameMailbox is the
// Admin API path of TestLMTP_SieveFileintoNeverFilesIntoInvalidNameMailbox: a
// mailbox whose name no mailbox can have ("" or "x/", rows made before fileinto
// :create and IMAP CREATE checked the name) is not a fileinto target, with :create
// or without. The message is kept in INBOX, where its owner sees it.
func TestAdminAPI_DeliverMail_SieveFileintoNeverFilesIntoInvalidNameMailbox(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	server, _ := setupHTTPAPIServerWithUploader(t)
	defer server.Close()
	ctx := context.Background()

	for _, tc := range []struct {
		name   string
		row    string // the mailbox row the account has from before the name check
		script string
	}{
		{name: "fileinto :create of the empty name", row: "", script: `require ["fileinto", "mailbox", "variables"]; set "box" ""; fileinto :create "${box}";`},
		{name: "fileinto of the empty name", row: "", script: `require ["fileinto", "variables"]; set "box" ""; fileinto "${box}";`},
		{name: "fileinto of a name with a trailing delimiter", row: "x/", script: `require ["fileinto"]; fileinto "x/";`},
		{name: "mailboxexists is false", row: "", script: `require ["fileinto", "mailbox"]; if mailboxexists "" { fileinto "Trash"; }`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			email := fmt.Sprintf("apiinvalidrow-%d@example.com", time.Now().UnixNano())
			createDeliveryAccount(t, server, email)
			accountID, err := server.rdb.GetAccountIDByAddressWithRetry(ctx, email)
			if err != nil {
				t.Fatalf("lookup account: %v", err)
			}
			common.InsertMailboxRow(t, server.rdb, accountID, tc.row)

			// The account address in a comment keeps the script text unique, so a
			// compile cached by another test cannot serve it.
			sc, err := server.rdb.CreateScriptWithRetry(ctx, accountID, "active", "# "+email+"\r\n"+tc.script+"\r\n")
			if err != nil {
				t.Fatalf("create sieve script: %v", err)
			}
			if err := server.rdb.SetScriptActiveWithRetry(ctx, sc.ID, accountID, true); err != nil {
				t.Fatalf("activate sieve script: %v", err)
			}

			subject := fmt.Sprintf("invalid-name-row-%d", time.Now().UnixNano())
			msg := "From: sender@example.com\r\nTo: " + email + "\r\nSubject: " + subject +
				"\r\nMessage-ID: <" + subject + "@example.com>\r\n\r\nBody via API.\r\n"
			resp, body := server.makeRequest(t, "POST", "/admin/mail/deliver", map[string]any{
				"recipients": []string{email},
				"message":    msg,
			})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("deliver: %d %s", resp.StatusCode, string(body))
			}

			rows, err := server.rdb.QueryWithRetry(ctx, `
				SELECT mb.name FROM messages m JOIN mailboxes mb ON m.mailbox_id = mb.id
				WHERE m.account_id = $1 AND m.subject = $2 AND m.expunged_at IS NULL
				ORDER BY mb.name`, accountID, subject)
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
			if err := rows.Err(); err != nil {
				t.Fatalf("find delivered message: %v", err)
			}
			if !slices.Equal(stored, []string{"INBOX"}) {
				t.Errorf("stored in %q, want [\"INBOX\"]", stored)
			}
		})
	}
}
