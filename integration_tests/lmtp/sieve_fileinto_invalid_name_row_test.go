//go:build integration

package lmtp_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/integration_tests/common"
)

// TestLMTP_SieveFileintoNeverFilesIntoInvalidNameMailbox: a mailbox whose name no
// mailbox can have is not a fileinto target, even when a row of that name exists.
//
// Before v1.1.0 Sieve fileinto :create, IMAP CREATE and RENAME created names as
// given, so accounts have mailboxes named "" (fileinto :create "", CREATE "/lead"),
// "x/" or "x//y". Those names are no longer created, but delivery looked the name up
// before it reached that check, found the row and filed into it: mail went, with no
// warning, into a mailbox no client can open, and its owner took it for lost. A
// script the webmail wrote, fileinto :create ""; followed by a redirect, did that for
// every message.
//
// The message is kept in INBOX instead, as for any target that cannot be used (RFC
// 5228 §4.1: "use of an invalid mailbox name MAY be treated as an error or result in
// delivery to an implementation-defined mailbox"), the redirect still goes out, and
// mailboxexists (RFC 5490 §3.1) is false for such a name. Through the default script
// a sender picks the empty name with user+@domain.
func TestLMTP_SieveFileintoNeverFilesIntoInvalidNameMailbox(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	ctx := context.Background()
	rdb := common.SetupTestDatabase(t)

	const target = "other@example.org"
	cases := []struct {
		name        string
		rows        []string // mailbox rows the account has from before the name check
		script      string   // the user's active script, "" for the default script alone
		emptyDetail bool     // deliver to user+@domain
		wantStored  []string // sorted mailbox names, one entry per copy
		wantRelay   []string
	}{
		{
			name:       "create and redirect as in the script that stranded mail",
			rows:       []string{""},
			script:     `require ["fileinto", "mailbox", "variables"]; set "box" ""; fileinto :create "${box}"; redirect "` + target + `";`,
			wantStored: []string{"INBOX"},
			wantRelay:  []string{target},
		},
		{
			name:       "fileinto without create",
			rows:       []string{""},
			script:     `require ["fileinto", "variables"]; set "box" ""; fileinto "${box}";`,
			wantStored: []string{"INBOX"},
		},
		{
			name:       "copy is one copy in INBOX",
			rows:       []string{""},
			script:     `require ["fileinto", "copy", "variables"]; set "box" ""; fileinto :copy "${box}";`,
			wantStored: []string{"INBOX"},
		},
		{
			// go-sieve v1.5.6 refuses the literal when the script loads. A script
			// stored before that is skipped whole, its redirect included, and the
			// default script alone decides.
			name:       "a stored script with the literal empty name does not load",
			rows:       []string{""},
			script:     `require ["fileinto", "mailbox"]; fileinto :create ""; redirect "` + target + `";`,
			wantStored: []string{"INBOX"},
		},
		{
			name:        "empty detail through the default script",
			rows:        []string{""},
			emptyDetail: true,
			wantStored:  []string{"INBOX"},
		},
		{
			name:       "trailing delimiter",
			rows:       []string{"x/"},
			script:     `require ["fileinto"]; fileinto "x/";`,
			wantStored: []string{"INBOX"},
		},
		{
			name:       "leading delimiter with create",
			rows:       []string{"", "/lead"},
			script:     `require ["fileinto", "mailbox"]; fileinto :create "/lead";`,
			wantStored: []string{"INBOX"},
		},
		{
			name:       "empty level with create",
			rows:       []string{"x/", "x//y"},
			script:     `require ["fileinto", "mailbox"]; fileinto :create "x//y";`,
			wantStored: []string{"INBOX"},
		},
		{
			name:       "mailboxexists is false",
			rows:       []string{""},
			script:     `require ["fileinto", "mailbox"]; if mailboxexists "" { fileinto "Trash"; }`,
			wantStored: []string{"INBOX"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			account := common.CreateTestAccount(t, rdb)
			accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
			if err != nil {
				t.Fatalf("lookup account: %v", err)
			}
			for _, name := range tc.rows {
				common.InsertMailboxRow(t, rdb, accountID, name)
			}
			if tc.script != "" {
				// The account address in a comment keeps the script text unique, so
				// a compile cached by another test cannot serve it.
				setActiveSieveScript(t, rdb, accountID, "# "+account.Email+"\r\n"+tc.script+"\r\n")
			}
			mailboxNames := func() []string {
				t.Helper()
				mailboxes, err := rdb.GetMailboxesWithRetry(ctx, accountID, false)
				if err != nil {
					t.Fatalf("list mailboxes: %v", err)
				}
				names := make([]string, len(mailboxes))
				for i, mb := range mailboxes {
					names[i] = mb.Name
				}
				slices.Sort(names)
				return names
			}
			before := mailboxNames()

			rq := &captureRelayQueue{}
			lmtpAddr := startTestLMTPServerWithRedirect(t, rdb, rq, 100, time.Hour)

			rcpt := account.Email
			if tc.emptyDetail {
				local, domain, _ := strings.Cut(account.Email, "@")
				rcpt = local + "+@" + domain
			}
			stamp := time.Now().UnixNano()
			subject := fmt.Sprintf("invalid-name-row %d", stamp)
			msg := strings.Join([]string{
				"From: sender@example.com",
				"To: " + rcpt,
				"Subject: " + subject,
				fmt.Sprintf("Message-ID: <%d@example.com>", stamp),
				"",
				"body",
			}, "\r\n")
			if resp := deliverLMTPRaw(t, lmtpAddr, "sender@example.com", rcpt, msg); !strings.HasPrefix(resp, "250") {
				t.Fatalf("delivery not accepted: %s", resp)
			}

			if got := mailboxesHolding(t, rdb, accountID, subject); !slices.Equal(got, tc.wantStored) {
				t.Errorf("stored in %q, want %q", got, tc.wantStored)
			}
			if got := rq.relayedTo(); !slices.Equal(got, tc.wantRelay) {
				t.Errorf("relayed to %v, want %v", got, tc.wantRelay)
			}
			if after := mailboxNames(); !slices.Equal(after, before) {
				t.Errorf("the delivery changed the account's mailboxes: %q, were %q", after, before)
			}
		})
	}
}
