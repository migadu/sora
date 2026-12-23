//go:build integration

package lmtp_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/integration_tests/common"
	lmtpserver "github.com/migadu/sora/server/lmtp"
	"github.com/migadu/sora/server/sieveengine"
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

// One delivery can take more than the size of the message as it arrived: a script stores
// several copies, and adds header fields. All of it has to fit, or nothing is stored.
func TestLMTP_StorageQuotaCountsWhatSieveStores(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	longHeaders := strings.Repeat(`addheader "X-Quota" "`+strings.Repeat("x", 700)+`"; `, 4)
	const bodySize = 2500 // about 2860 bytes with the header
	for name, tt := range map[string]struct {
		script        string
		limit         int64
		inbox, folder int // copies stored; none is a refusal
	}{
		"no room for the second copy":        {`require ["fileinto","copy","mailbox"]; fileinto :copy :create "Quota";`, 4096, 0, 0},
		"room for both copies":               {`require ["fileinto","copy","mailbox"]; fileinto :copy :create "Quota";`, 8192, 1, 1},
		"one mailbox under several names":    {`require ["fileinto","mailbox"]; fileinto :create "Quota"; fileinto :create "quota";`, 4096, 0, 1},
		"INBOX in place of missing folders":  {`require ["fileinto"]; fileinto "Missing"; fileinto "Gone"; keep;`, 4096, 1, 0},
		"no room for the added header":       {`require ["editheader"]; ` + longHeaders + `keep;`, 4096, 0, 0},
		"room for the added header":          {`require ["editheader"]; ` + longHeaders + `keep;`, 8192, 1, 0},
		"no room for two copies with header": {`require ["editheader","fileinto","copy","mailbox"]; ` + longHeaders + `fileinto :copy :create "Quota";`, 8192, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			rdb := common.SetupTestDatabase(t)
			account := common.CreateTestAccount(t, rdb)
			ctx := context.Background()
			accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
			if err != nil {
				t.Fatal(err)
			}
			setActiveSieveScript(t, rdb, accountID, tt.script)
			rdb.SetQuotaEnforcement(true)
			if err := rdb.SetAccountStorageQuotaWithRetry(ctx, account.Email, &tt.limit); err != nil {
				t.Fatal(err)
			}
			addr, _ := startTestLMTPServerWithOptions(t, rdb, lmtpserver.LMTPServerOptions{
				SieveExtensions: sieveengine.EffectiveExtensions(append(slices.Clone(sieveengine.DefaultSieveExtensions), "editheader"))})

			want := "250"
			if tt.inbox+tt.folder == 0 {
				want = "452 4.2.2"
			}
			if reply := quotaDelivery(t, addr, account.Email, bodySize); !strings.HasPrefix(reply, want) {
				t.Errorf("reply %q, want %s", reply, want)
			}
			inbox, folder := countInMailbox(t, rdb, accountID, "INBOX"), countInMailbox(t, rdb, accountID, "Quota")
			if inbox != tt.inbox || folder != tt.folder {
				t.Errorf("%d copies in INBOX and %d in the folder, want %d and %d", inbox, folder, tt.inbox, tt.folder)
			}
			if quota, err := rdb.GetAccountQuotaWithRetry(ctx, accountID); err != nil || quota.StorageUsed > tt.limit {
				t.Errorf("quota %+v (%v), limit %d", quota, err, tt.limit)
			}
			if want == "452 4.2.2" && len(ownMailboxNames(t, rdb, accountID, "Quota")) != 0 {
				t.Error("a refused delivery created a mailbox")
			}
		})
	}
}

// The sender tries a refused message again, and the script runs again: a refusal must not
// have sent a vacation reply.
func TestLMTP_StorageQuotaRefusesBeforeVacationReply(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	rdb := common.SetupTestDatabase(t)
	account := common.CreateTestAccount(t, rdb)
	ctx := context.Background()
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	if err != nil {
		t.Fatal(err)
	}
	setActiveSieveScript(t, rdb, accountID, `require ["vacation","fileinto","copy","mailbox"]; vacation :days 1 "I am away."; fileinto :copy :create "Quota";`)
	rdb.SetQuotaEnforcement(true)
	relay := &captureRelayQueue{}
	addr, _ := startTestLMTPServerWithOptions(t, rdb, lmtpserver.LMTPServerOptions{RelayQueue: relay})
	for _, tt := range []struct {
		limit   int64
		want    string
		replies int
	}{
		{4096, "452 4.2.2", 0},
		{8192, "250", 1},
	} {
		if err := rdb.SetAccountStorageQuotaWithRetry(ctx, account.Email, &tt.limit); err != nil {
			t.Fatal(err)
		}
		const sender = "sender@example.com"
		reply := deliverLMTPRaw(t, addr, sender, account.Email, strings.Join([]string{
			"From: " + sender, "To: " + account.Email, "Subject: quota",
			fmt.Sprintf("Message-ID: <%d@example.com>", common.GetTimestamp()), "", strings.Repeat("x", 2500)}, "\r\n"))
		if !strings.HasPrefix(reply, tt.want) {
			t.Errorf("limit %d: reply %q, want %s", tt.limit, reply, tt.want)
		}
		if n := len(relay.items()); n != tt.replies {
			t.Errorf("limit %d: %d replies sent, want %d", tt.limit, n, tt.replies)
		}
	}
}

// A redirect that fails keeps the message in INBOX, which takes room as any other copy does,
// with the header fields the script added. A refusal sends no vacation reply.
func TestLMTP_StorageQuotaCountsFailedRedirect(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	rdb := common.SetupTestDatabase(t)
	ctx := context.Background()
	rdb.SetQuotaEnforcement(true)
	const target = "fwd@example.org"
	script := `require ["editheader","vacation"]; vacation :days 1 "I am away."; ` +
		strings.Repeat(`addheader "X-Quota" "`+strings.Repeat("x", 700)+`"; `, 4) + `redirect "` + target + `";`

	for _, tt := range []struct {
		name   string
		refuse string // when the relay queue refuses the redirect
		limit  int64
		want   string
		relay  string // what goes to the relay
		stored bool
	}{
		{"refused at hold without room", "hold", 4096, "452 4.2.2", "", false},
		{"refused at commit without room", "commit", 4096, "452 4.2.2", "", false},
		{"refused at hold with room", "hold", 16384, "250", "vacation", true},
		{"refused at commit with room", "commit", 16384, "250", "vacation", true},
		{"relayed without room", "", 4096, "250", "redirect vacation", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			account := common.CreateTestAccount(t, rdb)
			accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
			if err != nil {
				t.Fatal(err)
			}
			if err := rdb.SetAccountStorageQuotaWithRetry(ctx, account.Email, &tt.limit); err != nil {
				t.Fatal(err)
			}
			setActiveSieveScript(t, rdb, accountID, script)
			captured := &captureRelayQueue{}
			opts := lmtpserver.LMTPServerOptions{RelayQueue: captured,
				SieveExtensions: sieveengine.EffectiveExtensions(append(slices.Clone(sieveengine.DefaultSieveExtensions), "editheader"))}
			switch tt.refuse {
			case "hold":
				refusing := &refusingRelayQueue{refuse: target}
				captured, opts.RelayQueue = &refusing.captureRelayQueue, refusing
			case "commit":
				refusing := &commitRefusingRelayQueue{refuse: target}
				captured, opts.RelayQueue = &refusing.captureRelayQueue, refusing
			}
			addr, _ := startTestLMTPServerWithOptions(t, rdb, opts)

			const sender = "sender@example.com"
			reply := deliverLMTPRaw(t, addr, sender, account.Email, strings.Join([]string{
				"From: " + sender, "To: " + account.Email, "Subject: quota",
				fmt.Sprintf("Message-ID: <%d@example.com>", common.GetTimestamp()), "", strings.Repeat("x", 2500)}, "\r\n"))
			if !strings.HasPrefix(reply, tt.want) {
				t.Errorf("reply %q, want %s", reply, tt.want)
			}
			var relayed []string
			for _, item := range captured.items() {
				relayed = append(relayed, item.msgType)
			}
			slices.Sort(relayed)
			if got := strings.Join(relayed, " "); got != tt.relay {
				t.Errorf("sent to the relay: %q, want %q", got, tt.relay)
			}
			quota, err := rdb.GetAccountQuotaByEmailWithRetry(ctx, account.Email)
			if err != nil {
				t.Fatal(err)
			}
			if stored := quota.StorageUsed > 0; stored != tt.stored {
				t.Errorf("%d bytes stored, want stored=%v", quota.StorageUsed, tt.stored)
			}
		})
	}
}

// Two shared mailboxes of one owner, who has room for one copy only: the second copy is kept
// in the recipient's INBOX, and counts towards their quota.
func TestLMTP_FileintoTwoSharedMailboxesOfOneOwner(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	imapSrv, account := common.SetupIMAPServer(t)
	defer imapSrv.Close()
	rdb := imapSrv.ResilientDB
	ctx := context.Background()
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	if err != nil {
		t.Fatal(err)
	}
	first := fmt.Sprintf("Shared/QuotaA-%d", common.GetTimestamp())
	second := fmt.Sprintf("Shared/QuotaB-%d", common.GetTimestamp())
	ownerID := createSharedMailbox(t, imapSrv, account.Email, first, "lri")
	owner, err := rdb.GetPrimaryEmailForAccountWithRetry(ctx, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	c, err := imapclient.DialInsecure(imapSrv.Address, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(owner.FullAddress(), "owner-pass-123").Wait(); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(second, nil).Wait(); err != nil {
		t.Fatal(err)
	}
	_ = c.Logout()
	if err := rdb.GrantMailboxAccessByIdentifierWithRetry(ctx, ownerID, account.Email, second, "lri"); err != nil {
		t.Fatal(err)
	}
	setActiveSieveScript(t, rdb, accountID, fmt.Sprintf("require \"fileinto\"; fileinto %q; fileinto %q;", first, second))

	rdb.SetQuotaEnforcement(true)
	addr := startTestLMTPServer(t, rdb)
	setQuota := func(account int64, quota int64) {
		t.Helper()
		if _, err := rdb.ExecWithRetry(ctx, "UPDATE accounts SET storage_quota = $2 WHERE id = $1", account, quota); err != nil {
			t.Fatal(err)
		}
	}
	setQuota(ownerID, 4096)
	if reply := quotaDelivery(t, addr, account.Email, 2500); !strings.HasPrefix(reply, "250") {
		t.Fatalf("delivery refused: %q", reply)
	}
	a, b, inbox := countInMailbox(t, rdb, ownerID, first), countInMailbox(t, rdb, ownerID, second), countInMailbox(t, rdb, accountID, "INBOX")
	if a != 1 || b != 0 || inbox != 1 {
		t.Errorf("%d and %d copies in the shared mailboxes and %d in INBOX, want 1, 0 and 1", a, b, inbox)
	}
}
