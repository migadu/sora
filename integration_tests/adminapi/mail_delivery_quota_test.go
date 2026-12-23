//go:build integration

package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/server/adminapi"
	"github.com/migadu/sora/server/sieveengine"
)

// With [quota] enforce, HTTP delivery refuses a message the recipient has no room for with
// a 503, so that the caller retries, as an MTA does after LMTP's 452.
func TestAdminAPI_DeliverMail_StorageQuota(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	server, _ := setupHTTPAPIServerWithUploader(t)
	defer server.Close()
	ctx := context.Background()
	email := fmt.Sprintf("apiquota-%d@example.com", time.Now().UnixNano())
	createDeliveryAccount(t, server, email)
	limit := int64(1024)
	if err := server.rdb.SetAccountStorageQuotaWithRetry(ctx, email, &limit); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		enforce bool
		want    int
	}{
		{true, http.StatusServiceUnavailable},
		{false, http.StatusOK},
	} {
		server.rdb.SetQuotaEnforcement(tt.enforce)
		resp, body := server.makeRequest(t, "POST", "/admin/mail/deliver", map[string]any{
			"recipients": []string{email},
			"from":       "sender@example.com",
			"message":    "Subject: quota\r\n\r\n" + strings.Repeat("x", 2000) + "\r\n",
		})
		if resp.StatusCode != tt.want {
			t.Errorf("enforce=%v: %d %s, want %d", tt.enforce, resp.StatusCode, body, tt.want)
		}
		if refused := strings.Contains(string(body), "storage quota exceeded"); refused != tt.enforce {
			t.Errorf("enforce=%v: answer %s", tt.enforce, body)
		}
	}
}

// What the recipient's Sieve script stores has to fit, as over LMTP: every copy, with the
// header fields it adds. Otherwise nothing is stored, and the caller tries again.
func TestAdminAPI_DeliverMail_StorageQuotaCountsWhatSieveStores(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	server, _ := setupHTTPAPIServerWithUploader(t, append(slices.Clone(sieveengine.DefaultSieveExtensions), "editheader")...)
	defer server.Close()
	server.rdb.SetQuotaEnforcement(true)
	ctx := context.Background()

	for name, script := range map[string]string{
		"copies": `require ["fileinto","copy","mailbox"]; fileinto :copy :create "Quota";`,
		"header": `require ["editheader"]; ` + strings.Repeat(`addheader "X-Quota" "`+strings.Repeat("x", 700)+`"; `, 4) + "keep;",
	} {
		email := fmt.Sprintf("apiquota-%s-%d@example.com", name, time.Now().UnixNano())
		createDeliveryAccount(t, server, email)
		accountID, err := server.rdb.GetAccountIDByAddressWithRetry(ctx, email)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := server.rdb.ExecWithRetry(ctx, `
			INSERT INTO sieve_scripts (account_id, name, script, active, created_at, updated_at)
			VALUES ($1, 'quota', $2, true, NOW(), NOW())`, accountID, script); err != nil {
			t.Fatal(err)
		}
		for _, tt := range []struct {
			limit int64
			want  int
		}{
			{4096, http.StatusServiceUnavailable},
			{8192, http.StatusOK},
		} {
			if err := server.rdb.SetAccountStorageQuotaWithRetry(ctx, email, &tt.limit); err != nil {
				t.Fatal(err)
			}
			resp, body := server.makeRequest(t, "POST", "/admin/mail/deliver", map[string]any{
				"recipients": []string{email},
				"from":       "sender@example.com",
				"message":    "Subject: quota\r\n\r\n" + strings.Repeat("x", 2500) + "\r\n",
			})
			if resp.StatusCode != tt.want {
				t.Errorf("%s, limit %d: %d %s, want %d", name, tt.limit, resp.StatusCode, body, tt.want)
			}
			refused := tt.want != http.StatusOK
			if got := strings.Contains(string(body), "Mailbox full (storage quota exceeded)"); got != refused {
				t.Errorf("%s, limit %d: answer %s", name, tt.limit, body)
			}
			quota, err := server.rdb.GetAccountQuotaWithRetry(ctx, accountID)
			if err != nil || refused != (quota.StorageUsed == 0) || quota.StorageUsed > tt.limit {
				t.Errorf("%s, limit %d: quota %+v, %v", name, tt.limit, quota, err)
			}
		}
	}
}

// failingRedirectQueue takes a vacation reply, but refuses a redirect when it is to be held
// ("hold") or, as the disk queue does when its rename fails, only on commit ("commit").
type failingRedirectQueue struct {
	captureRelayQueue
	refuse string
}

func (q *failingRedirectQueue) Hold(from, to, messageType string, messageBytes []byte) (func() error, func(), error) {
	err := fmt.Errorf("relay queue refused %s", to)
	switch q.refuse {
	case "hold":
		return nil, nil, err
	case "commit":
		return func() error { return err }, func() {}, nil
	}
	return q.captureRelayQueue.Hold(from, to, messageType, messageBytes)
}

// A redirect that fails keeps the message in INBOX, which takes room as any other copy does,
// with the header fields the script added. A refusal sends no vacation reply.
func TestAdminAPI_DeliverMail_StorageQuotaCountsFailedRedirect(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	ctx := context.Background()
	script := `require ["editheader","vacation"]; vacation :days 1 "I am away."; ` +
		strings.Repeat(`addheader "X-Quota" "`+strings.Repeat("x", 700)+`"; `, 4) + `redirect "fwd@example.org";`

	for _, tt := range []struct {
		name   string
		refuse string // when the relay queue refuses the redirect
		limit  int64
		want   int
		relay  string // what goes to the relay
		stored bool
	}{
		{"refused at hold without room", "hold", 4096, http.StatusServiceUnavailable, "", false},
		{"refused at commit without room", "commit", 4096, http.StatusServiceUnavailable, "", false},
		{"refused at hold with room", "hold", 16384, http.StatusOK, "vacation", true},
		{"refused at commit with room", "commit", 16384, http.StatusOK, "vacation", true},
		{"relayed without room", "", 4096, http.StatusOK, "redirect vacation", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			queue := &failingRedirectQueue{refuse: tt.refuse}
			server, _ := setupHTTPAPIServerWithOptions(t, func(o *adminapi.ServerOptions) {
				o.RelayQueue = queue
				o.SieveExtensions = append(slices.Clone(sieveengine.DefaultSieveExtensions), "editheader")
			})
			defer server.Close()
			server.rdb.SetQuotaEnforcement(true)
			email := fmt.Sprintf("apiquota-redirect-%d@example.com", time.Now().UnixNano())
			createDeliveryAccount(t, server, email)
			if err := server.rdb.SetAccountStorageQuotaWithRetry(ctx, email, &tt.limit); err != nil {
				t.Fatal(err)
			}
			setActiveScript(t, server, email, script)

			resp, body := server.makeRequest(t, "POST", "/admin/mail/deliver", map[string]any{
				"recipients": []string{email},
				"from":       "sender@example.com",
				"message":    "From: sender@example.com\r\nTo: " + email + "\r\nSubject: quota\r\n\r\n" + strings.Repeat("x", 2500) + "\r\n",
			})
			if resp.StatusCode != tt.want {
				t.Errorf("%d %s, want %d", resp.StatusCode, body, tt.want)
			}
			relayed := queue.enqueued()
			slices.Sort(relayed)
			if got := strings.Join(relayed, " "); got != tt.relay {
				t.Errorf("sent to the relay: %q, want %q", got, tt.relay)
			}
			quota, err := server.rdb.GetAccountQuotaByEmailWithRetry(ctx, email)
			if err != nil {
				t.Fatal(err)
			}
			if stored := quota.StorageUsed > 0; stored != tt.stored {
				t.Errorf("%d bytes stored, want stored=%v", quota.StorageUsed, tt.stored)
			}
		})
	}
}
