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
