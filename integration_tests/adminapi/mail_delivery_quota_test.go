//go:build integration

package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/integration_tests/common"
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
