//go:build integration

package lmtp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/server/lmtp"
	"github.com/stretchr/testify/require"
)

// If the Sieve destination is deleted during delivery, the sender still
// owns the message. Defer it and let a retry resolve the destination anew.
func TestLMTP_DestinationDeletedDuringDelivery(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	ctx := context.Background()
	rdb := common.SetupTestDatabase(t)
	srv, account := common.SetupLMTPServerWithDatabase(t, rdb, lmtp.LMTPServerOptions{})
	defer srv.Close()
	id, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	require.NoError(t, err)
	require.NoError(t, rdb.CreateMailboxWithRetry(ctx, id, "Projects", nil))
	setActiveSieveScript(t, rdb, id, `require ["fileinto"]; fileinto "Projects";`)
	box, err := rdb.GetMailboxByNameWithRetry(ctx, id, "Projects")
	require.NoError(t, err)

	client := startDataTransfer(t, srv, account)
	d := rdb.GetDatabase()
	tx, err := d.GetWritePool().Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	require.NoError(t, d.SoftDeleteMailbox(ctx, tx, box.ID, id))
	message := storeReplyMessage(account, "delete")
	require.NoError(t, client.SendCommand(message+"\r\n."))
	waitBlockedBy(t, rdb, int(tx.Conn().PgConn().PID()))
	require.NoError(t, tx.Commit(ctx))
	reply, err := client.ReadResponse()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(reply, "451 "), "delivery reply: %s", reply)

	require.NoError(t, rdb.CreateMailboxWithRetry(ctx, id, "Projects", nil))
	retry := deliverLMTPRaw(t, srv.Address, "sender@example.org", account.Email, message)
	require.True(t, strings.HasPrefix(retry, "250 "), "retry reply: %s", retry)
	var delivered int
	require.NoError(t, rdb.QueryRowWithRetry(ctx, `
		SELECT count(*) FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
		WHERE b.account_id = $1 AND b.name = 'Projects' AND b.deleted_at IS NULL AND m.expunged_at IS NULL`, id).Scan(&delivered))
	require.Equal(t, 1, delivered)
}
