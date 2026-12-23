//go:build integration

package delivery_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/stretchr/testify/require"
)

// A Sieve copy filed into a shared mailbox has an upload of its own, under the owner's
// key. When the script's first mailbox already had the message, the delivery ended
// without telling the uploader, so the copy waited for its next poll. (The uploader of
// this test uploads when it is told to, and only then.)
func TestDelivery_StoredCopyIsUploadedWhenTheMessageIsADuplicate(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	imapSrv, contributor, fake := common.SetupIMAPServerWithRealS3(t)
	defer imapSrv.Close()
	rdb := imapSrv.ResilientDB
	ctx := context.Background()

	ownerEmail := fmt.Sprintf("owner-%d@%s", common.GetTimestamp(), strings.Split(contributor.Email, "@")[1])
	const ownerPassword = "owner-pass-123"
	_, err := rdb.CreateAccountWithRetry(ctx, db.CreateAccountRequest{
		Email: ownerEmail, Password: ownerPassword, HashType: "bcrypt", IsPrimary: true,
	})
	require.NoError(t, err)
	shared := fmt.Sprintf("Shared/COPYNOTIFY-%d", common.GetTimestamp())
	oc, err := imapclient.DialInsecure(imapSrv.Address, nil)
	require.NoError(t, err)
	defer oc.Logout()
	require.NoError(t, oc.Login(ownerEmail, ownerPassword).Wait())
	require.NoError(t, oc.Create(shared, nil).Wait())
	ownerID, err := rdb.GetAccountIDByAddressWithRetry(ctx, ownerEmail)
	require.NoError(t, err)
	contributorID, err := rdb.GetAccountIDByAddressWithRetry(ctx, contributor.Email)
	require.NoError(t, err)
	require.NoError(t, rdb.GrantMailboxAccessByIdentifierWithRetry(ctx, ownerID, contributor.Email, shared, "lri"))

	dctx := newSieveDeliveryContext(t, rdb, fake, contributorID,
		"require \"fileinto\";\r\nfileinto \"Archive\";\r\n")
	recipient := newSelfRecipient(t, contributorID, contributor.Email)
	marker := fmt.Sprintf("copy-notify-%d", common.GetTimestamp())
	msg := []byte("From: sender@example.com\r\nTo: " + contributor.Email +
		"\r\nSubject: " + marker + "\r\nMessage-ID: <" + marker + "@example.com>\r\n\r\nbody\r\n")

	first, err := dctx.DeliverMessage(recipient, msg)
	require.NoError(t, err)
	require.Equal(t, "Archive", first.MailboxName)

	// The same message again, now with a script that also files into the shared mailbox.
	script, err := rdb.CreateScriptWithRetry(ctx, contributorID, "shared",
		fmt.Sprintf("require \"fileinto\";\r\nfileinto \"Archive\";\r\nfileinto \"%s\";\r\n", shared))
	require.NoError(t, err)
	require.NoError(t, rdb.SetScriptActiveWithRetry(ctx, script.ID, contributorID, true))
	second, err := dctx.DeliverMessage(recipient, msg)
	require.NoError(t, err)
	require.True(t, second.Success)
	require.Equal(t, "Archive", second.MailboxName, "the message in Archive must be the one the delivery ends with")
	require.Equal(t, first.MessageUID, second.MessageUID)

	var uploaded bool
	require.NoError(t, rdb.QueryRowWithRetry(ctx, `
		SELECT m.uploaded FROM messages m JOIN mailboxes mb ON m.mailbox_id = mb.id
		WHERE mb.account_id = $1 AND mb.name = $2 AND m.expunged_at IS NULL`, ownerID, shared).Scan(&uploaded),
		"the copy must be in the shared mailbox")
	require.True(t, uploaded, "the uploader was not told about the stored copy")
}
