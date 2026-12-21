//go:build integration

package imap

import (
	"context"
	"testing"

	"github.com/migadu/go-imap"
	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/stretchr/testify/require"
)

// A destination lost during a command gets the same TRYCREATE as a destination
// missing at lookup. A successful COPY can make a client delete its source.
func TestWriteDestinationDeletedDuringCommand(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	server, account := common.SetupIMAPServer(t)
	defer server.Close()
	ctx := context.Background()
	d := server.ResilientDB.GetDatabase()
	id, err := d.GetAccountIDByAddress(ctx, account.Email)
	require.NoError(t, err)
	c, err := imapclient.DialInsecure(server.Address, nil)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.Login(account.Email, account.Password).Wait())
	appendTo(t, c, "INBOX", "Source", "Keep this message")
	_, err = c.Select("INBOX", nil).Wait()
	require.NoError(t, err)

	for _, op := range []string{"APPEND", "COPY", "MOVE"} {
		t.Run(op, func(t *testing.T) {
			dest := "Destination-" + op
			require.NoError(t, c.Create(dest, nil).Wait())
			box, err := d.GetMailboxByName(ctx, id, dest)
			require.NoError(t, err)
			hold := holdMailboxRow(t, server, id, dest)
			require.NoError(t, d.SoftDeleteMailbox(ctx, hold.tx, box.ID, id))

			var wait func() error
			switch op {
			case "APPEND":
				const body = "From: a@example.com\r\nSubject: delivery\r\n\r\nbody\r\n"
				cmd := c.Append(dest, int64(len(body)), nil)
				_, err := cmd.Write([]byte(body))
				require.NoError(t, err)
				require.NoError(t, cmd.Close())
				wait = func() error { _, err := cmd.Wait(); return err }
			case "COPY":
				cmd := c.Copy(imap.SeqSetNum(1), dest)
				wait = func() error { _, err := cmd.Wait(); return err }
			case "MOVE":
				cmd := c.Move(imap.SeqSetNum(1), dest)
				wait = func() error { _, err := cmd.Wait(); return err }
			}
			hold.waitBlocked(t)
			require.NoError(t, hold.tx.Commit(ctx))
			var refusal *imap.Error
			require.ErrorAs(t, wait(), &refusal)
			require.Equal(t, imap.StatusResponseTypeNo, refusal.Type)
			require.Equal(t, imap.ResponseCodeTryCreate, refusal.Code)
		})
	}
}
