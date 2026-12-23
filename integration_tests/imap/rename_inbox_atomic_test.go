//go:build integration

package imap_test

import (
	"context"
	"testing"

	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/integration_tests/common"
)

// RENAME INBOX creates a mailbox and moves the messages into it. The two used to be
// separate transactions: when the move failed, the empty mailbox stayed, and every
// further attempt was refused because it existed.
func TestRenameINBOX_FailedMoveLeavesNoMailbox(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	server, account := common.SetupIMAPServer(t)
	defer server.Close()
	ctx := context.Background()
	rdb := server.ResilientDB

	c, err := imapclient.DialInsecure(server.Address, nil)
	if err != nil {
		t.Fatalf("Failed to connect: %v", err)
	}
	defer c.Logout()
	if err := c.Login(account.Email, account.Password).Wait(); err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	for range 3 {
		appendCmd := c.Append("INBOX", int64(len(testMessage)), nil)
		if _, err := appendCmd.Write([]byte(testMessage)); err != nil {
			t.Fatalf("APPEND: %v", err)
		}
		if err := appendCmd.Close(); err != nil {
			t.Fatalf("APPEND: %v", err)
		}
		if _, err := appendCmd.Wait(); err != nil {
			t.Fatalf("APPEND: %v", err)
		}
	}
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	if err != nil {
		t.Fatalf("Look up account: %v", err)
	}
	inbox, err := rdb.GetMailboxByNameWithRetry(ctx, accountID, "INBOX")
	if err != nil {
		t.Fatalf("Look up INBOX: %v", err)
	}

	// A message that another account owns makes the move fail.
	other := common.CreateTestAccount(t, rdb)
	otherID, err := rdb.GetAccountIDByAddressWithRetry(ctx, other.Email)
	if err != nil {
		t.Fatalf("Look up the other account: %v", err)
	}
	setOwner := func(owner int64) {
		t.Helper()
		if _, err := rdb.ExecWithRetry(ctx, `UPDATE messages SET account_id = $1 WHERE mailbox_id = $2 AND expunged_at IS NULL`, owner, inbox.ID); err != nil {
			t.Fatalf("Set message owner: %v", err)
		}
	}
	setOwner(otherID)
	if err := c.Rename("INBOX", "Saved", nil).Wait(); err == nil {
		t.Fatal("RENAME INBOX succeeded although the messages could not be moved")
	}
	if found, err := c.List("", "Saved", nil).Collect(); err != nil || len(found) != 0 {
		t.Errorf("the failed RENAME left the mailbox Saved behind: %v, %v", found, err)
	}

	// With the cause gone, the same command works.
	setOwner(accountID)
	if err := c.Rename("INBOX", "Saved", nil).Wait(); err != nil {
		t.Fatalf("RENAME INBOX after a failed one: %v", err)
	}
	for name, want := range map[string]uint32{"Saved": 1, "INBOX": 0} {
		selected, err := c.Select(name, nil).Wait()
		if err != nil {
			t.Fatalf("SELECT %s: %v", name, err)
		}
		if selected.NumMessages != want {
			t.Errorf("%s has %d messages, want %d", name, selected.NumMessages, want)
		}
	}
}

// A new mailbox below INBOX locks INBOX as its parent while the rename empties it.
func TestRenameINBOX_IntoItself(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	server, account := common.SetupIMAPServer(t)
	defer server.Close()
	c, err := imapclient.DialInsecure(server.Address, nil)
	if err != nil {
		t.Fatalf("Failed to connect: %v", err)
	}
	defer c.Logout()
	if err := c.Login(account.Email, account.Password).Wait(); err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	appendCmd := c.Append("INBOX", int64(len(testMessage)), nil)
	if _, err := appendCmd.Write([]byte(testMessage)); err != nil {
		t.Fatalf("APPEND: %v", err)
	}
	if err := appendCmd.Close(); err != nil {
		t.Fatalf("APPEND: %v", err)
	}
	if _, err := appendCmd.Wait(); err != nil {
		t.Fatalf("APPEND: %v", err)
	}
	if err := c.Rename("INBOX", "INBOX/Old", nil).Wait(); err != nil {
		t.Fatalf("RENAME INBOX INBOX/Old: %v", err)
	}
	selected, err := c.Select("INBOX/Old", nil).Wait()
	if err != nil {
		t.Fatalf("SELECT INBOX/Old: %v", err)
	}
	if selected.NumMessages != 1 {
		t.Errorf("INBOX/Old has %d messages, want 1", selected.NumMessages)
	}
}
