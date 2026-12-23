//go:build integration

package imap_test

import (
	"fmt"
	"sync"
	"testing"

	"github.com/migadu/go-imap"
	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/integration_tests/common"
)

// Sessions that append messages with one Message-ID to one mailbox at the same time:
// the versions of a draft are all kept, and identical copies are kept once. Every
// APPEND is answered with the UID the message has in the mailbox, never with 0
// (RFC 4315 section 4: a uniqueid is an nz-number).
func TestIMAP_AppendSharedMessageID(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	server, account := common.SetupIMAPServer(t)
	defer server.Close()

	const sessions = 6
	clients := make([]*imapclient.Client, sessions)
	for i := range clients {
		c, err := imapclient.DialInsecure(server.Address, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Logout()
		if err := c.Login(account.Email, account.Password).Wait(); err != nil {
			t.Fatalf("login: %v", err)
		}
		clients[i] = c
	}

	appendAll := func(t *testing.T, mailbox string, message func(i int) string) map[imap.UID]int {
		t.Helper()
		uids := make([]imap.UID, sessions)
		errs := make([]error, sessions)
		var wg sync.WaitGroup
		for i, c := range clients {
			wg.Add(1)
			go func() {
				defer wg.Done()
				body := message(i)
				cmd := c.Append(mailbox, int64(len(body)), nil)
				if _, errs[i] = cmd.Write([]byte(body)); errs[i] != nil {
					return
				}
				if errs[i] = cmd.Close(); errs[i] != nil {
					return
				}
				data, err := cmd.Wait()
				if err != nil {
					errs[i] = err
					return
				}
				uids[i] = data.UID
			}()
		}
		wg.Wait()

		answered := make(map[imap.UID]int)
		for i, err := range errs {
			if err != nil {
				t.Fatalf("APPEND %d: %v", i, err)
			}
			if uids[i] == 0 {
				t.Errorf("APPEND %d was answered with APPENDUID 0", i)
			}
			answered[uids[i]]++
		}
		selected, err := clients[0].Select(mailbox, nil).Wait()
		if err != nil {
			t.Fatalf("select: %v", err)
		}
		if int(selected.NumMessages) != len(answered) {
			t.Errorf("%s holds %d messages, but the answers name %d", mailbox, selected.NumMessages, len(answered))
		}
		return answered
	}

	t.Run("different content", func(t *testing.T) {
		answered := appendAll(t, "Drafts", func(i int) string {
			return fmt.Sprintf("Message-ID: <shared-draft@example.com>\r\nSubject: Draft\r\n\r\nVersion %d\r\n", i)
		})
		if len(answered) != sessions {
			t.Errorf("%d versions of a draft got %d UIDs, want one each", sessions, len(answered))
		}
	})

	t.Run("identical content", func(t *testing.T) {
		answered := appendAll(t, "Sent", func(int) string {
			return "Message-ID: <shared-copy@example.com>\r\nSubject: Copy\r\n\r\nThe same bytes\r\n"
		})
		if len(answered) != 1 {
			t.Errorf("identical copies got UIDs %v, want one UID", answered)
		}
	})
}
