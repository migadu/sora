//go:build integration

package imap_test

import (
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/metrics"
	imapServer "github.com/migadu/sora/server/imap"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
)

func seenWrites() int {
	return int(testutil.ToFloat64(metrics.DBQueriesTotal.WithLabelValues("flags_add_batch", "success", "write")))
}

// seenSeqs returns which of the messages 1:n are \Seen.
func seenSeqs(t *testing.T, c *rawIMAP, n int) (seen []int) {
	t.Helper()
	lines, _ := c.do(fmt.Sprintf("FETCH 1:%d (FLAGS)", n))
	for seq := 1; seq <= n; seq++ {
		fetches := fetchResponsesForSeq(lines, seq)
		require.Len(t, fetches, 1, "%q", lines)
		if seenFlagsRe.MatchString(fetches[0]) {
			seen = append(seen, seq)
		}
	}
	return seen
}

func seqRange(from, to int) (seqs []int) {
	for seq := from; seq <= to; seq++ {
		seqs = append(seqs, seq)
	}
	return seqs
}

// A FETCH sets the implicit \Seen of small messages in groups, not with one write
// transaction for each. Every response still carries its own message's new flags, once, and
// the responses keep their order. A message that is \Seen already needs no write.
func TestIMAP_FetchSetsSeenInGroups(t *testing.T) {
	for name, condStore := range map[string]bool{"plain": false, "condstore": true} {
		t.Run(name, func(t *testing.T) {
			common.SkipIfDatabaseUnavailable(t)
			server, owner := common.SetupIMAPServer(t)
			defer server.Close()

			c := dialRawIMAP(t, server.Address)
			c.do(fmt.Sprintf("LOGIN %s %s", owner.Email, owner.Password))
			const n = 30
			for i := range n {
				c.appendMsg("INBOX", binaryDecodeTestMessage(fmt.Sprint("m", i+1), "text/plain", "7bit", fmt.Sprintf("body %d\r\n", i+1)))
			}
			if condStore {
				c.do("ENABLE CONDSTORE")
			}
			c.do("SELECT INBOX")
			c.do(`STORE 3,17 +FLAGS.SILENT (\Seen)`)
			c.do(`STORE 5 +FLAGS.SILENT (\Flagged)`)

			before := seenWrites()
			lines, _ := c.do(fmt.Sprintf("FETCH 1:%d (BODY[TEXT])", n))
			require.LessOrEqual(t, seenWrites()-before, 6, "write transactions for %d messages", n)

			var order []string
			for _, resp := range splitUntaggedResponses(lines) {
				if m := fetchSeqRe.FindStringSubmatch(resp); m != nil {
					order = append(order, m[1])
				}
			}
			var want []string
			for _, seq := range seqRange(1, n) {
				want = append(want, fmt.Sprint(seq))
			}
			require.Equal(t, want, order)
			for _, seq := range seqRange(1, n) {
				resp := fetchResponsesForSeq(lines, seq)[0]
				require.Contains(t, resp, fmt.Sprintf("body %d\r\n", seq))
				if seq == 3 || seq == 17 {
					require.NotContains(t, resp, "FLAGS (", "message %d was \\Seen already", seq)
					continue
				}
				require.Regexp(t, seenFlagsRe, resp)
				require.Equal(t, seq == 5, strings.Contains(resp, `\Flagged`), "message %d: %q", seq, resp)
				require.Equal(t, condStore, strings.Contains(resp, "MODSEQ ("), "message %d: %q", seq, resp)
			}
			noop, _ := c.do("NOOP")
			for _, seq := range seqRange(1, n) {
				require.Empty(t, fetchResponsesForSeq(noop, seq), "\\Seen of message %d echoed: %q", seq, noop)
			}
			require.Equal(t, seqRange(1, n), seenSeqs(t, c, n))

			before = seenWrites()
			c.do(fmt.Sprintf("FETCH 1:%d (BODY[TEXT])", n))
			require.Zero(t, seenWrites()-before, "write transactions for messages that are \\Seen already")
		})
	}
}

// Wherever a FETCH fails, it has answered every message before that one and set \Seen on
// exactly those (#1222), however they were grouped.
func TestIMAP_FetchFailingInAGroupAnswersTheMessagesBeforeIt(t *testing.T) {
	const n = 12
	requireAnswered := func(t *testing.T, c *rawIMAP, command, wantStatus string, answered int) {
		t.Helper()
		lines, tagged := c.read(c.send(command), command)
		require.Contains(t, tagged, wantStatus)
		for _, seq := range seqRange(1, n) {
			fetches := fetchResponsesForSeq(lines, seq)
			if seq > answered {
				require.Empty(t, fetches, "message %d, at or after the failure, was answered: %q", seq, lines)
				continue
			}
			require.Len(t, fetches, 1, "message %d: %q", seq, lines)
			require.Regexp(t, seenFlagsRe, fetches[0])
		}
		noop, _ := c.do("NOOP")
		for _, seq := range seqRange(1, n) {
			require.Empty(t, fetchResponsesForSeq(noop, seq), "message %d after the failed FETCH: %q", seq, noop)
		}
		require.Equal(t, seqRange(1, answered), seenSeqs(t, c, n))
	}

	for _, fails := range []int{1, 2, 7, n} {
		t.Run(fmt.Sprintf("UNKNOWN-CTE at %d", fails), func(t *testing.T) {
			common.SkipIfDatabaseUnavailable(t)
			server, owner := common.SetupIMAPServer(t)
			defer server.Close()
			c := dialRawIMAP(t, server.Address)
			c.do(fmt.Sprintf("LOGIN %s %s", owner.Email, owner.Password))
			for _, seq := range seqRange(1, n) {
				cte := "7bit"
				if seq == fails {
					cte = "x-uuencode"
				}
				c.appendMsg("INBOX", binaryDecodeTestMessage(fmt.Sprint("m", seq), "text/plain", cte, "body\r\n"))
			}
			c.do("SELECT INBOX")
			requireAnswered(t, c, fmt.Sprintf("FETCH 1:%d (BINARY[1])", n), " NO [UNKNOWN-CTE] ", fails-1)
		})
	}

	t.Run("UNAVAILABLE at 7", func(t *testing.T) {
		common.SkipIfDatabaseUnavailable(t)
		server, owner := common.SetupIMAPServer(t)
		defer server.Close()
		c := dialRawIMAP(t, server.Address)
		c.do(fmt.Sprintf("LOGIN %s %s", owner.Email, owner.Password))
		var lost string
		for _, seq := range seqRange(1, n) {
			before := stagedFiles(t, server.UploadPath)
			c.appendMsg("INBOX", binaryDecodeTestMessage(fmt.Sprint("m", seq), "text/plain", "7bit", fmt.Sprintf("body %d\r\n", seq)))
			if seq == 7 {
				for path := range stagedFiles(t, server.UploadPath) {
					if !before[path] {
						lost = path
					}
				}
			}
		}
		server.WaitForUploads(t)
		require.NotEmpty(t, lost, "no staged file for message 7")
		require.NoError(t, os.Remove(lost))
		c.do("SELECT INBOX")
		requireAnswered(t, c, fmt.Sprintf("FETCH 1:%d (BODY[])", n), " NO [UNAVAILABLE] ", 6)
	})
}

// A group holds no more than 256 KB, so a FETCH of large messages still sets \Seen on them
// a few at a time.
func TestIMAP_FetchGroupIsBounded(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	server, owner := common.SetupIMAPServer(t)
	defer server.Close()
	c := dialRawIMAP(t, server.Address)
	c.do(fmt.Sprintf("LOGIN %s %s", owner.Email, owner.Password))
	for _, kb := range []int{100, 100, 100, 100, 300, 100} {
		c.appendMsg("INBOX", messageOfSize(kb<<10))
	}
	c.do("SELECT INBOX")
	before := seenWrites()
	c.do("FETCH 1:6 (BODY[])")
	require.GreaterOrEqual(t, seenWrites()-before, 4, "write transactions for 2, 2, 1 and 1 messages")
	require.Equal(t, seqRange(1, 6), seenSeqs(t, c, 6))
}

// The messages a group holds must not make the session memory budget refuse a message that
// fits it alone: they are sent, which gives their memory back, and the message is tried again.
func TestIMAP_FetchGroupLeavesTheMemoryBudgetToTheNextMessage(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	server, owner := common.SetupIMAPServer(t)
	defer server.Close()
	login := func() *rawIMAP {
		c := dialRawIMAP(t, server.Address)
		c.do(fmt.Sprintf("LOGIN %s %s", owner.Email, owner.Password))
		return c
	}
	c := login()
	const n = 8
	for range n {
		c.appendMsg("INBOX", messageOfSize(40<<10))
	}
	imapSrv, ok := server.Server.(*imapServer.IMAPServer)
	require.True(t, ok, "server.Server is %T", server.Server)
	require.NoError(t, imapSrv.ReloadConfig(config.ServerConfig{
		Limits: &config.ServerLimitsConfig{SessionMemoryLimit: "100kb"},
	}))
	// A body and the copy of its text take 80 KB: with a second body beside them, the
	// budget is exceeded.
	c = login()
	c.do("SELECT INBOX")
	lines, _ := c.do(fmt.Sprintf("FETCH 1:%d (BODY[TEXT])", n))
	for _, seq := range seqRange(1, n) {
		require.Len(t, fetchResponsesForSeq(lines, seq), 1, "message %d", seq)
	}
	require.Equal(t, seqRange(1, n), seenSeqs(t, c, n))
}

// When a client goes away while the bodies are loaded, the messages not sent yet are not
// marked as read as a group.
func TestIMAP_FetchForAClientThatIsGoneDoesNotSetSeenOnTheGroup(t *testing.T) {
	for name, leave := range map[string]func(*net.TCPConn) error{
		"reset": func(c *net.TCPConn) error { return c.SetLinger(0) },
		"close": func(*net.TCPConn) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			common.SkipIfDatabaseUnavailable(t)
			server, owner, fake := common.SetupIMAPServerWithRealS3(t)
			defer server.Close()
			c := dialRawIMAP(t, server.Address)
			c.do(fmt.Sprintf("LOGIN %s %s", owner.Email, owner.Password))
			const n = 10
			for i := range n {
				// Large enough for each response to be written to the socket at once.
				c.appendMsg("INBOX", binaryDecodeTestMessage(fmt.Sprint("m", i), "text/plain", "7bit", strings.Repeat("0123456789abcdef\r\n", 600)))
			}
			server.WaitForUploads(t)
			c.do("SELECT INBOX")
			entered, resume := make(chan struct{}), make(chan struct{})
			var gets atomic.Int32
			fake.OnGet(func(string) {
				if gets.Add(1) == 3 {
					close(entered)
					<-resume
				}
			})
			c.send("FETCH 1:* BODY[]")
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("FETCH did not reach the third body")
			}
			tcp := c.conn.(*net.TCPConn)
			require.NoError(t, leave(tcp))
			require.NoError(t, tcp.Close())
			time.Sleep(50 * time.Millisecond) // for the server's side to learn of it
			close(resume)
			backend := server.Server.(*imapServer.IMAPServer)
			require.Eventually(t, func() bool { return backend.GetTotalConnections() == 0 }, 10*time.Second, 10*time.Millisecond)
			fake.OnGet(nil)

			c = dialRawIMAP(t, server.Address)
			c.do(fmt.Sprintf("LOGIN %s %s", owner.Email, owner.Password))
			c.do("SELECT INBOX")
			// Two can have been sent before the third body was asked for. After a plain close, one
			// more write succeeds before the next one fails.
			require.LessOrEqual(t, len(seenSeqs(t, c, n)), 4, "messages marked as read for a client that was gone")
		})
	}
}

// A client that has closed only its sending side, as a script piping its commands does, or
// sent its next command already, is still answered in full.
func TestIMAP_FetchAnswersAClientThatIsNotWaiting(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)
	server, owner := common.SetupIMAPServer(t)
	defer server.Close()
	c := dialRawIMAP(t, server.Address)
	c.do(fmt.Sprintf("LOGIN %s %s", owner.Email, owner.Password))
	const n = 10
	for i := range n {
		c.appendMsg("INBOX", binaryDecodeTestMessage(fmt.Sprint("m", i), "text/plain", "7bit", "body\r\n"))
	}
	c.do("SELECT INBOX")
	first, second := c.send("FETCH 1:5 (BODY[])"), c.send("FETCH 6:10 (BODY[])")
	require.NoError(t, c.conn.(*net.TCPConn).CloseWrite())
	lines, _ := c.collect(first, "pipelined FETCH")
	more, _ := c.collect(second, "last FETCH of a half-closed client")
	for _, seq := range seqRange(1, n) {
		fetches := fetchResponsesForSeq(append(lines, more...), seq)
		require.Len(t, fetches, 1, "message %d", seq)
		require.Regexp(t, seenFlagsRe, fetches[0])
	}

	c = dialRawIMAP(t, server.Address)
	c.do(fmt.Sprintf("LOGIN %s %s", owner.Email, owner.Password))
	c.do("SELECT INBOX")
	require.Equal(t, seqRange(1, n), seenSeqs(t, c, n))
}
