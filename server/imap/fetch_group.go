package imap

import (
	"context"
	"errors"
	"time"

	"github.com/migadu/go-imap"
	"github.com/migadu/go-imap/imapserver"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/server"
)

// A fetchGroup is sent once it holds messages of this size, this many, or has taken this
// long to prepare. The size bounds the session memory it holds, and what is marked as read
// without having arrived when the connection breaks while a group is sent; the socket's own
// buffer hides that much anyway. The time keeps the responses coming when bodies load slowly.
const (
	maxFetchGroupBytes    = 256 << 10
	maxFetchGroupMessages = 100
	maxFetchGroupWait     = 200 * time.Millisecond
)

// fetchGroup answers the messages of a FETCH, in the order they are added. Messages whose
// implicit \Seen it has to set are held for a moment, to set it for several with one write
// rather than one write transaction each.
//
// A message joins the group only when nothing but sending its response can fail any more
// (prepareMessageFetch), and the messages before a failing one are answered before the
// failure is returned. So a FETCH that fails part way has set \Seen on exactly the messages
// it answered (#1222). Setting it for messages not prepared yet would have to be undone on
// failure, which would also clear a \Seen another session set, or found already set, in
// the meantime.
//
// While the client is not known to be waiting for the responses (ClientWaiting), messages are
// marked and answered one by one: only a failing write tells that a client is gone, and none
// but the message being written may then have been marked.
type fetchGroup struct {
	s              *IMAPSession
	w              *imapserver.FetchWriter
	options        *imap.FetchOptions
	mailboxID      int64
	recentAbove    imap.UID
	markSeen       bool // the FETCH implicitly sets \Seen
	tracker        *imapserver.SessionTracker
	preview        *previewRun
	retainSections bool
	oneByOne       bool // answer each message as it is added

	messages []*preparedFetch
	size     int
	started  time.Time // when preparing the first of messages began
}

// add prepares msg and answers it, now or with a later add or flush. An error is that of
// msg, or of sending the messages before it.
func (g *fetchGroup) add(ctx context.Context, msg *db.Message) error {
	if len(g.messages) > 0 && (g.size+msg.Size > maxFetchGroupBytes || !g.clientWaiting()) {
		if err := g.flush(ctx); err != nil {
			return err
		}
	}
	if len(g.messages) == 0 {
		g.started = time.Now()
	}
	p, err := g.s.prepareMessageFetch(ctx, msg, g.options, g.retainSections)
	if err != nil && len(g.messages) > 0 {
		if flushErr := g.flush(ctx); flushErr != nil {
			return flushErr
		}
		// The memory the group held may be what was missing.
		var refused *imap.Error
		if errors.As(err, &refused) && refused.Text == sessionMemoryBusyText {
			p, err = g.s.prepareMessageFetch(ctx, msg, g.options, g.retainSections)
		}
	}
	if err != nil {
		return err
	}

	g.messages = append(g.messages, p)
	g.size += p.size()
	setsSeen := g.markSeen && !db.ContainsFlag(msg.BitwiseFlags, db.FlagSeen)
	if g.oneByOne || (len(g.messages) == 1 && !setsSeen) || len(g.messages) >= maxFetchGroupMessages ||
		g.size >= maxFetchGroupBytes || time.Since(g.started) >= maxFetchGroupWait {
		return g.flush(ctx)
	}
	return nil
}

func (g *fetchGroup) clientWaiting() bool {
	return g.s.conn != nil && server.ClientWaiting(g.s.conn.NetConn())
}

// flush sets the implicit \Seen of the messages held and writes their responses.
func (g *fetchGroup) flush(ctx context.Context) error {
	defer g.release()
	if len(g.messages) > 1 && !g.clientWaiting() {
		for i := range g.messages {
			if err := g.answer(ctx, g.messages[i:i+1]); err != nil {
				return err
			}
		}
		return nil
	}
	return g.answer(ctx, g.messages)
}

// answer sets the implicit \Seen of messages with one write, and writes their responses.
func (g *fetchGroup) answer(ctx context.Context, messages []*preparedFetch) error {
	if len(messages) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var changed map[imap.UID]bool
	var seenAnswer *implicitSeenAnswer
	if g.markSeen {
		changed, seenAnswer = g.s.setImplicitSeen(ctx, messages, g.mailboxID, g.tracker)
		if seenAnswer != nil {
			defer seenAnswer.release()
		}
	}
	// ctx is not checked between these: they are \Seen now, so they are sent if they can be.
	for _, p := range messages {
		options, answer := g.options, (*implicitSeenAnswer)(nil)
		if changed[p.msg.UID] {
			options, answer = g.s.fetchOptionsForImplicitSeen(options, true), seenAnswer
		}
		if err := g.s.writeMessageFetchData(ctx, g.w, p, options, g.mailboxID, g.recentAbove, answer, g.preview); err != nil {
			return err
		}
		p.release(g.s)
	}
	return nil
}

// release gives back what the group holds, and empties it.
func (g *fetchGroup) release() {
	for _, p := range g.messages {
		p.release(g.s)
	}
	g.messages, g.size = nil, 0
}
