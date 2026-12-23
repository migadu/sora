package imap

import (
	"sync/atomic"
	"time"

	"github.com/migadu/sora/db"
)

// Cap reuse even if PostgreSQL eventually recycles a transaction ID.
const firstUnseenTTL = 5 * time.Minute

// Bound memory per server. Collisions and out-of-order SELECT completions
// only cause misses. Each SELECT checks its own snapshot's summary, including
// the transaction that last wrote mailbox_stats, before reusing a sequence.
type firstUnseenCache [16384]atomic.Pointer[firstUnseenEntry]

type firstUnseenEntry struct {
	mailboxID int64
	summary   db.MailboxSummary
	seq       uint32
	expiresAt time.Time
}

func (c *firstUnseenCache) load(id int64, summary db.MailboxSummary) (uint32, bool) {
	e := c[uint64(id)%uint64(len(c))].Load()
	if e == nil || e.mailboxID != id || e.summary != summary || !time.Now().Before(e.expiresAt) {
		return 0, false
	}
	return e.seq, true
}

func (c *firstUnseenCache) store(id int64, summary db.MailboxSummary, seq uint32) {
	if summary.StatsVersion == 0 || seq == 0 {
		return
	}
	c[uint64(id)%uint64(len(c))].Store(&firstUnseenEntry{
		mailboxID: id, summary: summary, seq: seq, expiresAt: time.Now().Add(firstUnseenTTL),
	})
}
