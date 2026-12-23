package imap

import (
	"testing"

	"github.com/migadu/sora/db"
)

func TestFirstUnseenCacheSnapshot(t *testing.T) {
	var c firstUnseenCache
	s := db.MailboxSummary{StatsVersion: 7, HighestModSeq: 11, NumMessages: 5, UnseenCount: 2}
	c.store(1, s, 3)
	if seq, ok := c.load(1, s); !ok || seq != 3 {
		t.Fatal("unchanged snapshot missed")
	}
	newer := s
	newer.StatsVersion++
	if _, ok := c.load(1, newer); ok {
		t.Fatal("reused sequence after a flag swap with unchanged counts and modseq")
	}
	c.store(1, newer, 2)
	if _, ok := c.load(1, s); ok {
		t.Fatal("older snapshot saw a newer result")
	}
	c.store(1+int64(len(c)), s, 4)
	if _, ok := c.load(1, s); ok {
		t.Fatal("reused another mailbox's sequence")
	}
}
