package imap

import (
	"testing"
	"testing/synctest"
	"time"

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

func TestFirstUnseenCacheExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c firstUnseenCache
		s := db.MailboxSummary{StatsVersion: 7, NumMessages: 2, UnseenCount: 1}
		c.store(1, s, 2)
		time.Sleep(firstUnseenTTL - time.Nanosecond)
		if seq, ok := c.load(1, s); !ok || seq != 2 {
			t.Fatal("entry expired early")
		}
		time.Sleep(time.Nanosecond)
		if _, ok := c.load(1, s); ok {
			t.Fatal("a hit extended the original expiration")
		}
		c.store(1, s, 1)
		if seq, ok := c.load(1, s); !ok || seq != 1 {
			t.Fatal("fresh result unavailable after expiration")
		}
	})
}
