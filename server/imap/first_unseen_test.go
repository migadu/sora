package imap

import (
	"testing"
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
	var c firstUnseenCache
	s := db.MailboxSummary{StatsVersion: 7, NumMessages: 2, UnseenCount: 1}
	before := time.Now()
	c.store(1, s, 2)
	e := c[1].Load()
	expiresAt := e.expiresAt
	if expiresAt.Before(before.Add(firstUnseenTTL)) || expiresAt.After(time.Now().Add(firstUnseenTTL)) {
		t.Fatalf("entry expires at %v, want %v after it was stored", expiresAt, firstUnseenTTL)
	}
	if seq, ok := c.load(1, s); !ok || seq != 2 {
		t.Fatal("entry expired early")
	}
	if !c[1].Load().expiresAt.Equal(expiresAt) {
		t.Fatal("a hit extended the original expiration")
	}
	// Backdate the entry instead of waiting out the TTL.
	e.expiresAt = time.Now()
	if _, ok := c.load(1, s); ok {
		t.Fatal("reused an expired sequence")
	}
	c.store(1, s, 1)
	if seq, ok := c.load(1, s); !ok || seq != 1 {
		t.Fatal("fresh result unavailable after expiration")
	}
}
