package imap

import (
	"fmt"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/config"
)

const testJA4 = "t13d1516h2_8daaf6152771_b186095e22b6"

// lateJA4Conn has no fingerprint until ready is set, like a connection whose
// session starts before its TLS handshake is done.
type lateJA4Conn struct{ ready atomic.Bool }

func (c *lateJA4Conn) GetJA4Fingerprint() (string, error) {
	if !c.ready.Load() {
		return "", nil
	}
	return testJA4, nil
}

// newJA4PendingSession returns a session whose connection has no fingerprint
// yet, on a server that takes IDLE from clients named "client-…" and MOVE from
// those with the fingerprint testJA4.
func newJA4PendingSession() (*IMAPSession, *lateJA4Conn) {
	srv := &IMAPServer{
		caps: imap.CapSet{
			imap.CapIMAP4rev1: {},
			imap.CapIdle:      {},
			imap.CapMove:      {},
		},
		capFilters: []ClientCapabilityFilter{
			{
				ClientCapabilityFilter: config.ClientCapabilityFilter{DisableCaps: []string{"IDLE"}},
				clientNameRegexp:       regexp.MustCompile("^client-"),
			},
			{
				ClientCapabilityFilter: config.ClientCapabilityFilter{DisableCaps: []string{"MOVE"}},
				ja4FingerprintRegexps:  []*regexp.Regexp{regexp.MustCompile("^" + testJA4 + "$")},
			},
		},
	}
	conn := &lateJA4Conn{}
	s := &IMAPSession{server: srv}
	s.sessionCaps.Store(srv.caps.Copy())
	var source ja4Source = conn
	s.pendingJA4.Store(&source)
	return s, conn
}

// TestGetCapabilitiesAndSetClientIDConcurrentAccess runs GetCapabilities, which
// the command goroutine and the NOTIFY pump both call, against ID while the TLS
// fingerprint of the connection arrives. It is for the race detector.
func TestGetCapabilitiesAndSetClientIDConcurrentAccess(t *testing.T) {
	s, conn := newJA4PendingSession()

	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for j := range 50 {
				if i == 0 && j == 10 {
					conn.ready.Store(true)
				}
				_ = s.GetCapabilities().Has(imap.CapIdle)
				s.SetClientID(&imap.IDData{Name: fmt.Sprintf("client-%d", i)})
				_ = s.clientJA4()
			}
		})
	}
	wg.Wait()

	if got := s.clientJA4(); got != testJA4 {
		t.Errorf("fingerprint after the handshake = %q, want %q", got, testJA4)
	}
	if s.pendingJA4.Load() != nil {
		t.Error("the connection is still asked for a fingerprint the session has")
	}
	if caps := s.GetCapabilities(); caps.Has(imap.CapIdle) || caps.Has(imap.CapMove) {
		t.Errorf("capabilities at the end = %v, want neither IDLE nor MOVE", caps)
	}
}

// TestLateJA4FingerprintKeepsClientIDFilters checks that a fingerprint found
// after ID filters for both: neither filter pass may drop what the other did.
func TestLateJA4FingerprintKeepsClientIDFilters(t *testing.T) {
	s, conn := newJA4PendingSession()

	if caps := s.GetCapabilities(); !caps.Has(imap.CapIdle) || !caps.Has(imap.CapMove) {
		t.Fatalf("capabilities of an unidentified client = %v, want IDLE and MOVE", caps)
	}
	s.SetClientID(&imap.IDData{Name: "client-1"})
	if caps := s.GetCapabilities(); caps.Has(imap.CapIdle) || !caps.Has(imap.CapMove) {
		t.Fatalf("capabilities after ID = %v, want MOVE without IDLE", caps)
	}

	conn.ready.Store(true)
	if caps := s.GetCapabilities(); caps.Has(imap.CapIdle) || caps.Has(imap.CapMove) {
		t.Fatalf("capabilities after the fingerprint = %v, want neither IDLE nor MOVE", caps)
	}

	// The first fingerprint stays, as with one from a PROXY v2 header.
	if s.setJA4Fingerprint("t12d0000h1_000000000000_000000000000") {
		t.Error("a second fingerprint replaced the first")
	}
	if got := s.clientJA4(); got != testJA4 {
		t.Errorf("fingerprint = %q, want %q", got, testJA4)
	}
}
