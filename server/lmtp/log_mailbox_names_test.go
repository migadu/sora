package lmtp

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/server/sieveengine"
)

// A script of fileinto :create ""; with a redirect was logged as
//
//	user sieve fileinto mailboxes=[] redirect_to=[...] copy=false create=[]
//
// which reads as a script that filed nothing, while every message went into a
// mailbox named "". The line must show the empty name.
func TestSieveFileintoLogShowsEmptyMailboxName(t *testing.T) {
	var out bytes.Buffer
	prev := logger.Swap(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { logger.Swap(prev) })

	s := &LMTPSession{}
	s.logSieveAction("user", sieveengine.Result{
		Action:          sieveengine.ActionFileInto,
		Mailboxes:       []string{""},
		CreateMailboxes: []string{""},
		RedirectTo:      []string{"other@example.com"},
	})

	line := out.String()
	for _, want := range []string{`mailboxes="[\"\"]"`, `create="[\"\"]"`} {
		if !strings.Contains(line, want) {
			t.Errorf("log line does not show the empty name as %s:\n%s", want, line)
		}
	}
}

// Lines about ordinary names stay as they were.
func TestSieveFileintoLogKeepsPlainNames(t *testing.T) {
	var out bytes.Buffer
	prev := logger.Swap(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { logger.Swap(prev) })

	s := &LMTPSession{}
	s.logSieveAction("user", sieveengine.Result{
		Action:    sieveengine.ActionFileInto,
		Mailboxes: []string{"Lists"},
	})

	if line := out.String(); !strings.Contains(line, ` mailboxes=[Lists] `) || !strings.Contains(line, ` create=[]`) {
		t.Errorf("log line of a plain name changed:\n%s", line)
	}
}
