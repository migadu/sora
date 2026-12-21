package logger

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// A list holding one empty mailbox name was logged as "mailboxes=[]", the line of an
// empty list: deliveries into a mailbox named "" read as deliveries into no mailbox.
// Names must show each name that is not a plain token quoted, in the text and syslog
// formats, leave plain names as they were, and stay an array in the JSON format.
func TestNamesShowEmptyAndSpacedNames(t *testing.T) {
	cases := []struct {
		name          string
		names         []string
		text, jsonFmt string
	}{
		{"no names", nil, `mailboxes=[]`, `"mailboxes":null`},
		{"one empty name", []string{""}, `mailboxes="[\"\"]"`, `"mailboxes":[""]`},
		{"plain names", []string{"INBOX", "Lists/sora"}, `mailboxes="[INBOX Lists/sora]"`, `"mailboxes":["INBOX","Lists/sora"]`},
		{"one plain name", []string{"INBOX"}, `mailboxes=[INBOX]`, `"mailboxes":["INBOX"]`},
		{"empty beside plain", []string{"", "INBOX"}, `mailboxes="[\"\" INBOX]"`, `"mailboxes":["","INBOX"]`},
		{"name with a space", []string{"My Folder"}, `mailboxes="[\"My Folder\"]"`, `"mailboxes":["My Folder"]`},
		{"name with a line break", []string{"a\nb"}, `mailboxes="[\"a\\nb\"]"`, `"mailboxes":["a\nb"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var text, js bytes.Buffer
			slog.New(slog.NewTextHandler(&text, nil)).Info("message delivered", "mailboxes", Names(tc.names))
			if !strings.Contains(text.String(), " "+tc.text+"\n") {
				t.Errorf("text format: got %q, want it to end in %q", text.String(), tc.text)
			}

			r := slog.NewRecord(time.Time{}, slog.LevelInfo, "message delivered", 0)
			r.AddAttrs(slog.Any("mailboxes", Names(tc.names)))
			if got, want := formatSyslogMessage(r, nil), "message delivered "+tc.text; got != want {
				t.Errorf("syslog format: got %q, want %q", got, want)
			}

			slog.New(slog.NewJSONHandler(&js, nil)).Info("message delivered", "mailboxes", Names(tc.names))
			if !strings.Contains(js.String(), tc.jsonFmt+"}") {
				t.Errorf("JSON format: got %q, want it to hold %q", js.String(), tc.jsonFmt)
			}
		})
	}
}
