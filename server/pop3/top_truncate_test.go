package pop3

import (
	"bytes"
	"testing"
)

// TOP sends the header, the blank line after it, and the first lines of the body (RFC 1939
// section 7), with the line endings of the stored message.
func TestTruncateToTop(t *testing.T) {
	const crlf = "From: a@example.com\r\nSubject: Test\r\n\r\nOne\r\n\r\nThree\r\n"
	const lf = "From: a@example.com\nSubject: Test\n\nOne\n\nThree"

	for _, tt := range []struct {
		name, msg string
		lines     int
		want      string
	}{
		{"header only", crlf, 0, "From: a@example.com\r\nSubject: Test\r\n\r\n"},
		{"one line", crlf, 1, "From: a@example.com\r\nSubject: Test\r\n\r\nOne\r\n"},
		{"a blank body line counts", crlf, 2, "From: a@example.com\r\nSubject: Test\r\n\r\nOne\r\n\r\n"},
		{"all lines", crlf, 3, crlf},
		{"more lines than there are", crlf, 1000, crlf},
		{"bare LF, header only", lf, 0, "From: a@example.com\nSubject: Test\n\n"},
		{"bare LF, one line", lf, 1, "From: a@example.com\nSubject: Test\n\nOne\n"},
		{"last line without line ending", lf, 3, lf},
		{"no body", "Subject: Test\r\n\r\n", 5, "Subject: Test\r\n\r\n"},
		{"no blank line", "Subject: Test\r\nX: y\r\n", 0, "Subject: Test\r\nX: y\r\n"},
		{"no blank line, no line ending", "Subject: Test", 0, "Subject: Test"},
		{"no header", "\r\nOne\r\nTwo\r\n", 1, "\r\nOne\r\n"},
		{"empty", "", 1, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(truncateToTop([]byte(tt.msg), tt.lines)); got != tt.want {
				t.Errorf("truncateToTop(%q, %d) = %q, want %q", tt.msg, tt.lines, got, tt.want)
			}
		})
	}
}

// The session's memory budget is charged for the message once, so TOP must not copy it.
func TestTruncateToTopDoesNotCopy(t *testing.T) {
	msg := append([]byte("Subject: Test\r\n\r\n"), bytes.Repeat([]byte("line\r\n"), 100_000)...)
	if allocs := testing.AllocsPerRun(10, func() { truncateToTop(msg, 1000) }); allocs != 0 {
		t.Errorf("truncateToTop made %v allocations, want none", allocs)
	}
}
