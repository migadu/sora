package userapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// GET /user/messages/{id}/body answers with the message's own Content-Type, and with the
// bytes that type describes: a transfer encoding is undone, as HTTP cannot name it. It
// answered with the base64 text of an HTML message as text/html. The content is the
// sender's, so a browser is told to run nothing in it.
func TestWriteMessageBody(t *testing.T) {
	const multipart = "--b\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\nPGI+aGk8L2I+\r\n--b--\r\n"
	for _, tc := range []struct {
		name, headers, body string
		wantType, wantBody  string
	}{
		{"base64 HTML", "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n", "PHNjcmlwdD5hbGVy\r\ndCgxKTwvc2NyaXB0Pg==\r\n",
			"text/html; charset=utf-8", "<script>alert(1)</script>"},
		{"quoted-printable, original character set", "Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: Quoted-Printable (comment)\r\n", "caf=E9 =\r\nau lait\r\n",
			"text/plain; charset=iso-8859-1", "caf\xe9 au lait\r\n"},
		{"8bit", "Content-Type: image/svg+xml\r\nContent-Transfer-Encoding: 8bit\r\n", "<svg onload=\"alert(1)\"/>\r\n",
			"image/svg+xml", "<svg onload=\"alert(1)\"/>\r\n"},
		{"no MIME headers", "", "Hello\r\n", "text/plain; charset=utf-8", "Hello\r\n"},
		{"multipart is returned whole", "Content-Type: Multipart/Mixed; boundary=b\r\nContent-Transfer-Encoding: base64\r\n", multipart,
			"Multipart/Mixed; boundary=b", multipart},
		{"unknown encoding is returned as stored", "Content-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n", "begin 644 a\r\n",
			"text/plain", "begin 644 a\r\n"},
		{"broken base64 is returned as stored", "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n", "SGVsbG8=\r\nnot base64!\r\n",
			"text/plain", "SGVsbG8=\r\nnot base64!\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{name: "body-response"}
			w := httptest.NewRecorder()
			s.writeMessageBody(w, []byte("From: sender@example.com\r\nSubject: Test\r\n"+tc.headers+"\r\n"+tc.body))
			if w.Code != http.StatusOK || w.Body.String() != tc.wantBody {
				t.Errorf("status %d, body %q, want 200 %q", w.Code, w.Body.String(), tc.wantBody)
			}
			if got := w.Header().Get("Content-Type"); got != tc.wantType {
				t.Errorf("Content-Type %q, want %q", got, tc.wantType)
			}
			csp := w.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "sandbox") || !strings.Contains(csp, "default-src 'none'") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("a browser may act on the sender's content: %v", w.Header())
			}
		})
	}
}
