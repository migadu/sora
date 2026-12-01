//go:build ignore

// gen-maildir writes testdata/Maildir, the Dovecot maildir fixture that the
// sora-admin importer/exporter tests and the IMAP UID stability test import.
// Every message is generated: the only names in it are reserved ones (RFC 2606,
// RFC 6761), which TestTestdataUsesOnlyReservedNames enforces.
//
// Run from the repository root:
//
//	go run testdata/gen-maildir/main.go
//
// The output is deterministic; commit it after regenerating. -out names another
// directory to write to, which must not exist yet: the only directory this program
// ever replaces is this repository's own testdata/Maildir (symlinks resolved), and
// only while its dovecot-uidlist, if it has one, is the one this program writes. So
// "-out ~/Maildir" is refused instead of deleting a real mailbox.
//
// What the tests rely on, and this program keeps:
//   - INBOX holds 128 messages in cur/ (new/ and tmp/ hold only .gitkeep), each listed in
//     dovecot-uidlist, whose header is "3 V1626788240 N220 G...": UIDVALIDITY
//     1626788240, next UID 220.
//   - UIDs 18-71 are contiguous; above 71 they have gaps (expunged messages), up to
//     219. TestIMAP_MaildirImport_UIDStability checks UIDNEXT against N220.
//   - Filenames are "<sec>.M<usec>P<pid>.host.example.com,S=<size>,W=<size>:2,<flags>"
//     with S= and W= the file's size (the files use CRLF line endings, so the two
//     agree). Some microsecond fields have five digits, so the directory's name order
//     differs from UID order (UID 21 sorts after UID 24): copying the first five
//     files by name, as several tests do, leaves a gap in the UIDs.
//   - UIDs 18-70 carry flags "Sa" (\Seen and keyword 0, NonJunk); the rest "S".
//     The first files in name order all carry "a", which the keyword-case test
//     depends on.
//   - dovecot-keywords is "0 NonJunk" and "1 unknown-0"; subscriptions lists Drafts,
//     Junk, Trash and Sent; Archive, Drafts, Junk, Sent and Trash exist with a
//     dovecot-uidlist and no messages (Trash also with dovecot-keywords).
//   - Every message has a distinct body and Message-ID, a Date, and is
//     multipart/alternative (text/plain + text/html).
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const host = "host.example.com"

// inboxMessages is one line per INBOX message: UID, filename time (seconds and
// microseconds), filename PID and maildir flags. The values keep the shape of the
// fixture this one replaced, UID order and gaps included.
const inboxMessages = `
18 1758924757 564491 603 Sa
19 1758924757 804785 603 Sa
20 1758924757 948515 603 Sa
21 1758924758 71051 603 Sa
22 1758924758 242828 603 Sa
23 1758924758 494383 603 Sa
24 1758924758 685149 603 Sa
25 1758924758 932834 603 Sa
26 1758924759 64125 603 Sa
27 1758924759 191074 603 Sa
28 1758924759 299700 603 Sa
29 1758924759 414320 603 Sa
30 1758924759 519225 603 Sa
31 1758924759 660933 603 Sa
32 1758924759 819865 603 Sa
33 1758924759 952232 603 Sa
34 1758924760 69542 603 Sa
35 1758924760 194054 603 Sa
36 1758924760 324348 603 Sa
37 1758924760 495416 603 Sa
38 1758924760 625793 603 Sa
39 1758924760 785130 603 Sa
40 1758924760 990101 603 Sa
41 1758924761 152202 603 Sa
42 1758924761 271648 603 Sa
43 1758924761 499122 603 Sa
44 1758924761 628604 603 Sa
45 1758924761 822809 603 Sa
46 1758924761 977245 603 Sa
47 1758924762 106248 603 Sa
48 1758924762 224005 603 Sa
49 1758924762 332740 603 Sa
50 1758924762 454633 603 Sa
51 1758924762 584272 603 Sa
52 1758924762 707639 603 Sa
53 1758924762 818205 603 Sa
54 1758924762 944521 603 Sa
55 1758924763 48014 603 Sa
56 1758924763 212311 603 Sa
57 1758924763 423199 603 Sa
58 1758924763 604889 603 Sa
59 1758924763 864981 603 Sa
60 1758924764 152712 603 Sa
61 1758924764 338466 603 Sa
62 1758924764 489823 603 Sa
63 1758924764 634921 603 Sa
64 1758924764 746724 603 Sa
65 1758924764 862647 603 Sa
66 1758924764 988349 603 Sa
67 1758924765 86919 603 Sa
68 1758924765 192879 603 Sa
69 1758924765 417901 603 Sa
70 1758924765 617804 603 Sa
71 1758924930 253250 11059 S
73 1758924930 642012 11059 S
75 1758924930 902062 11059 S
78 1758924931 157599 11059 S
79 1758924931 440352 11059 S
81 1758924931 655000 11059 S
83 1758924931 829783 11059 S
86 1758924932 136044 11059 S
87 1758924932 223133 11059 S
89 1758924932 477204 11059 S
91 1758924932 743116 11059 S
94 1758924933 166491 11059 S
95 1758924933 258026 11059 S
97 1758924933 527128 11059 S
99 1758924933 759448 11059 S
102 1758924934 291431 11059 S
103 1758924934 400949 11059 S
105 1758924934 646818 11059 S
107 1758924934 892218 11059 S
109 1758924935 207738 11059 S
111 1758924935 407317 11059 S
113 1758924935 588378 11059 S
115 1758924935 890562 11059 S
117 1758924936 104315 11059 S
119 1758924936 317795 11059 S
121 1758924936 590707 11059 S
123 1758924936 845891 11059 S
126 1758924937 206359 11059 S
127 1758924937 389257 11059 S
129 1758924937 773190 11059 S
131 1758924937 999363 11059 S
133 1758924938 215596 11059 S
135 1758924938 411921 11059 S
137 1758924938 637336 11059 S
139 1758924938 987402 11059 S
141 1758924939 486139 11059 S
143 1758924939 781278 11059 S
146 1758924940 119716 11059 S
147 1758924940 259700 11059 S
149 1758924940 589068 11059 S
151 1758924940 845289 11059 S
153 1758924941 114708 11059 S
155 1758924941 321511 11059 S
157 1758924941 658115 11059 S
159 1758924941 912033 11059 S
161 1758924942 111243 11059 S
163 1758924942 294987 11059 S
165 1758924942 622250 11059 S
167 1758924942 951899 11059 S
169 1758924943 176142 11059 S
171 1758924943 410693 11059 S
173 1758924943 667340 11059 S
176 1758924944 248972 11059 S
177 1758924944 392092 11059 S
179 1758924944 611952 11059 S
181 1758924944 896983 11059 S
183 1758924945 271017 11059 S
185 1758924945 592900 11059 S
187 1758924945 770747 11059 S
189 1758924946 174819 11059 S
191 1758924946 362456 11059 S
193 1758924946 540450 11059 S
195 1758924946 740915 11059 S
197 1758924946 925863 11059 S
199 1758924947 119050 11059 S
201 1758924947 311502 11059 S
203 1758924947 591524 11059 S
205 1758924947 771298 11059 S
207 1758924947 973744 11059 S
209 1758924948 217457 11059 S
211 1758924948 561586 11059 S
213 1758924948 743340 11059 S
215 1758924949 301082 11059 S
217 1758924949 652093 11059 S
219 1758924949 852997 11059 S
`

type message struct {
	uid      int
	sec      int64
	usec     string
	pid      string
	flags    string
	filename string
	content  []byte
	basename string
}

func main() {
	outFlag := flag.String("out", filepath.Join("testdata", "Maildir"),
		"maildir to write: this repository's testdata/Maildir (replaced), or a directory that does not exist yet")
	flag.Parse()
	out, err := checkOutput(*outFlag)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.RemoveAll(out); err != nil {
		log.Fatal(err)
	}

	msgs := parseTable()

	for _, d := range []string{"cur", "new", "tmp"} {
		mkdir(filepath.Join(out, d))
	}
	write(filepath.Join(out, "new", ".gitkeep"), "")
	write(filepath.Join(out, "tmp", ".gitkeep"), "")

	var uidlist strings.Builder
	fmt.Fprintf(&uidlist, "%s\n", inboxUIDListHeader())
	for _, m := range msgs {
		write(filepath.Join(out, "cur", m.filename), string(m.content))
		fmt.Fprintf(&uidlist, "%d :%s\n", m.uid, m.basename)
	}
	write(filepath.Join(out, "dovecot-uidlist"), uidlist.String())
	write(filepath.Join(out, "dovecot-keywords"), "0 NonJunk\n1 unknown-0\n")
	write(filepath.Join(out, "subscriptions"), "V\t2\n\nDrafts\nJunk\nTrash\nSent\n")
	write(filepath.Join(out, "dovecot-uidvalidity"), "60f6d194")
	write(filepath.Join(out, "dovecot-uidvalidity.60f6d194"), "")

	// Folders that exist in the Dovecot layout but hold no messages.
	for _, f := range []struct {
		name        string
		uidValidity int
		nextUID     int
	}{
		{"Archive", 1626788244, 1},
		{"Drafts", 1626788238, 1},
		{"Junk", 1626788240, 1},
		{"Sent", 1626788243, 1},
		{"Trash", 1626788241, 18},
	} {
		mkdir(filepath.Join(out, f.name))
		write(filepath.Join(out, f.name, "dovecot-uidlist"),
			fmt.Sprintf("3 V%d N%d G%s\n", f.uidValidity, f.nextUID, guid(f.name)))
	}
	write(filepath.Join(out, "Trash", "dovecot-keywords"), "0 NonJunk\n")

	log.Printf("wrote %d messages to %s", len(msgs), out)
}

// inboxUIDListHeader is the first line of the INBOX dovecot-uidlist this program
// writes. Its GUID is derived, so a uidlist Dovecot wrote does not carry it.
func inboxUIDListHeader() string {
	return "3 V1626788240 N220 G" + guid("INBOX")
}

// checkOutput returns the directory to write for -out, or an error when writing it
// could destroy something this program did not write. A directory that does not
// exist yet is fine. An existing one must resolve (symlinks included) to the
// testdata/Maildir of the sora checkout around the working directory, and its
// dovecot-uidlist, if present, must start with inboxUIDListHeader.
func checkOutput(out string) (string, error) {
	abs, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(abs); errors.Is(err, fs.ErrNotExist) {
		return abs, nil
	} else if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	root, err := repoRoot()
	if err != nil {
		return "", fmt.Errorf("refusing to replace %s: %w", out, err)
	}
	fixture, err := filepath.EvalSymlinks(filepath.Join(root, "testdata", "Maildir"))
	if err != nil {
		return "", fmt.Errorf("refusing to replace %s: %w", out, err)
	}
	if resolved != fixture {
		return "", fmt.Errorf("refusing to replace %s: it exists and is not this repository's %s; "+
			"pass -out a directory that does not exist yet", out, fixture)
	}
	uidlist, err := os.ReadFile(filepath.Join(resolved, "dovecot-uidlist"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return "", err
	default:
		first, _, _ := bytes.Cut(uidlist, []byte("\n"))
		if string(bytes.TrimRight(first, "\r")) != inboxUIDListHeader() {
			return "", fmt.Errorf("refusing to replace %s: its dovecot-uidlist was not written by gen-maildir", out)
		}
	}
	return resolved, nil
}

// repoRoot is the nearest directory at or above the working directory whose go.mod
// declares the sora module.
func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		mod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil {
			first, _, _ := bytes.Cut(mod, []byte("\n"))
			if strings.TrimSpace(string(first)) == "module github.com/migadu/sora" {
				return dir, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("not run inside a sora checkout (no go.mod for module github.com/migadu/sora above the working directory)")
		}
		dir = parent
	}
}

func parseTable() []message {
	var msgs []message
	s := bufio.NewScanner(strings.NewReader(inboxMessages))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) == 0 {
			continue
		}
		if len(f) != 5 {
			log.Fatalf("bad table line %q", s.Text())
		}
		uid, err := strconv.Atoi(f[0])
		if err != nil {
			log.Fatal(err)
		}
		sec, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			log.Fatal(err)
		}
		m := message{uid: uid, sec: sec, usec: f[2], pid: f[3], flags: f[4]}
		m.content = body(m)
		size := len(m.content)
		m.basename = fmt.Sprintf("%d.M%sP%s.%s,S=%d,W=%d", m.sec, m.usec, m.pid, host, size, size)
		m.filename = m.basename + ":2," + m.flags
		msgs = append(msgs, m)
	}
	if err := s.Err(); err != nil {
		log.Fatal(err)
	}
	return msgs
}

// body returns message m: multipart/alternative, CRLF line endings, 7bit text.
func body(m message) []byte {
	delivered := time.Unix(m.sec, 0).UTC()
	sent := delivered.Add(-time.Duration(30+m.uid%50) * time.Second)
	boundary := fmt.Sprintf("=_gen_%d_%s", m.uid, m.usec)

	// Two kinds of message, as in a real inbox: list mail and notifications.
	from, subject, list := "Notifications <notify@example.net>", fmt.Sprintf("Notification %d: weekly status", m.uid), false
	if m.pid == "603" {
		from, subject, list = "Example Newsletter <news@lists.example.org>", fmt.Sprintf("Newsletter issue %d", m.uid), true
	}

	var b strings.Builder
	line := func(format string, args ...any) {
		fmt.Fprintf(&b, format, args...)
		b.WriteString("\r\n")
	}
	line("Return-Path: <bounce-%d@lists.example.org>", m.uid)
	line("Delivered-To: user@example.com")
	line("Received: from mx.example.net (mx.example.net [192.0.2.25])")
	line("\tby %s with LMTP; %s", host, delivered.Format(time.RFC1123Z))
	line("From: %s", from)
	line("To: Test User <user@example.com>")
	line("Subject: %s", subject)
	line("Date: %s", sent.Format(time.RFC1123Z))
	line("Message-ID: <gen-%d.%d.%s@%s>", m.uid, m.sec, m.usec, "mail.example.net")
	if list {
		line("List-Id: Example Newsletter <news.lists.example.org>")
		line("List-Unsubscribe: <https://lists.example.org/unsubscribe/%d>", m.uid)
	}
	line("MIME-Version: 1.0")
	line("Content-Type: multipart/alternative; boundary=\"%s\"", boundary)
	line("")
	line("This is a multi-part message in MIME format.")
	line("")

	paragraphs := 2 + m.uid%5
	line("--%s", boundary)
	line("Content-Type: text/plain; charset=us-ascii")
	line("Content-Transfer-Encoding: 7bit")
	line("")
	line("Hello,")
	line("")
	for p := 1; p <= paragraphs; p++ {
		line("This is paragraph %d of generated test message %d. It has no meaning", p, m.uid)
		line("beyond giving the maildir importer a body of a realistic shape to read.")
		line("")
	}
	line("More at https://www.example.com/messages/%d", m.uid)
	line("")
	line("--%s", boundary)
	line("Content-Type: text/html; charset=us-ascii")
	line("Content-Transfer-Encoding: 7bit")
	line("")
	line("<html><body>")
	line("<p>Hello,</p>")
	for p := 1; p <= paragraphs; p++ {
		line("<p>This is paragraph %d of generated test message %d. It has no meaning", p, m.uid)
		line("beyond giving the maildir importer a body of a realistic shape to read.</p>")
	}
	line("<p><a href=\"https://www.example.com/messages/%d\">More</a></p>", m.uid)
	line("</body></html>")
	line("")
	line("--%s--", boundary)
	return []byte(b.String())
}

// guid is a stable 128-bit hex mailbox GUID for the uidlist header.
func guid(mailbox string) string {
	sum := sha256.Sum256([]byte("gen-maildir/" + mailbox))
	return hex.EncodeToString(sum[:16])
}

func mkdir(dir string) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
}

func write(path, content string) {
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		log.Fatal(err)
	}
}
