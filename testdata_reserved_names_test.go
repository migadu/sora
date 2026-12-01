package sora

import (
	"bytes"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// testdataRoot is the repository's shared fixture directory. Its Maildir is imported
// by the sora-admin and IMAP integration tests.
const testdataRoot = "testdata"

var (
	// testdataEmail matches an email address or a Message-ID/Content-ID shaped
	// local@domain token; the domain needs at least one dot.
	testdataEmail = regexp.MustCompile(`[A-Za-z0-9._%+=-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+)`)
	// testdataURL matches the host of an http, https or ftp URL.
	testdataURL = regexp.MustCompile(`(?i)\b(?:https?|ftp)://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])`)
	// maildirFilename is a maildir message name, "<time>.<unique>.<host>[,S=..][:2,..]".
	maildirFilename = regexp.MustCompile(`^[0-9]+\.[^.]+\.([^,:]+)`)
	// lastLabelAlpha: a domain whose last label is not alphabetic (an IP address,
	// "01DB1234.5678ABCD" in a Content-ID) is not a host name.
	lastLabelAlpha = regexp.MustCompile(`\.[A-Za-z]{2,}$`)
)

// TestTestdataUsesOnlyReservedNames: the files under testdata/ name no real host. Every
// email address, Message-ID domain, URL host and maildir filename host must be a name
// reserved for documentation and testing (RFC 2606, RFC 6761): example.com, example.net,
// example.org, or anything under .test, .example, .invalid or .localhost. testdata/Maildir
// was once a copy of a real mailbox; fixtures are generated (testdata/gen-maildir) so a
// copy of real mail cannot come back unnoticed.
//
// The scan reads files as they are on disk (after joining quoted-printable soft line
// breaks), so a name inside a base64 body part is not seen: a generated fixture writes
// its bodies as plain 7bit text.
func TestTestdataUsesOnlyReservedNames(t *testing.T) {
	var findings []string
	maildirMessages := 0
	err := filepath.WalkDir(testdataRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		slashPath := filepath.ToSlash(p)
		if parent := path.Base(path.Dir(slashPath)); parent == "cur" || parent == "new" {
			if strings.HasPrefix(slashPath, testdataRoot+"/Maildir/") && !strings.HasPrefix(d.Name(), ".") {
				maildirMessages++
			}
			if m := maildirFilename.FindStringSubmatch(d.Name()); m != nil && !isReservedHost(m[1]) {
				findings = append(findings, slashPath+": maildir filename host "+m[1])
			}
		}
		content, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, f := range unreservedNames(content) {
			findings = append(findings, slashPath+": "+f)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", testdataRoot, err)
	}
	// The scan must have reached the maildir fixture, or a moved fixture would pass it
	// without being read.
	if maildirMessages == 0 {
		t.Fatalf("no message files found under %s/Maildir/{cur,new}; the scan reads nothing", testdataRoot)
	}
	if len(findings) > 0 {
		const show = 40
		total, more := len(findings), ""
		if total > show {
			more = "\n..."
			findings = findings[:show]
		}
		t.Errorf("testdata names hosts outside the reserved example/test names (%d findings, %d maildir messages scanned); "+
			"regenerate fixtures with testdata/gen-maildir instead of copying real mail:\n%s%s",
			total, maildirMessages, strings.Join(findings, "\n"), more)
	}
}

// unreservedNames returns a description of each distinct email/Message-ID domain and
// URL host in content that is not a reserved name.
func unreservedNames(content []byte) []string {
	// Join quoted-printable soft line breaks, so an address split across lines is seen.
	joined := bytes.ReplaceAll(content, []byte("=\r\n"), nil)
	joined = bytes.ReplaceAll(joined, []byte("=\n"), nil)

	seen := make(map[string]bool)
	var out []string
	add := func(kind, host string) {
		key := kind + " " + strings.ToLower(host)
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	for _, m := range testdataEmail.FindAllSubmatch(joined, -1) {
		host := string(m[1])
		if lastLabelAlpha.MatchString(host) && !isReservedHost(host) {
			add("address domain", host)
		}
	}
	for _, m := range testdataURL.FindAllSubmatch(joined, -1) {
		if host := string(m[1]); !isReservedHost(host) {
			add("URL host", host)
		}
	}
	return out
}

// isReservedHost reports whether host is a reserved documentation/test name
// (RFC 2606, RFC 6761) or a loopback/documentation IP address (RFC 5737, RFC 3849).
func isReservedHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() {
			return true
		}
		for _, cidr := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
			if _, n, _ := net.ParseCIDR(cidr); n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, d := range []string{"example.com", "example.net", "example.org"} {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	for _, tld := range []string{"test", "example", "invalid", "localhost"} {
		if h == tld || strings.HasSuffix(h, "."+tld) {
			return true
		}
	}
	return false
}

// TestReservedNamesDetector pins what the testdata guard flags, so a change to it
// cannot quietly pass everything.
func TestReservedNamesDetector(t *testing.T) {
	for _, host := range []string{
		"example.com", "Mail.Example.ORG", "host.example.net.", "a.test", "x.invalid",
		"localhost", "foo.localhost", "ex.example", "127.0.0.1", "[::1]", "192.0.2.7", "2001:db8::1",
	} {
		if !isReservedHost(host) {
			t.Errorf("isReservedHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{
		"example.co", "notexample.com", "example.com.tld", "mail.tld", "test.tld", "10.0.0.1", "8.8.8.8",
	} {
		if isReservedHost(host) {
			t.Errorf("isReservedHost(%q) = true, want false", host)
		}
	}

	const content = "From: A <a@example.com>\r\n" +
		"To: someone@corp.tld\r\n" +
		"Message-ID: <123.abc@mx.mail.tld>\r\n" +
		"Content-ID: <image001.png@01DB1234.5678ABCD>\r\n" +
		"\r\n" +
		"see https://www.example.org/x and http://tracker.tld/u?id=1\r\n" +
		"split over a soft break: user@sp=\r\nlit.tld\r\n"
	got := strings.Join(unreservedNames([]byte(content)), "\n")
	want := strings.Join([]string{
		"address domain corp.tld",
		"address domain mx.mail.tld",
		"address domain split.tld",
		"URL host tracker.tld",
	}, "\n")
	if got != want {
		t.Errorf("unreservedNames:\n got: %q\nwant: %q", got, want)
	}

	if m := maildirFilename.FindStringSubmatch("1758924930.M253250P11059.mx.mail.tld,S=1,W=1:2,S"); m == nil || m[1] != "mx.mail.tld" {
		t.Errorf("maildirFilename host = %v, want mx.mail.tld", m)
	}
}
