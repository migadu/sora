package sora

import (
	"bytes"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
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

	// hostToken is a run of two or more dot-separated labels. Labels may hold
	// non-ASCII letters (an IDN written in UTF-8) and '_' (DKIM "_domainkey").
	hostToken = regexp.MustCompile(`[\p{L}\p{N}_-]+(?:\.[\p{L}\p{N}_-]+)+`)
	// tldLike is a last label that makes a token a host name: two or more letters
	// (any script) or an IDNA A-label. A numeric last label ("1.0", "192.0.2.1",
	// "2.3445.104.11") is a version or an address, not a host name.
	tldLike = regexp.MustCompile(`^(?:\p{L}{2,}|xn--[a-z0-9-]+)$`)
	// ipv4Token and ipv6Token find candidate addresses; net.ParseIP decides.
	ipv4Token = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)
	ipv6Token = func() *regexp.Regexp {
		re := regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?::[0-9]{1,3}(?:\.[0-9]{1,3}){3})?`)
		re.Longest()
		return re
	}()
	// encodedWord is an RFC 2047 encoded word.
	encodedWord = regexp.MustCompile(`=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=`)
	// encodedCTE is a base64 or quoted-printable Content-Transfer-Encoding header
	// (matched after unfolding).
	encodedCTE = regexp.MustCompile(`(?im)^content-transfer-encoding[ \t]*:[ \t]*"?(base64|quoted-printable)\b`)
	// base64Line is a line of nothing but base64 alphabet, as a base64 body or a
	// folded DKIM signature has.
	base64Line = regexp.MustCompile(`^[A-Za-z0-9+/]{40,}={0,2}$`)
	// escapedAt is an '@' written as a URL escape or an HTML character reference.
	escapedAt = regexp.MustCompile(`(?i)%40|&#64;|&#x40;|&commat;`)
	// ipv6Literal is the "IPv6:" prefix of an address literal ("[IPv6:2001:db8::1]"),
	// whose "6:" would otherwise read as the first group of the address.
	ipv6Literal = regexp.MustCompile(`(?i)\bIPv6:`)
)

// fileExtensions are last labels that make a two-label token a file name
// ("image001.png", "report.pdf") rather than a host name. Extensions that are also
// real top-level domains (.zip, .mov, ...) are deliberately not listed.
var fileExtensions = []string{
	"bmp", "css", "csv", "doc", "docx", "eml", "gif", "gz", "htm", "html", "ics", "jpeg",
	"jpg", "js", "json", "log", "odt", "ods", "pdf", "png", "pptx", "svg", "tgz", "txt",
	"vcf", "webp", "xls", "xlsx", "xml",
}

// TestTestdataUsesOnlyReservedNames: the files under the repository-root testdata/
// name no real host, address or mail infrastructure. testdata/Maildir was once a
// copy of a real mailbox; fixtures are generated (testdata/gen-maildir) so a copy of
// real mail cannot come back unnoticed.
//
// Scope: the root testdata/ only. internal/imaptest/testdata is upstream imaptest
// test data (IMAP command scripts, not mail from anyone's mailbox) and is
// deliberately not scanned.
//
// Every file under testdata/ (the Maildir, testdata/gen-maildir, the TLS test key
// pair) is checked for:
//   - email addresses and Message-ID/Content-ID domains (after joining
//     quoted-printable soft line breaks), and http/https/ftp URL hosts, that are not
//     reserved names;
//   - maildir filename hosts ("<time>.<unique>.<host>,...") in cur/ and new/.
//
// Every file under testdata/Maildir is checked more strictly, because a pasted
// message keeps its Received chain, DKIM d=, List-Id and IP addresses even when
// From/To/Message-ID are rewritten:
//   - header lines are unfolded first (in the message header and in each MIME part
//     header); a fold next to '.' or '@' is removed outright, so an address or host
//     folded across lines is read whole;
//   - %40, &#64;, &#x40; and &commat; are read as '@';
//   - every host-name-like token, in headers and bodies alike, must be reserved: two
//     or more dot-separated labels whose last label is two or more letters (any
//     script, so a UTF-8 IDN counts) or an xn-- A-label. This covers Received hosts,
//     DKIM d=, List-Id, Message-ID domains, scheme-less ("www.host.tld/x"),
//     protocol-relative ("//cdn.host.tld") and any-scheme ("wss://") URLs. Not host
//     names: the local part of an address (followed by '@'), a two-label file name
//     with a common extension (fileExtensions), a MIME subtype after '/' starting
//     "vnd." or "prs.", and anything with a numeric last label (versions);
//   - every IPv4 and IPv6 address must be loopback or documentation (192.0.2.0/24,
//     198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). Private, link-local and
//     unique-local ranges are flagged too: they map a real operator's internal
//     network, and a fixture has the documentation ranges to use instead. A dotted
//     run of more than four numbers (a version) is not an address;
//   - nothing may be encoded where the scan cannot read it: a base64 or
//     quoted-printable Content-Transfer-Encoding, an RFC 2047 encoded word, or a
//     line of 40+ characters of only base64 alphabet fails the test. The generator
//     writes 7bit US-ASCII text only, so this costs nothing.
//
// Reserved names (RFC 2606, RFC 6761): example.com, example.net, example.org, and
// anything under .test, .example, .invalid or .localhost. A single-label host
// ("mx01") is not recognised as a name. The test also fails when it finds no message
// under testdata/Maildir, so a moved fixture cannot pass it unread.
func TestTestdataUsesOnlyReservedNames(t *testing.T) {
	findings, maildirMessages, err := scanTestdata(testdataRoot)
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

// scanTestdata walks root and returns one "<path>: <finding>" line per distinct
// finding in each file, and the number of message files under root/Maildir/{cur,new}.
func scanTestdata(root string) (findings []string, maildirMessages int, err error) {
	maildirPrefix := filepath.ToSlash(root) + "/Maildir/"
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		slashPath := filepath.ToSlash(p)
		inMaildir := strings.HasPrefix(slashPath, maildirPrefix)
		if parent := path.Base(path.Dir(slashPath)); parent == "cur" || parent == "new" {
			if inMaildir && !strings.HasPrefix(d.Name(), ".") {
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
		fileFindings := unreservedNames(content)
		if inMaildir {
			for _, f := range maildirLeaks(content) {
				if !slices.Contains(fileFindings, f) {
					fileFindings = append(fileFindings, f)
				}
			}
		}
		for _, f := range fileFindings {
			findings = append(findings, slashPath+": "+f)
		}
		return nil
	})
	return findings, maildirMessages, err
}

// unreservedNames returns a description of each distinct email/Message-ID domain and
// URL host in content that is not a reserved name.
func unreservedNames(content []byte) []string {
	// Join quoted-printable soft line breaks, so an address split across lines is seen.
	joined := bytes.ReplaceAll(content, []byte("=\r\n"), nil)
	joined = bytes.ReplaceAll(joined, []byte("=\n"), nil)

	var f findingSet
	for _, m := range testdataEmail.FindAllSubmatch(joined, -1) {
		host := string(m[1])
		if lastLabelAlpha.MatchString(host) && !isReservedHost(host) {
			f.add("address domain " + strings.ToLower(host))
		}
	}
	for _, m := range testdataURL.FindAllSubmatch(joined, -1) {
		if host := string(m[1]); !isReservedHost(host) {
			f.add("URL host " + strings.ToLower(host))
		}
	}
	return f.list
}

// maildirLeaks is the strict scan for files under testdata/Maildir: every host name
// and IP address in headers and bodies, and anything encoded so that the scan
// cannot read it. See TestTestdataUsesOnlyReservedNames for what it covers.
func maildirLeaks(content []byte) []string {
	var f findingSet

	// Encoded content first, on the raw lines.
	for _, line := range strings.Split(string(content), "\n") {
		if base64Line.MatchString(strings.TrimSpace(line)) {
			f.add("base64-looking line")
			break
		}
	}

	text := unfoldHeaders(string(content))
	for _, m := range encodedCTE.FindAllStringSubmatch(text, -1) {
		f.add("transfer encoding " + strings.ToLower(m[1]))
	}
	if encodedWord.MatchString(text) {
		f.add("RFC 2047 encoded word")
	}

	text = strings.ReplaceAll(text, "=\n", "") // quoted-printable soft line breaks
	text = escapedAt.ReplaceAllString(text, "@")
	text = ipv6Literal.ReplaceAllString(text, "IPv6 ")

	for _, loc := range hostToken.FindAllStringIndex(text, -1) {
		token := text[loc[0]:loc[1]]
		if loc[1] < len(text) && text[loc[1]] == '@' {
			continue // the local part of an address
		}
		labels := strings.Split(strings.ToLower(token), ".")
		last := labels[len(labels)-1]
		if !tldLike.MatchString(last) {
			continue
		}
		if len(labels) == 2 && slices.Contains(fileExtensions, last) {
			continue // a file name
		}
		if loc[0] > 0 && text[loc[0]-1] == '/' && (labels[0] == "vnd" || labels[0] == "prs") {
			continue // a MIME subtype, "application/vnd.ms-excel"
		}
		if !isReservedHost(token) {
			f.add("host name " + strings.ToLower(token))
		}
	}

	for _, loc := range ipv4Token.FindAllStringIndex(text, -1) {
		before, after := byte(' '), byte(' ')
		if loc[0] > 0 {
			before = text[loc[0]-1]
		}
		if loc[1] < len(text) {
			after = text[loc[1]]
		}
		// Part of a longer dotted number ("1.2.3.4.5", "2.3445.104.11"): a version.
		if isDigit(before) || before == '.' || isDigit(after) ||
			(after == '.' && loc[1]+1 < len(text) && isDigit(text[loc[1]+1])) {
			continue
		}
		if ip := text[loc[0]:loc[1]]; net.ParseIP(ip) != nil && !isReservedHost(ip) {
			f.add("IP address " + ip)
		}
	}
	for _, candidate := range ipv6Token.FindAllString(text, -1) {
		if ip := net.ParseIP(candidate); ip != nil && !isReservedHost(candidate) {
			f.add("IP address " + ip.String())
		}
	}
	return f.list
}

// unfoldHeaders joins folded header lines (RFC 5322 section 2.2.3) in the message
// header and in each MIME part header (the lines after a "--boundary" line up to the
// next empty line); bodies are left alone. A fold next to '.' or '@' is removed
// outright, so "a@host.\r\n tld" reads "a@host.tld". Lines are joined with "\n".
func unfoldHeaders(content string) string {
	var out []string
	inHeader := true
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if inHeader && len(out) > 0 && line != "" && (line[0] == ' ' || line[0] == '\t') {
			prev := strings.TrimRight(out[len(out)-1], " \t")
			cont := strings.TrimLeft(line, " \t")
			sep := " "
			if strings.HasSuffix(prev, ".") || strings.HasSuffix(prev, "@") ||
				strings.HasPrefix(cont, ".") || strings.HasPrefix(cont, "@") {
				sep = ""
			}
			out[len(out)-1] = prev + sep + cont
			continue
		}
		switch {
		case line == "":
			inHeader = false
		case !inHeader && strings.HasPrefix(line, "--"):
			inHeader = true // a MIME boundary: a part header follows
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// findingSet collects distinct findings in the order they are first seen.
type findingSet struct{ list []string }

func (s *findingSet) add(f string) {
	if !slices.Contains(s.list, f) {
		s.list = append(s.list, f)
	}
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
		"198.51.100.1", "203.0.113.9",
	} {
		if !isReservedHost(host) {
			t.Errorf("isReservedHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{
		"example.co", "notexample.com", "example.com.tld", "mail.tld", "test.tld", "10.0.0.1", "8.8.8.8",
		"192.168.1.1", "fd00::1", "fe80::1",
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

	// Each probe is something a pasted message keeps after From/To/Message-ID are
	// rewritten; maildirLeaks must report the given finding for it.
	for _, p := range []struct{ content, want string }{
		{"Received: from mail.corp.tld (mail.corp.tld [8.8.8.8])\r\n", "host name mail.corp.tld"},
		{"Received: from mail.corp.tld (mail.corp.tld [8.8.8.8])\r\n", "IP address 8.8.8.8"},
		{"Received: from relay (unknown [8.8.4.4])\r\n\tby mx01 with ESMTP\r\n", "IP address 8.8.4.4"},
		{"X-Originating-IP: 8.8.8.8\r\n", "IP address 8.8.8.8"},
		{"Received: from relay ([IPv6:2a00:1450:4864:20::52f])\r\n", "IP address 2a00:1450:4864:20::52f"},
		{"\r\nconnect to 2606:4700::1111 now\r\n", "IP address 2606:4700::1111"},
		{"\r\nmapped ::ffff:8.8.8.8 address\r\n", "IP address 8.8.8.8"},
		{"Received: from relay (relay [10.1.2.3])\r\n", "IP address 10.1.2.3"},
		{"Received: from relay (relay [192.168.1.10])\r\n", "IP address 192.168.1.10"},
		{"Received: from relay (relay [172.16.0.5])\r\n", "IP address 172.16.0.5"},
		{"Received: from relay (relay [IPv6:fd00::1])\r\n", "IP address fd00::1"},
		{"Received: from mx01.corp.internal (mx01.corp.internal)\r\n", "host name mx01.corp.internal"},
		{"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=corp.tld; s=s1;\r\n", "host name corp.tld"},
		{"DKIM-Signature: v=1; d=example.com; s=s1;\r\n\th=from:to; i=@corp.tld;\r\n", "host name corp.tld"},
		{"Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=corp.tld\r\n", "host name corp.tld"},
		{"List-Id: News <news.lists.corp.tld>\r\n", "host name news.lists.corp.tld"},
		{"\r\nsee www.corp.tld/x for more\r\n", "host name www.corp.tld"},
		{"\r\n<img src=\"//cdn.corp.tld/p.gif\">\r\n", "host name cdn.corp.tld"},
		{"\r\nvar ws = new WebSocket(\"wss://push.corp.tld/socket\");\r\n", "host name push.corp.tld"},
		{"\r\n<a href=\"mailto:a%40corp.tld\">mail</a>\r\n", "host name corp.tld"},
		{"\r\nwrite to a&#64;corp.tld\r\n", "host name corp.tld"},
		{"\r\nwrite to a=40corp.tld\r\n", "host name 40corp.tld"},
		{"To: Some One <a@corp.\r\n tld>\r\n", "host name corp.tld"},
		{"To: Some One <a@corp\r\n .tld>\r\n", "host name corp.tld"},
		{"To: Some One <a\r\n @corp.tld>\r\n", "host name corp.tld"},
		{"To: a@münchen.de\r\n", "host name münchen.de"},
		{"To: a@xn--mnchen-3ya.de\r\n", "host name xn--mnchen-3ya.de"},
		{"Received: from host.xn--p1ai\r\n", "host name host.xn--p1ai"},
		{"Subject: =?utf-8?B?SGVsbG8gd29ybGQ=?=\r\n", "RFC 2047 encoded word"},
		{"From: =?iso-8859-1?Q?J=F6rg?= <a@example.com>\r\n", "RFC 2047 encoded word"},
		{"Content-Transfer-Encoding: base64\r\n", "transfer encoding base64"},
		{"Content-Transfer-Encoding:\r\n Quoted-Printable\r\n", "transfer encoding quoted-printable"},
		{"Content-Type: text/plain\r\n\r\n--b\r\nContent-Transfer-Encoding: BASE64\r\n\r\n", "transfer encoding base64"},
		{"\r\nSGVsbG8gd29ybGQsIHRoaXMgaXMgYSBiYXNlNjQgYm9keSBsaW5lIG9mIHRleHQ=\r\n", "base64-looking line"},
		{"\tb=SGVsbG8gd29ybGQsIHRoaXMgaXMgYSBi\r\n\t YXNlNjQgYm9keSBsaW5lIG9mIHRleHQgZm9yIHRoZSBndWFyZA==\r\n", "base64-looking line"},
	} {
		if got := maildirLeaks([]byte(p.content)); !slices.Contains(got, p.want) {
			t.Errorf("maildirLeaks(%q) = %q, want it to contain %q", p.content, got, p.want)
		}
	}

	// What the generator writes, and other things that are not hosts or addresses,
	// must not be flagged.
	for _, content := range []string{
		"Return-Path: <bounce-18@lists.example.org>\r\n" +
			"Received: from mx.example.net (mx.example.net [192.0.2.25])\r\n" +
			"\tby host.example.com with LMTP; Fri, 26 Sep 2025 22:12:37 +0000\r\n" +
			"Message-ID: <gen-18.1758924757.564491@mail.example.net>\r\n" +
			"List-Id: Example Newsletter <news.lists.example.org>\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: multipart/alternative; boundary=\"=_gen_18_564491\"\r\n" +
			"\r\n" +
			"--=_gen_18_564491\r\n" +
			"Content-Type: text/plain; charset=us-ascii\r\n" +
			"Content-Transfer-Encoding: 7bit\r\n" +
			"\r\n" +
			"This is paragraph 1 of generated test message 18. It has no meaning\r\n" +
			"More at https://www.example.com/messages/18\r\n" +
			"--=_gen_18_564491--\r\n",
		"18 :1758924757.M564491P603.host.example.com,S=2511,W=2511\r\n",
		"3 V1626788240 N220 Gc4df909845521a8ce938e2f0f93e5bae\r\n",
		"To: first.last@example.com, \"Some One\" <some.one@mail.example.org>\r\n",
		"Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\n",
		"Content-Type: application/vnd.ms-excel; name=\"report.xlsx\"\r\n",
		"Content-Disposition: attachment; filename=\"report.pdf\"\r\n",
		"\r\n<img src=\"cid:image001.png\"> invite.ics notes.txt index.html\r\n",
		"X-Mailer: Mail (2.3445.104.11)\r\nUser-Agent: Client/1.2.3.4.5\r\n",
		"Received: from relay ([IPv6:2001:db8::25])\r\n\tby mx.example.net\r\n",
		"Received: from localhost (localhost [127.0.0.1]) (::1)\r\n",
		"Received: from relay (relay [203.0.113.9]) (relay [198.51.100.1])\r\n",
		"Date: Fri, 26 Sep 2025 22:12:37 +0000\r\n",
		"\r\ne.g. this, i.e. that. End of a sentence. Next one, at 10:15:00.\r\n",
		"\r\nhosts a.test, b.invalid, c.localhost, d.example, www.example.net.\r\n",
		"\r\nquestion=?what a = b ?= c\r\n",
		// An indented body line after a sentence is not a fold: it is not glued on.
		"Subject: x\r\n\r\nEnd of a sentence.\r\n  Indented next line\r\n",
	} {
		if got := maildirLeaks([]byte(content)); len(got) > 0 {
			t.Errorf("maildirLeaks(%q) = %q, want no findings", content, got)
		}
	}
}
