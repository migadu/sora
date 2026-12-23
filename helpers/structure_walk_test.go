package helpers

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/migadu/go-imap"
	"github.com/migadu/go-imap/imapserver"
)

// requireOnePassEqualsTwo checks the walk against the two passes it stands for: go-imap's
// extractor and attachmentInMessage.
func requireOnePassEqualsTwo(t testing.TB, raw []byte) (diverged bool) {
	t.Helper()
	want := imapserver.ExtractBodyStructureWithOptions(bytes.NewReader(raw), extractOptions)
	var w structureWalk
	w.message(bytes.NewReader(raw))
	got, attachment := walkStructure(raw)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("message %q\nbody structure %s\nwant           %s", raw, describe(got), describe(want))
	}
	if want := attachmentInMessage(raw); attachment != want {
		t.Fatalf("message %q\nattachment %d, want %d", raw, attachment, want)
	}
	return w.diverged
}

func describe(bs imap.BodyStructure) string {
	switch v := bs.(type) {
	case *imap.BodyStructureMultiPart:
		s := fmt.Sprintf("multipart/%s %+v (", v.Subtype, v.Extended)
		for _, child := range v.Children {
			s += describe(child) + " "
		}
		return s + ")"
	case *imap.BodyStructureSinglePart:
		s := fmt.Sprintf("%+v %+v %+v", *v, v.Text, v.Extended)
		if v.MessageRFC822 != nil {
			s += fmt.Sprintf(" [%d lines %+v %s]", v.MessageRFC822.NumLines, v.MessageRFC822.Envelope, describe(v.MessageRFC822.BodyStructure))
		}
		return s
	}
	return fmt.Sprintf("%#v", bs)
}

// randomEntity writes an entity with random MIME fields, right and wrong ones.
func randomEntity(rnd *rand.Rand, out *strings.Builder, depth int) {
	pick := func(from ...string) string { return from[rnd.Intn(len(from))] }
	eol := "\r\n"
	if rnd.Intn(12) == 0 {
		eol = "\n"
	}
	boundary := fmt.Sprintf("b%d", rnd.Intn(3))
	contentType := pick("text/plain", "text/html; charset=utf-8", "TEXT/Plain; charset=\"iso-8859-1\"; format=flowed",
		"image/png; name=a.png", "image/png", "application/pdf", "application/pdf; name=\"a b.pdf\"", "audio/ogg",
		"application/pkcs7-signature; name=smime.p7s", "application/pkcs7-mime", "message/rfc822", "message/global",
		"message/delivery-status", "text", "", "/", "text/plain; name*=utf-8''%E2%82%AC", "text/plain; charset",
		"(comment) text/plain (x)", "text/calendar; method=REQUEST;")
	children := false
	if depth < 5 && rnd.Intn(5) < 3 {
		children = true
		contentType = "multipart/" + pick("mixed", "alternative", "related", "digest", "signed", "report", "encrypted", "x y", "MIXED") +
			pick("; boundary="+boundary, "; boundary=\""+boundary+"\"", "; boundary="+boundary+"; charset=x", "; Boundary="+boundary+";",
				"; boundary*=us-ascii''"+boundary, "; boundary*0=b; boundary*1="+boundary[1:], "; boundary=other", "", "; boundary=",
				"; boundary="+boundary+"; boundary=b1", " (c); boundary="+boundary, "; boundary=\""+boundary+" \"", "; boundary="+boundary+"; bad")
	}
	if rnd.Intn(8) != 0 {
		out.WriteString(pick("Content-Type: ", "content-type:", "Content-Type : ", "Content-Type:\r\n ") + contentType + eol)
	}
	if rnd.Intn(15) == 0 {
		out.WriteString("Content-Type: " + pick("text/plain", "application/zip", "multipart/mixed; boundary="+boundary) + eol)
	}
	for range rnd.Intn(4) {
		out.WriteString(pick(
			"Content-Disposition: attachment; filename=a.txt", "Content-Disposition: inline", "Content-Disposition: inline; filename=\"x y.png\"",
			"Content-Disposition: inline; filename=x y.png", "Content-Disposition: INLINE;", "Content-Disposition: ;", "Content-Disposition: form-data; name=x",
			"Content-Transfer-Encoding: base64", "Content-Transfer-Encoding: (c) 7BIT", "Content-ID: <a@b>", "Content-Id: <c@d>", "Content-Description: =?utf-8?Q?=C3=A9?=",
			"Content-Language: en, de", "Content-Language:", "Content-Location: http://example.com/a", "Subject: s", "Date: Mon, 1 Jan 2024 10:00:00 PDT",
			"From: Ann <a@example.com>, b@example.com", "To: group: c@example.com;", "Message-ID: <m@example.com>", "X-Folded: a"+eol+"\tb",
			"Content-Disposition: attachment;"+eol+" filename*0=a; filename*1=.txt") + eol)
	}
	if rnd.Intn(25) == 0 {
		out.WriteString(pick("not a header line", ": no name", " leading space") + eol)
	}
	if rnd.Intn(30) != 0 {
		out.WriteString(eol)
	}
	switch {
	case children:
		if rnd.Intn(3) == 0 {
			out.WriteString("preamble" + eol)
		}
		for range rnd.Intn(4) {
			out.WriteString("--" + boundary + pick("", "", "", " ", "x") + eol)
			randomEntity(rnd, out, depth+1)
			if rnd.Intn(10) != 0 {
				out.WriteString(eol)
			}
		}
		if rnd.Intn(5) != 0 {
			out.WriteString("--" + boundary + "--" + eol)
		}
		if rnd.Intn(4) == 0 {
			out.WriteString("epilogue" + eol)
		}
	case strings.HasPrefix(contentType, "message/") && depth < 5:
		randomEntity(rnd, out, depth+1)
	default:
		for range rnd.Intn(4) {
			out.WriteString(pick("line", "", "--"+boundary, "a longer line of text", "\x00\xff") + eol)
		}
		if rnd.Intn(40) == 0 {
			out.WriteString(strings.Repeat("0123456789abcdef"+eol, 1000))
		}
	}
}

// One pass gives what the two give, on well-formed messages and on damaged ones.
func TestStructureWalkMatchesTwoPasses(t *testing.T) {
	const n = 60_000
	rnd := rand.New(rand.NewSource(1))
	diverged := 0
	results := map[attachmentResult]int{}
	for range n {
		var out strings.Builder
		randomEntity(rnd, &out, 0)
		raw := []byte(out.String())
		switch rnd.Intn(6) {
		case 0: // cut off
			raw = raw[:rnd.Intn(len(raw)+1)]
		case 1: // a damaged octet
			if len(raw) > 0 {
				raw[rnd.Intn(len(raw))] = "\r\n:;\"- \x00"[rnd.Intn(8)]
			}
		}
		if requireOnePassEqualsTwo(t, raw) {
			diverged++
		}
		results[attachmentInMessage(raw)]++
	}
	t.Logf("%d of %d messages needed a pass of their own for the attachment; results %v", diverged, n, results)
	if diverged == 0 || diverged > n/10 {
		t.Errorf("%d of %d messages diverged, want some, but few", diverged, n)
	}
	for _, result := range []attachmentResult{attachmentNone, attachmentUnknown, attachmentFound} {
		if results[result] < n/20 {
			t.Errorf("only %d messages with attachment result %d", results[result], result)
		}
	}
}

// The depth at which the attachment classification gives up is reached by both alike.
func TestStructureWalkMatchesTwoPassesAtDepthLimit(t *testing.T) {
	for _, depth := range []int{maxAttachmentMultipartDepth - 1, maxAttachmentMultipartDepth, maxAttachmentMultipartDepth + 1} {
		var out strings.Builder
		for i := range depth {
			fmt.Fprintf(&out, "Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n", i, i)
		}
		out.WriteString("Content-Type: application/pdf\r\n\r\nx\r\n")
		if requireOnePassEqualsTwo(t, []byte(out.String())) {
			t.Errorf("depth %d diverged", depth)
		}
	}
}

func FuzzStructureWalk(f *testing.F) {
	rnd := rand.New(rand.NewSource(2))
	for range 200 {
		var out strings.Builder
		randomEntity(rnd, &out, 0)
		f.Add([]byte(out.String()))
	}
	f.Fuzz(func(t *testing.T, raw []byte) { requireOnePassEqualsTwo(t, raw) })
}

func largeAttachment(size int) []byte {
	return []byte("From: a@example.com\r\nSubject: large\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n" +
		"--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		strings.Repeat(strings.Repeat("QUJD", 19)+"\r\n", size/78) + "--b--\r\n")
}

// The structure of a message is found without holding its parts in memory.
func TestSafeBodyStructureDoesNotHoldParts(t *testing.T) {
	raw := largeAttachment(8 << 20)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := SafeBodyStructure(raw); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Errorf("allocated %d bytes for a message of %d", allocated, len(raw))
	}
}
