package helpers

import (
	"encoding/base64"
	"errors"
	"io"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/emersion/go-message"
)

// indexedText is how much of a message's text the database keeps for the search index.
const indexedText = 64 * 1024

type countingBodyReader struct {
	r    io.Reader
	read int
}

func (c *countingBodyReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

// extractCounting extracts the text of raw and reports how many bytes of raw that read.
func extractCounting(t *testing.T, raw string) (text string, read int) {
	t.Helper()
	body := &countingBodyReader{r: strings.NewReader(raw)}
	entity, err := message.Read(body)
	if err != nil {
		t.Fatalf("message.Read: %v", err)
	}
	got, err := ExtractPlaintextBody(entity)
	if err != nil {
		t.Fatalf("ExtractPlaintextBody: %v", err)
	}
	if got == nil {
		t.Fatal("no text was extracted")
	}
	return *got, body.read
}

// withoutDataURIs is readWithoutDataURIs of a whole string.
func withoutDataURIs(t *testing.T, html string) string {
	t.Helper()
	got, err := readWithoutDataURIs(strings.NewReader(html), len(html)+len(embeddedImage))
	if err != nil {
		t.Fatalf("readWithoutDataURIs: %v", err)
	}
	return got
}

// TestExtractPlaintextBodyBoundsPartRead: the search index keeps 64 KB of a message's text, so
// a large text part must be neither read nor returned whole.
func TestExtractPlaintextBodyBoundsPartRead(t *testing.T) {
	const size = 5 * 1024 * 1024

	t.Run("text/plain", func(t *testing.T) {
		body := strings.Repeat("word ", size/5)
		text, read := extractCounting(t, "Content-Type: text/plain; charset=utf-8\r\n\r\n"+body)
		if len(text) <= indexedText {
			t.Errorf("%d bytes of text: the database can not tell that it was cut", len(text))
		}
		if len(text) > 256*1024 || !strings.HasPrefix(body, text) {
			t.Errorf("got %d bytes of text, want at most 256 KiB from the start of the body", len(text))
		}
		if read > 512*1024 {
			t.Errorf("read %d bytes of the message", read)
		}
	})

	t.Run("text/html", func(t *testing.T) {
		body := strings.Repeat("<p>word</p>", size/11)
		text, read := extractCounting(t, "Content-Type: text/html; charset=utf-8\r\n\r\n"+body)
		if len(text) <= indexedText {
			t.Errorf("only %d bytes of text", len(text))
		}
		if read > 1536*1024 {
			t.Errorf("read %d bytes of the message", read)
		}
	})
}

// A multi-byte character on the limit is left out whole.
func TestExtractPlaintextBodyCutsAtCharacter(t *testing.T) {
	for shift := range 4 {
		body := strings.Repeat("x", shift) + strings.Repeat("😀", 100*1024)
		text, _ := extractCounting(t, "Content-Type: text/plain; charset=utf-8\r\n\r\n"+body)
		if !utf8.ValidString(text) || !strings.HasPrefix(body, text) || len(text) < maxPlainTextForFTS-utf8.UTFMax {
			t.Errorf("shift %d: %d bytes of text, valid UTF-8: %v", shift, len(text), utf8.ValidString(text))
		}
	}
}

// Words between and after embedded images are found, however large the images are.
func TestExtractPlaintextBodyFindsTextAfterLargeImages(t *testing.T) {
	image := `<img src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(make([]byte, 2*1024*1024)) + `">`
	text, _ := extractCounting(t, "Content-Type: text/html; charset=utf-8\r\n\r\n"+
		"<p>before</p>"+image+"<p>between</p>"+image+"<p>after</p>")
	for _, word := range []string{"before", "between", "after"} {
		if !strings.Contains(text, word) {
			t.Errorf("%q is missing from the text", word)
		}
	}
	if len(text) > 1024 {
		t.Errorf("%d bytes of text: an image was not dropped", len(text))
	}
}

// The text is looked for in the first MaxMIMEParts entities, and an HTML text found there is
// used when there are more.
func TestExtractPlaintextBodyStopsAtMaxParts(t *testing.T) {
	const image = "--b\r\nContent-Type: image/png\r\n\r\nx\r\n"
	const html = "--b\r\nContent-Type: text/html\r\n\r\n<p>markup</p>\r\n"
	const plain = "--b\r\nContent-Type: text/plain\r\n\r\nplain\r\n"
	for _, tc := range []struct {
		name, parts, want string
		stopped           bool
	}{
		{"text at limit", strings.Repeat(image, MaxMIMEParts-2) + plain, "plain", false},
		{"no text up to limit", strings.Repeat(image, MaxMIMEParts-1), "", false},
		{"text over limit", strings.Repeat(image, MaxMIMEParts-1) + plain, "", true},
		{"HTML before and text over limit", html + strings.Repeat(image, MaxMIMEParts-2) + plain, "markup", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entity, err := message.Read(strings.NewReader("Content-Type: multipart/mixed; boundary=b\r\n\r\n" + tc.parts + "--b--\r\n"))
			if err != nil {
				t.Fatal(err)
			}
			text, err := FTSPlaintextBody(entity)
			if strings.TrimSpace(text) != tc.want || (err != nil) != tc.stopped {
				t.Errorf("got %q, %v; want %q and an error: %v", text, err, tc.want, tc.stopped)
			}
		})
	}
}

// A part whose text would not be used is not read, so a fault in it is not reported either.
func TestExtractPlaintextBodySkipsUnusedHTMLParts(t *testing.T) {
	text, _ := extractCounting(t, "Content-Type: multipart/mixed; boundary=b\r\n\r\n"+
		"--b\r\nContent-Type: text/html\r\n\r\n<p>first</p>\r\n"+
		"--b\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n!!not base64!!\r\n"+
		"--b--\r\n")
	if !strings.Contains(text, "first") {
		t.Errorf("text = %q, want the first HTML part", text)
	}

	// Plain text is preferred even when it comes last.
	text, _ = extractCounting(t, "Content-Type: multipart/mixed; boundary=b\r\n\r\n"+
		"--b\r\nContent-Type: text/html\r\n\r\n"+strings.Repeat("<p>first</p>", 200*1024)+"\r\n"+
		"--b\r\nContent-Type: text/html\r\n\r\n<p>second</p>\r\n"+
		"--b\r\nContent-Type: text/plain\r\n\r\nplain\r\n"+
		"--b--\r\n")
	if text != "plain" {
		t.Errorf("got %d bytes of text, want the text/plain part after a cut HTML part", len(text))
	}
}

// An image that starts right before the limit is dropped before the HTML is cut, so the word
// after it is found wherever the limit falls in the image.
func TestExtractPlaintextBodyFindsTextAfterImageOnTheLimit(t *testing.T) {
	image := `<img src="data:image/svg+xml;base64,` + strings.Repeat("QUJD", 100) + `">`
	for _, before := range []int{0, 12, 33, 34, 35, 60, 100, len(image) - 1, len(image)} {
		text, _ := extractCounting(t, "Content-Type: text/html; charset=utf-8\r\n\r\n"+
			strings.Repeat(" ", maxHTMLForFTS-before)+image+"needle")
		// Without the image, the word fits as soon as the rest of this does.
		if fits := before >= len(`<img src="`+embeddedImage+`">needle`); strings.Contains(text, "needle") != fits {
			t.Errorf("limit %d bytes into the image: text %q, want the word after it: %v", before, text, fits)
		}
	}
}

// readWithoutDataURIs replaces what the regular expression in its comment matches, and cuts
// the result at the limit, not its input.
func TestReadWithoutDataURIsMatchesRegexp(t *testing.T) {
	dataURI := regexp.MustCompile(`data:[^;]+;base64,[A-Za-z0-9+/=]{50,}`)
	pieces := []string{
		"data:", "data:", "image/png", ";", ";base64,", ";base64,", "base64,", ",", "=", `">`, "text ", "\xff", "é", "\r\n",
		strings.Repeat("A", 49), strings.Repeat("B", 50), strings.Repeat("C", 51), strings.Repeat("D", 100),
		"data:image/png;base64,", "data:text/html;charset=utf-8;base64,", embeddedImage,
	}
	rnd := rand.New(rand.NewSource(1))
	replaced := 0
	for range 200_000 {
		var in strings.Builder
		for range 1 + rnd.Intn(9) { // shorter than dataURILookahead altogether
			in.WriteString(pieces[rnd.Intn(len(pieces))])
		}
		want := dataURI.ReplaceAllString(in.String(), embeddedImage)
		if want != in.String() {
			replaced++
		}
		if got := withoutDataURIs(t, in.String()); got != want {
			t.Fatalf("input %q\n got %q\nwant %q", in.String(), got, want)
		}
		limit := rnd.Intn(len(in.String()) + 1)
		got, err := readWithoutDataURIs(strings.NewReader(in.String()), limit)
		if want := want[:min(len(want), limit)]; err != nil || got != want {
			t.Fatalf("input %q, limit %d\n got %q, %v\nwant %q", in.String(), limit, got, err, want)
		}
	}
	if replaced < 5_000 {
		t.Errorf("only %d inputs held a data URI", replaced)
	}
}

func TestReadWithoutDataURIsLimitAndError(t *testing.T) {
	uri := "data:image/png;base64," + strings.Repeat("A", 1000)
	for _, tc := range []struct {
		in    string
		limit int
		want  string
	}{
		{"abcdef", 6, "abcdef"},
		{"abcdef", 4, "abcd"},
		{"ab" + uri + `">cd`, 100, "ab" + embeddedImage + `">cd`},
		{"ab" + uri + `">cd`, 30, "ab" + embeddedImage + `">cd`}, // it falls into the base64
		{"ab" + uri + `">` + uri, 30, "ab" + embeddedImage + `">` + embeddedImage[:10]},
	} {
		got, err := readWithoutDataURIs(strings.NewReader(tc.in), tc.limit)
		if err != nil || got != tc.want {
			t.Errorf("limit %d: got %q, %v, want %q", tc.limit, got, err, tc.want)
		}
	}

	broken := errors.New("broken part")
	in := func() io.Reader { return io.MultiReader(strings.NewReader("abcdef"), errorReader{broken}) }
	if got, err := readWithoutDataURIs(in(), 100); !errors.Is(err, broken) || got != "" {
		t.Errorf("got %q, %v, want the error of the reader", got, err)
	}
	if got, err := readWithoutDataURIs(in(), 3); err != nil || got != "abc" {
		t.Errorf("got %q, %v, want the text before the limit", got, err)
	}
}

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

func BenchmarkExtractPlaintextBody(b *testing.B) {
	image := `<img src="data:image/png;base64,` + strings.Repeat("QUJD", 1024*1024) + `">`
	for name, raw := range map[string]string{
		"plain 14 MB":           "Content-Type: text/plain\r\n\r\n" + strings.Repeat("word ", 14*1024*1024/5),
		"html 28 KB":            "Content-Type: text/html\r\n\r\n" + strings.Repeat("<p>word</p>", 28*1024/11),
		"html with 4 MB image":  "Content-Type: text/html\r\n\r\n<p>before</p>" + image + "<p>after</p>",
		"plain 2 KB (ordinary)": "Content-Type: text/plain\r\n\r\n" + strings.Repeat("word ", 2*1024/5),
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				entity, err := message.Read(strings.NewReader(raw))
				if err != nil {
					b.Fatal(err)
				}
				if _, err := ExtractPlaintextBody(entity); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
