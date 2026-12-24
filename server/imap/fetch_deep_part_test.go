package imap

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/helpers"
)

func onesPath(n int) []int {
	part := make([]int, n)
	for i := range part {
		part[i] = 1
	}
	return part
}

// Every part a BODYSTRUCTURE lists can be fetched, and a part number deeper than any is that of
// a part that does not exist. go-imap would look for it through a reader for each number.
func TestFetch_PartNumberDeeperThanBodyStructure(t *testing.T) {
	const depth = 20_000
	for _, tc := range []struct {
		name string
		open func(out *strings.Builder, i int)
		// deepest is the length of the longest part number the BODYSTRUCTURE lists.
		deepest int
	}{
		{"multiparts", func(out *strings.Builder, i int) {
			fmt.Fprintf(out, "Content-Type: multipart/mixed; boundary=b%06d\r\n\r\n--b%06d\r\n", i, i)
		}, helpers.MaxStructureDepth},
		{"attached messages", func(out *strings.Builder, _ int) {
			out.WriteString("Content-Type: message/rfc822\r\n\r\n")
		}, helpers.MaxStructureDepth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			for i := range depth {
				tc.open(&out, i)
			}
			out.WriteString("Content-Type: text/plain\r\n\r\nbody\r\n")
			body := []byte(out.String())

			fetch := func(part []int) (section, binary []byte, size uint32) {
				t.Helper()
				section, copied := safeExtractBodySection(body, &imap.FetchItemBodySection{Part: part})
				if !copied {
					t.Error("a part is reported to be the message itself")
				}
				binary, err := safeDecodeBinarySection(body, &imap.FetchItemBinarySection{Part: part})
				if err != nil {
					t.Fatal(err)
				}
				size, err = safeDecodeBinarySectionSize(body, &imap.FetchItemBinarySectionSize{Part: part})
				if err != nil {
					t.Fatal(err)
				}
				return section, binary, size
			}

			section, binary, size := fetch(onesPath(tc.deepest))
			if len(section) == 0 || len(binary) != len(section) || int(size) != len(section) {
				t.Errorf("deepest part listed: BODY %d octets, BINARY %d, BINARY.SIZE %d", len(section), len(binary), size)
			}

			start := time.Now()
			section, binary, size = fetch(onesPath(depth))
			if len(section) != 0 || len(binary) != 0 || size != 0 {
				t.Errorf("part that is not listed: BODY %d octets, BINARY %d, BINARY.SIZE %d", len(section), len(binary), size)
			}
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Errorf("part that is not listed took %v", elapsed)
			}
		})
	}
}
