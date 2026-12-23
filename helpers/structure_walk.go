package helpers

import (
	"bufio"
	"bytes"
	"io"

	"github.com/emersion/go-message/textproto"
	"github.com/migadu/go-imap"
	"github.com/migadu/go-imap/imapserver"
)

// structureWalk is one pass over a raw message that gives the BODYSTRUCTURE
// imapserver.ExtractBodyStructure returns and what attachmentInMessage finds. Bodies are
// counted as they are read, not held: the extractor reads each part into memory, which for
// one large attachment is more than twice the message.
type structureWalk struct {
	attachment attachmentResult
	settled    bool // attachment is final
	// diverged is set when the two read a multipart differently, such as with another
	// boundary. The attachment result then needs a pass of its own.
	diverged bool
}

// attachmentScope is what a parent gives an entity for judging it. It is nil for an entity
// that attachmentInMessage does not visit.
type attachmentScope struct {
	inRelated   bool
	defaultType string
	depth       int // of multiparts around the entity
}

func (w *structureWalk) settle(result attachmentResult) {
	if !w.settled {
		w.attachment, w.settled = result, true
	}
}

func (w *structureWalk) undecided() {
	if !w.settled {
		w.attachment = attachmentUnknown
	}
}

// walkStructure returns the structure of a raw message and whether it has an attachment. It
// is indirected so tests can exercise the recovery of extractedStructure.
var walkStructure = func(data []byte) (imap.BodyStructure, attachmentResult) {
	var w structureWalk
	bs := w.message(bytes.NewReader(data))
	if w.diverged || len(data) == 0 {
		return bs, attachmentInMessage(data)
	}
	return bs, w.attachment
}

func (w *structureWalk) message(r io.Reader) imap.BodyStructure {
	br := bufio.NewReader(r)
	header, err := textproto.ReadHeader(br)
	if err != nil {
		w.settle(attachmentUnknown)
	}
	return w.entity(header, br, &attachmentScope{defaultType: "text/plain"})
}

func (w *structureWalk) entity(header textproto.Header, r io.Reader, scope *attachmentScope) imap.BodyStructure {
	bs := entityStructure(header)
	multi, isMulti := bs.(*imap.BodyStructureMultiPart)
	var boundary string
	if isMulti {
		boundary = multi.Extended.Params["boundary"]
	}

	var children *attachmentScope
	if w.settled {
		scope = nil
	}
	if scope != nil {
		v := judgeEntity(header, scope.inRelated, scope.defaultType)
		switch {
		case v.found:
			w.settle(attachmentFound)
		case v.multipart && scope.depth >= maxAttachmentMultipartDepth:
			w.settle(attachmentUnknown)
		case v.multipart && v.hasBoundary:
			if isMulti && boundary == v.boundary {
				children = &attachmentScope{v.inRelated, v.defaultType, scope.depth + 1}
			} else {
				w.diverged = true
			}
		case isMulti && !v.multipart && !v.unknown:
			w.diverged = true
		}
		if v.unknown || (v.multipart && !v.hasBoundary) {
			w.undecided()
		}
	}

	if isMulti {
		// ExtractBodyStructure gives a multipart without parts this one, for the text in it.
		noParts := multi.Children[0].(*imap.BodyStructureSinglePart)
		multi.Children = nil
		mr := textproto.NewMultipartReader(r, boundary)
		for {
			part, err := mr.NextPart()
			if part == nil {
				if children != nil && (err != io.EOF || len(multi.Children) == 0) {
					w.undecided()
				}
				break
			}
			multi.Children = append(multi.Children, w.entity(part.Header, part, children))
		}
		if len(multi.Children) == 0 {
			rest := bodyCounter{r: r}
			_, _ = io.Copy(io.Discard, &rest)
			noParts.Size, noParts.Text.NumLines = uint32(rest.size), rest.lines
			multi.Children = []imap.BodyStructure{noParts}
		}
		return multi
	}

	single := bs.(*imap.BodyStructureSinglePart)
	body := bodyCounter{r: r}
	if single.MessageRFC822 != nil {
		br := bufio.NewReader(&body)
		childHeader, _ := textproto.ReadHeader(br)
		single.MessageRFC822.Envelope = imapserver.ExtractEnvelopeWithOptions(childHeader, extractOptions)
		single.MessageRFC822.BodyStructure = w.entity(childHeader, br, nil)
	}
	_, _ = io.Copy(io.Discard, &body)
	if body.err != nil && scope != nil {
		w.undecided()
	}
	single.Size = uint32(body.size)
	if single.MessageRFC822 != nil {
		single.MessageRFC822.NumLines = body.lines
	}
	if single.Text != nil {
		single.Text.NumLines = body.lines
	}
	return single
}

// structureFields are the header fields a BODYSTRUCTURE describes an entity by.
var structureFields = []string{
	"Content-Type", "Content-Transfer-Encoding", "Content-Id", "Content-Description",
	"Content-Disposition", "Content-Language", "Content-Location",
}

// entityStructure returns ExtractBodyStructure's reading of an entity with this header and
// no body.
func entityStructure(header textproto.Header) imap.BodyStructure {
	var fields bytes.Buffer
	for _, name := range structureFields {
		for field := header.FieldsByKey(name); field.Next(); {
			if raw, err := field.Raw(); err == nil {
				fields.Write(raw)
			}
		}
	}
	fields.WriteString("\r\n")
	return imapserver.ExtractBodyStructureWithOptions(&fields, extractOptions)
}

// bodyCounter counts the octets and lines read from r. Whoever reads it sees what a
// bytes.Reader over the whole of r would give: full blocks, and an error only as the end of
// the data. The size of a multipart without parts depends on the block sizes.
type bodyCounter struct {
	r     io.Reader
	size  int64
	lines int64
	err   error // that ended r, other than io.EOF
	done  bool
}

func (c *bodyCounter) Read(p []byte) (n int, _ error) {
	for n < len(p) && !c.done {
		read, err := c.r.Read(p[n:])
		n += read
		if err != nil {
			c.done = true
			if err != io.EOF {
				c.err = err
			}
		}
	}
	c.size += int64(n)
	c.lines += int64(bytes.Count(p[:n], []byte("\n")))
	if n == 0 && len(p) > 0 {
		return 0, io.EOF
	}
	return n, nil
}
