package helpers

import (
	"bufio"
	"bytes"
	"io"

	"github.com/emersion/go-message/textproto"
	"github.com/migadu/go-imap"
	"github.com/migadu/go-imap/imapserver"
)

// MaxStructureDepth is how many multiparts and attached messages (message/rfc822 and
// message/global) may be nested in one another for a BODYSTRUCTURE to describe what is in
// them. Every octet is read through the readers of all the entities around it, so without a
// limit the work grows with the square of the size of a message that is nothing but nesting.
// Within a multipart that attachmentInMessage visits, both count the same levels and stop at
// the same one.
const MaxStructureDepth = maxAttachmentMultipartDepth

// structureWalk is one pass over a raw message that gives the BODYSTRUCTURE
// imapserver.ExtractBodyStructure returns, down to MaxStructureDepth and for the first
// MaxMIMEParts entities, and what attachmentInMessage finds. Bodies are counted as they are
// read, not held: the extractor reads each part into memory, which for one large attachment is
// more than twice the message.
type structureWalk struct {
	parts      int // entities described so far, as many as the structure lists
	attachment attachmentResult
	settled    bool // attachment is final
	// diverged is set when the two read a multipart differently, such as with another
	// boundary, or may stop at different parts. The attachment result then needs a pass of
	// its own.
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
	return w.entity(header, br, 0, &attachmentScope{defaultType: "text/plain"})
}

// entity describes one entity, of which r is the body, with depth multiparts and attached
// messages around it.
func (w *structureWalk) entity(header textproto.Header, r io.Reader, depth int, scope *attachmentScope) imap.BodyStructure {
	w.parts++
	bs := entityStructure(header)
	multi, isMulti := bs.(*imap.BodyStructureMultiPart)
	var boundary string
	if isMulti {
		boundary = multi.Extended.Params["boundary"]
	}

	var children *attachmentScope
	if w.settled || w.parts > MaxMIMEParts {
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

	if tooDeep(bs, depth) {
		bs, isMulti = opaqueStructure(header), false
	}
	if isMulti {
		// ExtractBodyStructure gives a multipart without parts this one, for the text in it.
		noParts := multi.Children[0].(*imap.BodyStructureSinglePart)
		multi.Children = nil
		mr := textproto.NewMultipartReader(r, boundary)
		for {
			// The parts after MaxMIMEParts are left out, so those listed have the number and
			// the size FETCH finds. The first part of a multipart is always listed, as a
			// structure cannot have a multipart without any, but it does not count for the
			// attachment.
			if w.parts >= MaxMIMEParts && len(multi.Children) > 0 {
				w.diverged = w.diverged || !w.settled
				break
			}
			part, err := mr.NextPart()
			if part == nil {
				if children != nil && (err != io.EOF || len(multi.Children) == 0) {
					w.undecided()
				}
				break
			}
			multi.Children = append(multi.Children, w.entity(part.Header, part, depth+1, children))
		}
		if len(multi.Children) == 0 {
			rest := bodyCounter{r: r}
			_, _ = io.Copy(io.Discard, &rest)
			noParts.Size, noParts.Text.NumLines = uint32(rest.size), rest.lines
			multi.Children = []imap.BodyStructure{noParts}
			w.parts++
		}
		return multi
	}

	single := bs.(*imap.BodyStructureSinglePart)
	body := bodyCounter{r: r}
	if single.MessageRFC822 != nil {
		br := bufio.NewReader(&body)
		childHeader, _ := textproto.ReadHeader(br)
		single.MessageRFC822.Envelope = imapserver.ExtractEnvelopeWithOptions(childHeader, extractOptions)
		single.MessageRFC822.BodyStructure = w.entity(childHeader, br, depth+1, nil)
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

// tooDeep reports whether an entity with depth others around it has entities of its own that
// MaxStructureDepth leaves out. An attached message stops one level before a multipart does.
// A multipart directly in it could not be made one part: its number, such as the 2.1 of a
// message that is part 2, is that of its first part (RFC 9051 §6.4.5), so FETCH would return
// something else than the structure describes.
func tooDeep(bs imap.BodyStructure, depth int) bool {
	if single, ok := bs.(*imap.BodyStructureSinglePart); ok {
		return single.MessageRFC822 != nil && depth >= MaxStructureDepth-1
	}
	return depth >= MaxStructureDepth
}

// structureFields are the header fields a BODYSTRUCTURE describes an entity by, besides its
// Content-Type.
var structureFields = []string{
	"Content-Transfer-Encoding", "Content-Id", "Content-Description",
	"Content-Disposition", "Content-Language", "Content-Location",
}

// entityStructure returns ExtractBodyStructure's reading of an entity with this header and
// no body.
func entityStructure(header textproto.Header) imap.BodyStructure {
	var fields bytes.Buffer
	copyFields(&fields, header, "Content-Type")
	copyFields(&fields, header, structureFields...)
	fields.WriteString("\r\n")
	return imapserver.ExtractBodyStructureWithOptions(&fields, extractOptions)
}

// opaqueStructure describes a multipart or an attached message as one part of unknown
// content, application/octet-stream (RFC 2046 §4.5.1), for what is in it not to be read.
func opaqueStructure(header textproto.Header) imap.BodyStructure {
	var fields bytes.Buffer
	fields.WriteString("Content-Type: application/octet-stream\r\n")
	copyFields(&fields, header, structureFields...)
	fields.WriteString("\r\n")
	return imapserver.ExtractBodyStructureWithOptions(&fields, extractOptions)
}

func copyFields(out *bytes.Buffer, header textproto.Header, names ...string) {
	for _, name := range names {
		for field := header.FieldsByKey(name); field.Next(); {
			if raw, err := field.Raw(); err == nil {
				out.Write(raw)
			}
		}
	}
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
