package helpers

import (
	"bytes"
	"encoding/gob"
	"fmt"

	"github.com/migadu/go-imap"
)

func init() {
	// Register the types that implement the BodyStructure interface
	gob.Register(&imap.BodyStructureSinglePart{})
	gob.Register(&imap.BodyStructureMultiPart{})
	gob.Register(&imap.BodyStructureText{})
	gob.Register(&imap.BodyStructureMessageRFC822{})
}

// Serialize the BodyStructure to Gob
func SerializeBodyStructureGob(bs *imap.BodyStructure) ([]byte, error) {
	// Handle nil pointer by creating a default body structure
	if bs == nil {
		defaultBodyStructure := &imap.BodyStructureSinglePart{
			Type:    "text",
			Subtype: "plain",
			Size:    0,
			Text:    &imap.BodyStructureText{}, // body-fld-lines is mandatory for a text part
		}
		var defaultBS imap.BodyStructure = defaultBodyStructure
		bs = &defaultBS
	}

	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(bs); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// maxStructureCopies bounds the octets SerializeBodyStructureGob copies, and so its memory.
const maxStructureCopies = 64 << 20

// checkStructureCopies returns an error for a body structure that costs too much to serialize.
// Gob writes an entity to a buffer of its own and copies that to the buffer of the entity
// around it, so each part is written once for every level it is nested in, and the buffers are
// kept for reuse. MaxStructureDepth and MaxMIMEParts bound the levels and the parts, but as many
// parts as that, all deep down or with long parameters, are still too much.
func checkStructureCopies(bs imap.BodyStructure) error {
	var size octetCounter
	enc := gob.NewEncoder(&size)
	var copies int64
	var check func(bs imap.BodyStructure, times int64) error
	check = func(bs imap.BodyStructure, times int64) error {
		var children []imap.BodyStructure
		switch v := bs.(type) {
		case *imap.BodyStructureMultiPart:
			own := *v
			children, own.Children = v.Children, nil
			bs = &own
		case *imap.BodyStructureSinglePart:
			if v.MessageRFC822 != nil {
				own, message := *v, *v.MessageRFC822
				children, message.BodyStructure = []imap.BodyStructure{message.BodyStructure}, nil
				own.MessageRFC822 = &message
				bs = &own
			}
		}
		size = 0
		if err := enc.Encode(&bs); err != nil {
			return err
		}
		if copies += int64(size) * times; copies > maxStructureCopies {
			return fmt.Errorf("body structure takes more than %d bytes to serialize", maxStructureCopies)
		}
		for _, child := range children {
			if err := check(child, times+1); err != nil {
				return err
			}
		}
		return nil
	}
	return check(bs, 1)
}

// octetCounter counts the octets written to it.
type octetCounter int64

func (n *octetCounter) Write(p []byte) (int, error) {
	*n += octetCounter(len(p))
	return len(p), nil
}

// Deserialize the Gob to BodyStructure
func DeserializeBodyStructureGob(data []byte) (*imap.BodyStructure, error) {
	var bs imap.BodyStructure
	dec := gob.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&bs); err != nil {
		return nil, err
	}
	return &bs, nil
}
