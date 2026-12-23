package storage

import (
	"errors"
	"fmt"
	"strings"
)

// Sentinel errors for storage operations.
// These errors can be checked using errors.Is() for proper error handling.

var (
	// ErrRetrieveFailed indicates that retrieval from storage failed
	ErrRetrieveFailed = errors.New("failed to retrieve message from storage")

	// ErrEmptyData indicates that storage returned empty data
	ErrEmptyData = errors.New("storage returned empty data")

	// ErrCorruptObject indicates that an object was fetched but cannot be decoded (its
	// ciphertext fails authentication, or is too short), or that it decrypts to another
	// message than its key names (GetBodyContext). It is a property of the stored
	// bytes, not of the storage service: it must neither be retried nor counted against
	// the circuit breaker, and readers treat it as permanent.
	ErrCorruptObject = errors.New("stored object is corrupt")
)

// BodyReadError classifies err, an error reading the body of an object whose GET
// succeeded (the body streams from the HTTP connection after GetContext returns).
//
// A read that fails partway, because the connection dropped, the request deadline
// passed or the stream ended early, says nothing about the stored object: it is
// wrapped in ErrRetrieveFailed, which readers answer with "try again later". Left
// unclassified, such an error read as permanent loss, and IMAP served an existing
// message as an empty one, which a client such as Thunderbird keeps.
//
// A checksum mismatch is the exception: the SDK received the whole body and it is not
// the object S3 stored a checksum for. It is wrapped in ErrCorruptObject, permanent,
// as retrying would fetch the same bytes. The SDK's error type is unexported, so it is
// recognised by its text; should that change, a mismatch reads as transient, which
// costs retries but loses nothing.
func BodyReadError(err error) error {
	if strings.Contains(err.Error(), "checksum did not match") {
		return fmt.Errorf("%w: %w", ErrCorruptObject, err)
	}
	return fmt.Errorf("%w: reading body: %w", ErrRetrieveFailed, err)
}
