package tlsmanager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/migadu/sora/logger"
	"golang.org/x/crypto/acme/autocert"
)

// errObjectChanged is the conflict that conditional_writes = false finds by reading,
// where a store with conditional writes answers 412.
var errObjectChanged = errors.New("certificate object changed since it was read")

// putObjectIfUnchanged replaces the object s3Key, last read with etag, or creates it when
// exists is false. If another writer changed it since, it fails with an error for which
// objectConflict is true, and the caller reads the object again.
//
// The store makes that check itself, atomically with the write. A store that cannot
// (conditional_writes = false) leaves it to putObjectChecked.
func (c *S3Cache) putObjectIfUnchanged(ctx context.Context, s3Key string, data []byte, etag string, exists bool) error {
	if !c.conditionalWrites {
		return c.putObjectChecked(ctx, s3Key, data, etag, exists)
	}
	ctx, cancel := context.WithTimeout(ctx, s3OperationTimeout)
	defer cancel()

	input := c.putObjectInput(s3Key, data)
	if exists {
		input.IfMatch = aws.String(etag)
	} else {
		input.IfNoneMatch = aws.String("*")
	}
	if _, err := c.client.PutObject(ctx, input); err != nil {
		if notImplemented(err) {
			return fmt.Errorf("failed to upload to S3 (if the store does not support If-Match and If-None-Match, "+
				"set conditional_writes = false in [tls.letsencrypt.s3]): %w", err)
		}
		return fmt.Errorf("failed to upload to S3: %w", err)
	}
	return nil
}

// putObjectChecked is putObjectIfUnchanged for a store without conditional writes. It
// reads the object right before the write, and again after it to find a write that landed
// on top. A writer that read the object before this write and stores its own after the
// second read still goes unseen: that is what conditional_writes = false gives up.
func (c *S3Cache) putObjectChecked(ctx context.Context, s3Key string, data []byte, etag string, exists bool) error {
	_, current, err := c.getObjectETag(ctx, s3Key)
	missing := errors.Is(err, autocert.ErrCacheMiss)
	if err != nil && !missing {
		return err
	}
	if exists == missing || (exists && current != etag) {
		return errObjectChanged
	}

	if err := c.putObject(ctx, s3Key, data); err != nil {
		return err
	}

	stored, err := c.getObject(ctx, s3Key)
	if errors.Is(err, autocert.ErrCacheMiss) {
		return errObjectChanged
	}
	if err != nil {
		return fmt.Errorf("failed to verify the certificate object written to S3: %w", err)
	}
	if !bytes.Equal(stored, data) {
		return errObjectChanged
	}
	return nil
}

// notImplemented reports whether the store answered 501, as stores do to a request header
// they do not support.
func notImplemented(err error) bool {
	var response *awshttp.ResponseError
	return errors.As(err, &response) && response.HTTPStatusCode() == http.StatusNotImplemented
}

const (
	// writeProbeKey names the object checkConditionalWrites asks to replace. It never
	// exists, unless the store ignores the condition.
	writeProbeKey = s3KeyPrefix + "conditional-write-probe"
	// writeProbeETag matches no object.
	writeProbeETag = `"00000000000000000000000000000000"`
)

// checkConditionalWrites logs, at startup, a store that cannot take the certificate
// writes this configuration sends. Such a store fails every one of them, but not until the
// next renewal, and then the certificate stays on the node that ordered it while the
// others serve the old one until it expires. It does not stop the server, which can still
// serve the certificates already stored.
//
// The probe asks to replace an object that does not exist, so a store that supports the
// condition refuses it and nothing is written.
func (c *S3Cache) checkConditionalWrites(ctx context.Context) {
	if !c.conditionalWrites {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, s3OperationTimeout)
	defer cancel()

	input := c.putObjectInput(writeProbeKey, nil)
	input.IfMatch = aws.String(writeProbeETag)
	_, err := c.client.PutObject(ctx, input)

	if notImplemented(err) && c.sseAlgorithm != "" {
		// Some stores answer the same to the encryption header. Ask without it, to name
		// the setting that helps.
		_, plainErr := c.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:  aws.String(c.bucket),
			Key:     aws.String(writeProbeKey),
			Body:    bytes.NewReader(nil),
			IfMatch: aws.String(writeProbeETag),
		})
		if plainErr == nil || objectConflict(plainErr) {
			logger.Error("TLS: The certificate store does not support the configured server-side encryption - certificates cannot be stored or renewed in it. "+
				"Set server_side_encryption in [tls.letsencrypt.s3] to a value it supports, or to \"\" to send no encryption header",
				"bucket", c.bucket, "server_side_encryption", c.sseAlgorithm, "error", err)
			err = plainErr
		}
	}

	switch {
	case err == nil:
		logger.Warn("TLS: The certificate store ignores If-Match - a node and sora-admin can overwrite each other's certificate changes unseen. "+
			"Set conditional_writes = false in [tls.letsencrypt.s3] to have Sora look for such changes itself", "bucket", c.bucket)
		if err := c.deleteObject(ctx, writeProbeKey); err != nil {
			logger.Warn("TLS: Failed to delete the conditional write probe", "key", writeProbeKey, "error", err)
		}
	case objectConflict(err):
		logger.Debug("TLS: The certificate store supports conditional writes", "bucket", c.bucket)
	case notImplemented(err):
		logger.Error("TLS: The certificate store does not support conditional writes (If-Match) - certificates cannot be stored or renewed in it. "+
			"Set conditional_writes = false in [tls.letsencrypt.s3]", "bucket", c.bucket, "error", err)
	default:
		logger.Warn("TLS: Could not check whether the certificate store supports conditional writes", "bucket", c.bucket, "error", err)
	}
}
