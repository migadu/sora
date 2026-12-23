package tlsmanager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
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
//
// A write that fails in a way worth retrying, such as a 503, is repeated as often as the
// S3 client would, but from the read on: the client itself would send the same bytes
// again, over whatever another writer stored in the meantime.
func (c *S3Cache) putObjectChecked(ctx context.Context, s3Key string, data []byte, etag string, exists bool) error {
	retryer := c.client.Options().Retryer
	for attempt := 1; ; attempt++ {
		current, currentETag, err := c.getObjectETag(ctx, s3Key)
		missing := errors.Is(err, autocert.ErrCacheMiss)
		if err != nil && !missing {
			return err
		}
		if attempt > 1 && !missing && bytes.Equal(current, data) {
			return nil // the store kept the write it reported as failed
		}
		if exists == missing || (exists && currentETag != etag) {
			return errObjectChanged
		}

		err = c.putObject(ctx, s3Key, data, singleAttempt)
		if err == nil {
			break
		}
		if limit := retryer.MaxAttempts(); (limit > 0 && attempt >= limit) || !retryer.IsErrorRetryable(err) {
			return err
		}
		delay, delayErr := retryer.RetryDelay(attempt, err)
		if delayErr != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(delay):
		}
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

// singleAttempt keeps the S3 client from repeating a request by itself.
func singleAttempt(o *s3.Options) { o.RetryMaxAttempts = 1 }

// notImplemented reports whether the store answered 501, as stores do to a request header
// they do not support.
func notImplemented(err error) bool {
	var response *awshttp.ResponseError
	return errors.As(err, &response) && response.HTTPStatusCode() == http.StatusNotImplemented
}

const (
	// writeProbePrefix, followed by a random ID, names the object checkConditionalWrites
	// asks to replace. The name is new each time: a store that ignores the condition
	// writes the object, and the check then deletes it.
	writeProbePrefix = s3KeyPrefix + "conditional-write-probe-"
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

	probeKey := writeProbePrefix + uuid.NewString()
	input := c.putObjectInput(probeKey, nil)
	input.IfMatch = aws.String(writeProbeETag)
	_, err := c.client.PutObject(ctx, input)

	if notImplemented(err) && c.sseAlgorithm != "" {
		// Some stores answer the same to the encryption header. Ask without it, to name
		// the setting that helps.
		_, plainErr := c.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:  aws.String(c.bucket),
			Key:     aws.String(probeKey),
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
		if err := c.deleteObject(ctx, probeKey); err != nil {
			logger.Warn("TLS: Failed to delete the conditional write probe", "key", probeKey, "error", err)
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
