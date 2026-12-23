// Package storage provides S3-compatible object storage for email message bodies.
//
// This package implements message body storage with features including:
//   - Client-side AES-256-GCM encryption
//   - Content deduplication using BLAKE3 hashes
//   - Circuit breaker for resilience
//   - Automatic retry with exponential backoff
//   - Health monitoring and metrics
//
// # Storage Architecture
//
// Message bodies are stored in S3 using content-addressable storage.
// Each message is identified by its BLAKE3 hash, enabling automatic
// deduplication when the same message is delivered to multiple recipients.
//
// # Encryption
//
// When encryption is enabled, messages are encrypted client-side using
// AES-256-GCM before upload. The encryption key is configured in config.toml
// and should be a 32-byte hex-encoded string.
//
// # Usage Example
//
//	// Initialize storage
//	s3, err := storage.New(
//		"s3.amazonaws.com",
//		"access-key",
//		"secret-key",
//		"my-bucket",
//		true,  // use TLS
//		false, // debug mode
//		30*time.Second, // per-operation timeout
//		storage.WithRegion("eu-central-1"), // optional signing region
//	)
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	// Enable encryption (optional)
//	key, _ := hex.DecodeString("your-32-byte-hex-key")
//	s3.SetEncryptionKey(key)
//
//	// Store a message body
//	hash := "blake3-content-hash"
//	err = s3.PutObject(ctx, hash, messageBody)
//
//	// Retrieve a message body
//	body, err := s3.GetObject(ctx, hash)
//
// # Circuit Breaker
//
// The storage client includes a circuit breaker that prevents cascading
// failures when S3 becomes unavailable. The circuit opens after consecutive
// failures and enters a half-open state for testing recovery.
//
// # Health Monitoring
//
// Health status can be queried to determine if the storage backend is
// operational:
//
//	status := s3.HealthStatus()
//	if status.Status != "healthy" {
//		log.Printf("Storage unhealthy: %s", status.Message)
//	}
package storage

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/metrics"
)

type S3Storage struct {
	Client        *s3.Client
	BucketName    string
	Encrypt       bool
	EncryptionKey []byte
	Timeout       time.Duration // Timeout for individual S3 operations
}

// New connects to the bucket at endpoint. Empty keys take credentials from the AWS
// default credential chain; opts set what the arguments leave out, such as the region.
func New(endpoint, accessKeyID, secretAccessKey, bucketName string, useSSL bool, debug bool, timeout time.Duration, opts ...Option) (*S3Storage, error) {
	// Default timeout if not provided
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	cfg := ClientConfig{
		Endpoint:  endpoint,
		UseTLS:    useSSL,
		AccessKey: accessKeyID,
		SecretKey: secretAccessKey,
		Debug:     debug,
		LogPrefix: "STORAGE",
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	client, err := NewClient(ctx, cfg, func(o *s3.Options) {
		// Disable SDK-level retries; the resilient layer (pkg/resilient) handles retries
		// with circuit breaker and proper error classification
		o.RetryMaxAttempts = 1
	})
	if err != nil {
		return nil, err
	}

	logger.Info("STORAGE: Initialized AWS S3 client", "endpoint", endpoint, "bucket", bucketName,
		"region", client.Options().Region, "ssl", useSSL, "debug", debug, "timeout", timeout)

	// Return the initialized storage client
	return &S3Storage{
		Client:     client,
		BucketName: bucketName,
		Encrypt:    false,
		Timeout:    timeout,
	}, nil
}

// EnableEncryption enables client-side encryption for S3 storage with the [s3]
// encryption_key, which config.S3Config.Validate checks with the same parse.
func (s *S3Storage) EnableEncryption(encryptionKey string) error {
	masterKey, err := config.ParseS3EncryptionKey(encryptionKey)
	if err != nil {
		return err
	}

	s.Encrypt = true
	s.EncryptionKey = masterKey
	logger.Info("STORAGE: Client-side encryption enabled")

	return nil
}

// Exists checks if an object with the given key exists in the bucket.
func (s *S3Storage) ExistsContext(ctx context.Context, key string) (bool, string, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	input := &s3.HeadObjectInput{
		Bucket: aws.String(s.BucketName),
		Key:    aws.String(key),
	}

	result, err := s.Client.HeadObject(ctx, input)
	if err == nil {
		versionID := ""
		if result.VersionId != nil {
			versionID = *result.VersionId
		}
		return true, versionID, nil // Object exists
	}

	// Check if the error is a 404 Not Found
	var responseError *awshttp.ResponseError
	if errors.As(err, &responseError) {
		if responseError.HTTPStatusCode() == http.StatusNotFound {
			return false, "", nil // Object does not exist
		}
	}

	// Other error occurred
	return false, "", fmt.Errorf("failed to stat object %s: %w", key, err)
}

// ValidateBucketContext proves that the configured bucket is accessible before a caller
// uses object-level 404s as authority for a destructive repair. HeadObject cannot tell a
// missing key from a missing bucket: both are commonly flattened to HTTP 404.
func (s *S3Storage) ValidateBucketContext(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	_, err := s.Client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(s.BucketName)})
	if err != nil {
		return fmt.Errorf("failed to access S3 bucket %s: %w", s.BucketName, err)
	}
	return nil
}

func (s *S3Storage) PutContext(ctx context.Context, key string, body io.Reader, size int64) error {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	// If encryption is enabled, encrypt the data before uploading
	if s.Encrypt {
		encryptedData, err := s.encryptFrom(body, size)
		if err != nil {
			metrics.StorageOperationErrors.WithLabelValues("PUT", "encryption_error").Inc()
			return fmt.Errorf("failed to encrypt data: %w", err)
		}

		input := &s3.PutObjectInput{
			Bucket: aws.String(s.BucketName),
			Key:    aws.String(key),
			Body:   bytes.NewReader(encryptedData),
		}

		_, err = s.Client.PutObject(ctx, input)
		if err != nil {
			metrics.StorageOperationErrors.WithLabelValues("PUT", classifyS3Error(err)).Inc()
		}
		// sora_s3_operations_total (the error-rate counter) is recorded once per
		// logical operation by the resilient layer (resilient.RecordS3Operation)
		// after retries settle, so it is intentionally not incremented per attempt
		// here. Duration stays per attempt as a true per-call latency sample.
		metrics.S3OperationDuration.WithLabelValues("PUT").Observe(time.Since(start).Seconds())
		return err
	}

	// No encryption, upload as-is
	input := &s3.PutObjectInput{
		Bucket: aws.String(s.BucketName),
		Key:    aws.String(key),
		Body:   body,
	}

	_, err := s.Client.PutObject(ctx, input)
	if err != nil {
		metrics.StorageOperationErrors.WithLabelValues("PUT", classifyS3Error(err)).Inc()
	}
	metrics.S3OperationDuration.WithLabelValues("PUT").Observe(time.Since(start).Seconds())
	return err
}

// newGCM builds the AEAD used for client-side encryption.
//
// The stored layout is `nonce || GCM(plaintext || tag)` and is FROZEN: deployments hold
// large numbers of objects written this way, so any change here has to keep reading and
// writing exactly these bytes. See storage/encryption_inplace_test.go, which pins both
// directions against a copy of the original implementation.
func (s *S3Storage) newGCM() (cipher.AEAD, error) {
	block, err := aes.NewCipher(s.EncryptionKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// encryptData encrypts data using AES-256-GCM. The caller's slice is left untouched, so
// this necessarily holds the plaintext and the ciphertext at once; prefer encryptFrom when
// the body is a reader of known length.
func (s *S3Storage) encryptData(plaintext []byte) ([]byte, error) {
	gcm, err := s.newGCM()
	if err != nil {
		return nil, err
	}

	// Create a random nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	// Encrypt the data
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

// encryptFrom reads size bytes from body and returns them encrypted, in ONE allocation.
//
// The read-then-encrypt shape it replaces cost about 3x the message size per upload:
// io.ReadAll grows its buffer by doubling, and Seal then allocated the ciphertext
// separately, leaving plaintext and ciphertext resident together. Multiplied by the
// uploader's default concurrency of 20 that dominated the process footprint, and it
// cancelled out the uploader's switch to streaming the body from disk.
//
// Here the output buffer is allocated once at its final length, the body is read into the
// region after the nonce, and Seal writes over that same region: crypto/cipher permits an
// exactly-overlapping destination, which is why the seal target starts at the first
// plaintext byte rather than at the start of the buffer.
//
// The produced bytes are identical in layout to encryptData's - this is an allocation
// change, not a format change.
func (s *S3Storage) encryptFrom(body io.Reader, size int64) ([]byte, error) {
	gcm, err := s.newGCM()
	if err != nil {
		return nil, err
	}

	// A caller that does not know the length still has to work; fall back to the
	// two-buffer path rather than guessing.
	if size < 0 {
		data, err := io.ReadAll(body)
		if err != nil {
			return nil, fmt.Errorf("failed to read data for encryption: %w", err)
		}
		return s.encryptData(data)
	}

	nonceSize := gcm.NonceSize()
	buf := make([]byte, nonceSize+int(size), nonceSize+int(size)+gcm.Overhead())

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	copy(buf[:nonceSize], nonce)

	if _, err := io.ReadFull(body, buf[nonceSize:]); err != nil {
		return nil, fmt.Errorf("failed to read %d bytes for encryption: %w", size, err)
	}

	// A body longer than its declared size would be silently truncated into the object,
	// and the truncation would only surface later as a content-hash mismatch on read.
	var extra [1]byte
	if n, err := body.Read(extra[:]); n > 0 || (err != nil && err != io.EOF) {
		if n > 0 {
			return nil, fmt.Errorf("body is longer than the declared size of %d bytes", size)
		}
		return nil, fmt.Errorf("failed to confirm end of body: %w", err)
	}

	// Seal over the plaintext in place. dst is buf[:nonceSize] so the appended ciphertext
	// begins exactly where the plaintext begins - an exact overlap, which is allowed;
	// any other offset would panic with "invalid buffer overlap".
	return gcm.Seal(buf[:nonceSize], nonce, buf[nonceSize:], nil), nil
}

// decryptData decrypts data using AES-256-GCM.
//
// It CONSUMES its argument: the plaintext is written over the ciphertext in place, so the
// caller must not read ciphertext afterwards and must not pass a buffer it shares. That
// buys the read path the same saving as encryptFrom - one buffer instead of the ciphertext
// and the plaintext together - and both call sites own their buffer outright.
//
// Authentication is unaffected: Open still verifies the tag over the whole message before
// returning, and returns an error without exposing a plaintext if it fails.
func (s *S3Storage) decryptData(ciphertext []byte) ([]byte, error) {
	gcm, err := s.newGCM()
	if err != nil {
		return nil, err
	}

	// Extract the nonce from the ciphertext
	if len(ciphertext) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonceSize := gcm.NonceSize()
	nonce := make([]byte, nonceSize)
	copy(nonce, ciphertext[:nonceSize])
	body := ciphertext[nonceSize:]

	// dst starts at the first ciphertext byte, an exact overlap, so the plaintext is
	// written over the body as it is decrypted.
	return gcm.Open(body[:0], nonce, body, nil)
}

// Get fetches an object with no caller context: the read is bounded only by the
// configured operation timeout. Interactive readers use GetContext so a client that
// gives up, or a deadline they set, ends the request.
func (s *S3Storage) Get(key string) (io.ReadCloser, error) {
	return s.GetContext(context.Background(), key)
}

// GetContext fetches an object within the caller's context and the configured
// operation timeout, whichever ends first. The context stays attached to the streamed
// body until the returned reader is closed.
func (s *S3Storage) GetContext(ctx context.Context, key string) (io.ReadCloser, error) {
	return s.get(ctx, key, false)
}

// GetBodyContext is GetContext for reading a message body to somebody. With client-side
// encryption it also checks that the object is the body key names, and otherwise returns
// ErrCorruptObject.
//
// Decryption alone does not show that. One key encrypts every object, and the format,
// which is frozen (newGCM), does not authenticate the name an object is stored under. So
// anyone who can write to the bucket could put one user's object in place of another's,
// and it would decrypt. A body's key ends in the digest of its content, though, and the
// key comes from the database, not from the bucket. The check compares the two.
//
// Without encryption the body streams and is not checked: whoever can write to such a
// bucket can read and forge its objects anyway. The tools that inspect or move objects by
// their digest (verify, import rekey) read with GetContext and compare it themselves.
func (s *S3Storage) GetBodyContext(ctx context.Context, key string) (io.ReadCloser, error) {
	return s.get(ctx, key, true)
}

// checkBodyKey returns ErrCorruptObject when body is not the content that key,
// <domain>/<localpart>/<digest>, names.
func checkBodyKey(key string, body []byte) error {
	digest := key[strings.LastIndexByte(key, '/')+1:]
	if helpers.ContentHasDigest(body, digest) {
		return nil
	}
	return fmt.Errorf("%w: it decrypts to another message than its key names", ErrCorruptObject)
}

func (s *S3Storage) get(ctx context.Context, key string, checkKey bool) (io.ReadCloser, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)

	input := &s3.GetObjectInput{
		Bucket: aws.String(s.BucketName),
		Key:    aws.String(key),
	}

	// sora_s3_operations_total (the error-rate counter) is recorded once per
	// logical operation by the resilient layer (resilient.RecordS3Operation)
	// after retries settle, not per attempt here. Duration stays per attempt.
	result, err := s.Client.GetObject(ctx, input)
	if err != nil {
		cancel() // cancel immediately on error
		metrics.S3OperationDuration.WithLabelValues("GET").Observe(time.Since(start).Seconds())
		return nil, err
	}

	// If encryption is enabled, decrypt the data after downloading
	if s.Encrypt {
		// Encrypted path: read entire body within the timeout, then cancel
		encryptedData, err := io.ReadAll(result.Body)
		cancel() // done with the HTTP connection
		if err != nil {
			metrics.S3OperationDuration.WithLabelValues("GET").Observe(time.Since(start).Seconds())
			result.Body.Close()
			return nil, fmt.Errorf("failed to read encrypted data: %w", BodyReadError(err))
		}

		logger.Debug("Storage: Read encrypted data from S3", "key", key, "encrypted_size", len(encryptedData))

		// Close the original reader since we've read all the data
		if err := result.Body.Close(); err != nil {
			logger.Warn("Storage: Failed to close S3 object", "error", err)
		}

		decryptedData, err := s.decryptData(encryptedData)
		if err != nil {
			metrics.S3OperationDuration.WithLabelValues("GET").Observe(time.Since(start).Seconds())
			logger.Error("Storage: Decryption failed", "key", key, "encrypted_size", len(encryptedData), "error", err)
			return nil, fmt.Errorf("%w: failed to decrypt data: %v", ErrCorruptObject, err)
		}
		if checkKey {
			if err := checkBodyKey(key, decryptedData); err != nil {
				metrics.S3OperationDuration.WithLabelValues("GET").Observe(time.Since(start).Seconds())
				logger.Error("Storage: Object refused, its content does not match its key", "key", key, "decrypted_size", len(decryptedData))
				return nil, err
			}
		}

		if len(decryptedData) == 0 {
			logger.Warn("Storage: Decryption returned empty data", "key", key, "encrypted_size", len(encryptedData))
			// Still return it, but log the warning so we know what happened
		} else {
			logger.Debug("Storage: Successfully decrypted data", "key", key, "decrypted_size", len(decryptedData))
		}

		metrics.S3OperationDuration.WithLabelValues("GET").Observe(time.Since(start).Seconds())
		return io.NopCloser(bytes.NewReader(decryptedData)), nil
	}

	// Non-encrypted path: body streams from the HTTP connection.
	// The timeout context must stay alive until the caller finishes reading,
	// so we wrap the body to cancel the context on Close().
	metrics.S3OperationDuration.WithLabelValues("GET").Observe(time.Since(start).Seconds())
	return &cancelOnCloseReader{ReadCloser: result.Body, cancel: cancel}, nil
}

// cancelOnCloseReader wraps an io.ReadCloser and calls a cancel function on Close.
// This keeps a context alive while the body is being streamed, ensuring the
// timeout applies to the full body read, not just the initial HTTP response.
type cancelOnCloseReader struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (r *cancelOnCloseReader) Close() error {
	err := r.ReadCloser.Close()
	r.cancel()
	return err
}

func (s *S3Storage) DeleteContext(ctx context.Context, key string) error {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	input := &s3.DeleteObjectInput{
		Bucket: aws.String(s.BucketName),
		Key:    aws.String(key),
	}

	_, err := s.Client.DeleteObject(ctx, input)
	if err != nil {
		// S3: DeleteObject on non-existent keys returns 204 (success), so this
		// branch only fires on real errors. B2 returns 400 "InvalidRequest: File
		// not present" for non-existent keys — treat as success (idempotent delete).
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) && apiErr.ErrorCode() == "InvalidRequest" {
			logger.Debug("STORAGE: Object does not exist in S3 - delete is no-op", "key", key)
			metrics.S3OperationDuration.WithLabelValues("DELETE").Observe(time.Since(start).Seconds())
			return nil
		}

		// Also handle 404 Not Found from other S3-compatible providers
		var httpErr *awshttp.ResponseError
		if errors.As(err, &httpErr) && httpErr.HTTPStatusCode() == http.StatusNotFound {
			logger.Debug("STORAGE: Object does not exist in S3 - delete is no-op", "key", key)
			metrics.S3OperationDuration.WithLabelValues("DELETE").Observe(time.Since(start).Seconds())
			return nil
		}

		metrics.S3OperationDuration.WithLabelValues("DELETE").Observe(time.Since(start).Seconds())
		return err
	}

	// sora_s3_operations_total (the error-rate counter) is recorded once per
	// logical operation by the resilient layer (resilient.RecordS3Operation)
	// after retries settle, not per attempt here.
	metrics.S3OperationDuration.WithLabelValues("DELETE").Observe(time.Since(start).Seconds())
	return nil
}

// DeleteBulk deletes multiple objects in a single S3 API call (up to 1000 objects)
// Returns a map of key -> error for any objects that failed to delete
// S3's DeleteObjects API is idempotent - deleting non-existent objects succeeds
func (s *S3Storage) DeleteBulkContext(ctx context.Context, keys []string) map[string]error {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	if len(keys) == 0 {
		return nil
	}

	if len(keys) > 1000 {
		logger.Warn("STORAGE: DeleteBulk called with more than 1000 keys, only first 1000 will be deleted", "count", len(keys))
		keys = keys[:1000]
	}

	// Build DeleteObjects input
	var objects []types.ObjectIdentifier
	for _, key := range keys {
		objects = append(objects, types.ObjectIdentifier{
			Key: aws.String(key),
		})
	}

	input := &s3.DeleteObjectsInput{
		Bucket: aws.String(s.BucketName),
		Delete: &types.Delete{
			Objects: objects,
			Quiet:   aws.Bool(true), // Only return errors, not successful deletes
		},
	}

	output, err := s.Client.DeleteObjects(ctx, input)

	metrics.S3OperationDuration.WithLabelValues("DELETE_BULK").Observe(time.Since(start).Seconds())

	if err != nil {
		// Entire operation failed
		logger.Error("STORAGE: Bulk delete failed", "count", len(keys), "error", err)

		// Return error for all keys
		errors := make(map[string]error)
		for _, key := range keys {
			errors[key] = err
		}
		return errors
	}

	// Check for partial failures.
	// sora_s3_operations_total (the error-rate counter) is recorded once per logical
	// operation by the resilient layer (resilient.RecordS3Operation) after retries
	// settle, not per attempt here — same as Delete.
	errors := make(map[string]error)
	if len(output.Errors) > 0 {
		for _, deleteError := range output.Errors {
			key := aws.ToString(deleteError.Key)
			code := aws.ToString(deleteError.Code)
			message := aws.ToString(deleteError.Message)
			errors[key] = &DeleteObjectError{Code: code, Message: message}
			logger.Warn("STORAGE: Failed to delete object in bulk operation", "key", key, "code", code, "message", message)
		}
	}

	successCount := len(keys) - len(errors)
	logger.Info("STORAGE: Bulk delete completed", "total", len(keys), "success", successCount, "failed", len(errors))

	return errors
}

// classifyS3Error classifies S3 errors for metrics tracking
func classifyS3Error(err error) string {
	if err == nil {
		return "none"
	}

	errStr := err.Error()
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case contains(errStr, "AccessDenied") || contains(errStr, "Forbidden"):
		return "access_denied"
	case contains(errStr, "NoSuchKey") || contains(errStr, "NotFound"):
		return "not_found"
	case contains(errStr, "SlowDown") || contains(errStr, "RequestLimitExceeded"):
		return "throttled"
	case contains(errStr, "connection refused") || contains(errStr, "no such host"):
		return "network_error"
	default:
		return "unknown"
	}
}

func contains(s, substr string) bool {
	return bytes.Contains([]byte(s), []byte(substr))
}

func (s *S3Storage) CopyContext(ctx context.Context, sourcePath, destPath string) error {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	// If encryption is enabled, we need to download, decrypt, and re-upload
	if s.Encrypt {
		// Get the source object
		sourceObj, err := s.Get(sourcePath)
		if err != nil {
			return fmt.Errorf("failed to get source object for copy: %w", err)
		}
		defer sourceObj.Close()

		// Read all data (it's already decrypted by Get if encryption is enabled)
		data, err := io.ReadAll(sourceObj)
		if err != nil {
			return fmt.Errorf("failed to read source object data: %w", err)
		}

		// Put the data to the destination (it will be encrypted by Put if encryption is enabled)
		err = s.Put(destPath, bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return fmt.Errorf("failed to put data to destination: %w", err)
		}

		return nil
	}

	// No encryption, use the standard copy operation
	copySource := fmt.Sprintf("%s/%s", s.BucketName, sourcePath)
	input := &s3.CopyObjectInput{
		Bucket:     aws.String(s.BucketName),
		CopySource: aws.String(copySource),
		Key:        aws.String(destPath),
	}

	_, err := s.Client.CopyObject(ctx, input)
	if err != nil {
		return fmt.Errorf("failed to copy object from %s to %s: %w", sourcePath, destPath, err)
	}
	return nil
}

// S3Object represents an S3 object in list results
type S3Object struct {
	Key          string
	Size         int64
	LastModified time.Time
	ETag         string
}

// ListObjects lists objects in S3 with the given prefix. Both channels are closed when
// the listing ends, errCh first; a failure, or the cancellation of ctx, is sent on errCh
// before that. A caller may stop reading objects once ctx is cancelled.
func (s *S3Storage) ListObjects(ctx context.Context, prefix string, recursive bool) (<-chan S3Object, <-chan error) {
	objectCh := make(chan S3Object)
	errCh := make(chan error, 1)

	go func() {
		defer close(objectCh)
		defer close(errCh)

		input := &s3.ListObjectsV2Input{
			Bucket: aws.String(s.BucketName),
			Prefix: aws.String(prefix),
		}

		if !recursive {
			input.Delimiter = aws.String("/")
		}

		paginator := s3.NewListObjectsV2Paginator(s.Client, input)

		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				errCh <- err
				return
			}

			for _, object := range page.Contents {
				obj := S3Object{
					Key:          aws.ToString(object.Key),
					Size:         aws.ToInt64(object.Size),
					LastModified: aws.ToTime(object.LastModified),
					ETag:         strings.Trim(aws.ToString(object.ETag), "\""),
				}
				select {
				case objectCh <- obj:
				case <-ctx.Done():
					errCh <- ctx.Err()
					return
				}
			}
		}
	}()

	return objectCh, errCh
}

// Context-free variants. Each is bounded only by the configured operation timeout;
// callers with a request or command context (readers, the uploader, the cleaner) use
// the *Context form so that a client that gives up, a deadline, or a shutdown ends the
// request instead of letting it run to the timeout on its own.

func (s *S3Storage) Exists(key string) (bool, string, error) {
	return s.ExistsContext(context.Background(), key)
}

func (s *S3Storage) Put(key string, body io.Reader, size int64) error {
	return s.PutContext(context.Background(), key, body, size)
}

func (s *S3Storage) Delete(key string) error {
	return s.DeleteContext(context.Background(), key)
}

func (s *S3Storage) DeleteBulk(keys []string) map[string]error {
	return s.DeleteBulkContext(context.Background(), keys)
}

func (s *S3Storage) Copy(sourcePath, destPath string) error {
	return s.CopyContext(context.Background(), sourcePath, destPath)
}
