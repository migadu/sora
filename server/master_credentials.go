package server

import (
	"crypto/sha256"
	"crypto/subtle"
)

// CheckMasterCredential reports whether a submitted master username or password
// matches the configured value. Comparing fixed-size digests gives the equality
// check the same amount of work regardless of either credential's length.
func CheckMasterCredential(provided string, configured []byte) bool {
	providedDigest := sha256.Sum256([]byte(provided))
	configuredDigest := sha256.Sum256(configured)
	return subtle.ConstantTimeCompare(providedDigest[:], configuredDigest[:]) == 1
}
