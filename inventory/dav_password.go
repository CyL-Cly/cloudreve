package inventory

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Dav password storage.
//
// Passwords must never be stored, compared, or indexed in plaintext: a leaked
// database, backup, or read replica would otherwise hand out every WebDAV
// credential in the clear. They are hashed with argon2id and verified in the
// application with a constant time comparison.
//
// The stored format is:
//
//	argon2id$v=19$m=<KiB>,t=<iters>,p=<threads>$<b64 salt>$<b64 hash>
//
// Legacy rows written before this change hold the raw plaintext password. They
// are still accepted (verifyDavPassword handles the fallback) and are upgraded
// transparently on the next successful authentication by the caller.

const (
	davPasswordScheme = "argon2id"

	davArgon2Memory  = 64 * 1024 // KiB
	davArgon2Time    = 2
	davArgon2Threads = 2
	davArgon2KeyLen  = 32
	davArgon2SaltLen = 16
)

// ErrDavPasswordUnusable is returned when a stored credential cannot be parsed.
var ErrDavPasswordUnusable = errors.New("dav password record is not usable")

// HashDavPassword hashes a WebDAV account password for storage.
func HashDavPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("dav password must not be empty")
	}

	salt := make([]byte, davArgon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}

	digest := argon2.IDKey([]byte(password), salt, davArgon2Time, davArgon2Memory, davArgon2Threads, davArgon2KeyLen)

	return fmt.Sprintf("%s$v=%d$m=%d,t=%d,p=%d$%s$%s",
		davPasswordScheme, argon2.Version, davArgon2Memory, davArgon2Time, davArgon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(digest),
	), nil
}

// isHashedDavPassword reports whether the stored value uses the argon2id format.
func isHashedDavPassword(stored string) bool {
	return strings.HasPrefix(stored, davPasswordScheme+"$")
}

// VerifyDavPassword reports whether password matches the stored record. The
// comparison is constant time for hashed records.
func VerifyDavPassword(stored, password string) bool {
	if stored == "" {
		return false
	}

	if !isHashedDavPassword(stored) {
		// Legacy plaintext row: constant time compare so timing does not leak
		// the stored value, and let the caller upgrade it on success.
		return subtle.ConstantTimeCompare([]byte(stored), []byte(password)) == 1
	}

	parts := strings.Split(stored, "$")
	if len(parts) != 5 {
		return false
	}

	var (
		version int
		memory  uint32
		time    uint32
		threads uint8
	)
	if _, err := fmt.Sscanf(parts[1], "v=%d", &version); err != nil {
		return false
	}
	if _, err := fmt.Sscanf(parts[2], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}

	if version != argon2.Version || memory == 0 || time == 0 || threads == 0 || len(expected) == 0 {
		return false
	}

	digest := argon2.IDKey([]byte(password), salt, time, memory, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(digest, expected) == 1
}

// NeedsDavPasswordRehash reports whether the stored record is a legacy plaintext
// value that should be replaced with an argon2id hash.
func NeedsDavPasswordRehash(stored string) bool {
	return stored != "" && !isHashedDavPassword(stored)
}

// davPasswordLookupKey derives a stable, non-reversible lookup key for a
// password. It is only used to narrow candidate rows during authentication; the
// real verification is always VerifyDavPassword.
func davPasswordLookupKey(password string) string {
	sum := sha256.Sum256([]byte(password))
	return base64.RawStdEncoding.EncodeToString(sum[:])
}
