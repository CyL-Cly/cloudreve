package encrypt

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/cloudreve/Cloudreve/v4/inventory/types"
)

type (
	Cryptor interface {
		io.ReadCloser
		io.Seeker
		// LoadMetadata loads and decrypts the encryption metadata using the master key
		LoadMetadata(ctx context.Context, encryptedMetadata *types.EncryptMetadata) error
		// SetSource sets the encrypted data source and initializes the cipher stream
		SetSource(src io.ReadCloser, seeker io.Seeker, size, counterOffset int64) error
		// GenerateMetadata generates a new encryption metadata
		GenerateMetadata(ctx context.Context) (*types.EncryptMetadata, error)
	}

	CryptorFactory func(algorithm types.Cipher) (Cryptor, error)
)

func NewCryptorFactory(masterKeyVault MasterEncryptKeyVault) CryptorFactory {
	return func(algorithm types.Cipher) (Cryptor, error) {
		switch algorithm {
		case types.CipherAES256CTR:
			return NewAES256CTR(masterKeyVault), nil
		default:
			return nil, fmt.Errorf("unknown algorithm: %s", algorithm)
		}
	}
}

// Format tag for AEAD-wrapped keys. Legacy values start with a raw 16 byte IV,
// so a distinctive magic prefix is unambiguous (an IV beginning with "CRG1" is
// possible but then the legacy decryptor would fail anyway, and the tag lets us
// always try AEAD first).
var masterKeyWrapMagic = []byte("CRGK1")

// EncryptWithMasterKey wraps data with the master key using AES-256-GCM.
//
// SECURITY: the previous implementation used AES-256-CTR with no authentication
// tag, so an attacker with write access to the stored metadata could flip
// arbitrary bits of a wrapped file key without detection. GCM authenticates the
// ciphertext.
//
// Returns: "CRGK1" + [12-byte nonce] + [ciphertext + 16-byte tag]
func EncryptWithMasterKey(masterKey, data []byte) ([]byte, error) {
	gcm, err := newMasterKeyGCM(masterKey)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	result := make([]byte, 0, len(masterKeyWrapMagic)+len(nonce)+len(data)+gcm.Overhead())
	result = append(result, masterKeyWrapMagic...)
	result = append(result, nonce...)
	return gcm.Seal(result, nonce, data, masterKeyWrapMagic), nil
}

func DecriptKey(ctx context.Context, keyVault MasterEncryptKeyVault, encryptedKey []byte) ([]byte, error) {
	masterKey, err := keyVault.GetMasterKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get master key: %w", err)
	}
	return DecryptWithMasterKey(masterKey, encryptedKey)
}

// DecryptWithMasterKey unwraps data wrapped by EncryptWithMasterKey.
//
// New records are AES-256-GCM. Legacy records written as [16-byte IV] +
// AES-256-CTR ciphertext are still accepted so existing installations keep
// working; they are transparently re-wrapped with GCM the next time the key is
// written by cmd/masterkey.go.
func DecryptWithMasterKey(masterKey, encryptedData []byte) ([]byte, error) {
	if len(encryptedData) >= len(masterKeyWrapMagic) && bytes.Equal(encryptedData[:len(masterKeyWrapMagic)], masterKeyWrapMagic) {
		gcm, err := newMasterKeyGCM(masterKey)
		if err != nil {
			return nil, err
		}

		rest := encryptedData[len(masterKeyWrapMagic):]
		if len(rest) < gcm.NonceSize()+gcm.Overhead() {
			return nil, fmt.Errorf("wrapped key is truncated")
		}

		nonce := rest[:gcm.NonceSize()]
		ciphertext := rest[gcm.NonceSize():]
		// Fail closed: a tampered ciphertext must not decrypt to garbage.
		return gcm.Open(nil, nonce, ciphertext, masterKeyWrapMagic)
	}

	// Legacy unauthenticated format.
	return decryptLegacyCTR(masterKey, encryptedData)
}

// decryptLegacyCTR reads the pre-AEAD [IV]+CTR format. It exists only for
// backward compatibility with existing records.
func decryptLegacyCTR(masterKey, encryptedData []byte) ([]byte, error) {
	// Validate input length
	if len(encryptedData) < 16 {
		return nil, aes.KeySizeError(len(encryptedData))
	}

	// Extract IV and encrypted data
	iv := encryptedData[:16]
	encrypted := encryptedData[16:]

	// Create AES cipher with master key
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}

	// Decrypt data
	stream := cipher.NewCTR(block, iv)
	decrypted := make([]byte, len(encrypted))
	stream.XORKeyStream(decrypted, encrypted)

	return decrypted, nil
}

func newMasterKeyGCM(masterKey []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}
