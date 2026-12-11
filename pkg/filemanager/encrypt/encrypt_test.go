package encrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"io"
	"testing"
)

var testMasterKey = bytes.Repeat([]byte{0x42}, 32)

func TestMasterKeyRoundTrip(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")

	wrapped, err := EncryptWithMasterKey(testMasterKey, secret)
	if err != nil {
		t.Fatalf("EncryptWithMasterKey() error = %v", err)
	}

	if bytes.Contains(wrapped, secret) {
		t.Fatal("wrapped key contains the plaintext")
	}

	got, err := DecryptWithMasterKey(testMasterKey, wrapped)
	if err != nil {
		t.Fatalf("DecryptWithMasterKey() error = %v", err)
	}

	if !bytes.Equal(got, secret) {
		t.Fatalf("round trip mismatch: got %x, want %x", got, secret)
	}
}

func TestMasterKeyNonceIsRandom(t *testing.T) {
	secret := []byte("payload")

	first, err := EncryptWithMasterKey(testMasterKey, secret)
	if err != nil {
		t.Fatalf("EncryptWithMasterKey() error = %v", err)
	}
	second, err := EncryptWithMasterKey(testMasterKey, secret)
	if err != nil {
		t.Fatalf("EncryptWithMasterKey() error = %v", err)
	}

	if bytes.Equal(first, second) {
		t.Fatal("two wraps of the same plaintext are identical, the nonce is reused")
	}
}

func TestMasterKeyRejectsTampering(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")

	wrapped, err := EncryptWithMasterKey(testMasterKey, secret)
	if err != nil {
		t.Fatalf("EncryptWithMasterKey() error = %v", err)
	}

	// Flip a bit in the ciphertext body: GCM must reject it instead of silently
	// returning corrupted plaintext (the old CTR implementation could not).
	tampered := make([]byte, len(wrapped))
	copy(tampered, wrapped)
	tampered[len(tampered)-1] ^= 0x01

	if _, err := DecryptWithMasterKey(testMasterKey, tampered); err == nil {
		t.Fatal("DecryptWithMasterKey() accepted a tampered ciphertext")
	}

	// Truncation must fail as well.
	if _, err := DecryptWithMasterKey(testMasterKey, wrapped[:len(masterKeyWrapMagic)+4]); err == nil {
		t.Fatal("DecryptWithMasterKey() accepted a truncated record")
	}
}

func TestLegacyCTRStillDecrypts(t *testing.T) {
	secret := []byte("legacy file key material!!!!")

	// Reproduce the pre-AEAD format: [16-byte IV] + AES-256-CTR ciphertext.
	block, err := aes.NewCipher(testMasterKey)
	if err != nil {
		t.Fatalf("aes.NewCipher() error = %v", err)
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		t.Fatalf("failed to read IV: %v", err)
	}

	encrypted := make([]byte, len(secret))
	cipher.NewCTR(block, iv).XORKeyStream(encrypted, secret)
	legacy := append(append([]byte{}, iv...), encrypted...)

	got, err := DecryptWithMasterKey(testMasterKey, legacy)
	if err != nil {
		t.Fatalf("DecryptWithMasterKey() rejected a legacy record: %v", err)
	}

	if !bytes.Equal(got, secret) {
		t.Fatalf("legacy decrypt mismatch: got %x, want %x", got, secret)
	}
}
