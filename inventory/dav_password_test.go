package inventory

import (
	"strings"
	"testing"
)

func TestDavPasswordRoundTrip(t *testing.T) {
	const password = "correct horse battery staple"

	hashed, err := HashDavPassword(password)
	if err != nil {
		t.Fatalf("HashDavPassword() error = %v", err)
	}

	if strings.Contains(hashed, password) {
		t.Fatalf("hashed value leaks the plaintext: %q", hashed)
	}

	if !isHashedDavPassword(hashed) {
		t.Fatalf("hashed value is not tagged as an argon2id record: %q", hashed)
	}

	if !VerifyDavPassword(hashed, password) {
		t.Fatal("VerifyDavPassword() rejected the correct password")
	}

	if VerifyDavPassword(hashed, password+"x") {
		t.Fatal("VerifyDavPassword() accepted a wrong password")
	}

	if VerifyDavPassword(hashed, "") {
		t.Fatal("VerifyDavPassword() accepted an empty password")
	}
}

func TestDavPasswordSalted(t *testing.T) {
	const password = "same-password"

	first, err := HashDavPassword(password)
	if err != nil {
		t.Fatalf("HashDavPassword() error = %v", err)
	}
	second, err := HashDavPassword(password)
	if err != nil {
		t.Fatalf("HashDavPassword() error = %v", err)
	}

	if first == second {
		t.Fatal("two hashes of the same password are identical, the salt is not random")
	}
}

func TestDavPasswordEmptyRejected(t *testing.T) {
	if _, err := HashDavPassword(""); err == nil {
		t.Fatal("HashDavPassword(\"\") must fail")
	}
}

func TestVerifyDavPasswordLegacyPlaintext(t *testing.T) {
	// Rows written before hashing hold the raw value; they must still
	// authenticate so existing mounts keep working.
	if !VerifyDavPassword("legacy-secret", "legacy-secret") {
		t.Fatal("VerifyDavPassword() rejected a legacy plaintext record")
	}

	if VerifyDavPassword("legacy-secret", "wrong") {
		t.Fatal("VerifyDavPassword() accepted a wrong password against a legacy record")
	}

	if !NeedsDavPasswordRehash("legacy-secret") {
		t.Fatal("NeedsDavPasswordRehash() must flag a legacy plaintext record")
	}

	hashed, err := HashDavPassword("legacy-secret")
	if err != nil {
		t.Fatalf("HashDavPassword() error = %v", err)
	}
	if NeedsDavPasswordRehash(hashed) {
		t.Fatal("NeedsDavPasswordRehash() must not flag a hashed record")
	}
}

func TestVerifyDavPasswordRejectsTampering(t *testing.T) {
	hashed, err := HashDavPassword("tamper-me")
	if err != nil {
		t.Fatalf("HashDavPassword() error = %v", err)
	}

	// Flip one character in the digest segment.
	parts := strings.Split(hashed, "$")
	if len(parts) != 5 {
		t.Fatalf("unexpected record format: %q", hashed)
	}

	digest := []byte(parts[4])
	if digest[0] == 'A' {
		digest[0] = 'B'
	} else {
		digest[0] = 'A'
	}
	parts[4] = string(digest)

	if VerifyDavPassword(strings.Join(parts, "$"), "tamper-me") {
		t.Fatal("VerifyDavPassword() accepted a tampered digest")
	}

	for _, malformed := range []string{"argon2id$", "argon2id$v=19$m=1,t=1,p=1$", "argon2id$v=19$bogus$aa$bb"} {
		if VerifyDavPassword(malformed, "tamper-me") {
			t.Fatalf("VerifyDavPassword() accepted malformed record %q", malformed)
		}
	}
}
