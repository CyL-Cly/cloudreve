package sso

import (
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/pkg/conf"
)

func TestEncodeDecodeState(t *testing.T) {
	secret := []byte("test-session-secret")
	original := &stateCookie{
		State:    "state-value",
		Verifier: "verifier-value",
		Redirect: "/home",
		Expires:  time.Now().Add(time.Minute).Unix(),
	}

	encoded, err := encodeState(secret, original)
	if err != nil {
		t.Fatalf("encodeState: %v", err)
	}

	decoded, err := decodeState(secret, encoded)
	if err != nil {
		t.Fatalf("decodeState: %v", err)
	}
	if decoded.State != original.State || decoded.Verifier != original.Verifier || decoded.Redirect != original.Redirect {
		t.Fatalf("decoded state mismatch: %+v", decoded)
	}

	if _, err := decodeState([]byte("other-secret"), encoded); err == nil {
		t.Fatal("expected signature verification to fail with a different secret")
	}

	tampered := encoded[:len(encoded)-1] + "0"
	if _, err := decodeState(secret, tampered); err == nil {
		t.Fatal("expected tampered cookie to be rejected")
	}
}

func TestDecodeStateExpired(t *testing.T) {
	secret := []byte("test-session-secret")
	encoded, err := encodeState(secret, &stateCookie{
		State:   "state-value",
		Expires: time.Now().Add(-time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("encodeState: %v", err)
	}

	if _, err := decodeState(secret, encoded); err == nil {
		t.Fatal("expected expired cookie to be rejected")
	}
}

func TestSafeRedirectPath(t *testing.T) {
	cases := map[string]string{
		"/home":                 "/home",
		"/folder/abc?x=1":       "/folder/abc?x=1",
		"":                      "",
		"home":                  "",
		"//evil.com":            "",
		"https://evil.com/path": "",
		"/\\evil.com":           "",
	}

	for input, expected := range cases {
		if got := safeRedirectPath(input); got != expected {
			t.Errorf("safeRedirectPath(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestBuildEmail(t *testing.T) {
	cfg := &conf.Sso{EmailDomain: "sso.local"}
	if got := buildEmail(cfg, "AbC-123"); got != "abc-123@sso.local" {
		t.Errorf("buildEmail = %q", got)
	}

	if got := buildEmail(cfg, "user@example.com"); got != "user-example.com@sso.local" {
		t.Errorf("buildEmail with special chars = %q", got)
	}

	if got := buildEmail(&conf.Sso{}, "550e8400-e29b-41d4-a716-446655440000"); got != "550e8400-e29b-41d4-a716-446655440000@sso.local" {
		t.Errorf("buildEmail with default domain = %q", got)
	}
}
