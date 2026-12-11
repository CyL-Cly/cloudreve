package cache

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
)

func newTestMemoStore(t *testing.T) *MemoStore {
	t.Helper()
	return &MemoStore{Store: &sync.Map{}}
}

func TestPersistUsesOwnerOnlyPermission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes are not enforced on Windows")
	}

	store := newTestMemoStore(t)
	if err := store.Set("secret_key", "super-secret", 60); err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	path := filepath.Join(t.TempDir(), "cache_persist.bin")
	if err := store.Persist(path); err != nil {
		t.Fatalf("Persist() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}

	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("cache file mode = %#o, want 0600", mode)
	}
}

func TestPersistTightensLegacyPermission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes are not enforced on Windows")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "cache_persist.bin")

	// Simulate a snapshot left behind by an older release.
	if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
		t.Fatalf("failed to seed legacy file: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("failed to chmod seed file: %v", err)
	}

	store := newTestMemoStore(t)
	if err := store.Set("k", "v", 60); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if err := store.Persist(path); err != nil {
		t.Fatalf("Persist() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}

	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("cache file mode = %#o, want 0600", mode)
	}
}

func TestTakeConsumesValue(t *testing.T) {
	store := newTestMemoStore(t)

	if err := store.Set("ticket", 42, 60); err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	value, ok := store.Take("ticket")
	if !ok {
		t.Fatal("Take() reported the key as missing")
	}
	if value != 42 {
		t.Fatalf("Take() = %v, want 42", value)
	}

	// A second Take must miss: this is what makes one-time credentials
	// single-use.
	if _, ok := store.Take("ticket"); ok {
		t.Fatal("Take() returned the same value twice")
	}
}

func TestTakeIgnoresExpiredValue(t *testing.T) {
	store := newTestMemoStore(t)

	// A TTL of 0 means "no expiry" for this store, so seed an entry that has
	// already lapsed instead of relying on the TTL argument.
	store.Store.Store("gone", itemWithTTL{Value: "value", Expires: time.Now().Add(-time.Second).Unix()})

	if _, ok := store.Take("gone"); ok {
		t.Fatal("Take() returned an expired value")
	}

	// The expired entry must still be removed.
	if _, ok := store.Store.Load("gone"); ok {
		t.Fatal("Take() left the expired entry in the store")
	}
}

func TestNewMemoStoreRestoreMissingFile(t *testing.T) {
	store := NewMemoStore(filepath.Join(t.TempDir(), "missing.bin"), logging.NewConsoleLogger(logging.LevelError))
	if store == nil {
		t.Fatal("NewMemoStore() returned nil")
	}

	// Give the store a moment to self-check it is usable.
	if err := store.Set("k", "v", 1); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if _, ok := store.Get("k"); !ok {
		t.Fatal("Get() missed a value that was just set")
	}

	time.Sleep(10 * time.Millisecond)
}
