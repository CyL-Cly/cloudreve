package workflows

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveWithinRootAcceptsSafeNames(t *testing.T) {
	base := filepath.Clean(t.TempDir())

	cases := []string{
		"movie.mkv",
		"sub/dir/file.txt",
		"weird..name.txt",
		"..hidden",
	}

	for _, name := range cases {
		got, err := resolveWithinRoot(base, name)
		if err != nil {
			t.Fatalf("resolveWithinRoot(%q) returned error: %v", name, err)
		}
		if !strings.HasPrefix(got, base+string(filepath.Separator)) {
			t.Fatalf("resolveWithinRoot(%q) = %q, escaped %q", name, got, base)
		}
	}
}

func TestResolveWithinRootRejectsTraversal(t *testing.T) {
	base := filepath.Clean(t.TempDir())

	cases := []string{
		"../etc/passwd",
		"../../root/.ssh/id_rsa",
		"sub/../../escape.txt",
		".",
		"..",
		`..\windows\system32`,
		"sub/..",
	}

	for _, name := range cases {
		if _, err := resolveWithinRoot(base, name); err == nil {
			t.Fatalf("resolveWithinRoot(%q) accepted a traversal segment", name)
		}
	}
}

func TestResolveWithinRootRejectsBadBase(t *testing.T) {
	for _, base := range []string{"", "relative/path", "."} {
		if _, err := resolveWithinRoot(base, "file.txt"); err == nil {
			t.Fatalf("resolveWithinRoot(%q, ...) accepted a non-absolute root", base)
		}
	}
}

func TestRejectDotSegments(t *testing.T) {
	for _, name := range []string{".", "..", "a/./b", "a/../b", `a\..\b`} {
		if err := rejectDotSegments(name); err == nil {
			t.Fatalf("rejectDotSegments(%q) did not reject", name)
		}
	}

	for _, name := range []string{"", "a", "a/b", "a..b", "a.b/c"} {
		if err := rejectDotSegments(name); err != nil {
			t.Fatalf("rejectDotSegments(%q) rejected a safe name: %v", name, err)
		}
	}
}

func TestSanitizeFileName(t *testing.T) {
	got := sanitizeFileName(`a\b:c*d?e"f<g>h|i`)
	if got != "a_b_c_d_e_f_g_h_i" {
		t.Fatalf("sanitizeFileName() = %q", got)
	}
}
