package workflows

import (
	"fmt"
	"path/filepath"
	"strings"
)

// resolveWithinRoot joins a downloader-reported entry name onto base and
// guarantees the result stays inside base.
//
// The name comes from the downloader (torrent/metadata from an untrusted
// source, and the qBittorrent driver passes it through verbatim). path.Join
// silently collapses ".." segments, so a name like "../../etc/passwd" would
// escape the download directory before os.Open is called. Rejecting the entry
// is the only safe option: there is nothing legitimate to upload in that case.
func resolveWithinRoot(base, name string) (string, error) {
	root := filepath.Clean(filepath.FromSlash(base))
	if root == "" || !filepath.IsAbs(root) {
		return "", fmt.Errorf("invalid download root %q", base)
	}

	// Reject traversal components explicitly before any joining happens, so the
	// failure is reported rather than silently normalized away.
	if err := rejectDotSegments(name); err != nil {
		return "", err
	}

	full := filepath.Clean(filepath.Join(root, filepath.FromSlash(name)))
	if full != root && !strings.HasPrefix(full, root+string(filepath.Separator)) {
		return "", fmt.Errorf("file %q escapes the download root", name)
	}

	return full, nil
}

// rejectDotSegments reports whether a slash separated path contains "." or ".."
// components. Empty components are allowed (they collapse harmlessly).
func rejectDotSegments(name string) error {
	for _, part := range strings.Split(strings.ReplaceAll(name, "\\", "/"), "/") {
		if part == ".." || part == "." {
			return fmt.Errorf("file name %q contains a path traversal segment", name)
		}
	}

	return nil
}

// sanitizeFileName strips characters that are unsafe in a virtual file name.
// It deliberately does not touch path separators: those are handled by
// rejectDotSegments/resolveWithinRoot for the physical path and by the URI
// layer for the destination.
func sanitizeFileName(name string) string {
	r := strings.NewReplacer("\\", "_", ":", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	return r.Replace(name)
}
