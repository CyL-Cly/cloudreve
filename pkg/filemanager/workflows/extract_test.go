package workflows

import (
	iofs "io/fs"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/fs"
	"github.com/mholt/archives"
)

type archiveTestFileInfo struct {
	name string
	size int64
	dir  bool
}

func (f archiveTestFileInfo) Name() string { return f.name }
func (f archiveTestFileInfo) Size() int64  { return f.size }
func (f archiveTestFileInfo) Mode() iofs.FileMode {
	if f.dir {
		return iofs.ModeDir
	}
	return 0
}
func (f archiveTestFileInfo) ModTime() time.Time { return time.Time{} }
func (f archiveTestFileInfo) IsDir() bool        { return f.dir }
func (f archiveTestFileInfo) Sys() any           { return nil }

func archiveTestEntry(name string, size int64, dir bool) archives.FileInfo {
	return archives.FileInfo{
		NameInArchive: name,
		FileInfo:      archiveTestFileInfo{name: name, size: size, dir: dir},
	}
}

func TestArchiveEntryGateChargesOnlyEntriesActuallyExtracted(t *testing.T) {
	dst, err := fs.NewUriFromString("cloudreve://my/dst")
	if err != nil {
		t.Fatal(err)
	}
	gate := newArchiveEntryGate(dst, "keep/already.bin", []string{"keep"}, 10)

	steps := []struct {
		name       string
		entry      archives.FileInfo
		wantAction archiveEntryAction
		wantUsed   int64
		wantErr    bool
	}{
		{name: "before resume cursor", entry: archiveTestEntry("keep/previous.bin", 100, false), wantAction: archiveEntrySkipProcessed},
		{name: "resume cursor", entry: archiveTestEntry("keep/already.bin", 100, false), wantAction: archiveEntrySkipCursor},
		{name: "outside file mask", entry: archiveTestEntry("outside-mask.bin", 100, false), wantAction: archiveEntrySkipMask},
		{name: "directory", entry: archiveTestEntry("keep/dir", 100, true), wantAction: archiveEntryProcess},
		{name: "first extracted file", entry: archiveTestEntry("keep/first.bin", 6, false), wantAction: archiveEntryProcess, wantUsed: 6},
		{name: "exact limit", entry: archiveTestEntry("keep/second.bin", 4, false), wantAction: archiveEntryProcess, wantUsed: 10},
		{name: "over limit", entry: archiveTestEntry("keep/third.bin", 1, false), wantUsed: 11, wantErr: true},
	}

	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			decision, err := gate.check(step.entry)
			if (err != nil) != step.wantErr {
				t.Fatalf("check() error = %v, wantErr %v", err, step.wantErr)
			}
			if got := atomic.LoadInt64(&gate.extractedSize); got != step.wantUsed {
				t.Fatalf("extractedSize = %d, want %d", got, step.wantUsed)
			}
			if step.wantErr {
				return
			}
			if decision.action != step.wantAction {
				t.Fatalf("check() action = %v, want %v", decision.action, step.wantAction)
			}
			if decision.action == archiveEntryProcess && (decision.rawPath == "" || decision.savePath == nil) {
				t.Fatalf("check() returned incomplete process decision: %+v", decision)
			}
			if decision.action == archiveEntryProcess {
				gate.markProcessed(step.entry.NameInArchive)
			}
		})
	}

	pathGate := newArchiveEntryGate(dst, "", nil, 1)
	decision, err := pathGate.check(archiveTestEntry("../escape.bin", 100, false))
	if err != nil {
		t.Fatalf("unsafe path returned error before being skipped: %v", err)
	}
	if decision.action != archiveEntrySkipPath {
		t.Fatalf("unsafe path action = %v, want %v", decision.action, archiveEntrySkipPath)
	}
	if got := atomic.LoadInt64(&pathGate.extractedSize); got != 0 {
		t.Fatalf("unsafe path consumed %d bytes, want 0", got)
	}
}
