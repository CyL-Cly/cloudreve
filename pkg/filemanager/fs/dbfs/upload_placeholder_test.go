package dbfs

import (
	"testing"

	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
	"github.com/gofrs/uuid"
)

func TestIsUnfinishedPlaceholder(t *testing.T) {
	session := uuid.Must(uuid.NewV4())
	placeholder := &File{Model: &ent.File{
		Type: int(types.FileTypeFile),
		Size: 0,
		Edges: ent.FileEdges{Entities: []*ent.Entity{{
			ID:              7,
			Type:            int(types.EntityTypeVersion),
			Size:            12,
			UploadSessionID: &session,
		}}},
	}}
	if !isUnfinishedPlaceholder(placeholder) {
		t.Fatal("interrupted upload must be reusable")
	}

	committed := &File{Model: &ent.File{
		Type:          int(types.FileTypeFile),
		Size:          0,
		PrimaryEntity: 7,
		Edges: ent.FileEdges{Entities: []*ent.Entity{{
			ID:   7,
			Type: int(types.EntityTypeVersion),
		}}},
	}}
	if isUnfinishedPlaceholder(committed) {
		t.Fatal("a finished 0-byte file must not be reused")
	}

	mixed := &File{Model: &ent.File{
		Type: int(types.FileTypeFile),
		Edges: ent.FileEdges{Entities: []*ent.Entity{
			{ID: 1, UploadSessionID: &session},
			{ID: 2},
		}},
	}}
	if isUnfinishedPlaceholder(mixed) {
		t.Fatal("a file with a committed entity must not be reused")
	}
}

func TestIsUnfinishedPlaceholderAfterFailedReuse(t *testing.T) {
	// A failed retry removes its replacement entity. The file has never had a
	// committed version, so the next attempt must still be allowed to reuse it.
	reused := &File{Model: &ent.File{
		Type: int(types.FileTypeFile),
		Size: 0,
	}}
	if !isUnfinishedPlaceholder(reused) {
		t.Fatal("a never-committed file left without entities by a failed retry must be reusable")
	}
}
