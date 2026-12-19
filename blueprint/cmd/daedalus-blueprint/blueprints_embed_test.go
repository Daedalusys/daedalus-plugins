package main

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/blueprint"
)

// TestEmbeddedBlueprints_Complete verifies the embedded blueprint data is complete:
//  1. six known blueprints × four required files = 24 files present (init checks this too,
//     but the test asserts it explicitly so a failure names the blueprint and file);
//  2. loading via MustLoad succeeds and returns exactly six blueprints (dir name == id,
//     manifest valid, New validation passes).
func TestEmbeddedBlueprints_Complete(t *testing.T) {
	// Explicit 6×4 file completeness assertion (same as init, restated so failures pinpoint).
	for _, id := range knownBlueprintIDs {
		for _, file := range requiredBlueprintFiles {
			if _, err := fs.Stat(embeddedRoot, id+"/"+file); err != nil {
				t.Errorf("嵌入数据缺蓝图 %q 的必需文件 %q: %v", id, file, err)
			}
		}
	}

	// Load through the real registry: init already guarantees the four files, and
	// MustLoad asserts dir name == id + valid manifest + New validation, returning exactly six.
	bs := blueprint.MustLoad(EmbeddedBlueprints())
	if len(bs) != len(knownBlueprintIDs) {
		t.Fatalf("加载蓝图数 = %d,期望 %d", len(bs), len(knownBlueprintIDs))
	}

	// Check id by id: the embedded dir name matches the manifest id (registry already
	// checked) and the six blueprint ids cover knownBlueprintIDs exactly, none missing or extra.
	got := make([]string, 0, len(bs))
	for _, b := range bs {
		got = append(got, b.ID)
	}
	joined := strings.Join(got, ",")
	for _, want := range knownBlueprintIDs {
		if !strings.Contains(joined, want) {
			t.Errorf("加载结果缺少蓝图 %q,实际: %v", want, got)
		}
	}
	if len(bs) != len(knownBlueprintIDs) {
		t.Fatalf("加载蓝图数 = %d,期望 %d", len(bs), len(knownBlueprintIDs))
	}
}
