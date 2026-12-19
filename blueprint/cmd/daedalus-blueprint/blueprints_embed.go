// blueprints_embed.go embeds the six blueprint data directories into the binary.
//
// go:embed cannot reference files outside the module directory (`../..` paths and
// symlinks are rejected by the toolchain), and the blueprint source lives outside the
// blueprint Go module; `just blueprint-embed` therefore rsyncs it into blueprints/
// here before embedding. The copy is not committed — the source tree is still the only
// source of truth. `all:blueprints/*` leaves the six blueprint dirs at the FS root,
// which is what registry.Load expects.
package main

import (
	"embed"
	"fmt"
	"io/fs"
	"strings"
)

// embeddedBlueprints is the embedded blueprint data FS (root is the blueprints dir).
//
//go:embed all:blueprints/*
var embeddedBlueprints embed.FS

// embeddedRoot is the blueprint FS with the blueprints/ prefix stripped (six blueprint
// dirs at the root). Package-level vars initialize in dependency order, before any init runs.
var embeddedRoot fs.FS = mustSubFS(embeddedBlueprints, "blueprints")

// knownBlueprintIDs is the six blueprint ids shipped out of the box (the fail-closed check list).
var knownBlueprintIDs = []string{
	"haproxy-backend",
	"nginx-reverse-proxy",
	"nginx-vhost",
	"postgres-db",
	"postgres-user",
	"redis-acl",
}

// requiredBlueprintFiles are the files every blueprint dir must have; other files
// (README.md etc.) are embedded too but are not part of the completeness check.
var requiredBlueprintFiles = []string{
	"manifest.json",
	"schema.json",
	"template.tmpl",
	"post_check.sh",
}

// init verifies the embedded data is complete (fail-closed): all six known blueprint ids
// × four required files present, any miss panics (message names the blueprint and file).
// It has to run at startup rather than compile time (`//go:embed` only matches dirs at
// build stage); panic beats silent degradation.
func init() {
	var missing []string
	for _, id := range knownBlueprintIDs {
		for _, file := range requiredBlueprintFiles {
			if _, err := fs.Stat(embeddedRoot, id+"/"+file); err != nil {
				missing = append(missing, id+"/"+file)
			}
		}
	}
	if len(missing) > 0 {
		panic(fmt.Sprintf(
			"blueprint: 嵌入蓝图数据不完整,缺失 %d 个必需文件: %s",
			len(missing), strings.Join(missing, ", ")))
	}
}

// mustSubFS strips the blueprints/ prefix with fs.Sub; a failure is an unrecoverable
// init incident, so it panics (fail-closed).
func mustSubFS(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic(fmt.Sprintf("blueprint: 嵌入 FS 缺少目录 %q: %v", dir, err))
	}
	return sub
}

// EmbeddedBlueprints returns the embedded blueprint FS for the SDK's blueprint.Load / MustLoad.
func EmbeddedBlueprints() fs.FS {
	return embeddedRoot
}
