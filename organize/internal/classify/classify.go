// Package classify assigns files to a fixed category set by extension + MIME type.
//
// Data source: rules.json (injected at build time via //go:embed). Type looks up
// the extension table first; on a miss, mime.TypeByExtension is the fallback
// (recognizing only the three media classes image/ video/ audio; everything
// else is "other"). If both paths fail → "other", which is the daemon's
// decision fallback, not an error.
package classify

import (
	_ "embed"
	"encoding/json"
	"mime"
	"path/filepath"
	"strings"
	"sync"
)

//go:embed rules.json
var rulesJSON []byte

// indexOnce decodes rules.json into the ext → category inverted index,
// initializing once. On decode failure it panics directly: this is valid JSON
// injected at build time, so failure can only mean a broken build.
var (
	indexOnce sync.Once
	index     map[string]string
	indexErr  error
)

func buildIndex() {
	idx := make(map[string]string)
	var rules map[string][]string
	if err := json.Unmarshal(rulesJSON, &rules); err != nil {
		indexErr = err
		return
	}
	for category, exts := range rules {
		for _, raw := range exts {
			ext := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "."))
			if ext == "" {
				continue
			}
			idx[ext] = category
		}
	}
	index = idx
}

// Type returns the category of path; missing or unknown extension → "other",
// nil. Every category resolution goes through this index; call sites do not
// branch around it (avoids semantic drift).
func Type(path string) (string, error) {
	indexOnce.Do(buildIndex)
	if indexErr != nil {
		return "", indexErr
	}
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(path), "."))
	if ext == "" {
		return "other", nil
	}
	if cat, ok := index[ext]; ok {
		return cat, nil
	}
	if cat := categoryFromMIME(ext); cat != "" {
		return cat, nil
	}
	return "other", nil
}

// categoryFromMIME supplements with the system mime table: used only when the
// extension table misses, and only trusts hits whose top-level type is
// image/ video/ audio (application/ etc. are not classified, avoiding
// misclassifying unknown extensions as archives / documents).
func categoryFromMIME(ext string) string {
	mt := mime.TypeByExtension("." + ext)
	if mt == "" {
		return ""
	}
	if i := strings.IndexByte(mt, ';'); i >= 0 {
		mt = strings.TrimSpace(mt[:i])
	}
	switch {
	case strings.HasPrefix(mt, "image/"):
		return "images"
	case strings.HasPrefix(mt, "video/"):
		return "videos"
	case strings.HasPrefix(mt, "audio/"):
		return "music"
	}
	return ""
}
