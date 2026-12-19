package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-plugins/organize/internal/classify"
)

// scanForPlan is the scan and classify core of the organize_plan phase: it
// skips symlinks and chooses each file's dest dir by rule. Conflicts come in
// two kinds: dest already exists on disk (disk conflict) and dest hit multiple
// times within this plan (in-plan conflict).
func scanForPlan(ctx context.Context, req *mcp.CallToolRequest, root, rule string) ([]moveEntry, []conflictEntry, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil, fmt.Errorf("readdir %s: %w", root, err)
	}
	moves := make([]moveEntry, 0)
	conflicts := make([]conflictEntry, 0)
	targetCount := make(map[string]int)
	processed := 0
	for _, e := range entries {
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		default:
		}
		full := filepath.Join(root, e.Name())
		info, err := os.Lstat(full)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		processed++
		if processed%progressStep == 0 {
			reportProgress(ctx, req, "organize-plan", processed)
		}
		dir, err := dirForRule(full, info, rule)
		if err != nil {
			conflicts = append(conflicts, conflictEntry{From: full, To: "", Reason: err.Error()})
			continue
		}
		to := filepath.Join(root, dir, e.Name())
		entry := moveEntry{From: full, To: to, Size: info.Size(), Rule: rule}
		moves = append(moves, entry)
		targetCount[to]++
		if _, err := os.Stat(to); err == nil {
			conflicts = append(conflicts, conflictEntry{
				From:   full,
				To:     to,
				Reason: "目标文件已存在",
			})
		}
	}
	for _, m := range moves {
		if targetCount[m.To] > 1 {
			conflicts = append(conflicts, conflictEntry{
				From:   m.From,
				To:     m.To,
				Reason: fmt.Sprintf("目标被 plan 内 %d 个文件命中", targetCount[m.To]),
			})
		}
	}
	return moves, conflicts, nil
}

// dirForRule maps one file to its target subdirectory name (relative to source_dir) by rule.
func dirForRule(path string, info os.FileInfo, rule string) (string, error) {
	switch rule {
	case ruleByType:
		cat, err := classify.Type(path)
		if err != nil {
			return "", err
		}
		return cat, nil
	case ruleByDate:
		mtime := info.ModTime().UTC()
		return fmt.Sprintf("%d/%d-%02d", mtime.Year(), mtime.Year(), int(mtime.Month())), nil
	case ruleBySize:
		return sizeBucket(info.Size()), nil
	case ruleByExt:
		ext := strings.TrimPrefix(filepath.Ext(path), ".")
		if ext == "" {
			return "other", nil
		}
		return strings.ToLower(ext), nil
	}
	return "", fmt.Errorf("未知 rule: %q", rule)
}

// sizeBucket buckets a byte count into four fixed buckets, lower bound inclusive and upper bound exclusive, with >100MB as the catch-all.
func sizeBucket(n int64) string {
	const (
		mb1   = int64(1) << 20
		mb10  = int64(10) << 20
		mb100 = int64(100) << 20
	)
	switch {
	case n < mb1:
		return bucketSmall
	case n < mb10:
		return bucketMid
	case n < mb100:
		return bucketLarge
	default:
		return bucketHuge
	}
}

// resolveConflicts handles conflicts by strategy: rename appends " (1)" " (2)"
// suffixes, skip removes conflict entries; for abort the caller already
// returned earlier in preview/apply.
func resolveConflicts(plan *storedPlan, strategy string) []moveEntry {
	if len(plan.Conflicts) == 0 {
		return append([]moveEntry{}, plan.Moves...)
	}
	conflicted := make(map[string]bool)
	diskConflicts := make(map[string]bool)
	for _, c := range plan.Conflicts {
		if c.To == "" {
			continue
		}
		conflicted[c.From] = true
		diskConflicts[c.To] = true
	}
	out := make([]moveEntry, 0, len(plan.Moves))
	usedTo := make(map[string]struct{})
	for _, m := range plan.Moves {
		if strategy == strategySkip && conflicted[m.From] {
			continue
		}
		to := m.To
		if strategy == strategyRename && diskConflicts[m.To] {
			to = uniquePath(m.To, usedTo)
		}
		out = append(out, moveEntry{From: m.From, To: to, Size: m.Size, Rule: m.Rule})
		usedTo[to] = struct{}{}
	}
	return out
}

// uniquePath generates a new path with a " (1)" / " (2)" ... suffix when to is
// already taken. usedTo is the set of to values already allocated in this final
// list, preventing name collisions on disk.
func uniquePath(to string, usedTo map[string]struct{}) string {
	dir := filepath.Dir(to)
	base := filepath.Base(to)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for i := 1; ; i++ {
		candidate := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if _, used := usedTo[candidate]; used {
			continue
		}
		if _, err := os.Stat(candidate); errors.Is(err, os.ErrNotExist) {
			return candidate
		}
	}
}
