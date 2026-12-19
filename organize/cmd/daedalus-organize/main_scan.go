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

// scanForPlan 是 organize_plan 阶段的扫描与分类核心:栈式深搜,跳过符号链接,
// 按 rule 决定每个文件的 dest dir。冲突分两类:dest 真实已存在(磁盘冲突)
// 与 dest 在本 plan 内被多次命中(plan 内冲突)。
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

// dirForRule 把单文件按 rule 映射到目标子目录名(相对 source_dir)。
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

// sizeBucket 把字节数落桶:四个固定桶,边界含下界不含上界,>100MB 兜底。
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

// resolveConflicts 按 strategy 处理冲突:rename 追加 " (1)" " (2)" 后缀,
// skip 移除冲突项;abort 调用方在 preview/apply 阶段已先 return。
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

// uniquePath 在 to 已被占用时生成 " (1)" / " (2)" ... 后缀的新路径。
// usedTo 是本次 final 列表内已分配的 to 集合,避免重名落盘。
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
