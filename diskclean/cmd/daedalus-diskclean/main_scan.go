package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// walkForCleanup is the walker shared by disk-scan / disk-estimate: stack-based
// depth-first search, never following symlinks, skipping non-regular files;
// collects by category (path prefix); within each category sorts by size
// descending, takes topN, then merges. Calls progress every progressStep files.
func walkForCleanup(ctx context.Context, root string, minSize int64, topN int, allowedCats map[string]bool, progress func(int)) ([]cleanItem, error) {
	rootCategory := classifyPath(root)
	if allowedCats != nil && !allowedCats[rootCategory] {
		return nil, nil
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}

	perCategory := make(map[string][]cleanItem)
	scanned := 0
	stack := []string{root}
	for len(stack) > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
			}
			p := filepath.Join(dir, e.Name())
			fi, err := os.Lstat(p)
			if err != nil || fi.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if fi.IsDir() {
				stack = append(stack, p)
				continue
			}
			if !fi.Mode().IsRegular() || fi.Size() < minSize {
				continue
			}
			scanned++
			if progress != nil && scanned%progressStep == 0 {
				progress(scanned)
			}
			cat := classifyPath(p)
			if allowedCats != nil && !allowedCats[cat] {
				continue
			}
			perCategory[cat] = append(perCategory[cat], cleanItem{
				Path:     p,
				Category: cat,
				Size:     fi.Size(),
				MTime:    fi.ModTime().UTC().Format(time.RFC3339),
				Risk:     riskForCategory(cat),
				Reason:   reasonForCategory(cat),
			})
		}
	}

	flat := make([]cleanItem, 0)
	for _, bucket := range perCategory {
		sort.SliceStable(bucket, func(i, j int) bool { return bucket[i].Size > bucket[j].Size })
		if topN > 0 && len(bucket) > topN {
			bucket = bucket[:topN]
		}
		flat = append(flat, bucket...)
	}
	sort.SliceStable(flat, func(i, j int) bool { return flat[i].Size > flat[j].Size })
	return flat, nil
}

// classifyPath buckets by path prefix into a category; prefixes outside every allowlist fall back to user_cache.
func classifyPath(p string) string {
	switch {
	case strings.HasPrefix(p, "/var/log/journal"):
		return categoryJournal
	case strings.HasPrefix(p, "/var/cache/dnf"):
		return categoryDNFCache
	case strings.HasPrefix(p, "/var/cache/PackageKit"):
		return categoryPackageKit
	case strings.HasPrefix(p, "/var/lib/systemd/coredump"):
		return categoryCoredump
	case strings.HasPrefix(p, "/var/tmp"):
		return categoryTmpOld
	case strings.HasPrefix(p, "/var/log"):
		return categoryJournal
	case strings.HasPrefix(p, "/boot"):
		return categoryOldKernel
	case strings.HasPrefix(p, "/home"):
		return categoryUserCache
	default:
		return categoryUserCache
	}
}

func normalizeCategories(in []string) map[string]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]bool, len(in))
	for _, c := range in {
		out[c] = true
	}
	return out
}

func riskForCategory(cat string) string {
	switch cat {
	case categoryJournal, categoryTmpOld:
		return riskSafe
	case categoryDNFCache, categoryPackageKit, categoryUserCache:
		return riskCaution
	case categoryCoredump, categoryOldKernel:
		return riskRisky
	}
	return riskCaution
}

func reasonForCategory(cat string) string {
	switch cat {
	case categoryJournal:
		return "systemd 日志,可由 journalctl 自动 vacuum 重建"
	case categoryDNFCache:
		return "dnf 缓存,重装时由 dnf 自动重建"
	case categoryPackageKit:
		return "PackageKit 缓存,可由 dnf clean metadata 重建"
	case categoryCoredump:
		return "coredump,删除后无法再用 crash 分析"
	case categoryTmpOld:
		return "/var/tmp 下保留期临时文件"
	case categoryOldKernel:
		return "旧内核,通过 rpm -q kernel 比对启动项识别"
	case categoryUserCache:
		return "用户态 ~/.cache,应用按需重建"
	}
	return ""
}

func whatForCategory(cat, p string) string {
	switch cat {
	case categoryJournal:
		return fmt.Sprintf("%s 是 systemd-journald 持久化日志目录", p)
	case categoryDNFCache:
		return fmt.Sprintf("%s 是 dnf 下载的软件包/元数据缓存", p)
	case categoryPackageKit:
		return fmt.Sprintf("%s 是 PackageKit 的事务缓存", p)
	case categoryCoredump:
		return fmt.Sprintf("%s 是 systemd-coredump 写入的崩溃转储", p)
	case categoryTmpOld:
		return fmt.Sprintf("%s 是 /var/tmp 下保留期临时文件", p)
	case categoryOldKernel:
		return fmt.Sprintf("%s 是 rpm -q kernel 解析到的旧内核目录", p)
	case categoryUserCache:
		return fmt.Sprintf("%s 是用户态 ~/.cache 缓存", p)
	}
	return ""
}

func riskReasonForCategory(cat string) string {
	switch cat {
	case categoryJournal:
		return "影响:日志丢失;恢复:journald 自动 vacuum 重建"
	case categoryDNFCache:
		return "影响:下次 dnf install 重新下载包;恢复:dnf 自动重建"
	case categoryPackageKit:
		return "影响:PackageKit 重新生成元数据;恢复:dnf clean metadata"
	case categoryCoredump:
		return "影响:无法再用 crash 工具分析该次崩溃;不可恢复"
	case categoryTmpOld:
		return "影响:进程未关闭的 fd 引用会泄漏;恢复:用户进程重连"
	case categoryOldKernel:
		return "影响:回滚到该内核版本不可用;恢复:从 bootc 镜像重装"
	case categoryUserCache:
		return "影响:应用首次启动变慢(重建);恢复:应用自行重建"
	}
	return ""
}

func whatIfDeletedForCategory(cat string) string {
	switch cat {
	case categoryJournal:
		return "释放磁盘空间;journald 后续记录继续写入;旧日志无法回看"
	case categoryDNFCache:
		return "下次 dnf install / upgrade 需重新下载受影响包"
	case categoryPackageKit:
		return "下次 PackageKit 操作重新拉取元数据"
	case categoryCoredump:
		return "崩溃诊断数据永久丢失;运行中服务不受影响"
	case categoryTmpOld:
		return "未引用的临时文件被清;运行进程 fd 仍指向 inode"
	case categoryOldKernel:
		return "boot loader 条目不变;仅物理文件删除,需 bootc 重建"
	case categoryUserCache:
		return "应用首次启动时重建缓存;运行实例通常不受影响"
	}
	return ""
}

func totalSize(items []cleanItem) int64 {
	var t int64
	for _, it := range items {
		t += it.Size
	}
	return t
}
