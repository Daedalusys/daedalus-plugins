// Command daedalus-dupe is the large-file and duplicate-file scanning MCP
// server (stdio JSON-RPC). It exposes 2 read-only tools: scan_large returns the
// top_n regular files by size descending; scan_dupes groups duplicates by
// size_only / first_1mb / sha256, reporting wasted_bytes and same-dir status.
// Like fs it is L0 read-only: paths pass the pathguard allowlist loaded from
// shared/policy.toml at startup, and missing or corrupt policy fails closed
// (falling back to Default requires explicit DAEDALUS_POLICY_MODE=development).
// It writes no files, spawns no process and makes no network request; long
// scans report progress via MCP notifications/progress rather than log lines
// that would pollute the JSON-RPC stream.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/pathguard"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/version"
)

const serverName = "daedalus-dupe"

// The three duplicate-detection algorithm identifiers supported by scan_dupes; any other value errors.
const (
	algoSizeOnly = "size_only"
	algoFirst1MB = "first_1mb"
	algoSHA256   = "sha256"
)

const firstChunkSize = 1 << 20 // number of leading bytes hashed by first_1mb
const defaultTopN = 20         // default entry count when scan_large has no top_n
const progressStep = 100       // report MCP progress every this many files

// In MCP go-sdk v1.8.0 ToolAnnotations.DestructiveHint / OpenWorldHint are
// *bool and the SDK exports no address-of helper, so package-level sentinel
// vars are declared and their addresses taken (plain false literals do not compile).
var nonDestructive = false
var closedWorld = false

type (
	ScanLargeInput struct {
		Dir     string `json:"dir" jsonschema:"Absolute path to the directory to scan."`
		MinSize int64  `json:"min_size,omitempty" jsonschema:"Minimum file size in bytes to report. Defaults to 0 (every regular file)."`
		TopN    int    `json:"top_n,omitempty" jsonschema:"Maximum number of entries to return, sorted by size descending. Defaults to 20."`
	}
	ScanDupesInput struct {
		Dirs    []string `json:"dirs" jsonschema:"Absolute paths to the directories scanned for duplicate files."`
		MinSize int64    `json:"min_size,omitempty" jsonschema:"Minimum file size in bytes to consider. Defaults to 0."`
		Algo    string   `json:"algo" jsonschema:"Duplicate detection algorithm: size_only, first_1mb, or sha256."`
	}
)

type largeEntry struct {
	Path  string `json:"path"`
	Size  int64  `json:"size"`
	MTime string `json:"mtime"`
	Type  string `json:"type"`
}

type dupeGroup struct {
	GroupID     string   `json:"group_id"`
	Files       []string `json:"files"`
	WastedBytes int64    `json:"wasted_bytes"`
	SameDir     bool     `json:"same_dir"`
}

type scannedFile struct {
	path  string
	size  int64
	mtime time.Time
	// dev/ino is the criterion for hardlink folding: the same (dev, ino) means
	// the same data. No json tag — this type is internal and does not enter JSON output.
	dev uint64
	ino uint64
}

func main() {
	// Single source of truth: shared/policy.toml is read at startup and injected
	// into pathguard. Missing, corrupt or incomplete policy fails closed and
	// refuses to start (only development opt-in falls back to Default()).
	if err := applyPolicy(); err != nil {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}

	server := newServer()

	// SIGINT/SIGTERM trigger graceful shutdown; errors from Run go to stderr so
	// the stdout JSON-RPC stream stays intact.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}
}

// applyPolicy loads policy (missing defaults to fail-closed; only development
// opt-in falls back to Default) and injects [fs].allowed_dirs into pathguard's
// package-level allowlist. Shared with tests through the same entry point: a
// test sets DAEDALUS_POLICY_PATH to testdata and calls this function to
// exercise allowlist following.
func applyPolicy() error {
	p, err := policy.LoadOrDefault()
	if err != nil {
		return fmt.Errorf("policy load failed, refusing to start: %w", err)
	}
	pathguard.WithAllowedDirs(p.FS.AllowedDirs)
	policyAuditLogPath = p.Audit.LogPath
	return nil
}

// isCleanShutdown recognizes normal termination: stdin client disconnect
// (context.Canceled / EOF) and the SDK's internal
// jsonrpc2.ErrServerClosing ("server is closing: ..."). ErrServerClosing lives
// in an internal package and cannot be matched with errors.Is, so it is
// classified by message prefix.
func isCleanShutdown(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return true
	}
	return strings.HasPrefix(err.Error(), "server is closing")
}

func newServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: version.Version,
	}, nil)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "scan_large",
		Description: "Scan a directory tree for the largest regular files within allowed directories (/home, /var/log, /tmp). Returns up to top_n entries sorted by size descending.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: &nonDestructive,
			IdempotentHint:  true,
			OpenWorldHint:   &closedWorld,
		},
	}, scanLarge)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "scan_dupes",
		Description: "Find duplicate files across the given directories within allowed directories (/home, /var/log, /tmp) using size_only, first_1mb, or sha256. Returns duplicate groups with reclaimable bytes.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: &nonDestructive,
			IdempotentHint:  true,
			OpenWorldHint:   &closedWorld,
		},
	}, scanDupes)

	return server
}

// scanLarge walks in.Dir and returns the largest top_n regular files by size
// descending. Symlinks are never followed (prevents allowlist escape and
// directory cycles); a single directory read failure is skipped. Best-effort audit.
func scanLarge(ctx context.Context, req *mcp.CallToolRequest, in ScanLargeInput) (*mcp.CallToolResult, any, error) {
	res, goErr, outcome, cause := scanLargeResult(ctx, req, in)
	recordAudit("scan_large", outcome, map[string]any{
		"dir":      in.Dir,
		"min_size": in.MinSize,
		"top_n":    in.TopN,
	}, cause)
	if goErr != nil {
		return nil, nil, goErr
	}
	return res, nil, nil
}

func scanLargeResult(ctx context.Context, req *mcp.CallToolRequest, in ScanLargeInput) (*mcp.CallToolResult, error, string, error) {
	safeDir, err := pathguard.ValidatePath(in.Dir, false)
	if err != nil {
		return toolError(err), nil, "denied", err
	}
	info, err := os.Stat(safeDir)
	if err != nil {
		return toolError(err), nil, "error", err
	}
	if !info.IsDir() {
		e := fmt.Errorf("Target is not a directory: %s", in.Dir)
		return toolError(e), nil, "denied", e
	}

	topN := in.TopN
	if topN <= 0 {
		topN = defaultTopN
	}

	entries := make([]largeEntry, 0)
	err = walkFiles(ctx, safeDir, in.MinSize, func(f *scannedFile) {
		entries = append(entries, largeEntry{
			Path:  f.path,
			Size:  f.size,
			MTime: f.mtime.UTC().Format(time.RFC3339),
			Type:  "file",
		})
	}, func(scanned int) { reportProgress(ctx, req, scanned) })
	if err != nil {
		return nil, err, "error", err
	}

	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Size > entries[j].Size })
	select {
	case <-ctx.Done():
		return nil, ctx.Err(), "error", ctx.Err()
	default:
	}

	if len(entries) > topN {
		entries = entries[:topN]
	}
	encoded, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return toolError(err), nil, "error", err
	}
	return textResult(string(encoded)), nil, "success", nil
}

// scanDupes finds duplicate groups in in.Dirs by in.Algo:
//   - size_only: bucket by size alone, >= 2 forms a group (fastest, may false-positive);
//   - first_1mb: group by SHA-256 of the first 1 MiB (quick large-file prefilter);
//   - sha256: group by whole-file SHA-256 (most accurate, requires full read);
//   - every dir passes pathguard; paths dedupe across dirs to avoid double counting.
func scanDupes(ctx context.Context, req *mcp.CallToolRequest, in ScanDupesInput) (*mcp.CallToolResult, any, error) {
	res, goErr, outcome, cause := scanDupesResult(ctx, req, in)
	recordAudit("scan_dupes", outcome, map[string]any{
		"dirs":     in.Dirs,
		"min_size": in.MinSize,
		"algo":     in.Algo,
	}, cause)
	if goErr != nil {
		return nil, nil, goErr
	}
	return res, nil, nil
}

func scanDupesResult(ctx context.Context, req *mcp.CallToolRequest, in ScanDupesInput) (*mcp.CallToolResult, error, string, error) {
	switch in.Algo {
	case algoSizeOnly, algoFirst1MB, algoSHA256:
	default:
		e := fmt.Errorf("unknown algo %q (supported: size_only|first_1mb|sha256)", in.Algo)
		return toolError(e), nil, "denied", e
	}
	if len(in.Dirs) == 0 {
		e := errors.New("dirs must contain at least one directory")
		return toolError(e), nil, "denied", e
	}

	roots := make([]string, 0, len(in.Dirs))
	for _, dir := range in.Dirs {
		safeDir, err := pathguard.ValidatePath(dir, false)
		if err != nil {
			return toolError(err), nil, "denied", err
		}
		info, err := os.Stat(safeDir)
		if err != nil {
			return toolError(err), nil, "error", err
		}
		if !info.IsDir() {
			e := fmt.Errorf("Target is not a directory: %s", dir)
			return toolError(e), nil, "denied", e
		}
		roots = append(roots, safeDir)
	}

	// Collection phase: deduplicate by path across roots (nested roots would
	// otherwise see the same file twice).
	seen := make(map[string]struct{})
	files := make([]scannedFile, 0)
	for _, root := range roots {
		err := walkFiles(ctx, root, in.MinSize, func(f *scannedFile) {
			if _, ok := seen[f.path]; ok {
				return
			}
			seen[f.path] = struct{}{}
			files = append(files, *f)
		}, func(scanned int) { reportProgress(ctx, req, scanned) })
		if err != nil {
			return nil, err, "error", err
		}
	}

	// Grouping-phase progress starts from the total collected file count so it
	// stays monotonically increasing.
	groups, err := groupDuplicates(ctx, files, in.Algo, func(done int) {
		reportProgress(ctx, req, len(files)+done)
	})
	if err != nil {
		return nil, err, "error", err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err(), "error", ctx.Err()
	default:
	}

	encoded, err := json.MarshalIndent(groups, "", "  ")
	if err != nil {
		return toolError(err), nil, "error", err
	}
	return textResult(string(encoded)), nil, "success", nil
}

// walkFiles walks root depth-first with an explicit stack and os.Lstat (not
// filepath.WalkDir), handing regular files with size >= minSize to emit:
//   - symlinks are always skipped, preventing allowlist escape and directory cycles;
//   - local errors (unreadable dir, failed Lstat) are skipped, not fatal;
//   - ctx cancellation is checked each iteration; progress (may be nil) runs
//     once every progressStep files.
func walkFiles(ctx context.Context, root string, minSize int64, emit func(*scannedFile), progress func(int)) error {
	stack := []string{root}
	scanned := 0
	for len(stack) > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		dirEntries, err := os.ReadDir(dir)
		if err != nil {
			continue // insufficient permission or race deletion: skip this directory
		}
		for _, entry := range dirEntries {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			path := filepath.Join(dir, entry.Name())
			info, err := os.Lstat(path)
			if err != nil {
				continue // entry vanished during scan: skip
			}
			if info.Mode()&os.ModeSymlink != 0 {
				continue // never follow symlinks
			}
			if info.IsDir() {
				stack = append(stack, path)
				continue
			}
			if !info.Mode().IsRegular() || info.Size() < minSize {
				continue // devices/pipes/sockets and files below minSize do not participate in stats
			}
			scanned++
			if progress != nil && scanned%progressStep == 0 {
				progress(scanned)
			}
			// inode identity is collected with each entry: multiple hardlink paths
			// share one (dev, ino), which the folding phase uses to treat them as
			// one copy of the data. When stat is unavailable dev/ino stay 0, and the
			// folding phase conservatively does not fold them.
			sf := scannedFile{path: path, size: info.Size(), mtime: info.ModTime()}
			if stat, ok := info.Sys().(*syscall.Stat_t); ok {
				sf.dev, sf.ino = uint64(stat.Dev), stat.Ino
			}
			emit(&sf)
		}
	}
	return nil
}

// groupDuplicates groups by algo and keeps only groups with >= 2 members; a
// single unreadable file is skipped without aborting the whole scan. Groups are
// output by wasted_bytes descending, then group_id ascending.
func groupDuplicates(ctx context.Context, files []scannedFile, algo string, progress func(int)) ([]dupeGroup, error) {
	// Fold hardlinks first: multiple paths to the same inode are one copy of the
	// data and must not be reported as duplicates.
	files = collapseHardlinks(files)

	buckets := make(map[string][]scannedFile)
	for i, f := range files {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		key, err := groupKey(ctx, f, algo)
		if err != nil {
			continue
		}
		buckets[key] = append(buckets[key], f)
		if progress != nil && (i+1)%progressStep == 0 {
			progress(i + 1)
		}
	}

	groups := make([]dupeGroup, 0)
	for key, bucket := range buckets {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		if len(bucket) < 2 {
			continue
		}
		paths := make([]string, 0, len(bucket))
		for _, f := range bucket {
			paths = append(paths, f.path)
		}
		sort.Strings(paths)
		groups = append(groups, dupeGroup{
			GroupID:     key,
			Files:       paths,
			WastedBytes: wastedBytes(bucket),
			SameDir:     sameDir(paths),
		})
	}

	sort.SliceStable(groups, func(i, j int) bool {
		if groups[i].WastedBytes != groups[j].WastedBytes {
			return groups[i].WastedBytes > groups[j].WastedBytes
		}
		return groups[i].GroupID < groups[j].GroupID
	})
	return groups, nil
}

// sameInode compares whether two entries are the same inode. dev must be
// compared too: different mounts can share an Ino, and comparing Ino alone
// would wrongly fold unrelated files.
func sameInode(a, b scannedFile) bool {
	return a.dev == b.dev && a.ino == b.ino
}

// collapseHardlinks folds paths sharing an inode into one representative (first
// seen); hardlinks do not consume extra space, so counting them would inflate
// wasted_bytes. dev/ino both 0 means stat unavailable: no folding, avoiding
// wrongly merging unrelated files.
func collapseHardlinks(files []scannedFile) []scannedFile {
	out := make([]scannedFile, 0, len(files))
	seen := make(map[[2]uint64]bool, len(files))
	// Entries without stat keep dev/ino at zero: they would otherwise all compare
	// as the same inode, so zero-value entries act as a sentinel and are always
	// kept as-is, never folded.
	var noInode scannedFile
	for _, f := range files {
		if sameInode(f, noInode) {
			out = append(out, f)
			continue
		}
		key := [2]uint64{f.dev, f.ino}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// groupKey computes the grouping key for one file:
//   - size_only → "size-<bytes>"; first_1mb / sha256 → prefix + first 16 hex
//     chars of the sha256 digest ("first1mb-" / "sha256-").
func groupKey(ctx context.Context, f scannedFile, algo string) (string, error) {
	switch algo {
	case algoSizeOnly:
		return fmt.Sprintf("size-%d", f.size), nil
	case algoFirst1MB, algoSHA256:
		sum, err := digestFile(ctx, f.path, algo)
		if err != nil {
			return "", err
		}
		if algo == algoFirst1MB {
			return "first1mb-" + sum[:16], nil
		}
		return "sha256-" + sum[:16], nil
	default:
		return "", fmt.Errorf("unknown algo %q (supported: size_only|first_1mb|sha256)", algo)
	}
}

// digestFile streams a file digest: first_1mb reads only the first 1 MiB, sha256
// reads the whole file; ctx cancellation is checked every read loop so huge
// files do not stall shutdown.
func digestFile(ctx context.Context, path, algo string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hasher := sha256.New()
	buf := make([]byte, firstChunkSize)
	var limit int64 = -1
	if algo == algoFirst1MB {
		limit = firstChunkSize
	}

	var read int64
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		default:
		}
		if limit >= 0 && read >= limit {
			break
		}
		n, err := file.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if limit >= 0 && read+int64(n) > limit {
				chunk = chunk[:limit-read]
			}
			hasher.Write(chunk)
			read += int64(len(chunk))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%x", hasher.Sum(nil)), nil
}

// wastedBytes computes reclaimable space in a group: total minus the one copy
// that must be kept (when member sizes differ, keep the largest, e.g. a
// first_1mb prefix-collision group).
func wastedBytes(bucket []scannedFile) int64 {
	var total, largest int64
	for _, f := range bucket {
		total += f.size
		if f.size > largest {
			largest = f.size
		}
	}
	return total - largest
}

func sameDir(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	dir := filepath.Dir(paths[0])
	for _, p := range paths[1:] {
		if filepath.Dir(p) != dir {
			return false
		}
	}
	return true
}

// reportProgress reports the scanned file count via MCP protocol-level
// notifications/progress; silently skipped when req / req.Session is nil
// (direct unit-test call).
func reportProgress(ctx context.Context, req *mcp.CallToolRequest, scanned int) {
	if req == nil || req.Session == nil {
		return
	}
	_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
		ProgressToken: "dupe",
		Progress:      float64(scanned),
	})
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
}

// toolError builds an error result: isError=true, text is "Error: " + error
// message (same as fs).
func toolError(err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "Error: " + err.Error()}},
		IsError: true,
	}
}
