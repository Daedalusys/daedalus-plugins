// Command daedalus-diskclean is the disk cleanup capability MCP server (stdio JSON-RPC).
//
// It exposes 4 tools:
//   - disk_scan (read-only): scan candidate cleanable items filtered by category,
//     returning each item's estimated size and risk label;
//   - disk_estimate (read-only): aggregate selected items without consuming
//     confirm_token;
//   - disk_explain (read-only): explain why a directory exists / what happens if
//     deleted;
//   - disk_clean (mutating): requires a matching confirm_token and goes through
//     daedalus-tx's disk.clean adapter (transactional
//     begin→propose→apply→rollback); before writing, the second-tier
//     pathguard.ValidateWritePath check applies and failure fails closed.
//
// The mutating tool's confirm_token comes from the generic
// daedalus-sdk/confirmation contract. At startup the allowlist is read from
// shared/policy.toml, merging [fs].allowed_dirs +
// [diskclean].allowed_write_dirs into pathguard: missing or corrupt policy fails
// closed and refuses to start (falling back to Default requires explicit
// DAEDALUS_POLICY_MODE=development). Long scans report progress via MCP
// notifications/progress instead of printing logs that would pollute the
// JSON-RPC stream.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/confirmation"
	"github.com/Daedalusys/daedalus-sdk/pathguard"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/version"
)

const serverName = "daedalus-diskclean"

// The full set of category labels; the mutating tool's risk grading is chosen by riskForCategory.
const (
	categoryJournal    = "journal"
	categoryDNFCache   = "dnf_cache"
	categoryPackageKit = "packagekit_cache"
	categoryCoredump   = "coredump"
	categoryOldKernel  = "old_kernel"
	categoryUserCache  = "user_cache"
	categoryTmpOld     = "tmp_old"

	riskSafe    = "safe"
	riskCaution = "caution"
	riskRisky   = "risky"

	defaultMinSizeBytes int64 = 0
	defaultTopN         int   = 20
	progressStep        int   = 50

	// txBinary is the image's install path for the daedalus-tx CLI (direct argv spawn, no shell).
	txBinary = "/usr/local/bin/daedalus-tx"
)

// In MCP go-sdk v1.8.0 ToolAnnotations.DestructiveHint / OpenWorldHint are
// *bool and the SDK exports no address-of helper, so package-level sentinel
// vars are declared and their addresses taken (plain false literals do not compile).
var nonDestructive = false
var isDestructive = true
var closedWorld = false

type (
	// DiskScanInput is the input of disk_scan.
	DiskScanInput struct {
		Paths      []string `json:"paths" jsonschema:"Absolute paths within allowed directories to scan."`
		MinSize    int64    `json:"min_size,omitempty" jsonschema:"Minimum size in bytes to report; defaults to 0."`
		TopN       int      `json:"top_n,omitempty" jsonschema:"Maximum entries per category; defaults to 20."`
		Categories []string `json:"categories,omitempty" jsonschema:"Filter categories: journal, dnf_cache, packagekit_cache, coredump, old_kernel, user_cache, tmp_old. Empty = all."`
	}
	// DiskEstimateInput is the input of disk_estimate (read-only, issues no token).
	DiskEstimateInput struct {
		Paths []string `json:"paths" jsonschema:"Paths to estimate; must be within allowed directories."`
	}
	// DiskExplainInput is the input of disk_explain.
	DiskExplainInput struct {
		Path string `json:"path" jsonschema:"Absolute path within allowed directories to explain."`
	}
	// DiskCleanInput is the input of disk_clean (mutating, needs confirm_token + tx).
	DiskCleanInput struct {
		PlanID       string   `json:"plan_id" jsonschema:"Plan ID from the scan/estimate phase."`
		ConfirmToken string   `json:"confirm_token" jsonschema:"Single-use confirmation token."`
		Paths        []string `json:"paths" jsonschema:"Paths to clean; each must pass pathguard.ValidateWritePath."`
	}
)

type cleanItem struct {
	Path     string `json:"path"`
	Category string `json:"category"`
	Size     int64  `json:"size_bytes"`
	MTime    string `json:"mtime,omitempty"`
	Risk     string `json:"risk"`
	Reason   string `json:"reason"`
}

type scanResult struct {
	Items      []cleanItem `json:"items"`
	TotalBytes int64       `json:"total_bytes"`
	Categories []string    `json:"categories_scanned"`
}

type estimateResult struct {
	Items      []cleanItem `json:"items"`
	TotalBytes int64       `json:"total_bytes"`
}

type explainResult struct {
	Path          string `json:"path"`
	Category      string `json:"category"`
	What          string `json:"what"`
	RiskReason    string `json:"risk_reason"`
	WhatIfDeleted string `json:"what_if_deleted"`
}

type cleanResult struct {
	TxID         string `json:"tx_id"`
	ItemsCleaned int    `json:"items_cleaned"`
	TotalBytes   int64  `json:"total_bytes_cleaned"`
	RollbackOK   bool   `json:"rollback_on_error"`
}

func main() {
	if err := applyPolicy(); err != nil {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}
	server := newServer()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}
}

// applyPolicy loads policy and injects [fs].allowed_dirs ∪
// [diskclean].allowed_write_dirs into pathguard's package-level allowlist.
// policy.LoadOrDefault defaults missing policy to fail-closed; only development
// opt-in falls back to Default().
func applyPolicy() error {
	p, err := policy.LoadOrDefault()
	if err != nil {
		return fmt.Errorf("policy load failed, refusing to start: %w", err)
	}
	allowed := append([]string{}, p.FS.AllowedDirs...)
	allowed = append(allowed, p.DiskClean.AllowedWriteDirs...)
	pathguard.WithAllowedDirs(allowed)
	policyAuditLogPath = p.Audit.LogPath
	return nil
}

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

	readOnly := &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: &nonDestructive,
		IdempotentHint:  true,
		OpenWorldHint:   &closedWorld,
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "disk_scan",
		Description: "Scan candidate cleanable items (journal / dnf cache / packagekit / coredump / old kernel / user cache / tmp old) within allowed directories. Returns per-item size + risk label (safe/caution/risky). Read-only.",
		Annotations: readOnly,
	}, diskScan)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "disk_estimate",
		Description: "Estimate total size for the given paths within allowed directories. Read-only; does NOT generate a confirm_token.",
		Annotations: readOnly,
	}, diskEstimate)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "disk_explain",
		Description: "Explain why a path exists, its category, and what would happen if deleted. Read-only.",
		Annotations: readOnly,
	}, diskExplain)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "disk_clean",
		Description: "Delete the given paths after validating a single-use confirm_token from the plan phase. Deletion is delegated to the daedalus-tx disk.clean adapter (transactional begin→propose→apply→rollback). FAIL-CLOSED if pathguard.ValidateWritePath rejects any target.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: &isDestructive,
			IdempotentHint:  false,
			OpenWorldHint:   &closedWorld,
		},
	}, diskClean)

	return server
}

// diskScan is read-only scanning: each path passes the read-tier
// pathguard.ValidatePath check, the walker classifies and collects, sorted by
// size descending and capped at topN per category; progress is reported every
// progressStep files.
func diskScan(ctx context.Context, req *mcp.CallToolRequest, in DiskScanInput) (*mcp.CallToolResult, any, error) {
	if len(in.Paths) == 0 {
		recordAudit("disk_scan", "denied", map[string]any{}, errors.New("empty paths"))
		return toolError(errors.New("paths must contain at least one directory")), nil, nil
	}
	topN := in.TopN
	if topN <= 0 {
		topN = defaultTopN
	}
	allowed := normalizeCategories(in.Categories)
	items := make([]cleanItem, 0)
	cats := make(map[string]struct{})
	for _, p := range in.Paths {
		safe, err := pathguard.ValidatePath(p, false)
		if err != nil {
			recordAudit("disk_scan", "denied", map[string]any{"path": p}, err)
			return toolError(err), nil, nil
		}
		walked, err := walkForCleanup(ctx, safe, in.MinSize, topN, allowed, func(n int) {
			reportProgress(ctx, req, "disk-scan", n)
		})
		if err != nil {
			recordAudit("disk_scan", "error", map[string]any{"path": p}, err)
			return nil, nil, err
		}
		for _, it := range walked {
			cats[it.Category] = struct{}{}
		}
		items = append(items, walked...)
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Size > items[j].Size })
	categoryList := make([]string, 0, len(cats))
	for c := range cats {
		categoryList = append(categoryList, c)
	}
	sort.Strings(categoryList)
	out := scanResult{Items: items, TotalBytes: totalSize(items), Categories: categoryList}
	recordAudit("disk_scan", "success", map[string]any{"items": len(items), "total_bytes": out.TotalBytes}, nil)
	return jsonResult(out), nil, nil
}

// diskEstimate is a read-only summary; it consumes no token and creates no new token.
func diskEstimate(ctx context.Context, _ *mcp.CallToolRequest, in DiskEstimateInput) (*mcp.CallToolResult, any, error) {
	if len(in.Paths) == 0 {
		recordAudit("disk_estimate", "denied", map[string]any{}, errors.New("empty paths"))
		return toolError(errors.New("paths must contain at least one directory")), nil, nil
	}
	items := make([]cleanItem, 0)
	for _, p := range in.Paths {
		safe, err := pathguard.ValidatePath(p, false)
		if err != nil {
			recordAudit("disk_estimate", "denied", map[string]any{"path": p}, err)
			return toolError(err), nil, nil
		}
		walked, err := walkForCleanup(ctx, safe, defaultMinSizeBytes, defaultTopN, nil, nil)
		if err != nil {
			recordAudit("disk_estimate", "error", map[string]any{"path": p}, err)
			return nil, nil, err
		}
		items = append(items, walked...)
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Size > items[j].Size })
	out := estimateResult{Items: items, TotalBytes: totalSize(items)}
	recordAudit("disk_estimate", "success", map[string]any{"items": len(items), "total_bytes": out.TotalBytes}, nil)
	return jsonResult(out), nil, nil
}

// diskExplain returns a path's category and explanation text (hardcoded classification → explanation strings).
func diskExplain(ctx context.Context, _ *mcp.CallToolRequest, in DiskExplainInput) (*mcp.CallToolResult, any, error) {
	if in.Path == "" {
		recordAudit("disk_explain", "denied", map[string]any{}, errors.New("empty path"))
		return toolError(errors.New("path required")), nil, nil
	}
	safe, err := pathguard.ValidatePath(in.Path, false)
	if err != nil {
		recordAudit("disk_explain", "denied", map[string]any{"path": in.Path}, err)
		return toolError(err), nil, nil
	}
	category := classifyPath(safe)
	out := explainResult{
		Path:          safe,
		Category:      category,
		What:          whatForCategory(category, safe),
		RiskReason:    riskReasonForCategory(category),
		WhatIfDeleted: whatIfDeletedForCategory(category),
	}
	recordAudit("disk_explain", "success", map[string]any{"path": safe, "category": category}, nil)
	_ = ctx
	return jsonResult(out), nil, nil
}

// diskClean is the mutating tool's three-stage flow:
//  1. confirmation.VerifyConfirmToken verifies and consumes the token (single use);
//  2. each path passes the second-tier pathguard.ValidateWritePath check
//     (rejects writes to read-only system dirs + sensitive files + requires a
//     full realpath);
//  3. spawns /usr/local/bin/daedalus-tx subcommands begin→propose→apply (direct
//     argv, never sh -c) and captures tx_id for the reply.
func diskClean(ctx context.Context, _ *mcp.CallToolRequest, in DiskCleanInput) (*mcp.CallToolResult, any, error) {
	if in.PlanID == "" || in.ConfirmToken == "" {
		recordAudit("disk_clean", "denied", map[string]any{}, errors.New("plan_id and confirm_token required"))
		return toolError(errors.New("plan_id and confirm_token required")), nil, nil
	}
	if len(in.Paths) == 0 {
		recordAudit("disk_clean", "denied", map[string]any{"plan_id": in.PlanID}, errors.New("paths required"))
		return toolError(errors.New("paths must contain at least one directory")), nil, nil
	}

	// 1. confirm_token verification (consumed on success).
	tok := confirmation.ConfirmToken{Token: in.ConfirmToken, SubjectID: in.PlanID}
	if err := confirmation.VerifyConfirmToken(in.PlanID, tok); err != nil {
		recordAudit("disk_clean", "denied", map[string]any{"plan_id": in.PlanID}, err)
		return toolError(fmt.Errorf("confirm_token 校验失败: %w", err)), nil, nil
	}

	// 2. Write second-tier check.
	cleanPaths := make([]string, 0, len(in.Paths))
	for _, p := range in.Paths {
		safe, err := pathguard.ValidateWritePath(p)
		if err != nil {
			recordAudit("disk_clean", "denied", map[string]any{"plan_id": in.PlanID, "path": p}, err)
			return toolError(fmt.Errorf("写二档拒绝 %q: %w", p, err)), nil, nil
		}
		cleanPaths = append(cleanPaths, safe)
	}

	// 3. daedalus-tx subcommand sequence.
	txID, err := runDiskCleanTx(ctx, in.PlanID, cleanPaths)
	if err != nil {
		recordAudit("disk_clean", "error", map[string]any{"plan_id": in.PlanID, "tx_error": err.Error()}, err)
		return toolError(fmt.Errorf("daedalus-tx 提交失败: %w", err)), nil, nil
	}

	out := cleanResult{TxID: txID, ItemsCleaned: len(cleanPaths), RollbackOK: true}
	recordAudit("disk_clean", "success", map[string]any{"plan_id": in.PlanID, "tx_id": txID, "items": out.ItemsCleaned}, nil)
	return jsonResult(out), nil, nil
}

// runDiskCleanTx invokes daedalus-tx with direct argv: begin → propose → apply.
// No shell wrapper (sh -c / bash -c is a red-line ban); any failing step returns
// an error immediately.
func runDiskCleanTx(ctx context.Context, planID string, paths []string) (string, error) {
	args, err := json.Marshal(map[string]any{"paths": paths, "plan_id": planID})
	if err != nil {
		return "", fmt.Errorf("序列化 args 失败: %w", err)
	}

	begin := exec.CommandContext(ctx, txBinary, "begin", "--op", "disk.clean")
	begin.Stderr = os.Stderr
	beginOut, err := begin.Output()
	if err != nil {
		return "", fmt.Errorf("begin 失败: %w", err)
	}
	txID := strings.TrimSpace(string(beginOut))
	if txID == "" {
		return "", errors.New("begin 未返回 tx_id")
	}

	propose := exec.CommandContext(ctx, txBinary, "propose", "--tx", txID, "--op", "disk.clean", "--args", string(args))
	propose.Stderr = os.Stderr
	if err := propose.Run(); err != nil {
		return "", fmt.Errorf("propose 失败: %w", err)
	}

	apply := exec.CommandContext(ctx, txBinary, "apply", "--tx", txID)
	apply.Stderr = os.Stderr
	if err := apply.Run(); err != nil {
		return "", fmt.Errorf("apply 失败: %w", err)
	}
	return txID, nil
}

// reportProgress reports progress via MCP protocol-level notifications/progress;
// silently skipped when req or req.Session is nil (direct unit-test call).
func reportProgress(ctx context.Context, req *mcp.CallToolRequest, token string, n int) {
	if req == nil || req.Session == nil {
		return
	}
	_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
		ProgressToken: token,
		Progress:      float64(n),
	})
}

func jsonResult(v any) *mcp.CallToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolError(err)
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}
}

func toolError(err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "Error: " + err.Error()}},
		IsError: true,
	}
}
