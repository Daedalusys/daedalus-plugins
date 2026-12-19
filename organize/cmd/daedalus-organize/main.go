// Command daedalus-organize is the rule-driven file organization capability MCP
// server (stdio JSON-RPC).
//
// It exposes 3 tools:
//   - organize_plan (read-only, no side effects): classify files under
//     source_dir by rule, producing moves / conflicts lists + confirm_token
//     (expires in 15 minutes, single use);
//   - organize_preview (read-only, consumes no token): resolve conflicts by
//     conflict_strategy and return final moves with estimated bytes;
//   - organize_apply (mutating): verify confirm_token and run transactional
//     os.Rename through daedalus-tx's organize.move adapter
//     (begin→propose→apply); before writing, the second-tier
//     pathguard.ValidateWritePath check applies and failure fails closed.
//
// The mutating tool's confirm_token comes from the generic
// daedalus-sdk/confirmation contract. At startup the allowlist is read from
// shared/policy.toml and [fs].allowed_dirs is injected into pathguard: missing
// or corrupt policy fails closed and refuses to start (falling back to Default
// requires explicit DAEDALUS_POLICY_MODE=development). Long scans report
// progress via MCP notifications/progress instead of printing logs that would
// pollute the JSON-RPC stream.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/confirmation"
	"github.com/Daedalusys/daedalus-sdk/pathguard"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/version"
)

const serverName = "daedalus-organize"

// txBinary is the image's install path for the daedalus-tx CLI (direct argv spawn, no shell).
const txBinary = "/usr/local/bin/daedalus-tx"

const (
	ruleByType = "by_type"
	ruleByDate = "by_date"
	ruleBySize = "by_size"
	ruleByExt  = "by_ext"

	strategyRename = "rename"
	strategySkip   = "skip"
	strategyAbort  = "abort"

	bucketSmall = "<1MB"
	bucketMid   = "1-10MB"
	bucketLarge = "10-100MB"
	bucketHuge  = ">100MB"

	progressStep = 50
)

// In MCP go-sdk v1.8.0 ToolAnnotations.DestructiveHint / OpenWorldHint are
// *bool and the SDK exports no address-of helper, so package-level sentinel
// vars are declared and their addresses taken (plain false literals do not compile).
var nonDestructive = false
var isDestructive = true
var closedWorld = false

type (
	// OrganizePlanInput is the input of organize_plan (read-only, generates confirm_token).
	OrganizePlanInput struct {
		SourceDir string `json:"source_dir" jsonschema:"Absolute path of the directory to scan; must be within allowed directories."`
		Rule      string `json:"rule" jsonschema:"Classification rule: by_type, by_date, by_size, by_ext."`
	}
	// OrganizePreviewInput is the input of organize_preview (read-only, consumes no token).
	OrganizePreviewInput struct {
		PlanID           string `json:"plan_id" jsonschema:"Plan ID returned by organize_plan."`
		ConflictStrategy string `json:"conflict_strategy" jsonschema:"rename, skip, or abort."`
	}
	// OrganizeApplyInput is the input of organize_apply (mutating, needs confirm_token + tx).
	OrganizeApplyInput struct {
		PlanID           string `json:"plan_id" jsonschema:"Plan ID returned by organize_plan."`
		ConfirmToken     string `json:"confirm_token" jsonschema:"Single-use confirmation token issued by organize_plan."`
		ConflictStrategy string `json:"conflict_strategy" jsonschema:"rename, skip, or abort."`
	}
)

type moveEntry struct {
	From string `json:"from"`
	To   string `json:"to"`
	Size int64  `json:"size"`
	Rule string `json:"rule"`
}

type conflictEntry struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Reason string `json:"reason"`
}

type planResult struct {
	PlanID       string          `json:"plan_id"`
	ConfirmToken string          `json:"confirm_token"`
	Moves        []moveEntry     `json:"moves"`
	Conflicts    []conflictEntry `json:"conflicts"`
}

type previewFinalMove struct {
	From string `json:"from"`
	To   string `json:"to"`
	Size int64  `json:"size"`
}

type previewResult struct {
	Status              string             `json:"status"`
	Reason              string             `json:"reason,omitempty"`
	FinalMoves          []previewFinalMove `json:"final_moves,omitempty"`
	EstimatedTotalBytes int64              `json:"estimated_total_bytes,omitempty"`
}

type applyResult struct {
	TxID            string `json:"tx_id"`
	MovesApplied    int    `json:"moves_applied"`
	TotalMovedBytes int64  `json:"total_moved_bytes"`
}

// planStore is the in-memory store for the plan phase: RWMutex guards the map,
// apply retrieves the plan by plan_id and deletes it (preview consumes nothing
// and may run repeatedly). Valid within one process, not across processes
// (matches the in-memory one-shot convention and complements the confirmation
// token).
type planStore struct {
	mu    sync.RWMutex
	plans map[string]*storedPlan
}

type storedPlan struct {
	SourceDir string
	Rule      string
	Moves     []moveEntry
	Conflicts []conflictEntry
	TargetMap map[string]int // to → occurrence count (for dedup within a plan)
	FinalMap  map[string]int // previous preview's final to (avoid recomputing during preview)
}

var plans = &planStore{plans: make(map[string]*storedPlan)}

func (s *planStore) put(id string, p *storedPlan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.plans[id] = p
}

func (s *planStore) get(id string) (*storedPlan, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.plans[id]
	return p, ok
}

func (s *planStore) delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.plans, id)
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

// applyPolicy loads policy and injects [fs].allowed_dirs into pathguard's
// package-level allowlist. organize has no [write] section of its own and fully
// reuses the fs write allowlist; policy.LoadOrDefault defaults missing policy to
// fail-closed, and only development opt-in falls back to Default().
func applyPolicy() error {
	p, err := policy.LoadOrDefault()
	if err != nil {
		return fmt.Errorf("policy load failed, refusing to start: %w", err)
	}
	allowed := append([]string{}, p.FS.AllowedDirs...)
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
		Name:        "organize_plan",
		Description: "Scan source_dir and produce a reorganization plan (moves + conflicts) plus a single-use confirm_token. Read-only; does not touch the filesystem beyond stat. rule: by_type, by_date, by_size, by_ext.",
		Annotations: readOnly,
	}, organizePlan)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "organize_preview",
		Description: "Resolve conflicts for an existing plan using the given strategy (rename/skip/abort). Read-only; confirm_token is NOT consumed.",
		Annotations: readOnly,
	}, organizePreview)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "organize_apply",
		Description: "Apply the plan after validating a single-use confirm_token. Rename is delegated to the daedalus-tx organize.move adapter (transactional begin→propose→apply→rollback). FAIL-CLOSED if pathguard.ValidateWritePath rejects any target.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: &isDestructive,
			IdempotentHint:  false,
			OpenWorldHint:   &closedWorld,
		},
	}, organizeApply)

	return server
}

// organizePlan scans source_dir and classifies files by rule, producing a plan
// + confirm_token. It consumes no token (tokens are consumed only at apply),
// allowing any number of previews.
func organizePlan(ctx context.Context, req *mcp.CallToolRequest, in OrganizePlanInput) (*mcp.CallToolResult, any, error) {
	if in.SourceDir == "" {
		recordAudit("organize_plan", "denied", map[string]any{}, errors.New("source_dir required"))
		return toolError(errors.New("source_dir required")), nil, nil
	}
	if !isKnownRule(in.Rule) {
		recordAudit("organize_plan", "denied", map[string]any{"rule": in.Rule}, errors.New("unknown rule"))
		return toolError(fmt.Errorf("rule 必须为 by_type/by_date/by_size/by_ext 之一,实得 %q", in.Rule)), nil, nil
	}
	safe, err := pathguard.ValidatePath(in.SourceDir, false)
	if err != nil {
		recordAudit("organize_plan", "denied", map[string]any{"source_dir": in.SourceDir}, err)
		return toolError(err), nil, nil
	}

	moves, conflicts, err := scanForPlan(ctx, req, safe, in.Rule)
	if err != nil {
		recordAudit("organize_plan", "error", map[string]any{"source_dir": safe}, err)
		return nil, nil, err
	}

	planID := newPlanID()
	targetSet := make(map[string]int, len(moves))
	for _, m := range moves {
		targetSet[m.To]++
	}
	plans.put(planID, &storedPlan{
		SourceDir: safe,
		Rule:      in.Rule,
		Moves:     moves,
		Conflicts: conflicts,
		TargetMap: targetSet,
	})

	tok := confirmation.GenerateConfirmToken(planID)
	out := planResult{
		PlanID:       planID,
		ConfirmToken: tok.Token,
		Moves:        moves,
		Conflicts:    conflicts,
	}
	recordAudit("organize_plan", "success", map[string]any{"plan_id": planID, "moves": len(moves), "conflicts": len(conflicts)}, nil)
	return jsonResult(out), nil, nil
}

// organizePreview resolves conflicts and produces final_moves; consumes no token and the plan stays alive.
func organizePreview(_ context.Context, _ *mcp.CallToolRequest, in OrganizePreviewInput) (*mcp.CallToolResult, any, error) {
	if in.PlanID == "" {
		recordAudit("organize_preview", "denied", map[string]any{}, errors.New("plan_id required"))
		return toolError(errors.New("plan_id required")), nil, nil
	}
	if !isKnownStrategy(in.ConflictStrategy) {
		recordAudit("organize_preview", "denied", map[string]any{"plan_id": in.PlanID}, errors.New("unknown strategy"))
		return toolError(fmt.Errorf("conflict_strategy 必须为 rename/skip/abort 之一,实得 %q", in.ConflictStrategy)), nil, nil
	}
	plan, ok := plans.get(in.PlanID)
	if !ok {
		recordAudit("organize_preview", "denied", map[string]any{"plan_id": in.PlanID}, errors.New("plan not found"))
		return toolError(fmt.Errorf("plan_id %q 不存在或已过期", in.PlanID)), nil, nil
	}

	if in.ConflictStrategy == strategyAbort {
		out := previewResult{Status: "aborted", Reason: "conflict_strategy=abort 显式拒绝任何冲突"}
		recordAudit("organize_preview", "success", map[string]any{"plan_id": in.PlanID, "status": out.Status}, nil)
		return jsonResult(out), nil, nil
	}

	final := resolveConflicts(plan, in.ConflictStrategy)
	var total int64
	views := make([]previewFinalMove, 0, len(final))
	for _, m := range final {
		views = append(views, previewFinalMove{From: m.From, To: m.To, Size: m.Size})
		total += m.Size
	}
	plan.FinalMap = make(map[string]int, len(final))
	for _, m := range final {
		plan.FinalMap[m.To]++
	}
	out := previewResult{
		Status:              "ok",
		FinalMoves:          views,
		EstimatedTotalBytes: total,
	}
	recordAudit("organize_preview", "success", map[string]any{"plan_id": in.PlanID, "final_moves": len(views), "strategy": in.ConflictStrategy}, nil)
	return jsonResult(out), nil, nil
}

// organizeApply has three stages: 1) VerifyConfirmToken verifies and consumes;
// 2) write second-tier check on all from paths; 3) spawn daedalus-tx
// begin→propose→apply via direct argv.
func organizeApply(ctx context.Context, _ *mcp.CallToolRequest, in OrganizeApplyInput) (*mcp.CallToolResult, any, error) {
	if in.PlanID == "" || in.ConfirmToken == "" {
		recordAudit("organize_apply", "denied", map[string]any{}, errors.New("plan_id and confirm_token required"))
		return toolError(errors.New("plan_id and confirm_token required")), nil, nil
	}
	if !isKnownStrategy(in.ConflictStrategy) {
		recordAudit("organize_apply", "denied", map[string]any{"plan_id": in.PlanID}, errors.New("unknown strategy"))
		return toolError(fmt.Errorf("conflict_strategy 必须为 rename/skip/abort 之一,实得 %q", in.ConflictStrategy)), nil, nil
	}

	// 1. confirm_token verification (consumed on success).
	tok := confirmation.ConfirmToken{Token: in.ConfirmToken, SubjectID: in.PlanID}
	if err := confirmation.VerifyConfirmToken(in.PlanID, tok); err != nil {
		recordAudit("organize_apply", "denied", map[string]any{"plan_id": in.PlanID}, err)
		return toolError(fmt.Errorf("confirm_token 校验失败: %w", err)), nil, nil
	}

	// Fetch the plan only after token verification: once the token passes the
	// plan must still exist (consumption and read happen in the same process, no
	// concurrency race; but fetching after plan_id verification avoids leaking
	// plan existence when the token fails).
	plan, ok := plans.get(in.PlanID)
	if !ok {
		recordAudit("organize_apply", "error", map[string]any{"plan_id": in.PlanID}, errors.New("plan missing after token verify"))
		return toolError(fmt.Errorf("plan_id %q 不存在(可能在 confirm_token 校验前被清理)", in.PlanID)), nil, nil
	}
	plans.delete(in.PlanID)

	if in.ConflictStrategy == strategyAbort && len(plan.Conflicts) > 0 {
		recordAudit("organize_apply", "denied", map[string]any{"plan_id": in.PlanID, "conflicts": len(plan.Conflicts)}, errors.New("conflict_strategy=abort"))
		return toolError(fmt.Errorf("plan 含 %d 个冲突,conflict_strategy=abort 拒执行", len(plan.Conflicts))), nil, nil
	}

	final := resolveConflicts(plan, in.ConflictStrategy)
	if len(final) == 0 {
		out := applyResult{TxID: "", MovesApplied: 0, TotalMovedBytes: 0}
		recordAudit("organize_apply", "success", map[string]any{"plan_id": in.PlanID, "moves": 0}, nil)
		return jsonResult(out), nil, nil
	}

	// 2. Write second-tier check: run pathguard.ValidateWritePath on each from
	// path (the existing source file). The to path (destination) was already
	// guaranteed under source_dir's subtree in the plan phase, and source_dir
	// itself is in the allowlist; the adapter still re-validates the destination
	// parent as defense in depth.
	fromPaths := make([]string, 0, len(final))
	for _, m := range final {
		if _, err := pathguard.ValidateWritePath(m.From); err != nil {
			recordAudit("organize_apply", "denied", map[string]any{"plan_id": in.PlanID, "from": m.From}, err)
			return toolError(fmt.Errorf("写二档拒绝 from %q: %w", m.From, err)), nil, nil
		}
		fromPaths = append(fromPaths, m.From)
	}

	// 3. spawn daedalus-tx subcommand sequence.
	txID, totalBytes, err := runOrganizeMoveTx(ctx, in.PlanID, final)
	if err != nil {
		recordAudit("organize_apply", "error", map[string]any{"plan_id": in.PlanID, "tx_error": err.Error()}, err)
		return toolError(fmt.Errorf("daedalus-tx 提交失败: %w", err)), nil, nil
	}
	out := applyResult{TxID: txID, MovesApplied: len(final), TotalMovedBytes: totalBytes}
	recordAudit("organize_apply", "success", map[string]any{"plan_id": in.PlanID, "tx_id": txID, "moves": out.MovesApplied, "bytes": out.TotalMovedBytes}, nil)
	return jsonResult(out), nil, nil
}

// runOrganizeMoveTx invokes daedalus-tx with direct argv: begin → propose →
// apply. No shell wrapper (sh -c / bash -c is a red-line ban); any failing step
// returns an error immediately.
func runOrganizeMoveTx(ctx context.Context, planID string, moves []moveEntry) (string, int64, error) {
	// The args JSON carries only required fields (from/to/size/rule), not
	// allowlist info (the adapter re-validates through pathguard itself).
	type txMove struct {
		From string `json:"from"`
		To   string `json:"to"`
		Size int64  `json:"size_bytes"`
		Rule string `json:"rule"`
	}
	txMoves := make([]txMove, 0, len(moves))
	var totalBytes int64
	for _, m := range moves {
		txMoves = append(txMoves, txMove{From: m.From, To: m.To, Size: m.Size, Rule: m.Rule})
		totalBytes += m.Size
	}
	argsObj := map[string]any{
		"plan_id": planID,
		"moves":   txMoves,
	}
	args, err := json.Marshal(argsObj)
	if err != nil {
		return "", 0, fmt.Errorf("序列化 args 失败: %w", err)
	}

	begin := exec.CommandContext(ctx, txBinary, "begin", "--op", "organize.move")
	begin.Stderr = os.Stderr
	beginOut, err := begin.Output()
	if err != nil {
		return "", 0, fmt.Errorf("begin 失败: %w", err)
	}
	txID := strings.TrimSpace(string(beginOut))
	if txID == "" {
		return "", 0, errors.New("begin 未返回 tx_id")
	}

	propose := exec.CommandContext(ctx, txBinary, "propose", "--tx", txID, "--op", "organize.move", "--args", string(args))
	propose.Stderr = os.Stderr
	if err := propose.Run(); err != nil {
		return "", 0, fmt.Errorf("propose 失败: %w", err)
	}

	apply := exec.CommandContext(ctx, txBinary, "apply", "--tx", txID)
	apply.Stderr = os.Stderr
	if err := apply.Run(); err != nil {
		return "", 0, fmt.Errorf("apply 失败: %w", err)
	}
	return txID, totalBytes, nil
}

// newPlanID generates a 16-hex-char plan_id (same shape as tx-id, so consumers
// can reuse the same shape check); if crypto/rand fails it falls back to the
// timestamp in nanoseconds.
func newPlanID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "organize-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("organize-%d", time.Now().UnixNano())
}

func isKnownRule(r string) bool {
	switch r {
	case ruleByType, ruleByDate, ruleBySize, ruleByExt:
		return true
	}
	return false
}

func isKnownStrategy(s string) bool {
	switch s {
	case strategyRename, strategySkip, strategyAbort:
		return true
	}
	return false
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
