// Input parsing, view payloads, and handlers for the four trace tools:
// trace_session / trace_tool / trace_tx / trace_summary. Scanning, filtering,
// and cursor mechanics live in scan.go; this file has zero exec and zero
// writes. On the session dimension: audit.jsonl has no standalone session
// field, so identity (caller identity such as daedalus-copilot, daedalus-host,
// daedalus-tx, or cli) is the only timeline-ownership dimension today, and
// trace_session filters by identity equality (no idle placeholder argument).
package main

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Pagination defaults and ceiling: a limit above the ceiling is rejected (not
// silently truncated) to prevent "casual full pulls".
const (
	defaultLimit = 100
	maxLimit     = 500
)

type traceSessionIn struct {
	SessionID string  `json:"session_id"`
	Since     *string `json:"since"`
	Until     *string `json:"until"`
	Cursor    *int64  `json:"cursor"`
	Limit     *int    `json:"limit"`
}

type traceToolIn struct {
	ToolName string  `json:"tool_name"`
	Since    *string `json:"since"`
	Until    *string `json:"until"`
	Cursor   *int64  `json:"cursor"`
	Limit    *int    `json:"limit"`
}

type traceTxIn struct {
	TxID string `json:"tx_id"`
}

type traceSummaryIn struct {
	Since *string `json:"since"`
	Until *string `json:"until"`
}

// View payloads: scanOutcome is embedded anonymously (JSON fields are promoted
// to the outer object).
type sessionView struct {
	LogPath   string `json:"log_path"`
	SessionID string `json:"session_id"`
	scanOutcome
}

type toolView struct {
	LogPath  string `json:"log_path"`
	ToolName string `json:"tool_name"`
	scanOutcome
}

type txView struct {
	LogPath    string       `json:"log_path"`
	TxID       string       `json:"tx_id"`
	StepCount  int64        `json:"step_count"`
	Genesis    string       `json:"tx_genesis_prev_hash"`
	ChainValid bool         `json:"tx_chain_valid"`
	Entries    []traceEntry `json:"entries"`
}

// summaryView holds overall statistics; FailureRate is the share of non-success
// entries.
type summaryView struct {
	LogPath          string           `json:"log_path"`
	Total            int64            `json:"total"`
	FirstTimestamp   string           `json:"first_timestamp"`
	LastTimestamp    string           `json:"last_timestamp"`
	ByTool           map[string]int64 `json:"by_tool"`
	ByOutcome        map[string]int64 `json:"by_outcome"`
	ByIdentity       map[string]int64 `json:"by_identity"`
	TxCount          int              `json:"tx_count"`
	FailureRate      float64          `json:"failure_rate"`
	ScannedLines     int64            `json:"scanned_lines"`
	MalformedSkipped int64            `json:"malformed_skipped"`
}

// resolveBounds parses the shared since/until/cursor/limit pagination
// arguments.
func resolveBounds(since, until *string, cursor *int64, limit *int) (viewFilter, int64, int, error) {
	var f viewFilter
	var err error
	if since != nil {
		if f.since, err = parseTimeBound("since", *since); err != nil {
			return f, 0, 0, err
		}
	}
	if until != nil {
		if f.until, err = parseTimeBound("until", *until); err != nil {
			return f, 0, 0, err
		}
	}
	if !f.since.IsZero() && !f.until.IsZero() && f.until.Before(f.since) {
		return f, 0, 0, fmt.Errorf("trace: until(%s) 早于 since(%s)",
			f.until.Format(time.RFC3339), f.since.Format(time.RFC3339))
	}
	outCursor := int64(0)
	if cursor != nil {
		if *cursor < 0 {
			return f, 0, 0, fmt.Errorf("trace: cursor 不能为负: %d", *cursor)
		}
		outCursor = *cursor
	}
	outLimit := defaultLimit
	if limit != nil {
		if *limit < 1 || *limit > maxLimit {
			return f, 0, 0, fmt.Errorf("trace: limit 须在 [1, %d]: %d", maxLimit, *limit)
		}
		outLimit = *limit
	}
	return f, outCursor, outLimit, nil
}

func handleTraceSession(ctx context.Context, _ *mcp.CallToolRequest, in traceSessionIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := traceSessionResult(ctx, in)
	args := map[string]any{"session_id": in.SessionID}
	putOpt(args, "since", in.Since)
	putOpt(args, "until", in.Until)
	putOpt(args, "cursor", in.Cursor)
	putOpt(args, "limit", in.Limit)
	recordAudit("trace_session", outcome, args, cause)
	return res, nil, nil
}

func traceSessionResult(_ context.Context, in traceSessionIn) (*mcp.CallToolResult, string, error) {
	const toolName = "trace_session"
	if err := validateViewID("session_id", in.SessionID); err != nil {
		return raisedError(toolName, err), "denied", err
	}
	f, cursor, limit, err := resolveBounds(in.Since, in.Until, in.Cursor, in.Limit)
	if err != nil {
		return raisedError(toolName, err), "denied", err
	}
	f.sessionID = in.SessionID
	logPath, out, err := scanOrErr(f, cursor, limit)
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	return jsonResult(sessionView{LogPath: logPath, SessionID: in.SessionID, scanOutcome: *out}), "success", nil
}

func handleTraceTool(ctx context.Context, _ *mcp.CallToolRequest, in traceToolIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := traceToolResult(ctx, in)
	args := map[string]any{"tool_name": in.ToolName}
	putOpt(args, "since", in.Since)
	putOpt(args, "until", in.Until)
	putOpt(args, "cursor", in.Cursor)
	putOpt(args, "limit", in.Limit)
	recordAudit("trace_tool", outcome, args, cause)
	return res, nil, nil
}

func traceToolResult(_ context.Context, in traceToolIn) (*mcp.CallToolResult, string, error) {
	const toolName = "trace_tool"
	if err := validateViewID("tool_name", in.ToolName); err != nil {
		return raisedError(toolName, err), "denied", err
	}
	f, cursor, limit, err := resolveBounds(in.Since, in.Until, in.Cursor, in.Limit)
	if err != nil {
		return raisedError(toolName, err), "denied", err
	}
	f.toolName = in.ToolName
	logPath, out, err := scanOrErr(f, cursor, limit)
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	return jsonResult(toolView{LogPath: logPath, ToolName: in.ToolName, scanOutcome: *out}), "success", nil
}

// handleTraceTx replays one transaction in full: no pagination (replay means
// all steps), and zero matches is reported as a missing transaction
// (fail-closed, never returning an empty shell). ChainValid is a visual check
// that adjacent entries of the same transaction satisfy tx_prev_hash == the
// previous entry_hash (the genesis entry's tx_prev_hash points at the global
// chain and cannot be verified in this view).
func handleTraceTx(ctx context.Context, _ *mcp.CallToolRequest, in traceTxIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := traceTxResult(ctx, in)
	recordAudit("trace_tx", outcome, map[string]any{"tx_id": in.TxID}, cause)
	return res, nil, nil
}

func traceTxResult(_ context.Context, in traceTxIn) (*mcp.CallToolResult, string, error) {
	const toolName = "trace_tx"
	if err := validateViewID("tx_id", in.TxID); err != nil {
		return raisedError(toolName, err), "denied", err
	}
	logPath, err := resolveAuditLog()
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	out, err := scanAuditLog(logPath, 0, viewFilter{txID: in.TxID}, math.MaxInt)
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	if out.MatchedTotal == 0 {
		cause := fmt.Errorf("tx %s 未找到", in.TxID)
		return raisedError(toolName, cause), "error", cause
	}
	chainValid := true
	for i := 1; i < len(out.Entries); i++ {
		if out.Entries[i].TxPrevHash != out.Entries[i-1].EntryHash {
			chainValid = false
			break
		}
	}
	return jsonResult(txView{
		LogPath: logPath, TxID: in.TxID, StepCount: out.MatchedTotal,
		Genesis: out.Entries[0].TxPrevHash, ChainValid: chainValid, Entries: out.Entries,
	}), "success", nil
}

func handleTraceSummary(ctx context.Context, _ *mcp.CallToolRequest, in traceSummaryIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := traceSummaryResult(ctx, in)
	args := map[string]any{}
	putOpt(args, "since", in.Since)
	putOpt(args, "until", in.Until)
	recordAudit("trace_summary", outcome, args, cause)
	return res, nil, nil
}

func traceSummaryResult(_ context.Context, in traceSummaryIn) (*mcp.CallToolResult, string, error) {
	const toolName = "trace_summary"
	var f viewFilter
	if in.Since != nil {
		var err error
		if f.since, err = parseTimeBound("since", *in.Since); err != nil {
			return raisedError(toolName, err), "denied", err
		}
	}
	if in.Until != nil {
		var err error
		if f.until, err = parseTimeBound("until", *in.Until); err != nil {
			return raisedError(toolName, err), "denied", err
		}
	}
	if !f.since.IsZero() && !f.until.IsZero() && f.until.Before(f.since) {
		cause := fmt.Errorf("until 早于 since")
		return raisedError(toolName, cause), "denied", cause
	}
	logPath, err := resolveAuditLog()
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	view, err := summarizeAuditLog(logPath, f)
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	return jsonResult(view), "success", nil
}

// scanOrErr is the shared two-step composition: resolve path + run scan.
func scanOrErr(f viewFilter, cursor int64, limit int) (string, *scanOutcome, error) {
	logPath, err := resolveAuditLog()
	if err != nil {
		return "", nil, err
	}
	out, err := scanAuditLog(logPath, cursor, f, limit)
	if err != nil {
		return "", nil, err
	}
	return logPath, out, nil
}

// summarizeAuditLog aggregates stats: counts only without retaining entries
// (same line parsing and filter decision rules as scanAuditLog, so statistics
// match the timeline views exactly).
func summarizeAuditLog(logPath string, f viewFilter) (*summaryView, error) {
	file, err := os.Open(logPath)
	if err != nil {
		return nil, fmt.Errorf("trace: 打开审计日志失败: %w", err)
	}
	defer file.Close()

	view := &summaryView{
		LogPath: logPath, ByTool: map[string]int64{},
		ByOutcome: map[string]int64{}, ByIdentity: map[string]int64{},
	}
	txSeen := map[string]bool{}
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), maxLineBytes)
	for lineNo := int64(1); sc.Scan(); lineNo++ {
		view.ScannedLines = lineNo
		e, ok := parseTraceEntry(strings.TrimSpace(sc.Text()), lineNo)
		if !ok {
			view.MalformedSkipped++
			continue
		}
		if !entryMatches(e, f) {
			continue
		}
		view.Total++
		view.ByTool[e.Tool]++
		view.ByOutcome[e.Outcome]++
		view.ByIdentity[e.Identity]++
		if view.FirstTimestamp == "" {
			view.FirstTimestamp = e.Timestamp
		}
		view.LastTimestamp = e.Timestamp
		if e.TxID != "" && !txSeen[e.TxID] {
			txSeen[e.TxID] = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("trace: 读取审计日志失败: %w", err)
	}
	view.TxCount = len(txSeen)
	if view.Total > 0 {
		failed := view.Total - view.ByOutcome["success"]
		view.FailureRate = float64(failed) / float64(view.Total)
	}
	return view, nil
}
