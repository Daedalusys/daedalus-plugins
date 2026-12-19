// Command daedalus-trace is the audit-chain replay view MCP server (stdio
// JSON-RPC, read-only).
//
// It renders existing audit.jsonl as a readable tool-call timeline:
// trace_session (by caller identity) / trace_tool (by tool name) / trace_tx
// (full replay of one transaction) / trace_summary (overall stats). The view
// layer is separated from the writer: this server is read-only and never
// mutates; integrity verification (hash-chain recomputation) belongs to
// daedalus-audit verify.
//
// Security boundary: zero exec, zero writes; filter values are plain string
// equality and never enter argv or path joins; the data-source path resolution
// chain is fixed (env → /var/log/daedalus → $HOME fallback).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/version"
)

const serverName = "daedalus-trace"

func main() {
	server := newServer()

	// SIGINT/SIGTERM trigger graceful shutdown; errors after Run returns go to
	// stderr to keep stdout's JSON-RPC stream intact.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		// Family-wide rule: abnormal termination must exit non-zero so the host
		// can detect that the child server died and restart it; silently exiting 0
		// would disguise a startup failure as a clean shutdown.
		os.Exit(1)
	}
}

// isCleanShutdown recognizes clean termination: a client disconnect on stdin
// (context.Canceled / EOF) and the SDK-internal jsonrpc2.ErrServerClosing
// ("server is closing: ..."). ErrServerClosing lives in an internal package and
// cannot be matched with errors.Is, so it is classified by message prefix.
func isCleanShutdown(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return true
	}
	return strings.HasPrefix(err.Error(), "server is closing")
}

// paginationProps is the optional time-bound + cursor + limit parameter set
// shared by trace_session/trace_tool (the two tools have the same pagination
// surface; required is appended per tool).
func paginationProps() map[string]*jsonschema.Schema {
	return map[string]*jsonschema.Schema{
		"since":  {Type: "string", Description: "RFC3339 时间下界(含),省略则不限制。"},
		"until":  {Type: "string", Description: "RFC3339 时间上界(含),省略则不限制。"},
		"cursor": {Type: "integer", Description: "行号游标:仅回放 line_no > cursor 的记录;用回包 next_cursor 续传,0/省略从头开始。"},
		"limit":  {Type: "integer", Description: fmt.Sprintf("单次返回条目上限,范围 [1, %d],缺省 %d。", maxLimit, defaultLimit)},
	}
}

func newServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: version.Version,
	}, nil)

	// go-sdk exposes DestructiveHint/OpenWorldHint as *bool without an
	// address-taking helper, so take the address of locals (read-only views are
	// necessarily non-destructive and closed-world).
	nonDestructive := false
	closedWorld := false
	annotations := &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: &nonDestructive,
		IdempotentHint:  true,
		OpenWorldHint:   &closedWorld,
	}

	sessionProps := paginationProps()
	sessionProps["session_id"] = &jsonschema.Schema{
		Type:        "string",
		Description: "调用者身份(audit 记录 identity 字段,例如 daedalus-copilot / daedalus-host / daedalus-tx / cli),等值匹配。",
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "trace_session",
		Description: "只读回放指定调用者身份的审计时间线。\n\n通过流式扫描 audit.jsonl(env → /var/log/daedalus → $HOME 兜底解析链)返回 identity 等值匹配的条目序列。\n\n参数：\n    session_id: 必填,调用者身份(等值匹配 identity 字段)。\n    since/until: RFC3339 时间界(可选)。\n    cursor/limit: 行号游标分页(可选)。\n\n返回：\n    {log_path, session_id, entries[], next_cursor, scanned_lines, matched_total, malformed_skipped}。",
		InputSchema: &jsonschema.Schema{
			Type:       "object",
			Properties: sessionProps,
			Required:   []string{"session_id"},
		},
		Annotations: annotations,
	}, handleTraceSession)

	toolProps := paginationProps()
	toolProps["tool_name"] = &jsonschema.Schema{
		Type:        "string",
		Description: "工具名(audit 记录 tool 字段,例如 fs.read_file / shell_exec),等值匹配。",
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "trace_tool",
		Description: "只读回放指定工具名的审计时间线。\n\n通过流式扫描 audit.jsonl 返回 tool 等值匹配的条目序列,支持时间界与游标分页。\n\n参数：\n    tool_name: 必填,工具名(等值匹配)。\n    since/until: RFC3339 时间界(可选)。\n    cursor/limit: 行号游标分页(可选)。\n\n返回：\n    {log_path, tool_name, entries[], next_cursor, scanned_lines, matched_total, malformed_skipped}。",
		InputSchema: &jsonschema.Schema{
			Type:       "object",
			Properties: toolProps,
			Required:   []string{"tool_name"},
		},
		Annotations: annotations,
	}, handleTraceTool)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "trace_tx",
		Description: "只读完整回放单个事务(propose→apply→rollback 全部 step)。\n\n通过扫描 audit.jsonl 收集 tx_id 等值匹配的全部条目(不分页),并给出 tx 二级链创世点与相邻步链连续性判定。\n\n参数：\n    tx_id: 必填,事务 ID。\n\n返回：\n    {log_path, tx_id, step_count, tx_genesis_prev_hash, tx_chain_valid, entries[]};tx 不存在则报错。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"tx_id": {Type: "string", Description: "要回放的事务 ID(audit 记录 tx_id 字段)。"},
			},
			Required: []string{"tx_id"},
		},
		Annotations: annotations,
	}, handleTraceTx)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "trace_summary",
		Description: "只读统计审计链总体画像(调用量/工具分布/失败率)。\n\n通过流式扫描 audit.jsonl 聚合计数(不驻留条目),时间界可选。\n\n参数:仅 since/until(RFC3339 时间界,均可选)。\n\n返回：\n    {log_path, total, first_timestamp, last_timestamp, by_tool, by_outcome, by_identity, tx_count, failure_rate, scanned_lines, malformed_skipped}。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"since": {Type: "string", Description: "RFC3339 时间下界(含),省略则不限制。"},
				"until": {Type: "string", Description: "RFC3339 时间上界(含),省略则不限制。"},
			},
		},
		Annotations: annotations,
	}, handleTraceSummary)

	return server
}

// textResult builds a success result with a single text block; family
// convention: each server keeps its own local copy of the helper.
func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
}

// jsonResult emits an indented JSON text block without HTML escaping (the
// uniform family shape).
func jsonResult(v any) *mcp.CallToolResult {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return raisedError("jsonResult", err)
	}
	return textResult(strings.TrimSuffix(buf.String(), "\n"))
}

// raisedError builds an isError=true tool error whose text matches the rest of
// the family servers: "Error executing tool <name>: <message>".
func raisedError(tool string, err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Error executing tool %s: %v", tool, err)}},
		IsError: true,
	}
}
