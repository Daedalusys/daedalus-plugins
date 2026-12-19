// Command daedalus-snapshot is the snapshot capability MCP server (stdio
// JSON-RPC, read-only).
//
// It provides two tools (snapshot_backends / snapshot_list): the former answers
// "which snapshot backend tools are present on this host and can report their
// versions", and the latter lists existing snapshots read-only. It never
// creates, deletes, or rolls back snapshots: any mutation belongs to
// daedalus-tx, and this plugin only states facts.
//
// Probing uses fixed absolute-path candidate lists rather than PATH search
// (host PATH is uncontrollable, and each candidate path must be declarable
// individually in manifest permissions.run); execution always uses direct argv,
// never a shell.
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

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/sysinfo"
	"github.com/Daedalusys/daedalus-sdk/version"
)

const serverName = "daedalus-snapshot"

// execCommand is the only entry point for executing external commands (shape
// mirrors service's binary injection point); tests replace it so unit tests
// never execute host btrfs/lvs/snapper.
var execCommand = sysinfo.ExecCommand

// pathExists only probes existence: it does not open or execute. It is a
// package variable so tests can replace it with an in-memory set instead of
// mocking the whole host filesystem.
var pathExists = func(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// recordAudit appends a hash-chain audit entry (read-only tool, best effort;
// failures only leave a one-line stderr warning). Collection failures fold into
// the response's error key rather than an error result, so success is recorded
// as "success"; only a result that is itself isError (e.g. serialization
// failure) is recorded as "error".
func recordAudit(tool string, res *mcp.CallToolResult) {
	outcome := "success"
	args := map[string]any{}
	if res != nil && res.IsError {
		outcome = "error"
		if len(res.Content) > 0 {
			if text, ok := res.Content[0].(*mcp.TextContent); ok {
				args["error"] = shortText(text.Text)
			}
		}
	}
	var v *audit.Value
	data, err := json.Marshal(args)
	if err == nil {
		v, err = audit.ParseValue(string(data))
	}
	if err == nil {
		_, err = audit.LogAudit(audit.Entry{
			Identity: serverName,
			Tool:     tool,
			Args:     v,
			Outcome:  outcome,
		})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: 审计写入失败: %v\n", serverName, err)
	}
}

// shortText truncates error text so oversized payloads cannot flood the hash
// chain.
func shortText(s string) string {
	const maxRunes = 200
	r := []rune(s)
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return string(r)
}

func main() {
	server := newServer()

	// SIGINT/SIGTERM trigger graceful shutdown; errors after Run returns go to
	// stderr to keep stdout's JSON-RPC stream intact.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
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

func newServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: version.Version,
	}, nil)

	// go-sdk exposes DestructiveHint/OpenWorldHint as *bool without an
	// address-taking helper, so take the address of locals (read-only tools are
	// necessarily non-destructive and closed-world).
	nonDestructive := false
	closedWorld := false
	annotations := &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: &nonDestructive,
		IdempotentHint:  true,
		OpenWorldHint:   &closedWorld,
	}

	mcp.AddTool(server, &mcp.Tool{
		Name: "snapshot_backends",
		Description: "返回本机快照后端工具的探测结果（只读）。\n\n" +
			"按固定绝对路径候选表 stat 探测 btrfs/rsync,命中后再执行 `--version` 自报版本。\n" +
			"available 回答的是「后端工具是否就位且能自报版本」,不是「当前挂载点能否被\n" +
			"快照」—— 后者请结合 filesystem_info 的 fstype 判断。\n\n" +
			"参数：\n" +
			"    mountpoints: 回显用的挂载点列表；省略时为 [\"/\"]，不影响探测结论。\n\n" +
			"返回：\n" +
			"    {mountpoints, backends:[{name,available,evidence}], recommended, supports_rollback}。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"mountpoints": {
					Type:        "array",
					Items:       &jsonschema.Schema{Type: "string"},
					Description: "回显用的挂载点列表；省略时为 [\"/\"]，不参与 available 判定。",
				},
			},
		},
		Annotations: annotations,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in backendsIn) (*mcp.CallToolResult, any, error) {
		res := jsonResult(snapshotBackendsPayload(ctx, in))
		recordAudit("snapshot_backends", res)
		return res, nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name: "snapshot_list",
		Description: "列举现有快照（只读）。\n\n" +
			"按后端执行只读列举：btrfs `subvolume list -o /`、lvm `lvs` 查询、\n" +
			"snapper `--csvout list`；rsync 没有快照注册表，恒为空数组。\n" +
			"本工具绝不创建、删除或回滚快照。\n\n" +
			"参数：\n" +
			"    backend: btrfs|lvm|snapper|rsync；省略时用 snapshot_backends 的 recommended。\n\n" +
			"返回：\n" +
			"    {\"backend\":...,\"snapshots\":[{id,name},...]}；后端未知或不可用时是空数组\n" +
			"    （不是错误），命令真执行失败时附带 error 键。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"backend": {
					Type:        "string",
					Description: "btrfs|lvm|snapper|rsync；省略时用 snapshot_backends 的 recommended。",
				},
			},
		},
		Annotations: annotations,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in snapshotListIn) (*mcp.CallToolResult, any, error) {
		res := jsonResult(snapshotListPayload(ctx, in))
		recordAudit("snapshot_list", res)
		return res, nil, nil
	})

	return server
}

// jsonResult matches Python FastMCP's json.dumps(..., ensure_ascii=False,
// indent=2); Go implements it equivalently with SetEscapeHTML(false) +
// SetIndent("  ").
func jsonResult(v any) *mcp.CallToolResult {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return toolError(err)
	}
	// Encoder.Encode appends a newline that py json.dumps does not; trim it.
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: strings.TrimSuffix(buf.String(), "\n")}},
	}
}

func toolError(err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Error: %v", err)}},
		IsError: true,
	}
}
