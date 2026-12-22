// Command daedalus-sysinfo is the system information capability MCP server
// (stdio JSON-RPC, read-only).
//
// Behavior spec source: sysinfo_server.py. It exposes 3 tools (os_release /
// hardware_info / network_status), all read-only: it only reads
// /etc/os-release, /usr/lib/os-release, text and statfs under /proc, and runs
// read-only `ip ... show` queries; it never exposes any write/configuration
// operation.
//
// Tool names, no-args schema and description text all match the py version
// verbatim; query logic lives in internal/sysinfo, and error texts align
// verbatim with sysinfo_server.py.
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

const serverName = "daedalus-sysinfo"

// recordAudit appends one hash-chain audit entry (read-only tool, best effort;
// failure only leaves one stderr warning line). sysinfo's no-argument tools
// have no validation denial path, and the SDK folds collection failures into
// the returned payload's error key rather than an error result, so success is
// recorded as "success"; only when the result itself isError (e.g. serialization
// failure) is it recorded as "error". This plugin is not wired to policy.toml
// and passes no LogPath, so LogAudit falls back to DefaultLogPath() (same chain
// as daedalus-shell).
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

// shortText truncates error text so oversized payloads cannot flood the hash chain.
func shortText(s string) string {
	const maxRunes = 200
	r := []rune(s)
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return string(r)
}

// emptyIn is the input type of all three no-arg tools (client arguments must be a JSON object).
type emptyIn struct{}

// noArgsSchema matches FastMCP's {"type": "object"} input schema generated for no-arg tools.
var noArgsSchema = &jsonschema.Schema{Type: "object"}

func main() {
	if err := sandboxStartup(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: sandbox: %v\n", serverName, err)
		os.Exit(1)
	}

	server := newServer(sysinfo.NewService(nil, "", nil))

	// SIGINT/SIGTERM trigger graceful shutdown; errors from Run go to stderr so
	// the stdout JSON-RPC stream stays intact.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}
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

func newServer(svc *sysinfo.Service) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: version.Version,
	}, nil)

	// In go-sdk v1.7.0 DestructiveHint is *bool and the SDK exports no address-of
	// helper, so locals are used for the addresses (read-only tools are
	// necessarily non-destructive).
	nonDestructive := false
	annotations := &mcp.ToolAnnotations{
		ReadOnlyHint:    true, // all three tools are read-only system information
		DestructiveHint: &nonDestructive,
		IdempotentHint:  true,
	}

	mcp.AddTool(server, &mcp.Tool{
		Name:        "os_release", // matches the py function name exactly
		Description: "解析并返回操作系统发行版信息（只读）。\n\n读取 /etc/os-release 或 /usr/lib/os-release。\n\n返回：\n    将发行版属性键映射到字符串值的字典。",
		InputSchema: noArgsSchema,
		Annotations: annotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ emptyIn) (*mcp.CallToolResult, any, error) {
		// The py version returns dict → FastMCP renders it as JSON text
		// (indent=2).
		res := jsonResult(svc.OSRelease())
		recordAudit("os_release", res)
		return res, nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "hardware_info", // matches the py function name exactly
		Description: "返回 CPU、内存和磁盘使用信息（只读）。\n\n从 /proc/cpuinfo 读取 CPU 信息，从 /proc/meminfo 读取内存信息，\n并通过 shutil.disk_usage 读取根文件系统磁盘使用情况。\n\n返回：\n    包含 cpu、memory 和 disk 统计信息的字典。",
		InputSchema: noArgsSchema,
		Annotations: annotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ emptyIn) (*mcp.CallToolResult, any, error) {
		res := jsonResult(svc.HardwareInfo())
		recordAudit("hardware_info", res)
		return res, nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "network_status", // matches the py function name exactly
		Description: "返回网络接口和地址状态（只读）。\n\n如果可用，通过 `ip -j addr show` 查询网络信息，\n回退到解析 `/proc/net/dev`。\n\n返回：\n    包含网络接口统计信息和详细信息的字典。",
		InputSchema: noArgsSchema,
		Annotations: annotations,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyIn) (*mcp.CallToolResult, any, error) {
		res := jsonResult(svc.NetworkStatus(ctx))
		recordAudit("network_status", res)
		return res, nil, nil
	})

	return server
}

// jsonResult mirrors Python FastMCP's json.dumps(..., ensure_ascii=False,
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
	// Encoder.Encode appends a newline that py json.dumps does not have; trim it
	// at the end.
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
