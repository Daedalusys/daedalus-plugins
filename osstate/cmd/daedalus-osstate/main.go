// Command daedalus-osstate is the OS state capability MCP server (stdio
// JSON-RPC, read-only).
//
// It provides two tools (os_state / filesystem_info): reads os-release text and
// /proc/self/mountinfo text, and stats a fixed absolute-path candidate table to
// detect package managers and init. Zero exec, zero writes: it never creates,
// modifies, or deletes any file and never changes system state.
//
// Probing uses fixed absolute-path candidate tables rather than PATH search:
// host PATH is uncontrollable, and each candidate path must be declarable
// individually in manifest permissions before the host sandbox can grant it.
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

const serverName = "daedalus-osstate"

// newSysinfoService builds the distro collector; production always uses root
// "/", and tests redirect to a temp dir so unit tests never read host /etc.
var newSysinfoService = func(root string) *sysinfo.Service {
	return sysinfo.NewService(nil, root, nil)
}

// pathExists only probes existence: it does not open or execute. It is a
// package variable so tests can replace it with an in-memory set (same as the
// snapshot plugin) instead of mocking the whole host filesystem.
var pathExists = func(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// readFile is the only entry point for reading file contents; tests inject
// in-memory content so unit tests never read host /proc.
var readFile = func(p string) ([]byte, error) {
	return os.ReadFile(p)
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

// emptyIn is the input type for no-argument tools (client arguments must be a
// JSON object).
type emptyIn struct{}

// filesystemIn is the filesystem_info input: mountpoints to query, defaulting
// to the root mountpoint only.
type filesystemIn struct {
	Mountpoints []string `json:"mountpoints,omitempty"`
}

// noArgsSchema matches FastMCP's {"type": "object"} input schema for
// no-argument tools.
var noArgsSchema = &jsonschema.Schema{Type: "object"}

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
		Name: "os_state",
		Description: "返回操作系统身份事实（只读）。\n\n" +
			"读取 /etc/os-release 或 /usr/lib/os-release 得到发行版 id/版本/pretty name；\n" +
			"并按固定绝对路径候选表 stat 探测包管理器（apt/dnf/yum/zypper/apk）与 init。\n\n" +
			"返回：\n" +
			"    形如 {\"distro\":{...},\"package_manager\":{...},\"init\":\"systemd\"} 的对象；\n" +
			"    发行版读不到时只返回 {\"error\": ...}。",
		InputSchema: noArgsSchema,
		Annotations: annotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ emptyIn) (*mcp.CallToolResult, any, error) {
		res := jsonResult(osStatePayload(newSysinfoService("/").OSRelease()))
		recordAudit("os_state", res)
		return res, nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name: "filesystem_info",
		Description: "返回挂载点事实（只读）。\n\n" +
			"读取 /proc/self/mountinfo,按请求顺序给出每个挂载点的 device 与 fstype。\n\n" +
			"参数：\n" +
			"    mountpoints: 要查询的挂载点列表；省略时只查 \"/\"。\n\n" +
			"返回：\n" +
			"    {\"mountpoints\":[{mountpoint,device,fstype},...]}；任一挂载点不存在时\n" +
			"    整包退化为 {\"error\": ...}。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"mountpoints": {
					Type:        "array",
					Items:       &jsonschema.Schema{Type: "string"},
					Description: "要查询的挂载点列表；省略时只查 \"/\"。",
				},
			},
		},
		Annotations: annotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, in filesystemIn) (*mcp.CallToolResult, any, error) {
		data, err := readFile(mountInfoPath)
		var payload map[string]any
		if err != nil {
			payload = map[string]any{"error": fmt.Sprintf("读取 %s 失败: %v", mountInfoPath, err)}
		} else {
			payload = filesystemPayload(data, in.Mountpoints)
		}
		res := jsonResult(payload)
		recordAudit("filesystem_info", res)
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
