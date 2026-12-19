// Command daedalus-pkg is the package capability MCP server (stdio JSON-RPC, read-only).
//
// Behavior spec source: pkg_server.py. It exposes 2 tools (dnf_query /
// dnf_list_installed), all read-only queries that never expose install/update/
// remove mutations.
//
// Tool names, parameter names (name/pattern), required lists, the pattern
// default "*" and description text all match the py version verbatim; command
// execution and package-name validation live in internal/pkgquery, and error
// texts align verbatim with pkg_server.py.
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
	"github.com/Daedalusys/daedalus-sdk/pkgquery"
	"github.com/Daedalusys/daedalus-sdk/version"
)

const serverName = "daedalus-pkg"

// recordAudit appends one hash-chain audit entry (read-only tool, best effort).
// This plugin is not wired to policy.toml, so it passes no LogPath and LogAudit
// falls back to DefaultLogPath() (DAEDALUS_AUDIT_LOG_PATH env >
// /var/log/daedalus/audit.jsonl), matching daedalus-shell's resolution chain.
// Failure only leaves one stderr warning line.
func recordAudit(tool, outcome string, args map[string]any, cause error) {
	if cause != nil {
		args["error"] = shortErrText(cause)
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

// classifyPkgError distinguishes denied from error: pkgquery's two validation
// messages for package name/pattern are validation denials, everything else
// (rpm/dnf failing to start, etc.) is a handler internal failure. The texts are
// fixed SDK strings.
func classifyPkgError(err error) string {
	msg := err.Error()
	if strings.HasPrefix(msg, "Package name/pattern cannot be empty.") ||
		strings.HasPrefix(msg, "Invalid package name or pattern:") {
		return "denied"
	}
	return "error"
}

// shortErrText truncates error text so overlong command output cannot flood the hash payload.
func shortErrText(err error) string {
	const maxRunes = 200
	r := []rune(err.Error())
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return string(r)
}

// dnfQueryIn matches py dnf_query(name: str) (required).
type dnfQueryIn struct {
	Name string `json:"name"`
}

// dnfListInstalledIn matches py dnf_list_installed(pattern: str = "*").
// Pattern uses *string to distinguish "client omitted" (nil → apply default
// "*") from "explicit empty string" (must take py's empty-name denial path);
// the two semantics must not be confused.
type dnfListInstalledIn struct {
	Pattern *string `json:"pattern"`
}

func main() {
	server := newServer(pkgquery.NewService(nil))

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

// newServer constructs and registers all 2 tools. Input schemas are hand-written
// rather than inferred from Go structs so they replicate FastMCP's generated
// parameter descriptions and the pattern default "*" verbatim.
func newServer(svc *pkgquery.Service) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: version.Version,
	}, nil)

	// In go-sdk v1.7.0 DestructiveHint is *bool and the SDK exports no address-of
	// helper, so locals are used for the addresses (read-only tools are
	// necessarily non-destructive).
	nonDestructive := false
	annotations := &mcp.ToolAnnotations{
		ReadOnlyHint:    true, // both tools are read-only queries
		DestructiveHint: &nonDestructive,
		IdempotentHint:  true,
	}

	mcp.AddTool(server, &mcp.Tool{
		Name:        "dnf_query", // matches the py function name exactly
		Description: "查询给定软件包名称的软件包信息（只读）。\n\n使用 `rpm -q --info <name>` 查询软件包详细信息，\n如果未在本地安装，则回退到 `dnf repoquery --info <name>`。\n\n参数：\n    name: 要查询的软件包名称（例如 'python3', 'bash'）。\n\n返回：\n    软件包信息字符串或错误消息。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name": {Type: "string", Description: "要查询的软件包名称（例如 'python3', 'bash'）。"},
			},
			Required: []string{"name"},
		},
		Annotations: annotations,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in dnfQueryIn) (*mcp.CallToolResult, any, error) {
		out, err := svc.DnfQuery(ctx, in.Name)
		if err != nil {
			// Validation failures correspond to py ValueError; FastMCP turns
			// uncaught exceptions into an isError result.
			recordAudit("dnf_query", classifyPkgError(err), map[string]any{"name": in.Name}, err)
			return raisedError("dnf_query", err), nil, nil
		}
		recordAudit("dnf_query", "success", map[string]any{"name": in.Name}, nil)
		// The py version returns str → FastMCP exposes it as text content as-is
		// (no JSON wrapping).
		return textResult(out), nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "dnf_list_installed", // matches the py function name exactly
		Description: "列出匹配模式的已安装软件包（只读）。\n\n使用 `rpm -qa <pattern>` 查询已安装的软件包。\n\n参数：\n    pattern: 用于匹配已安装软件包的模式（默认：'*'）。\n\n返回：\n    匹配的已安装软件包名称/版本列表。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"pattern": {
					Type:        "string",
					Description: "用于匹配已安装软件包的模式（默认：'*'）。",
					Default:     json.RawMessage(`"*"`), // py default argument pattern="*"
				},
			},
		},
		Annotations: annotations,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in dnfListInstalledIn) (*mcp.CallToolResult, any, error) {
		pattern := "*"
		if in.Pattern != nil {
			pattern = *in.Pattern
		}
		args := map[string]any{"pattern": pattern}
		lines, err := svc.DnfListInstalled(ctx, pattern)
		if err != nil {
			recordAudit("dnf_list_installed", classifyPkgError(err), args, err)
			return raisedError("dnf_list_installed", err), nil, nil
		}
		recordAudit("dnf_list_installed", "success", args, nil)
		// The py version returns list[str] → FastMCP renders it as JSON text
		// (indent=2).
		return jsonResult(lines), nil, nil
	})

	return server
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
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
		return raisedError("jsonResult", err)
	}
	// Encoder.Encode appends a newline that py json.dumps does not have; trim it
	// at the end.
	return textResult(strings.TrimSuffix(buf.String(), "\n"))
}

// raisedError mirrors the tool error result FastMCP produces for an uncaught
// py ValueError: isError=true, text is
// "Error executing tool <name>: <exception message>".
func raisedError(tool string, err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Error executing tool %s: %v", tool, err)}},
		IsError: true,
	}
}
