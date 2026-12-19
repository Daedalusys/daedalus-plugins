// Command daedalus-tx-mcp is the MCP server (stdio JSON-RPC) for the controlled-change channel.
//
// This plugin is the only write entry on the MCP side: tx_preview only answers "can this
// change, and which argv would run", while tx_apply / tx_rollback execute; actual changes
// land through core's daedalus-tx CLI transactions. The tier table and high-risk list are
// read once at startup — restart after editing the tier table, otherwise rules in one process
// become inconsistent and audit tiers are not reproducible.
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

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// serverName is both the MCP Implementation.Name and the audit identity.
	serverName = "daedalus.tx"
	// exitStartupFailure is the exit code for startup config incidents (same code as daedalus-tx CLI usage errors).
	exitStartupFailure = 2
)

func main() {
	os.Exit(run())
}

// run returns the process exit code: unreadable tier table ⇒ 2 (fail-closed refusal);
// server abnormal exit ⇒ 1. Extracted so tests can assert startup behavior via a subprocess.
func run() int {
	cfg, err := loadRuntime(os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: 启动失败(档位表 fail-closed): %v\n", serverName, err)
		return exitStartupFailure
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := newServer(cfg).Run(ctx, &mcp.StdioTransport{}); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		// Family-wide discipline: abnormal exit must return non-zero so the host can detect the
		// child server died and restart it; exiting 0 silently would disguise a startup failure
		// as a clean shutdown.
		return 1
	}
	return 0
}

// isCleanShutdown decides "normal end": stdin client disconnect (context.Canceled / EOF) and
// the SDK's internal jsonrpc2.ErrServerClosing. The latter is in an internal package and
// cannot be matched with errors.Is, so classify by prefix.
func isCleanShutdown(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return true
	}
	return strings.HasPrefix(err.Error(), "server is closing")
}

// textResult builds a success result (single text block); family convention: each server keeps its own local copy of helpers.
func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

// jsonResult emits a JSON text block with indent=2 and no HTML escaping (family-wide shape).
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

// raisedError builds an isError=true tool error result; text shape matches the rest of the family's servers.
func raisedError(tool string, err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Error executing tool %s: %v", tool, err)}},
		IsError: true,
	}
}

// errorResult renders a structured rejection as an isError result: clients branch on the error field rather than string matching.
func errorResult(serr *structuredError) *mcp.CallToolResult {
	res := jsonResult(serr)
	res.IsError = true
	return res
}
