// Command daedalus-proc is a read-only process-recon MCP server (stdio
// JSON-RPC).
//
// Direct /proc reads provide five L0 tools: proc_list (process list) /
// proc_tree (process tree) / proc_fds (open file descriptors) / proc_listen
// (map listening ports back to processes) / proc_cgroup (owning systemd unit).
// Unlike ops tools that manage units through systemctl, this server
// introspects /proc and touches no control plane.
//
// Security boundary: no exec, no writes, and no kill/signal/renice (L2 changes
// go through daedalus-tx); pid is validated as a positive integer before
// strconv.Itoa joins paths, and string arguments only do substring checks.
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

const serverName = "daedalus-proc"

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

// textResult builds a success result with a single text block; family
// convention: each server keeps its own local copy.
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
