// Audit entry points (choke point) for the three systemd panorama tools: each
// handle calls systemd.go's implementation to get the outcome, then records
// exactly one hash-chain entry via recordAudit (read-only tool, best effort,
// never changes the tool result). Split from systemd.go for the same 250 pure
// LOC ceiling.
package main

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// handleSystemdFailed: no input, args records an empty object; systemctl
// execution failure maps to error, everything else to success.
func handleSystemdFailed(ctx context.Context, _ *mcp.CallToolRequest, _ systemdFailedIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := systemdFailedResult(ctx)
	recordAudit("systemd_failed", outcome, map[string]any{}, cause)
	return res, nil, nil
}

// handleSystemdTimerNext: unit name/type gate rejection maps to denied; args
// records the raw input name (the normalized unit name is already in the
// response, so it is not duplicated into the chain).
func handleSystemdTimerNext(ctx context.Context, _ *mcp.CallToolRequest, in unitIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := systemdTimerNextResult(ctx, in)
	recordAudit("systemd_timer_next", outcome, map[string]any{"name": in.Name}, cause)
	return res, nil, nil
}

// handleSystemdDependencies: unit name validation rejection maps to denied;
// args match the timer view and record only the raw input name.
func handleSystemdDependencies(ctx context.Context, _ *mcp.CallToolRequest, in unitIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := systemdDependenciesResult(ctx, in)
	recordAudit("systemd_dependencies", outcome, map[string]any{"name": in.Name}, cause)
	return res, nil, nil
}
