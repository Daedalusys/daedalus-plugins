package main

// tools.go — annotation helpers shared across tools. Each tool lives in its own file:
// list_tools.go (list/inspect), render_tool.go (render), apply_tool.go (apply),
// status_tool.go (status/remove).

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// readOnlyAnnotations returns the annotations for read-only tools.
// Same address-of-local shape as daedalus-pkg's nonDestructive (the SDK's DestructiveHint is a *bool).
func readOnlyAnnotations() *mcp.ToolAnnotations {
	nonDestructive := false
	closedWorld := false
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: &nonDestructive,
		IdempotentHint:  true,
		OpenWorldHint:   &closedWorld,
	}
}

// destructiveAnnotations returns the annotations for write-type tools.
func destructiveAnnotations() *mcp.ToolAnnotations {
	destructive := true
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: &destructive,
		IdempotentHint:  false,
	}
}
