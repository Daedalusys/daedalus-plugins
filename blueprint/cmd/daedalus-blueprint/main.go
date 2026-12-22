// Command daedalus-blueprint is the blueprint-capability MCP server (stdio JSON-RPC).
//
// It serves six tools (blueprint_list / blueprint_inspect / blueprint_render /
// blueprint_apply / blueprint_status / blueprint_remove), delivering reusable
// parameterized config templates through "render preview → confirm token → apply".
// Blueprint data is embedded via //go:embed; secrets are accepted only as secret://
// references (plaintext is refused, fail-closed). Security policy comes from
// policy.LoadOrDefault (three allowlists: output dirs / post_check commands / reload
// services).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/blueprint"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/shellpolicy"
	"github.com/Daedalusys/daedalus-sdk/version"
)

const serverName = "daedalus-blueprint"

// blueprintIdentity is the caller identity in the audit log (same origin as daedalus-tx's txIdentity).
const blueprintIdentity = "daedalus-blueprint"

func main() {
	// Subcommand dispatch: ui is a separate long-lived HTTP mode (see ui.go) and cannot
	// ride on the stdio MCP process — in MCP mode each tool call starts a process and exits when done.
	if len(os.Args) > 1 && os.Args[1] == "ui" {
		os.Exit(runUI(os.Args[2:]))
	}

	app, err := initRuntime()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}
	server := newServer(app)

	// SIGINT/SIGTERM triggers a graceful exit; after Run returns, errors go to stderr so
	// the JSON-RPC stream on stdout stays intact (same as daedalus-pkg).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}
}

// initRuntime does the startup wiring (fail-closed policy load + embedded blueprint
// compilation) and returns the runtime app. The stdio MCP loop and the ui subcommand
// share this single init path.
func initRuntime() (*app, error) {
	// Single source of truth: read shared/policy.toml and wire it at startup (fail-closed).
	if err := applyPolicy(); err != nil {
		return nil, err
	}
	// Registry: embedded data is compiled at startup; anything missing panics (fail-closed).
	reg, err := newRegistry(blueprint.MustLoad(EmbeddedBlueprints()))
	if err != nil {
		return nil, err
	}
	return newApp(reg), nil
}

// app holds the server's runtime state: the compiled registry plus the plan store.
// Handlers get app via newServer rather than a package global, so tests can build an
// isolated app.
type app struct {
	reg        *registry
	plans      *planStore
	outputDirs []string // runtime mirror of policy.Blueprints.OutputDirs
	reloadSvcs []string // runtime mirror of policy.Blueprints.ReloadServices
	// execCmd is the seam for child processes triggered by apply/remove; the default
	// runs argv via os/exec.CommandContext, and tests substitute a fake to avoid real
	// system calls.
	execCmd func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// newApp builds app from the compiled registry; output_dirs / reload_services are read
// here as the boundary copies.
func newApp(reg *registry) *app {
	// Re-read policy at runtime (applyPolicy already ensured it loads, so this cannot fail).
	p, err := policy.LoadOrDefault()
	if err != nil {
		// Unreachable: applyPolicy already refused a broken policy.
		panic("blueprint: 策略加载失败(fail-closed): " + err.Error())
	}
	return &app{
		reg:        reg,
		plans:      newPlanStore(),
		outputDirs: p.Blueprints.OutputDirs,
		reloadSvcs: p.Blueprints.ReloadServices,
		execCmd: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			err := cmd.Run()
			return nil, err
		},
	}
}

// applyPolicy loads policy (missing means fail-closed by default; only a development
// opt-in falls back to Default) and wires it up:
//  1. RegisterBlueprintsPostCheckSource injects PostCheckCommands into the post_check allowlist;
//  2. WithPolicy(p) injects the main allowlist / paths / timeouts; 3. failure refuses to start.
func applyPolicy() error {
	p, err := policy.LoadOrDefault()
	if err != nil {
		return fmt.Errorf("policy load failed, refusing to start: %w", err)
	}
	policyAuditLogPath = p.Audit.LogPath
	// policy↔shellpolicy is a cyclic dependency, so registration can only live in the
	// consumer main, not in the policy package's init.
	shellpolicy.RegisterBlueprintsPostCheckSource(func(pp *policy.Policy) []string {
		return pp.Blueprints.PostCheckCommands
	})
	shellpolicy.WithPolicy(p)
	return nil
}

// policyAuditLogPath is policy [audit].log_path captured at startup; if audit targets
// were resolved independently, one identity would split across several chains and
// verification would break, so everything goes through resolveAuditPath.
var policyAuditLogPath string

// resolveAuditPath resolves the audit log destination: DAEDALUS_AUDIT_LOG_PATH
// wins verbatim (caller intent is never relocated); otherwise policy
// [audit].log_path is a CANDIDATE -- the SDK probes it and falls back to the
// per-user path under $HOME when it is not writable, so an unprivileged client
// still lands its entries on a chain (core#252).
//
// When the SDK reports that no location is writable (no HOME fallback, or a
// non-permission errno) the candidate is returned unchanged: the write then
// fails naming the configured path instead of quietly landing on another
// chain.
func resolveAuditPath() string {
	if v := os.Getenv(audit.EnvLogPath); v != "" {
		return v
	}
	if resolved := audit.ResolveLogPathFrom(policyAuditLogPath); resolved != "" {
		return resolved
	}
	return policyAuditLogPath
}

// isCleanShutdown decides "normal end" (same as daedalus-pkg/fs).
func isCleanShutdown(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return true
	}
	return strings.HasPrefix(err.Error(), "server is closing")
}

func newServer(a *app) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: version.Version,
	}, nil)

	registerListTool(server, a)
	registerInspectTool(server, a)
	registerRenderTool(server, a)
	registerApplyTool(server, a)
	registerStatusTool(server, a)
	registerRemoveTool(server, a)

	return server
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
}

// jsonResult serializes v to JSON text (indent=2, no HTML escaping, matching py json.dumps).
func jsonResult(v any) *mcp.CallToolResult {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolError(err)
	}
	return textResult(string(data))
}

func toolError(err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "Error: " + err.Error()}},
		IsError: true,
	}
}

func toolErrorf(format string, args ...any) *mcp.CallToolResult {
	return toolError(fmt.Errorf(format, args...))
}
