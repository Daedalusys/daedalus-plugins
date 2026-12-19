// Command daedalus-service is the Service observation MCP server (stdio
// JSON-RPC, read-only).
//
// Typed systemd unit observation (property query + service list, returning
// objectmodel.ServiceState payloads) plus three systemd panorama tools
// (systemd.go: failed units / timer times / dependency graph); service.list's
// handler and parser live in the same package's list.go. The single source of
// truth for payload schemas is daedalus-sdk/objectmodel/envelope.go and
// objectmodel.go (JSON manifests cannot carry comments).
//
// Security boundary: unit names and filter patterns pass a whitelist regex plus
// traversal check (rejected before argv construction), then run systemctl via
// os/exec with direct argv (never sh -c); property queries are limited to a
// read-only whitelist.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/state"
	"github.com/Daedalusys/daedalus-sdk/version"
)

const serverName = "daedalus-service"

// systemctlBinary is the absolute path to systemctl. It is a package variable
// instead of a constant solely so tests can inject a fixture under t.TempDir()
// without ever touching the host's real systemd.
var systemctlBinary = "/usr/bin/systemctl"

// systemctlTimeout is the fallback timeout for a single systemctl call (30s).
// This service does not load policy.toml (read-only queries only, no policy
// surface), so it is fixed as a compile-time constant.
const systemctlTimeout = 30 * time.Second

// queryProperties is the read-only property whitelist for service.query.
// systemctl show returns LoadState=not-found even for unknown units, so "unit
// does not exist" is decided by LoadState rather than the exit code.
var queryProperties = []string{
	"ActiveState",
	"SubState",
	"MainPID",
	"LoadState",
	"UnitFileState",
	"ActiveEnterTimestamp",
	"FragmentPath",
}

// unitNamePattern is the unit-name whitelist regex: letters, digits,
// underscore, dot, @, and - only, naturally excluding path separators, shell
// metacharacters, whitespace, and injection syntax; ".." traversal is caught by
// normalizeUnitName. The first character class deliberately excludes `-`:
// systemd unit names have no leading dash, and a leading `-` would be parsed as
// an option flag by `systemctl show <unit>` — rejecting it at the source closes
// the argv injection surface before valid names reach exec.
var unitNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.@][A-Za-z0-9_.@-]*$`)

type serviceQueryIn struct {
	Name string `json:"name"`
}

// serviceQueryOut is the service.query response: embedded ServiceState plus an
// explicit existence flag. A missing or masked unit is an observation, not a
// failure, and consumers should not have to match LoadState text to tell.
type serviceQueryOut struct {
	objectmodel.ServiceState
	Exists bool `json:"exists"`
}

func main() {
	// At startup, read policy to install the state rotation threshold into the
	// package global; if unavailable, warn and use the 64 MiB default. Tolerant by
	// design: state rotation is a best-effort cache and must not block MCP server
	// startup.
	configureStateRotationFromPolicy()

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

// Protocol negotiation is handled by go-sdk defaults: it accepts both the
// copilot exec.ts handshake and the 76 script's binary_tools clients without
// custom version logic.
// loadPolicyForState is an injectable policy-loading hook (tests may override
// it); production points at policy.Load.
var loadPolicyForState = func() (*policy.Policy, error) { return policy.Load("") }

// configureStateRotationFromPolicy reads policy and installs the state
// rotation threshold into the package global; lacking any valid policy does not
// block startup (warn + 64 MiB default). daedalus-service is a daemon/service
// process, so this tolerant stance matches best-effort state writes.
func configureStateRotationFromPolicy() {
	pol, err := loadPolicyForState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "daedalus-service: 警告: policy 不可用,state 轮转用默认 64 MiB: %v\n", err)
		return
	}
	if pol.State.MaxSizeMB > 0 {
		state.SetMaxSizeBytes(pol.State.MaxSizeMB * 1024 * 1024)
	}
}

func newServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: version.Version,
	}, nil)

	// go-sdk v1.7.0 exposes DestructiveHint/OpenWorldHint as *bool without an
	// address-taking helper, so take the address of locals (read-only queries are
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
		Name:        "service.query",
		Description: "只读查询 systemd 单元属性。\n\n通过 `systemctl show <name>.service` 读取固定白名单内的\n单元属性(ActiveState/SubState/MainPID/LoadState/UnitFileState/\nActiveEnterTimestamp/FragmentPath)。\n\n参数：\n    name: 单元名,省略 .service 后缀时自动补全(例如 'sshd')。\n\n返回：\n    Service 资源的类型化状态对象(kind/name/desired_state/properties/conditions)\n    + 存在性位 exists:false 表示单元不存在(此时 LoadState=not-found);\n    被 mask 的单元仍存在(exists=true,UnitFileState=masked)。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name": {Type: "string", Description: "要查询的 systemd 单元名,省略 .service 后缀时自动补全(例如 'sshd')。"},
			},
			Required: []string{"name"},
		},
		Annotations: annotations,
	}, handleServiceQuery)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "service.list",
		Description: "只读列出 systemd 服务单元。\n\n通过 `systemctl list-units --type=service --all --no-pager --no-legend [filter]`\n列出全部(含未激活)服务,逐行解析 UNIT/LOAD/ACTIVE/SUB 四列。\n\n参数：\n    filter: 单元名匹配模式,仅接受单元名字符集或通配 '*'（默认：'*' 列出全部）。\n\n返回：\n    按单元名升序排列的 Service 状态对象数组(kind/name/desired_state/properties)。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"filter": {
					Type:        "string",
					Description: "单元名匹配模式,仅接受字母/数字/下划线/点/@/- 组成的单元名或其子串（默认：'*' 列出全部）。",
					Default:     json.RawMessage(`"*"`), // default filter="*", mirroring pkg dnf_list_installed
				},
			},
		},
		Annotations: annotations,
	}, handleServiceList)

	// Registration for the three systemd panorama tools
	// (systemd_failed/timer_next/dependencies) lives in systemd.go; this file
	// only keeps a one-line mount point (250 pure LOC discipline).
	registerSystemdTools(server, annotations)

	return server
}

// handleServiceQuery is the audit entry point for service.query: validation
// rejection maps to denied, systemctl failure to error; not-found/masked are
// observations and map to success.
func handleServiceQuery(ctx context.Context, _ *mcp.CallToolRequest, in serviceQueryIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := serviceQueryResult(ctx, in)
	recordAudit("service.query", outcome, map[string]any{"name": in.Name}, cause)
	return res, nil, nil
}

func serviceQueryResult(ctx context.Context, in serviceQueryIn) (*mcp.CallToolResult, string, error) {
	const toolName = "service.query"

	unit, err := normalizeUnitName(in.Name)
	if err != nil {
		return raisedError(toolName, err), "denied", err
	}
	props, err := runSystemctlShow(ctx, unit)
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	// not-found and masked are both observations: the former means the unit does
	// not exist, the latter means it exists but is masked. Only a systemctl call
	// failure is a tool error (already returned above).
	out := serviceQueryOut{
		ServiceState: objectmodel.ServiceState{
			Kind:         string(objectmodel.KindService),
			Name:         unit,
			DesiredState: "", // observation has no desired state (always empty on query)
			Properties:   props,
			Conditions:   deriveConditions(props),
		},
		// LoadState=not-found is the sole criterion for "absent"; masked units
		// still exist.
		Exists: props["LoadState"] != "not-found",
	}
	// Successful observation → record one state entry (Name=unit, payload=the same
	// ServiceState returned); best-effort: failures only go to stderr and never
	// affect the tool result below.
	recordServiceState(unit, out.ServiceState)
	return jsonResult(out), "success", nil
}

// normalizeUnitName validates a unit name and completes the implicit .service
// suffix. Rejects: empty strings, names not matching the whitelist regex
// (excluding '/', '\', shell metacharacters, whitespace, non-ASCII), and names
// containing ".." traversal after suffix completion (the character class allows
// dots, so this check covers forms like "x..service"). Every rejection happens
// before argv construction — invalid names never reach exec.
func normalizeUnitName(name string) (string, error) {
	if name == "" {
		return "", errors.New("name 不能为空")
	}
	if !unitNamePattern.MatchString(name) {
		return "", fmt.Errorf("非法单元名: %q", name)
	}
	if !strings.HasSuffix(name, ".service") {
		name += ".service"
	}
	if strings.Contains(name, "..") {
		return "", fmt.Errorf("非法单元名(路径遍历): %q", name)
	}
	return name, nil
}

// runSystemctlShow runs `systemctl show <unit> --property=...` with direct argv
// (repeating --property per item; never sh -c) and parses output line by line
// as KEY=VALUE.
func runSystemctlShow(ctx context.Context, unit string) (map[string]string, error) {
	execCtx, cancel := context.WithTimeout(ctx, systemctlTimeout)
	defer cancel()

	args := make([]string, 0, 1+len(queryProperties)+1)
	args = append(args, "show", unit)
	for _, p := range queryProperties {
		args = append(args, "--property="+p)
	}

	cmd := exec.CommandContext(execCtx, systemctlBinary, args...)
	// Nil stdin (→ /dev/null): the server's stdin is the JSON-RPC frame stream,
	// and a child inheriting the pipe would swallow unread protocol data.
	cmd.Stdin = nil
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("systemctl show 失败: %w(%s)", err, strings.TrimSpace(stderr.String()))
	}
	return parseKeyValueLines(stdout.String()), nil
}

func parseKeyValueLines(out string) map[string]string {
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			continue
		}
		props[key] = value
	}
	return props
}

// textResult builds a success result with a single text block; family
// convention: each server keeps its own local copy of the helper.
func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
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
		return raisedError("jsonResult", err)
	}
	// Encoder.Encode appends a newline that py json.dumps does not; trim it.
	return textResult(strings.TrimSuffix(buf.String(), "\n"))
}

// raisedError builds an isError=true tool error whose text matches FastMCP's
// uncaught-exception conversion: "Error executing tool <name>: <message>".
func raisedError(tool string, err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Error executing tool %s: %v", tool, err)}},
		IsError: true,
	}
}
