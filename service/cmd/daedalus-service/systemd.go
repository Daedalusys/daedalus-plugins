// Implementation of the three systemd panorama tools (daedalus-plugins#12):
// failed units / next timer trigger / dependency graph. Registration stays in
// main.go's newServer as one call to registerSystemdTools; split from main.go /
// list.go to stay under the 250 pure LOC ceiling.
//
// Responsibility split (answer to the issue's framework verification point):
// systemd_* are "systemd panorama views" (cross-unit-type, no objectmodel
// payload); service.query/service.list are "service-kind observation"
// (ServiceState + state memory). The three new tools are global/cross-type
// views and do NOT write state.jsonl (state memory is pinned to
// single-resource observations).
//
// Security boundary matches the existing two tools: unit names pass the
// whitelist character class, traversal check, and full type-suffix check
// (fail-closed rejection before argv construction), then run systemctl through
// os/exec with direct argv, never sh -c; properties always use a per-item
// --property whitelist, never arbitrary passthrough.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// unitTypeSuffixes is the full set of systemd native unit type suffixes. Unit
// name validation for the three new tools and list-units row parsing both use
// it; service.list/service.query's ".service-only" semantics are unaffected.
var unitTypeSuffixes = map[string]bool{
	"automount": true, "device": true, "mount": true, "path": true,
	"scope": true, "service": true, "slice": true, "socket": true,
	"swap": true, "target": true, "timer": true,
}

// systemdFailedIn: systemd_failed takes no arguments (empty object schema).
type systemdFailedIn struct{}

// unitIn is the shared input shape for systemd_timer_next and
// systemd_dependencies.
type unitIn struct {
	Name string `json:"name"`
}

// failedUnitOut is one failed-unit row; the three state keys match
// ServiceState.Properties' native systemctl keys, but unit names are no longer
// limited to the .service suffix.
type failedUnitOut struct {
	Unit        string `json:"unit"`
	LoadState   string `json:"load_state"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
}

// timerNextOut is the timer observation payload: USec values are copied
// verbatim from systemctl (raw KEY=VALUE), and derived fields give UTC RFC3339
// (only when realtime is available; monotonic is preserved as-is without
// conversion because its base is CLOCK_MONOTONIC and converting it to wall
// clock would fabricate a value).
type timerNextOut struct {
	Unit                    string `json:"unit"`
	LoadState               string `json:"load_state"`
	ActiveState             string `json:"active_state"`
	SubState                string `json:"sub_state"`
	LastTriggerUSec         string `json:"last_trigger_usec"`
	LastTrigger             string `json:"last_trigger,omitempty"`
	NextElapseUSecRealtime  string `json:"next_elapse_usec_realtime"`
	NextElapse              string `json:"next_elapse,omitempty"`
	NextElapseUSecMonotonic string `json:"next_elapse_usec_monotonic"`
}

// dependenciesOut is one level of adjacency in the dependency graph (direct
// Wants/Requires/..., no --transitive recursion: full-graph traversal belongs
// to another view, and this tool pins direct dependencies).
type dependenciesOut struct {
	Unit       string   `json:"unit"`
	LoadState  string   `json:"load_state"`
	Wants      []string `json:"wants"`
	Requires   []string `json:"requires"`
	Upstream   []string `json:"upstream"`
	RequiredBy []string `json:"required_by"`
	Before     []string `json:"before"`
	After      []string `json:"after"`
	Conflicts  []string `json:"conflicts"`
	BoundBy    []string `json:"bound_by"`
}

// systemdTimerProperties / systemdDepsProperties are the two --property
// whitelists.
var systemdTimerProperties = []string{
	"Id", "LoadState", "ActiveState", "SubState",
	"LastTriggerUSec", "NextElapseUSecRealtime", "NextElapseUSecMonotonic",
}
var systemdDepsProperties = []string{
	"Id", "LoadState", "Wants", "Requires", "RequiredBy",
	"Upstream", "Before", "After", "Conflicts", "BoundBy",
}

// registerSystemdTools registers the three read-only tools; annotations match
// the existing two tools (read-only/non-destructive/idempotent/closed-world).
// Descriptions follow service.query's shape (what/arguments/returns).
func registerSystemdTools(server *mcp.Server, annotations *mcp.ToolAnnotations) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "systemd_failed",
		Description: "只读列出启动失败的 systemd 单元(全部类型,不限 service)。\n\n通过 `systemctl list-units --state=failed --no-pager --no-legend`\n获取,逐行解析 UNIT/LOAD/ACTIVE/SUB。\n\n参数：\n    无。\n\n返回：\n    按单元名升序的失败单元数组(unit/load_state/active_state/sub_state)。",
		InputSchema: &jsonschema.Schema{Type: "object"},
		Annotations: annotations,
	}, handleSystemdFailed)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "systemd_timer_next",
		Description: "只读查询 timer 单元的触发时刻。\n\n通过 `systemctl show <unit>.timer --property=...`(属性白名单:\nLastTriggerUSec/NextElapseUSecRealtime/NextElapseUSecMonotonic)获取。\nUSec 为 systemctl 原值;last_trigger/next_elapse 为 UTC RFC3339 派生值\n(仅 realtime 可用时给出)。\n\n参数：\n    name: timer 单元名,省略后缀时自动补 .timer(例如 'dnf-makecache')。\n\n返回：\n    类型化 timer 观测对象(unit/三态/usec 原值/派生时刻)。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name": {Type: "string", Description: "timer 单元名,省略后缀时自动补 .timer(例如 'dnf-makecache')。"},
			},
			Required: []string{"name"},
		},
		Annotations: annotations,
	}, handleSystemdTimerNext)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "systemd_dependencies",
		Description: "只读查询单元的直接依赖图。\n\n通过 `systemctl show <unit> --property=...`(属性白名单:\nWants/Requires/RequiredBy/Upstream/Before/After/Conflicts/BoundBy)\n获取一层邻接;不展开 --transitive。\n\n参数：\n    name: 单元名,必须带类型后缀(例如 'sshd.service')。\n\n返回：\n    单元 + LoadState + 八类依赖列表(各自按名称升序)。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name": {Type: "string", Description: "单元名,必须带类型后缀(例如 'sshd.service')。"},
			},
			Required: []string{"name"},
		},
		Annotations: annotations,
	}, handleSystemdDependencies)
}

// The audit entry points (handle*) for the three systemd tools live in
// systemd_audit.go; this file keeps the implementation. Outcomes follow
// audit.go: denied = input-validation rejection, error = systemctl execution
// failure or unit not-found/masked, everything else success.
// systemdFailedResult takes no input.
func systemdFailedResult(ctx context.Context) (*mcp.CallToolResult, string, error) {
	const toolName = "systemd_failed"
	out, err := runSystemctl(ctx, "list-units", "--state=failed", "--no-pager", "--no-legend")
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	rows := parseUnitRows(out)
	slices.SortFunc(rows, func(a, b failedUnitOut) int { return strings.Compare(a.Unit, b.Unit) })
	return jsonResult(rows), "success", nil
}

func systemdTimerNextResult(ctx context.Context, in unitIn) (*mcp.CallToolResult, string, error) {
	const toolName = "systemd_timer_next"
	unit, err := normalizeUnitTyped(in.Name, "timer")
	if err != nil {
		return raisedError(toolName, err), "denied", err
	}
	// View-specific gate: an explicit non-.timer suffix is rejected (the
	// property table would be empty, making the query meaningless).
	if !strings.HasSuffix(unit, ".timer") {
		denied := fmt.Errorf("systemd_timer_next 仅接受 timer 单元: %q", unit)
		return raisedError(toolName, denied), "denied", denied
	}
	props, err := runSystemctlShowProps(ctx, unit, systemdTimerProperties)
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	if notFound := unitNotFoundResult(unit, props); notFound != nil {
		return notFound, "error", fmt.Errorf("unit %s not found", unit)
	}
	last := props["LastTriggerUSec"]
	next := props["NextElapseUSecRealtime"]
	return jsonResult(timerNextOut{
		Unit: unit, LoadState: props["LoadState"], ActiveState: props["ActiveState"],
		SubState:        props["SubState"],
		LastTriggerUSec: last, LastTrigger: usecToRFC3339(last),
		NextElapseUSecRealtime: next, NextElapse: usecToRFC3339(next),
		NextElapseUSecMonotonic: props["NextElapseUSecMonotonic"],
	}), "success", nil
}

func systemdDependenciesResult(ctx context.Context, in unitIn) (*mcp.CallToolResult, string, error) {
	const toolName = "systemd_dependencies"
	unit, err := normalizeUnitTyped(in.Name, "")
	if err != nil {
		return raisedError(toolName, err), "denied", err
	}
	props, err := runSystemctlShowProps(ctx, unit, systemdDepsProperties)
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	if notFound := unitNotFoundResult(unit, props); notFound != nil {
		return notFound, "error", fmt.Errorf("unit %s not found", unit)
	}
	deps := dependenciesOut{Unit: unit, LoadState: props["LoadState"]}
	for _, p := range []struct {
		prop string
		dst  *[]string
	}{
		{"Wants", &deps.Wants}, {"Requires", &deps.Requires},
		{"RequiredBy", &deps.RequiredBy}, {"Upstream", &deps.Upstream},
		{"Before", &deps.Before}, {"After", &deps.After},
		{"Conflicts", &deps.Conflicts}, {"BoundBy", &deps.BoundBy},
	} {
		*p.dst = sortedFields(props[p.prop])
	}
	return jsonResult(deps), "success", nil
}

// normalizeUnitTyped is the unit-name gate for the three panorama tools: it
// follows unitNamePattern's character-class/traversal discipline and also
// requires the type suffix to belong to unitTypeSuffixes. When defaultSuffix is
// non-empty, bare names get it appended (timer view uses "timer"); when empty,
// an explicit suffix is required (dependency view: guessing a suffix would be
// wrong).
func normalizeUnitTyped(name, defaultSuffix string) (string, error) {
	if name == "" {
		return "", errors.New("name 不能为空")
	}
	if !unitNamePattern.MatchString(name) {
		return "", fmt.Errorf("非法单元名: %q", name)
	}
	if strings.Contains(name, "..") {
		return "", fmt.Errorf("非法单元名(路径遍历): %q", name)
	}
	if !strings.Contains(name, ".") {
		if defaultSuffix == "" {
			return "", fmt.Errorf("单元名须带类型后缀(例如 sshd.service): %q", name)
		}
		name += "." + defaultSuffix
	}
	if !unitTypeSuffixes[name[strings.LastIndexByte(name, '.')+1:]] {
		return "", fmt.Errorf("未知单元类型后缀: %q", name)
	}
	return name, nil
}

// runSystemctl is the shared direct-argv base (same discipline as
// runSystemctlShow/List: 30s fallback timeout and nil stdin so it cannot swallow
// JSON-RPC frames); shared by the three new tools.
func runSystemctl(ctx context.Context, args ...string) (string, error) {
	execCtx, cancel := context.WithTimeout(ctx, systemctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(execCtx, systemctlBinary, args...)
	cmd.Stdin = nil
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("systemctl %s 失败: %w(%s)", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func runSystemctlShowProps(ctx context.Context, unit string, props []string) (map[string]string, error) {
	args := make([]string, 0, 2+2*len(props))
	args = append(args, "show", unit)
	for _, p := range props {
		args = append(args, "--property="+p)
	}
	out, err := runSystemctl(ctx, args...)
	if err != nil {
		return nil, err
	}
	return parseKeyValueLines(out), nil
}

// parseUnitRows parses list-units rows: locate the first field that is a unit
// name with a valid type suffix, skipping status glyphs and alignment spaces
// (same discipline as parseListUnits, but suffix checking uses the full type
// set); rows missing the following three LOAD/ACTIVE/SUB columns are silently
// skipped.
func parseUnitRows(out string) []failedUnitOut {
	rows := []failedUnitOut{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		idx := slices.IndexFunc(fields, isUnitToken)
		if idx < 0 || idx+3 >= len(fields) {
			continue
		}
		rows = append(rows, failedUnitOut{
			Unit: fields[idx], LoadState: fields[idx+1],
			ActiveState: fields[idx+2], SubState: fields[idx+3],
		})
	}
	return rows
}

func isUnitToken(f string) bool {
	dot := strings.LastIndexByte(f, '.')
	return dot > 0 && unitNamePattern.MatchString(f) && unitTypeSuffixes[f[dot+1:]]
}

// unitNotFoundResult is the not-found rejection surface for the three systemd
// panorama tools: reject with verbatim text (systemctl show exits 0 even for
// unknown units and returns LoadState, so the exit code is unreliable).
// service.query does not share this shape: it returns not-found as an
// observation (see main.go).
func unitNotFoundResult(unit string, props map[string]string) *mcp.CallToolResult {
	if ls := props["LoadState"]; ls == "not-found" || ls == "masked" {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("error: unit %s not found", unit)}},
			IsError: true,
		}
	}
	return nil
}

// usecToRFC3339 converts a systemd microsecond timestamp to UTC RFC3339;
// 0/n-a/invalid/over one year (uint64 saturation is systemd's infinity
// sentinel) all return an empty string (derived fields are optional).
func usecToRFC3339(raw string) string {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return ""
	}
	t := time.UnixMicro(n).UTC()
	if t.Year() > 2100 {
		return ""
	}
	return t.Format(time.RFC3339)
}

func sortedFields(v string) []string {
	out := strings.Fields(v)
	slices.Sort(out)
	if out == nil {
		out = []string{}
	}
	return out
}
