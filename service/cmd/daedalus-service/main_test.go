// daedalus-service behavior tests: skeleton layer (serverName /
// isCleanShutdown) + service.query tool layer + shared fixture mechanisms
// (fakeSystemctl / connectSession / findTool). service.list, the handshake
// smoke test, and systemd panorama tests live in main_list_test.go and
// systemd_test.go because of the 250 pure LOC ceiling. systemctl is always
// injected via the package-level systemctlBinary pointing at a shell fixture
// under t.TempDir() (printing a fixed fixture table), never touching host
// systemd — ensuring both determinism and isolation.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
)

// TestIsCleanShutdown asserts all three "clean termination" errors classify
// as clean exit, and that a real failure error is not misclassified (otherwise
// the stderr error channel would be silently swallowed).
func TestIsCleanShutdown(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		// Client disconnect: context.Canceled (including wrapped form, exercising
		// errors.Is unwrap semantics).
		{"context.Canceled", context.Canceled, true},
		{"context.Canceled 包装", fmtWrap(context.Canceled), true},
		// stdin EOF: bare io.EOF and wrapped form.
		{"io.EOF", io.EOF, true},
		{"io.EOF 包装", fmtWrap(io.EOF), true},
		// SDK-internal jsonrpc2.ErrServerClosing: in an internal package, so it
		// can only be classified by message prefix.
		{"server is closing 前缀", errors.New("server is closing: session terminated"), true},
		// Counter-example: real failures must exit non-zero and report on stderr;
		// similar messages lacking the prefix must not be misclassified.
		{"普通错误", errors.New("boom"), false},
		{"非前缀相似串", errors.New("closing server now"), false},
	}
	for _, tc := range cases {
		if got := isCleanShutdown(tc.err); got != tc.want {
			t.Errorf("%s: isCleanShutdown(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

// fmtWrap wraps an error with %w to verify errors.Is unwrapping rather than
// direct equality.
func fmtWrap(err error) error { return fmt.Errorf("mcp: %w", err) }

// findTool retrieves a tool declaration by name via tools/list (independent of
// SDK return order).
func findTool(t *testing.T, session *mcp.ClientSession, ctx context.Context, name string) *mcp.Tool {
	t.Helper()
	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list 失败: %v", err)
	}
	for _, tool := range res.Tools {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("tools/list 缺 %q:共 %d 个", name, len(res.Tools))
	return nil
}

// connectSession creates an in-memory MCP session (matching cmd/daedalus-pkg)
// and checks at test end that both session and server exit cleanly.
func connectSession(t *testing.T) (*mcp.ClientSession, context.Context) {
	t.Helper()
	server := newServer()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Run(ctx, serverTransport) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "service-test-client", Version: "0.0.0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("MCP 握手失败: %v", err)
	}
	t.Cleanup(func() {
		if err := session.Close(); err != nil {
			t.Errorf("关闭会话失败: %v", err)
		}
		if err := <-serverDone; err != nil {
			t.Errorf("服务器退出异常: %v", err)
		}
	})
	return session, ctx
}

// callTool calls service.query and returns (result, first text block).
func callTool(t *testing.T, session *mcp.ClientSession, ctx context.Context, args map[string]any) (*mcp.CallToolResult, string) {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "service.query", Arguments: args})
	if err != nil {
		t.Fatalf("tools/call service.query 传输失败: %v", err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("tools/call service.query 无内容块")
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("tools/call service.query 回包非文本: %T", res.Content[0])
	}
	return res, text.Text
}

// fakeSystemctl generates a fake systemctl under t.TempDir(): it appends each
// received argv line to the capture file, then prints fixed output to stdout.
// Injection overrides systemctlBinary (restored automatically at cleanup) and
// returns the capture path.
func fakeSystemctl(t *testing.T, output string) string {
	t.Helper()
	dir := t.TempDir()
	capture := filepath.Join(dir, "argv.txt")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> " + strconv.Quote(capture) +
		"\ncat <<'FIXTURE'\n" + output + "FIXTURE\n"
	path := filepath.Join(dir, "systemctl")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("写入假 systemctl 失败: %v", err)
	}
	orig := systemctlBinary
	systemctlBinary = path
	t.Cleanup(func() { systemctlBinary = orig })
	return capture
}

// happyFixtureOutput is the fixed systemctl show table for sshd.service
// (inactive); its keys match the curated property whitelist verbatim.
const happyFixtureOutput = "MainPID=0\n" +
	"LoadState=loaded\n" +
	"ActiveState=inactive\n" +
	"SubState=dead\n" +
	"UnitFileState=enabled\n" +
	"ActiveEnterTimestamp=\n" +
	"FragmentPath=/usr/lib/systemd/system/sshd.service\n"

// TestServiceQuery_Happy end-to-end: the fixture reports
// ActiveState=inactive, asserting the response is an objectmodel.ServiceState
// in jsonResult's indented form and Properties come verbatim from fixture
// output (anti-fake: a handler that fabricates {kind,name} without Properties
// fails here). Also pins argv: show + <unit>.service + whitelist --property
// items exactly (exact equality itself rules out shell wrapping and -c
// injection).
func TestServiceQuery_Happy(t *testing.T) {
	capture := fakeSystemctl(t, happyFixtureOutput)
	session, ctx := connectSession(t)

	res, text := callTool(t, session, ctx, map[string]any{"name": "sshd"})
	if res.IsError {
		t.Fatalf("合法查询被误判为错误: %s", text)
	}
	// Anti-fake hard assertion: response text must carry the real fixture
	// key/value.
	if !strings.Contains(text, `"ActiveState": "inactive"`) {
		t.Errorf("回包缺夹具值 \"ActiveState\": \"inactive\":\n%s", text)
	}
	var state objectmodel.ServiceState
	if err := json.Unmarshal([]byte(text), &state); err != nil {
		t.Fatalf("回包不是合法 JSON: %v\n%s", err, text)
	}
	if state.Kind != "service" || state.Name != "sshd.service" || state.DesiredState != "" {
		t.Errorf("载荷骨架 = %+v, want kind=service name=sshd.service desired_state=\"\"", state)
	}
	for _, p := range queryProperties {
		if _, ok := state.Properties[p]; !ok {
			t.Errorf("Properties 缺白名单键 %q: %v", p, state.Properties)
		}
	}
	if got := state.Properties["FragmentPath"]; got != "/usr/lib/systemd/system/sshd.service" {
		t.Errorf("FragmentPath = %q, want 夹具原文", got)
	}
	raw, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("假 systemctl 未被调用: %v", err)
	}
	want := []string{"show", "sshd.service"}
	for _, p := range queryProperties {
		want = append(want, "--property="+p)
	}
	if argv := strings.Fields(string(raw)); !slices.Equal(argv, want) {
		t.Errorf("argv = %v,\nwant %v", argv, want)
	}
}

// TestServiceQuery_InvalidNamesNeverExecuted failure surface (a): empty names,
// path separators, ".." traversal, whitespace, shell metacharacters, non-ASCII,
// and NUL bytes all give IsError=true and are rejected before argv construction
// (the fake systemctl is never invoked and the capture file does not exist).
func TestServiceQuery_InvalidNamesNeverExecuted(t *testing.T) {
	capture := fakeSystemctl(t, happyFixtureOutput)
	session, ctx := connectSession(t)

	for _, name := range []string{"", "../etc/passwd", "a/b", "a\\b", "a b", "a;b", "a|b", "..", "sshd.", "café", "$(id)", "\x00"} {
		res, text := callTool(t, session, ctx, map[string]any{"name": name})
		if !res.IsError {
			t.Errorf("非法名 %q 竟然成功: %s", name, text)
		}
	}
	if _, err := os.Stat(capture); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("校验失败仍触发了外部命令(capture 存在): %v", err)
	}
}

// TestServiceQuery_NotFoundIsObservation: not-found is an observation, not a
// tool error: response isError=false, exists=false, Properties keep raw
// systemctl text.
func TestServiceQuery_NotFoundIsObservation(t *testing.T) {
	fakeSystemctl(t, "MainPID=0\nLoadState=not-found\nActiveState=inactive\n"+
		"SubState=dead\nUnitFileState=\nActiveEnterTimestamp=\nFragmentPath=\n")
	session, ctx := connectSession(t)

	res, text := callTool(t, session, ctx, map[string]any{"name": "missing"})
	if res.IsError {
		t.Fatalf("not-found 被当成工具错误: %s", text)
	}
	var out serviceQueryOut
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("回包不是合法 JSON: %v\n%s", err, text)
	}
	if out.Exists {
		t.Errorf("not-found 的 exists = true, want false")
	}
	if out.Name != "missing.service" || out.Properties["LoadState"] != "not-found" {
		t.Errorf("回包 = %+v, want name=missing.service LoadState=not-found", out)
	}
}

// TestServiceQuery_MaskedIsExisting: masked units still exist (just blocked):
// exists=true and UnitFileState stays masked.
func TestServiceQuery_MaskedIsExisting(t *testing.T) {
	fakeSystemctl(t, "MainPID=0\nLoadState=masked\nActiveState=inactive\n"+
		"SubState=dead\nUnitFileState=masked\nActiveEnterTimestamp=\nFragmentPath=\n")
	session, ctx := connectSession(t)

	res, text := callTool(t, session, ctx, map[string]any{"name": "crypto"})
	if res.IsError {
		t.Fatalf("masked 被当成工具错误: %s", text)
	}
	var out serviceQueryOut
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("回包不是合法 JSON: %v\n%s", err, text)
	}
	if !out.Exists {
		t.Errorf("masked 的 exists = false, want true")
	}
	if out.Properties["UnitFileState"] != "masked" {
		t.Errorf("UnitFileState = %q, want masked", out.Properties["UnitFileState"])
	}
}

// fakeSystemctlFail injects a fake systemctl that always fails (non-zero exit
// + stderr).
func fakeSystemctlFail(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "systemctl")
	script := "#!/bin/sh\necho 'Failed to connect to bus' >&2\nexit 1\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("写入假 systemctl 失败: %v", err)
	}
	orig := systemctlBinary
	systemctlBinary = path
	t.Cleanup(func() { systemctlBinary = orig })
}

// TestServiceQuery_SystemctlFailureStillError: only a real systemctl failure
// is a tool error.
func TestServiceQuery_SystemctlFailureStillError(t *testing.T) {
	fakeSystemctlFail(t)
	session, ctx := connectSession(t)

	res, text := callTool(t, session, ctx, map[string]any{"name": "sshd"})
	if !res.IsError || !strings.Contains(text, "systemctl show 失败") {
		t.Fatalf("真失败被吞掉: isError=%v text=%s", res.IsError, text)
	}
}

// TestServiceQuery_ToolSpec corresponds to failure surface (c): asserts the
// tool declaration via tools/list — name/description/name-only required
// schema/four annotations (OpenWorldHint=false differs from pkg and must be
// explicitly pinned).
func TestServiceQuery_ToolSpec(t *testing.T) {
	session, ctx := connectSession(t)
	tool := findTool(t, session, ctx, "service.query")
	if !strings.Contains(tool.Description, "只读查询 systemd 单元属性") {
		t.Errorf("描述漂移(中文规格): %q", tool.Description)
	}
	// The tool has no OutputSchema, so the description is the only contract the
	// client sees: the existence field must be mentioned there.
	if !strings.Contains(tool.Description, "exists") ||
		!strings.Contains(tool.Description, "not-found") {
		t.Errorf("描述未说明 exists 字段(客户端看不到存在性位): %q", tool.Description)
	}
	schema, ok := tool.InputSchema.(map[string]any)
	if !ok || schema["type"] != "object" {
		t.Fatalf("InputSchema 非 object: %#v", tool.InputSchema)
	}
	if req, _ := schema["required"].([]any); len(req) != 1 || req[0] != "name" {
		t.Errorf("schema required = %v, want [name]", schema["required"])
	}
	props, _ := schema["properties"].(map[string]any)
	if name, ok := props["name"].(map[string]any); len(props) != 1 || !ok || name["type"] != "string" {
		t.Errorf("schema properties = %v, want 仅 name:string", props)
	}
	a := tool.Annotations
	if a == nil {
		t.Fatal("缺 Annotations")
	}
	if !a.ReadOnlyHint || !a.IdempotentHint || a.DestructiveHint == nil || *a.DestructiveHint ||
		a.OpenWorldHint == nil || *a.OpenWorldHint {
		t.Errorf("注解集应为 只读/非破坏(显式false)/幂等/封闭世界(显式false): %+v", a)
	}
}

// TestNormalizeUnitName directly pins name validation + implicit .service
// completion rules (the last pure-function defense before argv construction).
// wantErr marks rejection cases.
func TestNormalizeUnitName(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{"sshd", "sshd.service", false},                   // implicit suffix completion
		{"sshd.service", "sshd.service", false},           // suffix already present, must not re-append
		{"getty@tty1", "getty@tty1.service", false},       // template instance '@' is valid
		{"my_unit-2.v1", "my_unit-2.v1.service", false},   // underscore/hyphen/dot are valid
		{"user@1000.service", "user@1000.service", false}, // template + existing suffix
		{"", "", true}, {"..", "", true}, {"sshd.", "", true}, // empty + traversal/concatenated ".." forms
		{"a/b", "", true}, {"a\\b", "", true}, // path separators
		{"a b", "", true}, {"a;b", "", true}, {"$(id)", "", true}, // whitespace and shell injection
		{"café", "", true}, {"x\x00y", "", true}, // non-ASCII and NUL bytes
		// Leading `-` gate: systemd unit names have no leading dash, and forms
		// like `--all`/`-type` would be parsed as option flags by
		// `systemctl show <unit>` (argv injection), so they are rejected at the
		// source.
		{"-sshd", "", true}, {"--all", "", true}, {"-q", "", true},
	}
	for _, tc := range cases {
		got, err := normalizeUnitName(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("normalizeUnitName(%q) err = %v, wantErr = %v", tc.in, err, tc.wantErr)
		} else if !tc.wantErr && got != tc.want {
			t.Errorf("normalizeUnitName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
