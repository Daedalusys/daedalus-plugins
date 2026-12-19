// Tests for the three systemd panorama tools: fixture systemctl (reusing
// main_test.go's fakeSystemctl) + in-memory MCP round trips; pins exact argv,
// deterministic parsing, the type-suffix gate, and not-found behavior. Split
// from main_list_test.go for the same 250 pure LOC ceiling.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/audit"
)

// callNamedTool generic tools/call: returns (result, first text block).
func callNamedTool(t *testing.T, session *mcp.ClientSession, ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, string) {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("tools/call %s 传输失败: %v", name, err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("tools/call %s 无内容块", name)
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("tools/call %s 回包非文本: %T", name, res.Content[0])
	}
	return res, text.Text
}

func readArgv(t *testing.T, capture string) []string {
	t.Helper()
	raw, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("假 systemctl 未被调用: %v", err)
	}
	return strings.Fields(string(raw))
}

// TestNewServer_HandshakeFiveTools smoke test: server identity constant is
// pinned verbatim, and there are exactly 5 tools: service.query + service.list
// + the three systemd panorama tools (set-equality assertion catches both extra
// and missing registrations).
func TestNewServer_HandshakeFiveTools(t *testing.T) {
	if serverName != "daedalus-service" {
		t.Errorf("serverName = %q, want %q", serverName, "daedalus-service")
	}
	session, ctx := connectSession(t)
	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list 失败: %v", err)
	}
	if len(res.Tools) != 5 {
		t.Fatalf("工具数 = %d, want 5", len(res.Tools))
	}
	names := []string{}
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	want := []string{"service.list", "service.query", "systemd_dependencies", "systemd_failed", "systemd_timer_next"}
	if !slices.Equal(names, want) {
		t.Errorf("工具集 = %v, want %v", names, want)
	}
}

const failedFixtureOutput = "● nginx.service loaded failed failed A high performance web server\n" +
	"  dnf-makecache.timer loaded failed failed trigger for dnf makecache\n" +
	"tmp.mount loaded failed failed Mounting /tmp...\n" +
	"0 tokens processed.\n"

func TestSystemdFailed_Happy(t *testing.T) {
	capture := fakeSystemctl(t, failedFixtureOutput)
	session, ctx := connectSession(t)

	res, text := callNamedTool(t, session, ctx, "systemd_failed", map[string]any{})
	if res.IsError {
		t.Fatalf("合法调用被误判为错误: %s", text)
	}
	var rows []failedUnitOut
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		t.Fatalf("回包不是合法 JSON 数组: %v\n%s", err, text)
	}
	if len(rows) != 3 {
		t.Fatalf("元素数 = %d, want 3(垃圾行应被跳过):\n%s", len(rows), text)
	}
	got := []string{rows[0].Unit, rows[1].Unit, rows[2].Unit}
	if !slices.Equal(got, []string{"dnf-makecache.timer", "nginx.service", "tmp.mount"}) {
		t.Errorf("单元序 = %v, want 按名升序(跨类型后缀全集识别)", got)
	}
	if rows[1].LoadState != "loaded" || rows[1].ActiveState != "failed" || rows[1].SubState != "failed" {
		t.Errorf("三态逐字漂移: %+v", rows[1])
	}
	want := []string{"list-units", "--state=failed", "--no-pager", "--no-legend"}
	if argv := readArgv(t, capture); !slices.Equal(argv, want) {
		t.Errorf("argv = %v, want %v", argv, want)
	}
}

func TestSystemdTimerNext_Happy(t *testing.T) {
	capture := fakeSystemctl(t, "Id=dnf-makecache.timer\n"+
		"LoadState=loaded\nActiveState=active\nSubState=waiting\n"+
		"LastTriggerUSec=1767225600000000\n"+
		"NextElapseUSecRealtime=1767236400000000\n"+
		"NextElapseUSecMonotonic=n/a\n")
	session, ctx := connectSession(t)

	res, text := callNamedTool(t, session, ctx, "systemd_timer_next", map[string]any{"name": "dnf-makecache"})
	if res.IsError {
		t.Fatalf("裸名补全 .timer 应合法: %s", text)
	}
	var out timerNextOut
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("回包解析失败: %v\n%s", err, text)
	}
	if out.Unit != "dnf-makecache.timer" || out.ActiveState != "active" {
		t.Errorf("骨架漂移: %+v", out)
	}
	if out.LastTrigger != "2026-01-01T00:00:00Z" || out.NextElapse != "2026-01-01T03:00:00Z" {
		t.Errorf("派生时刻错: last=%q next=%q", out.LastTrigger, out.NextElapse)
	}
	if out.NextElapseUSecMonotonic != "n/a" {
		t.Errorf("monotonic 原值必须照抄: %q", out.NextElapseUSecMonotonic)
	}
	argv := readArgv(t, capture)
	want := append([]string{"show", "dnf-makecache.timer"}, propFlags(systemdTimerProperties)...)
	if !slices.Equal(argv, want) {
		t.Errorf("argv = %v,\nwant %v", argv, want)
	}
}

func TestSystemdTimerNext_RejectsNonTimerAndNotFound(t *testing.T) {
	capture := fakeSystemctl(t, "Id=sshd.service\nLoadState=not-found\n")
	session, ctx := connectSession(t)

	// Explicit non-timer suffix: rejected, with zero execution.
	res, _ := callNamedTool(t, session, ctx, "systemd_timer_next", map[string]any{"name": "sshd.service"})
	if !res.IsError {
		t.Error("非 timer 单元竟然成功")
	}
	if _, err := os.Stat(capture); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("校验失败仍触发了外部命令: %v", err)
	}
}

func TestSystemdTimerNext_NotFoundUnit(t *testing.T) {
	fakeSystemctl(t, "Id=ghost.timer\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nLastTriggerUSec=0\nNextElapseUSecRealtime=0\nNextElapseUSecMonotonic=0\n")
	session, ctx := connectSession(t)

	res, text := callNamedTool(t, session, ctx, "systemd_timer_next", map[string]any{"name": "ghost.timer"})
	if !res.IsError || !strings.Contains(text, "error: unit ghost.timer not found") {
		t.Fatalf("not-found 应逐字文案拒绝(systemctl show 对未知单元也退 0): %v %s", res.IsError, text)
	}
}

func TestSystemdDependencies_Happy(t *testing.T) {
	capture := fakeSystemctl(t, "Id=sshd.service\nLoadState=loaded\n"+
		"Wants=sshd-keygen.service\nRequires=system.slice\nRequiredBy=\nUpstream=\n"+
		"Before=\nAfter=syslog.target network.target\nConflicts=\nBoundBy=multi-user.target\n")
	session, ctx := connectSession(t)

	res, text := callNamedTool(t, session, ctx, "systemd_dependencies", map[string]any{"name": "sshd.service"})
	if res.IsError {
		t.Fatalf("合法调用被误判: %s", text)
	}
	var out dependenciesOut
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("回包解析失败: %v\n%s", err, text)
	}
	if !slices.Equal(out.After, []string{"network.target", "syslog.target"}) {
		t.Errorf("After 应排序: %v", out.After)
	}
	if !slices.Equal(out.BoundBy, []string{"multi-user.target"}) || len(out.RequiredBy) != 0 {
		t.Errorf("邻接漂移: bound_by=%v required_by=%v", out.BoundBy, out.RequiredBy)
	}
	argv := readArgv(t, capture)
	want := append([]string{"show", "sshd.service"}, propFlags(systemdDepsProperties)...)
	if !slices.Equal(argv, want) {
		t.Errorf("argv = %v,\nwant %v", argv, want)
	}
}

// propFlags expands the property whitelist into a --property=K sequence (same
// shape as the implementation's per-item append).
func propFlags(props []string) []string {
	out := make([]string, 0, len(props))
	for _, p := range props {
		out = append(out, "--property="+p)
	}
	return out
}

func TestNormalizeUnitTyped(t *testing.T) {
	cases := []struct {
		in, def, want string
		wantErr       bool
	}{
		{"dnf-makecache", "timer", "dnf-makecache.timer", false},
		{"sshd.service", "", "sshd.service", false},
		{"getty@tty1.socket", "timer", "getty@tty1.socket", false},
		{"sshd", "", "", true},         // dependency view: bare names rejected (guessing a suffix)
		{"a/b", "timer", "", true},     // separators
		{"a..b.service", "", "", true}, // traversal
		{"x.unknown", "", "", true},    // unknown type suffix
		{"", "timer", "", true},
		{"-foo.timer", "", "", true}, // leading `-`: parsed as a flag by systemctl show, rejected at source
		{"--state=x", "timer", "", true},
	}
	for _, tc := range cases {
		got, err := normalizeUnitTyped(tc.in, tc.def)
		if (err != nil) != tc.wantErr {
			t.Errorf("normalizeUnitTyped(%q,%q) err=%v, wantErr=%v", tc.in, tc.def, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("normalizeUnitTyped(%q,%q) = %q, want %q", tc.in, tc.def, got, tc.want)
		}
	}
}

func TestUsecToRFC3339(t *testing.T) {
	cases := map[string]string{
		"1767225600000000":     "2026-01-01T00:00:00Z",
		"0":                    "",
		"n/a":                  "",
		"":                     "",
		"18446744073709551615": "", // systemd infinity sentinel (beyond year 2100)
		"-5":                   "",
	}
	for in, want := range cases {
		if got := usecToRFC3339(in); got != want {
			t.Errorf("usecToRFC3339(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSystemdAudit_FailedAppendsEntry pins systemd_failed's audit semantics
// (mirroring fs's audit pinning test): one successful call appends exactly one
// hash-chain entry, identity fixed to daedalus-service, tool/outcome verbatim;
// t.Setenv points the chain at a file private to this test so exact counts are
// not polluted by the TestMain baseline or other tests.
func TestSystemdAudit_FailedAppendsEntry(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv(audit.EnvLogPath, logPath)
	fakeSystemctl(t, failedFixtureOutput)
	session, ctx := connectSession(t)

	res, text := callNamedTool(t, session, ctx, "systemd_failed", map[string]any{})
	if res.IsError {
		t.Fatalf("合法调用被误判为错误: %s", text)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("读取审计日志失败: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("审计条数 = %d, want 1(单次成功调用恰一条):\n%s", len(lines), raw)
	}
	var line struct {
		Identity string         `json:"identity"`
		Tool     string         `json:"tool"`
		Args     map[string]any `json:"args"`
		Outcome  string         `json:"outcome"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatalf("审计条目解析失败: %v\n%s", err, lines[0])
	}
	if line.Identity != "daedalus-service" || line.Tool != "systemd_failed" || line.Outcome != "success" {
		t.Errorf("条目字段漂移: %+v", line)
	}
	if len(line.Args) != 0 {
		t.Errorf("systemd_failed 无入参,args 应为空对象: %v", line.Args)
	}
	if n, err := audit.Verify(logPath); err != nil || n != 1 {
		t.Errorf("audit.Verify = (%d, %v), want (1, nil)", n, err)
	}
}
