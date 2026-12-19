package main

// list_tools_test.go — in-memory MCP round-trip tests for blueprint_list / blueprint_inspect.
//
// Reuses the connectSession/callToolText shape from daedalus-pkg/main_test.go: builds an
// isolated app (newRegistry + real embedded data), opens a client session over
// mcp.NewInMemoryTransports, and asserts the result JSON shape and the not-found error.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/blueprint"
	"github.com/Daedalusys/daedalus-sdk/policy"
)

// TestMain points the audit chain at a temp file: successful and rejected calls across all
// six tools really append hash-chain entries, and without isolation the chain would resolve
// to the default /var/log — adding stderr warnings on hosts without write permission and
// polluting the real chain on hosts with it (test isolation discipline, as in fs/service).
// Individual tests override this baseline with t.Setenv for exact counts.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "daedalus-blueprint-audit-main-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "创建审计临时目录失败: %v\n", err)
		os.Exit(1)
	}
	os.Setenv(audit.EnvLogPath, filepath.Join(dir, "audit.jsonl"))
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// newTestApp builds the real registry (embedded blueprints) + app for in-memory session tests.
func newTestApp(t *testing.T) *app {
	t.Helper()
	// A fresh CI environment cannot trace back to the repo policy.toml and a missing policy
	// is fail-closed by default: the test explicitly opts into development to fall back to
	// the built-in defaults (each test overrides the boundaries it needs).
	t.Setenv(policy.EnvPolicyMode, policy.PolicyModeDevelopment)
	reg, err := newRegistry(blueprint.MustLoad(EmbeddedBlueprints()))
	if err != nil {
		t.Fatalf("编译注册表失败: %v", err)
	}
	return newApp(reg)
}

// connectServer opens an in-memory MCP session (same as daedalus-pkg).
func connectServer(t *testing.T, a *app) (*mcp.ClientSession, context.Context) {
	t.Helper()
	server := newServer(a)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Run(ctx, serverTransport) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "blueprint-test-client", Version: "0.0.0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("MCP 握手失败: %v", err)
	}
	t.Cleanup(func() {
		_ = session.Close()
		if err := <-serverDone; err != nil && !isCleanShutdown(err) {
			t.Errorf("服务器退出异常: %v", err)
		}
	})
	return session, ctx
}

// callText calls a tool and returns (raw result, first text block content).
func callText(t *testing.T, session *mcp.ClientSession, ctx context.Context, tool string, args any) (*mcp.CallToolResult, string) {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("tools/call %s 传输失败: %v", tool, err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("tools/call %s 无内容块", tool)
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("tools/call %s 回包非文本: %T", tool, res.Content[0])
	}
	return res, text.Text
}

// TestListTool_Happy asserts blueprint_list returns summaries for all six blueprints with full fields.
func TestListTool_Happy(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_list", map[string]any{})
	if res.IsError {
		t.Fatalf("blueprint_list 返回错误: %s", text)
	}
	var summaries []blueprintSummary
	if err := json.Unmarshal([]byte(text), &summaries); err != nil {
		t.Fatalf("结果非摘要数组(%v): %s", err, text)
	}
	if len(summaries) != 6 {
		t.Fatalf("蓝图表数量 = %d, want 6", len(summaries))
	}
	// The first item is the lexicographically first id, with non-empty fields.
	first := summaries[0]
	if first.ID == "" || first.DisplayName == "" || first.Version == "" || first.Category == "" {
		t.Errorf("摘要字段不完整: %+v", first)
	}
	if first.ID != a.reg.orderedIDs()[0] {
		t.Errorf("首个 id = %q, want 字典序 %q", first.ID, a.reg.orderedIDs()[0])
	}
}

// TestInspectTool_Happy asserts blueprint_inspect returns the full detail including manifest fields.
func TestInspectTool_Happy(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_inspect", map[string]any{"name": "nginx-vhost"})
	if res.IsError {
		t.Fatalf("blueprint_inspect 返回错误: %s", text)
	}
	var d blueprintDetail
	if err := json.Unmarshal([]byte(text), &d); err != nil {
		t.Fatalf("结果非 detail(%v): %s", err, text)
	}
	if d.ID != "nginx-vhost" {
		t.Errorf("id = %q, want nginx-vhost", d.ID)
	}
	if d.OutputPathTemplate == "" || d.ReloadService == "" {
		t.Errorf("output_path_template/reload_service 缺失: %+v", d)
	}
	if len(d.RequiredTools) == 0 {
		t.Errorf("required_tools 缺失: %+v", d)
	}
	if d.Schema == nil {
		t.Errorf("schema 未回显(期望 JSON 对象)")
	}
	if d.TemplatePreview == "" {
		t.Errorf("template 预览为空")
	}
	if !strings.Contains(d.ReadmeSummary, "Nginx 虚拟主机") {
		t.Errorf("README 摘要缺关键内容")
	}
}

// TestInspectTool_NotFound asserts an unknown name returns a clear error.
func TestInspectTool_NotFound(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_inspect", map[string]any{"name": "no-such-blueprint"})
	if !res.IsError {
		t.Fatalf("unknown name 应返回错误, 得到: %s", text)
	}
	if !strings.Contains(text, "no-such-blueprint") {
		t.Errorf("错误文本应含蓝图名, 实际: %s", text)
	}
}

// TestAudit_ListAppendsOneLine pins blueprint_list's audit accounting (mirrors fs's audit
// pin test): one successful call appends exactly one hash-chain entry, identity fixed to
// daedalus-blueprint, outcome to success, args an empty object; audit.Verify confirms the
// chain. t.Setenv points the chain at a test-private file so other tests cannot pollute the count.
func TestAudit_ListAppendsOneLine(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv(audit.EnvLogPath, logPath)
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_list", map[string]any{})
	if res.IsError {
		t.Fatalf("blueprint_list 返回错误: %s", text)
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
	if line.Identity != "daedalus-blueprint" || line.Tool != "blueprint_list" || line.Outcome != "success" {
		t.Errorf("条目字段漂移: %+v", line)
	}
	if len(line.Args) != 0 {
		t.Errorf("blueprint_list 无入参,args 应为空对象: %v", line.Args)
	}
	if n, err := audit.Verify(logPath); err != nil || n != 1 {
		t.Errorf("audit.Verify = (%d, %v), want (1, nil)", n, err)
	}
}
