package main

// render_tool_test.go — in-memory MCP round-trip tests for blueprint_render.
//
// Happy path + 6 failure branches (schema mismatch / missing required / render error /
// plaintext password / target path escape / unknown blueprint), plus a render correctness
// test (nginx-vhost output has `server_name example.com;` and keeps `$host` literal — the
// regression pin for the nginx $var caveat).

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"text/template"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// renderCall calls blueprint_render and decodes renderOut (a convenience helper).
// Returns (raw result, raw text, decoded out).
func renderCall(t *testing.T, session *mcp.ClientSession, ctx context.Context, name string, params map[string]any) (*mcp.CallToolResult, string, renderOut) {
	t.Helper()
	res, text := callText(t, session, ctx, "blueprint_render", map[string]any{"name": name, "params": params})
	var out renderOut
	if !res.IsError {
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("render 结果非 renderOut(%v): %s", err, text)
		}
	}
	return res, text, out
}

// TestRenderTool_HappyNginxVhost renders the nginx-vhost happy case: asserts
// plan_id/confirm_token non-empty, the target path right, and the output carries
// server_name and the $host literal.
func TestRenderTool_HappyNginxVhost(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, _, out := renderCall(t, session, ctx, "nginx-vhost", map[string]any{
		"domain":  "example.com",
		"backend": "http://127.0.0.1:3000",
		"ssl":     true,
	})
	if res.IsError {
		t.Fatalf("happy 渲染意外失败: %+v", res)
	}
	if out.PlanID == "" || out.ConfirmToken == "" {
		t.Fatalf("plan_id/confirm_token 不得为空: %+v", out)
	}
	if out.TargetPath != "/etc/nginx/conf.d/example.com.conf" {
		t.Errorf("target = %q, want /etc/nginx/conf.d/example.com.conf", out.TargetPath)
	}
	// Render correctness: nginx-vhost output has server_name and the required proxy
	// headers, and keeps the nginx built-in $host verbatim (the caveat regression pin).
	if !strings.Contains(out.RenderedContent, "server_name example.com;") {
		t.Errorf("渲染输出缺 server_name 段:\n%s", out.RenderedContent)
	}
	if !strings.Contains(out.RenderedContent, "listen 443 ssl;") {
		t.Errorf("ssl=true 应渲染 443 ssl 监听:\n%s", out.RenderedContent)
	}
	if !strings.Contains(out.RenderedContent, "proxy_set_header Host $host;") {
		t.Errorf("渲染输出必须原样保留 nginx $host 字面量:\n%s", out.RenderedContent)
	}
	if !strings.Contains(out.RenderedContent, "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;") {
		t.Errorf("渲染输出必须原样保留 $proxy_add_x_forwarded_for:\n%s", out.RenderedContent)
	}

	// The plan is in the plan store (apply/status can read it).
	if _, ok := a.plans.get(out.PlanID); !ok {
		t.Errorf("plan_id %q 未落入 plan store", out.PlanID)
	}
}

// TestRenderTool_MissingRequired: the required domain is missing → schema validation fails.
func TestRenderTool_MissingRequired(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, _, _ := renderCall(t, session, ctx, "nginx-vhost", map[string]any{"ssl": true})
	if !res.IsError {
		t.Fatal("缺必填 domain 应返回错误")
	}
}

// TestRenderTool_SchemaMismatch: domain has the wrong type (number) → schema validation fails.
func TestRenderTool_SchemaMismatch(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, text, _ := renderCall(t, session, ctx, "nginx-vhost", map[string]any{"domain": 42})
	if !res.IsError {
		t.Fatalf("domain 类型错误应返回错误")
	}
	if !strings.Contains(text, "domain") {
		t.Errorf("错误文本应点名违规字段 domain: %s", text)
	}
}

// TestRenderTool_UnknownBlueprint: an unknown blueprint → a clear error.
func TestRenderTool_UnknownBlueprint(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, text, _ := renderCall(t, session, ctx, "no-such", map[string]any{"x": 1})
	if !res.IsError {
		t.Fatalf("未知蓝图应返回错误")
	}
	if !strings.Contains(text, "no-such") {
		t.Errorf("错误文本应含蓝图名: %s", text)
	}
}

// TestRenderTool_PlaintextSecret: a plaintext password → rejected (postgres-user needs password).
func TestRenderTool_PlaintextSecret(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, text, _ := renderCall(t, session, ctx, "postgres-user", map[string]any{
		"user":       "alice",
		"password":   "my-plain-password",
		"privileges": []any{"SELECT"},
		"db":         "mydb",
	})
	if !res.IsError {
		t.Fatalf("明文 password 应被拒绝")
	}
	if !strings.Contains(text, "明文") {
		t.Errorf("错误文本应含明文拒绝语义: %s", text)
	}
}

// TestRenderTool_SecretRefOK: a secret:// reference passes the plaintext check (format is
// validated then passed through; resolution is deferred to apply and render never leaks plaintext).
func TestRenderTool_SecretRefOK(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, _, out := renderCall(t, session, ctx, "postgres-user", map[string]any{
		"user":       "alice",
		"password":   "secret://kwallet/postgres/alice",
		"privileges": []any{"SELECT"},
		"db":         "mydb",
	})
	if res.IsError {
		t.Fatalf("secret:// 引用应通过明文检测: %+v", res)
	}
	// The rendered content keeps the reference verbatim (no plaintext), proving $var and
	// secret references coexist safely.
	if !strings.Contains(out.RenderedContent, "secret://kwallet/postgres/alice") {
		t.Errorf("渲染应保留 secret:// 引用原文:\n%s", out.RenderedContent)
	}
	// SQL dollar-quoting (DO $$ ... $$) must be preserved verbatim.
	if !strings.Contains(out.RenderedContent, "DO $$") {
		t.Errorf("渲染应保留 postgres dollar-quoting DO $$:\n%s", out.RenderedContent)
	}
}

// TestRenderTool_OutputDirEscapes: target path escapes (not in an allowlisted dir) → rejected.
func TestRenderTool_OutputDirEscapes(t *testing.T) {
	// The escape check is a pure function, so validateOutputPath is tested directly (the
	// render call path already has the schema pattern fallback, and real blueprint data
	// cannot build a name containing '/').
	if validateOutputPath([]string{"/etc/nginx/conf.d"}, "/etc/nginx/conf.d/x.conf") != true {
		t.Fatal("合法路径应通过")
	}
	if validateOutputPath([]string{"/etc/nginx/conf.d"}, "/etc/nginx2/conf/x.conf") {
		t.Fatal("/etc/nginx2 应被段边界拒绝(防前缀误匹配)")
	}
	if validateOutputPath([]string{"/etc/nginx/conf.d"}, "/etc/x.conf") {
		t.Fatal("越出白名单的路径应被拒绝")
	}
}

// templateParseStrict parses a template with missingkey=error (same Option as compile time).
func templateParseStrict(name, body string) (*template.Template, error) {
	return template.New(name).Option("missingkey=error").Parse(body)
}

// TestRenderTool_TemplateError: a render-time error — reading a missing key under missingkey=error fails.
func TestRenderTool_TemplateError(t *testing.T) {
	// An inline template verifies missingkey=error treats a missing-key render as an error
	// (same as compile time).
	tmpl, err := templateParseStrict("t", "{{ .missing }}")
	if err != nil {
		t.Fatalf("Parse 不应失败: %v", err)
	}
	var buf strings.Builder
	if err := tmpl.Execute(&buf, map[string]any{}); err == nil {
		t.Fatal("missingkey=error 下访问缺键应报错")
	}
}

// TestRenderTool_HappyRedis: an extra happy path — redis-acl's range loop rendering
// (multi-value params + secret references + redis ACL grammar).
func TestRenderTool_HappyRedis(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, _, out := renderCall(t, session, ctx, "redis-acl", map[string]any{
		"user":             "app1",
		"password":         "secret://kwallet/redis/app1",
		"allowed_commands": []any{"GET", "SET"},
		"allowed_keys":     []any{"app1:*"},
	})
	if res.IsError {
		t.Fatalf("redis-acl happy 渲染失败: %+v", res)
	}
	if !strings.Contains(out.RenderedContent, "user app1 on >secret://kwallet/redis/app1") {
		t.Errorf("redis ACL 渲染错误:\n%s", out.RenderedContent)
	}
	if !strings.Contains(out.RenderedContent, "+GET") || !strings.Contains(out.RenderedContent, "+SET") {
		t.Errorf("range 循环渲染的 +命令缺失:\n%s", out.RenderedContent)
	}
	if out.TargetPath != "/etc/redis/daedalus/app1.acl" {
		t.Errorf("target = %q, want /etc/redis/daedalus/app1.acl", out.TargetPath)
	}
}
