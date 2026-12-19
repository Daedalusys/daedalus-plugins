package main

// status_tool_test.go — in-memory MCP tests for blueprint_status / blueprint_remove.
//
// Reuses the newTestApp/connectServer/callText shape from list_tools_test.go.
// status is read-only (no execCmd dependency); remove goes through VerifyConfirmToken +
// file delete + reload (the a.execCmd seam).
//
// Coverage:
//   - status: happy (unknown name errors / file present installed=true) / glob pattern
//     conversion / must not misreport installed when the dir holds only other blueprints' configs;
//   - remove: happy (seed + delete + reload) /
//     token validation failure / target file absent / target is a symlink (rejected, link left intact).

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/confirmation"
)

// TestStatusTool_UnknownName: an unknown blueprint errors.
func TestStatusTool_UnknownName(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_status", map[string]any{"name": "no-such"})
	if !res.IsError || !strings.Contains(text, "no-such") {
		t.Errorf("未知蓝图应报错, 得到: %s", text)
	}
}

// TestStatusTool_Happy: a known blueprint returns the status struct (not-installed case).
func TestStatusTool_Happy(t *testing.T) {
	a := newTestApp(t)
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_status", map[string]any{"name": "nginx-vhost"})
	if res.IsError {
		t.Fatalf("status happy 失败: %s", text)
	}
	var out statusOut
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("结果非 statusOut(%v): %s", err, text)
	}
	if out.Name != "nginx-vhost" {
		t.Errorf("name = %q, want nginx-vhost", out.Name)
	}
	if out.TargetPath == "" {
		t.Errorf("target_path 不应为空")
	}
}

// TestStatusTool_Installed: when the target dir has a matching file, installed=true and
// content_hash is non-empty.
func TestStatusTool_Installed(t *testing.T) {
	a := newTestApp(t)
	dir := a.outputDirs[0]
	if dir == "" {
		t.Skip("outputDirs 为空")
	}
	_ = os.MkdirAll(dir, 0o755)
	cfg := filepath.Join(dir, "test-vhost.conf")
	if err := os.WriteFile(cfg, []byte("server { server_name test; }"), 0o644); err != nil {
		t.Skipf("无法写测试目录(%v), 跳过", err)
	}
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_status", map[string]any{"name": "nginx-vhost"})
	if res.IsError {
		t.Fatalf("status 失败: %s", text)
	}
	var out statusOut
	_ = json.Unmarshal([]byte(text), &out)
	if !out.Installed {
		t.Errorf("目标目录有文件但 installed=false")
	}
	if len(out.ContentHash) != 12 {
		t.Errorf("content_hash 应为 12 位 sha256 前缀, 得到 %q", out.ContentHash)
	}
}

// seedAppliedPlan builds an "already applied" plan: seeds the store, consumes its token
// (as blueprint_apply does after success), sets Applied (remove reads that flag for
// "applied") and writes the target file into a temp dir.
// Returns plan_id and the remove-namespace token.
func seedAppliedPlan(t *testing.T, a *app, name string) (planID, removeToken string) {
	t.Helper()
	planID = newPlanID()
	tok := confirmation.GenerateConfirmToken(planID)
	if err := confirmation.VerifyConfirmToken(planID, tok); err != nil {
		t.Fatalf("预消费 plan token 失败: %v", err)
	}
	tmp := t.TempDir()
	target := filepath.Join(tmp, "example.com.conf")
	if err := os.WriteFile(target, []byte("server {}"), 0o644); err != nil {
		t.Fatalf("写目标文件失败: %v", err)
	}
	a.outputDirs = []string{tmp}
	ref := "remove:" + name
	removeTok := confirmation.GenerateConfirmToken(ref)
	a.plans.put(planID, renderedPlan{
		Name:        name,
		Params:      map[string]any{"domain": "example.com"},
		Rendered:    "server {}",
		Target:      target,
		Token:       tok,
		RemoveToken: removeTok,
		Applied:     true,
	})
	return planID, removeTok.Token
}

// TestRemoveTool_Happy: an applied plan → remove deletes the file + reloads (fake execCmd succeeds).
func TestRemoveTool_Happy(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)
	planID, removeTok := seedAppliedPlan(t, a, "nginx-vhost")

	res, text := callText(t, session, ctx, "blueprint_remove", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": removeTok,
	})
	if res.IsError {
		t.Fatalf("remove happy 失败: %s", text)
	}
	var out removeOut
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("结果非 removeOut(%v): %s", err, text)
	}
	if !out.Removed || out.ConfigPath == "" {
		t.Errorf("removeOut 异常: %+v", out)
	}
	if _, err := os.Stat(out.ConfigPath); !os.IsNotExist(err) {
		t.Errorf("文件应已删除, stat err=%v", err)
	}
}

// TestRemoveTool_EmptyToken: remove's confirm_token is empty → rejected.
func TestRemoveTool_EmptyToken(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)
	planID, _ := seedAppliedPlan(t, a, "nginx-vhost")

	res, text := callText(t, session, ctx, "blueprint_remove", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": "",
	})
	if !res.IsError {
		t.Errorf("空 token 应被拒, 得到: %s", text)
	}
}

// TestRemoveTool_PlanNotApplied: the plan was not applied (Applied=false) → rejected.
// Regression proof: a rejected remove must not consume the apply token — after remove is
// rejected, blueprint_apply with the original confirm_token must still succeed.
func TestRemoveTool_PlanNotApplied(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)

	planID := newPlanID()
	tok := confirmation.GenerateConfirmToken(planID)
	tmp := t.TempDir()
	target := filepath.Join(tmp, "example.com.conf")
	_ = os.WriteFile(target, []byte("server {}"), 0o644)
	a.outputDirs = []string{tmp}
	a.plans.put(planID, renderedPlan{
		Name: "nginx-vhost", Params: nil, Rendered: "server {}", Target: target, Token: tok,
	})
	ref := "remove:nginx-vhost"
	removeTok := confirmation.GenerateConfirmToken(ref)

	res, text := callText(t, session, ctx, "blueprint_remove", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": removeTok.Token,
	})
	if !res.IsError {
		t.Errorf("未 apply 的 plan 应被拒, 得到: %s", text)
	}

	res2, text2 := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": tok.Token,
	})
	if res2.IsError {
		t.Errorf("remove 被拒后 apply 应仍成功(令牌未被误消费), 得到: %s", text2)
	}
}

// TestRemoveTool_NoFile: the plan was applied but the target file is absent → rejected.
func TestRemoveTool_NoFile(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)

	planID := newPlanID()
	tok := confirmation.GenerateConfirmToken(planID)
	_ = confirmation.VerifyConfirmToken(planID, tok)
	tmp := t.TempDir()
	target := filepath.Join(tmp, "nonexistent.conf")
	a.outputDirs = []string{tmp}
	a.plans.put(planID, renderedPlan{
		Name: "nginx-vhost", Params: nil, Rendered: "server {}", Target: target, Token: tok, Applied: true,
	})
	ref := "remove:nginx-vhost"
	removeTok := confirmation.GenerateConfirmToken(ref)

	res, text := callText(t, session, ctx, "blueprint_remove", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": removeTok.Token,
	})
	if !res.IsError {
		t.Errorf("目标文件不存在应被拒, 得到: %s", text)
	}
}

// TestStatusGlobPattern unit-tests the template → glob pattern conversion.
func TestStatusGlobPattern(t *testing.T) {
	cases := []struct{ tmpl, want string }{
		{"/etc/nginx/conf.d/{domain}.conf", "*.conf"},
		{"/etc/nginx/conf.d/{name}-proxy.conf", "*-proxy.conf"},
		{"/etc/redis/daedalus/{user}.acl", "*.acl"},
		{"/etc/postgresql/daedalus/{user}-{db}.sql", "*-*.sql"},
		{"/etc/fixed.conf", "fixed.conf"},
		{"/etc/nginx/conf.d/{unclosed.conf", ""}, // malformed template: prefer a miss to a false positive
	}
	for _, tc := range cases {
		if got := statusGlobPattern(tc.tmpl); got != tc.want {
			t.Errorf("statusGlobPattern(%q) = %q, want %q", tc.tmpl, got, tc.want)
		}
	}
}

// TestStatusTool_NoMisattribution: when the dir holds only **other blueprints'** configs,
// this blueprint must not be misreported as installed (regression: the old "any file" check
// set installed=true).
func TestStatusTool_NoMisattribution(t *testing.T) {
	a := newTestApp(t)
	dir := a.outputDirs[0]
	if dir == "" {
		t.Skip("outputDirs 为空")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Skipf("无法创建测试目录: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cache.acl"), []byte("user on"), 0o644); err != nil {
		t.Skipf("无法写测试目录: %v", err)
	}
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_status", map[string]any{"name": "nginx-vhost"})
	if res.IsError {
		t.Fatalf("status 失败: %s", text)
	}
	var out statusOut
	_ = json.Unmarshal([]byte(text), &out)
	if out.Installed {
		t.Errorf("目录中只有 redis-acl 的 .acl 文件,nginx-vhost 不应被判为已安装: %+v", out)
	}
	if out.TargetPath != "/etc/nginx/conf.d/{domain}.conf" {
		t.Errorf("未命中时 target_path 应保持模板原样, 得到 %q", out.TargetPath)
	}
}

// TestRemoveTool_TargetSymlink: plan.Target itself is a symlink to a real file outside the
// allowlist → remove must reject (os.Remove only unlinks, the real config stays loaded by
// the service while the audit records "removed").
func TestRemoveTool_TargetSymlink(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)

	planID := newPlanID()
	tok := confirmation.GenerateConfirmToken(planID)
	if err := confirmation.VerifyConfirmToken(planID, tok); err != nil {
		t.Fatalf("预消费 plan token 失败: %v", err)
	}
	tmp := t.TempDir()
	outside := t.TempDir()
	realFile := filepath.Join(outside, "escape.conf")
	if err := os.WriteFile(realFile, []byte("server {}"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(tmp, "example.com.conf")
	if err := os.Symlink(realFile, target); err != nil {
		t.Skipf("符号链接不可用: %v", err)
	}
	a.outputDirs = []string{tmp}
	ref := "remove:nginx-vhost"
	removeTok := confirmation.GenerateConfirmToken(ref)
	a.plans.put(planID, renderedPlan{
		Name: "nginx-vhost", Params: nil, Rendered: "server {}", Target: target,
		Token: tok, RemoveToken: removeTok, Applied: true,
	})

	res, text := callText(t, session, ctx, "blueprint_remove", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": removeTok.Token,
	})
	if !res.IsError {
		t.Errorf("符号链接目标应被拒, 得到: %s", text)
	}
	if _, err := os.Lstat(target); err != nil {
		t.Errorf("被拒后符号链接本身也应原样保留(不得静默摘除): %v", err)
	}
	if _, err := os.Stat(realFile); err != nil {
		t.Errorf("白名单外真实文件不应被动过: %v", err)
	}
}
