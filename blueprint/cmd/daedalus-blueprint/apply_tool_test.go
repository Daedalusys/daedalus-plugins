package main

// apply_tool_test.go — in-memory MCP round-trip tests for blueprint_apply.
//
// Reuses the newTestApp/connectServer/callText shape from list_tools_test.go.
// apply spawns child processes (post_check / systemctl reload), so every test injects a
// fake a.execCmd (overwritten after newTestApp) and points a.outputDirs at a temp dir
// (the /etc/... render target is not writable; tests seed the plan by hand).

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/confirmation"
)

// seedApplyPlan hand-builds a rendered plan and puts it in the plan store, returning plan_id.
// target points into a temp dir (/etc is not writable in tests) and the token is generated
// with GenerateConfirmToken and stored on the plan too (same as render).
func seedApplyPlan(t *testing.T, a *app, name string) (planID, token string) {
	t.Helper()
	planID = newPlanID()
	tok := confirmation.GenerateConfirmToken(planID)
	tmp := t.TempDir()
	target := filepath.Join(tmp, "example.com.conf")
	a.outputDirs = []string{tmp}
	a.plans.put(planID, renderedPlan{
		Name:     name,
		Params:   map[string]any{"domain": "example.com"},
		Rendered: "server { server_name example.com; }",
		Target:   target,
		Token:    tok,
	})
	return planID, tok.Token
}

// TestApplyTool_Happy: the render→apply chain succeeds — token check passes, the file is
// written, and post_check and reload both succeed through the fake execCmd.
func TestApplyTool_Happy(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		return nil, nil // fake child process: always succeeds
	}
	session, ctx := connectServer(t, a)
	planID, token := seedApplyPlan(t, a, "nginx-vhost")

	res, text := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": token,
	})
	if res.IsError {
		t.Fatalf("apply happy 失败: %s", text)
	}
	var out applyOut
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("结果非 applyOut(%v): %s", err, text)
	}
	if out.TxID != "(v1-direct)" || !out.PostCheckOK || !out.ReloadOK {
		t.Errorf("applyOut 字段异常: %+v", out)
	}
	if out.ConfigPath == "" || out.AppliedAt == "" {
		t.Errorf("config_path/applied_at 缺失: %+v", out)
	}
	// apply must return the remove token to the client, and it must match what the plan store holds.
	if out.RemoveToken == "" {
		t.Errorf("remove_token 不应为空(否则 blueprint_remove 永不可达)")
	}
	if out.RemoveToken != a.plans.m[planID].RemoveToken.Token {
		t.Errorf("remove_token %q 与 plan store 中存档 %q 不一致", out.RemoveToken, a.plans.m[planID].RemoveToken.Token)
	}
	data, err := os.ReadFile(out.ConfigPath)
	if err != nil || !strings.Contains(string(data), "server_name example.com") {
		t.Errorf("渲染内容未写入 %s(%v)", out.ConfigPath, err)
	}
	if err := confirmation.VerifyConfirmToken(planID, confirmation.ConfirmToken{Token: token, SubjectID: planID}); err == nil {
		t.Errorf("apply 后 token 应已消费")
	}
}

func TestApplyTool_PlanNotFound(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "nginx-vhost", "plan_id": "no-such-plan", "confirm_token": "x",
	})
	if !res.IsError || !strings.Contains(text, "no-such-plan") {
		t.Errorf("应报 plan 不存在, 得到: %s", text)
	}
}

func TestApplyTool_NameMismatch(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)
	planID, token := seedApplyPlan(t, a, "nginx-vhost")

	res, text := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "redis-acl", "plan_id": planID, "confirm_token": token,
	})
	if !res.IsError || !strings.Contains(text, "不匹配") {
		t.Errorf("应报 name 不匹配, 得到: %s", text)
	}
}

func TestApplyTool_TokenMismatch(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)
	planID, _ := seedApplyPlan(t, a, "nginx-vhost")

	res, text := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": "wrong-token",
	})
	if !res.IsError {
		t.Errorf("错配 token 应被拒, 得到: %s", text)
	}
}

func TestApplyTool_TokenConsumed(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)
	planID, token := seedApplyPlan(t, a, "nginx-vhost")

	res1, text1 := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": token,
	})
	if res1.IsError {
		t.Fatalf("首次 apply 应成功: %s", text1)
	}
	res2, text2 := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": token,
	})
	if !res2.IsError {
		t.Errorf("二次 apply 应报 token 已消费, 得到: %s", text2)
	}
}

func TestApplyTool_PostCheckFails_RollbackOldFile(t *testing.T) {
	a := newTestApp(t)
	planID, token := seedApplyPlan(t, a, "nginx-vhost")
	old := "old config content"
	if err := os.WriteFile(a.plans.m[planID].Target, []byte(old), 0o644); err != nil {
		t.Fatalf("预写旧文件失败: %v", err)
	}
	// execCmd: nginx (the first post_check command) fails → post_check fails.
	a.execCmd = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "nginx" {
			return nil, errors.New("nginx -t 语法校验失败")
		}
		return nil, nil
	}
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": token,
	})
	if !res.IsError || !strings.Contains(text, "post_check") {
		t.Errorf("应报 post_check 失败, 得到: %s", text)
	}
	data, err := os.ReadFile(a.plans.m[planID].Target)
	if err != nil || string(data) != old {
		t.Errorf("回滚后应恢复旧文件, 得到: %q (%v)", data, err)
	}
}

func TestApplyTool_ReloadFails_RollbackNewFile(t *testing.T) {
	a := newTestApp(t)
	planID, token := seedApplyPlan(t, a, "nginx-vhost")
	// execCmd: post_check (nginx -t / systemctl is-active) succeeds but reload
	// (systemctl restart) fails → reload fails. Distinguished by args[0] == "restart".
	a.execCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "restart" {
			return nil, errors.New("systemctl restart nginx 失败")
		}
		return nil, nil
	}
	session, ctx := connectServer(t, a)

	res, text := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": token,
	})
	if !res.IsError || !strings.Contains(text, "reload") {
		t.Errorf("应报 reload 失败, 得到: %s", text)
	}
	if _, err := os.Stat(a.plans.m[planID].Target); !os.IsNotExist(err) {
		t.Errorf("回滚后应删除新文件, stat err=%v", err)
	}
}

// TestApplyTool_TargetSymlink: the target file itself is a symlink out of the allowlist →
// apply must reject (the old implementation only resolved the parent, so os.WriteFile
// followed the link and wrote rendered content onto the real file outside).
func TestApplyTool_TargetSymlink(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)
	planID, token := seedApplyPlan(t, a, "nginx-vhost")

	target := a.plans.m[planID].Target
	outside := t.TempDir()
	realFile := filepath.Join(outside, "escape.conf")
	if err := os.WriteFile(realFile, []byte("ORIGINAL"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, target); err != nil {
		t.Skipf("符号链接不可用: %v", err)
	}

	res, text := callText(t, session, ctx, "blueprint_apply", map[string]any{
		"name": "nginx-vhost", "plan_id": planID, "confirm_token": token,
	})
	if !res.IsError {
		t.Errorf("符号链接目标应被拒, 得到: %s", text)
	}
	data, err := os.ReadFile(realFile)
	if err != nil || string(data) != "ORIGINAL" {
		t.Errorf("白名单外真实文件不应被写入, 得到 %q (%v)", data, err)
	}
}

// TestRunPostCheck_ParamStaysOneToken: `{param}` substitution must happen after
// tokenization: a value with spaces (even a shell fragment like `; rm`) stays inside its
// own argv token and never creates new tokens (the old substitute-then-tokenize order was
// argv injection).
func TestRunPostCheck_ParamStaysOneToken(t *testing.T) {
	a := newTestApp(t)
	var got [][]string
	a.execCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		got = append(got, append([]string{name}, args...))
		return nil, nil
	}
	err := runPostCheck(context.Background(), a, "nginx -t -c {conf}",
		map[string]any{"conf": "a b; rm -rf /"})
	if err != nil {
		t.Fatalf("runPostCheck 失败: %v", err)
	}
	want := []string{"nginx", "-t", "-c", "a b; rm -rf /"}
	if len(got) != 1 || strings.Join(got[0], "\x00") != strings.Join(want, "\x00") {
		t.Errorf("argv = %q, want %q", got, want)
	}
}

// TestRunPostCheck_ParamCannotSwapCommand: even a parameter value starting with a
// non-allowlisted command only affects the token it replaced; argv[0]'s allowlist check
// runs after substitution.
func TestRunPostCheck_ParamCannotSwapCommand(t *testing.T) {
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	err := runPostCheck(context.Background(), a, "{prog} -t",
		map[string]any{"prog": "sudo"})
	if err == nil || !strings.Contains(err.Error(), "白名单") {
		t.Errorf("替换后 argv[0]=sudo 应被白名单拒绝, 得到: %v", err)
	}
}
