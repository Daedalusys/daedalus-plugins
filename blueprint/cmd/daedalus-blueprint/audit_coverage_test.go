package main

// audit_coverage_test.go — the audit-coverage gate for blueprint's six tools.
//
// Two invariants:
//  1. Every tool call lands exactly one hash-chain entry (rejection paths included) —
//     a missing rejection entry leaves the agent an untraceable path to probe the
//     allowlist/tokens;
//  2. Outcome tokens use only the repo-wide vocabulary success / denied / error
//     (apply/remove once emitted a legacy "ok" that the consumer copilot's AuditOutcome
//     union never had).
//
// The gate also checks the coverage table against tools/list's real registry: adding a
// tool and forgetting the audit at its choke point turns this test red.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/confirmation"
)

type auditEntry struct {
	Identity string         `json:"identity"`
	Tool     string         `json:"tool"`
	Args     map[string]any `json:"args"`
	Outcome  string         `json:"outcome"`
}

// mustSingleEntry asserts logPath holds exactly one entry for wantTool/wantOutcome and
// verifies the chain with audit.Verify; returns that entry's args for the caller to inspect.
func mustSingleEntry(t *testing.T, logPath, wantTool, wantOutcome string) auditEntry {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("读取审计日志失败: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("审计条数 = %d, want 1(单次调用恰一条):\n%s", len(lines), raw)
	}
	var e auditEntry
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatalf("审计条目解析失败: %v\n%s", err, lines[0])
	}
	if e.Identity != blueprintIdentity || e.Tool != wantTool || e.Outcome != wantOutcome {
		t.Fatalf("条目字段漂移: %+v(want %s/%s)", e, wantTool, wantOutcome)
	}
	if n, err := audit.Verify(logPath); err != nil || n != 1 {
		t.Fatalf("audit.Verify = (%d, %v), want (1, nil)", n, err)
	}
	return e
}

// newAuditLog points this round's audit chain at a test-private file (t.Setenv restores it
// on exit, so exact counts stay unpolluted).
func newAuditLog(t *testing.T) string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv(audit.EnvLogPath, logPath)
	return logPath
}

// applyAuditCase runs one blueprint_apply and asserts the audit outcome; prep seeds the
// plan and input (defaulting to a succeeding one), while execFail makes post_check /
// reload fail artificially.
func applyAuditCase(t *testing.T, wantOutcome string, prep func(t *testing.T, a *app) map[string]any,
	execFail func(name string, args []string) error) auditEntry {
	t.Helper()
	logPath := newAuditLog(t)
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if execFail != nil {
			if err := execFail(name, args); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	session, ctx := connectServer(t, a)
	if prep == nil {
		prep = func(t *testing.T, a *app) map[string]any {
			planID, token := seedApplyPlan(t, a, "nginx-vhost")
			return map[string]any{"name": "nginx-vhost", "plan_id": planID, "confirm_token": token}
		}
	}
	in := prep(t, a)

	res, text := callText(t, session, ctx, "blueprint_apply", in)
	if wantErr := wantOutcome != "success"; res.IsError != wantErr {
		t.Fatalf("outcome=%s 与工具结果不符(isError=%v): %s", wantOutcome, res.IsError, text)
	}
	return mustSingleEntry(t, logPath, "blueprint_apply", wantOutcome)
}

// reseedPlan fetches the current snapshot of a seeded plan (tests edit Target/Token and put it back).
func reseedPlan(t *testing.T, a *app, planID string) renderedPlan {
	t.Helper()
	p, ok := a.plans.get(planID)
	if !ok {
		t.Fatalf("plan %s 不存在", planID)
	}
	return p
}

// TestAudit_ApplyEveryGateAppendsOneEntry pins every branch gate of blueprint_apply:
// rejection gates record denied, write/post_check/reload faults record error, completion
// records success, and each path lands exactly one outcome entry (rejection gates used to
// write nothing at all).
func TestAudit_ApplyEveryGateAppendsOneEntry(t *testing.T) {
	t.Run("success 带 target", func(t *testing.T) {
		e := applyAuditCase(t, "success", nil, nil)
		if e.Args["name"] != "nginx-vhost" || e.Args["target"] == nil || e.Args["target"] == "" {
			t.Errorf("成功条目应含 name/target: %v", e.Args)
		}
		if _, ok := e.Args["confirm_token"]; ok {
			t.Errorf("confirm_token 严禁进链: %v", e.Args)
		}
		if _, ok := e.Args["rendered"]; ok {
			t.Errorf("渲染内容严禁进链: %v", e.Args)
		}
	})

	t.Run("plan 不存在", func(t *testing.T) {
		applyAuditCase(t, "denied", func(_ *testing.T, _ *app) map[string]any {
			return map[string]any{"name": "nginx-vhost", "plan_id": "no-such-plan", "confirm_token": "x"}
		}, nil)
	})

	t.Run("name 串用", func(t *testing.T) {
		applyAuditCase(t, "denied", func(t *testing.T, a *app) map[string]any {
			planID, token := seedApplyPlan(t, a, "nginx-vhost")
			return map[string]any{"name": "redis-acl", "plan_id": planID, "confirm_token": token}
		}, nil)
	})

	t.Run("plan 无确认令牌", func(t *testing.T) {
		applyAuditCase(t, "denied", func(t *testing.T, a *app) map[string]any {
			planID, token := seedApplyPlan(t, a, "nginx-vhost")
			p := reseedPlan(t, a, planID)
			p.Token = confirmation.ConfirmToken{}
			a.plans.put(planID, p)
			return map[string]any{"name": "nginx-vhost", "plan_id": planID, "confirm_token": token}
		}, nil)
	})

	t.Run("令牌错配", func(t *testing.T) {
		applyAuditCase(t, "denied", func(t *testing.T, a *app) map[string]any {
			planID, _ := seedApplyPlan(t, a, "nginx-vhost")
			return map[string]any{"name": "nginx-vhost", "plan_id": planID, "confirm_token": "wrong-token"}
		}, nil)
	})

	t.Run("令牌已消费", func(t *testing.T) {
		logPath := newAuditLog(t)
		a := newTestApp(t)
		a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
		session, ctx := connectServer(t, a)
		planID, token := seedApplyPlan(t, a, "nginx-vhost")
		in := map[string]any{"name": "nginx-vhost", "plan_id": planID, "confirm_token": token}
		callText(t, session, ctx, "blueprint_apply", in)
		if e := mustSingleEntry(t, logPath, "blueprint_apply", "success"); e.Tool == "" {
			t.Fatal("unreachable")
		}
		// Second call: the token was consumed by the first → denied, and it **again** lands
		// an entry (two calls, two entries).
		res, _ := callText(t, session, ctx, "blueprint_apply", in)
		if !res.IsError {
			t.Fatal("二次 apply 应被拒")
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(strings.Split(strings.TrimRight(string(raw), "\n"), "\n")); n != 2 {
			t.Fatalf("两次调用应恰两条条目, 实得 %d:\n%s", n, raw)
		}
		var second auditEntry
		if err := json.Unmarshal([]byte(strings.Split(strings.TrimRight(string(raw), "\n"), "\n")[1]), &second); err != nil {
			t.Fatal(err)
		}
		if second.Outcome != "denied" {
			t.Errorf("二次 apply 条目结局 = %s, want denied", second.Outcome)
		}
	})

	t.Run("目标越出白名单", func(t *testing.T) {
		applyAuditCase(t, "denied", func(t *testing.T, a *app) map[string]any {
			planID, token := seedApplyPlan(t, a, "nginx-vhost")
			p := reseedPlan(t, a, planID)
			p.Target = filepath.Join(t.TempDir(), "outside-dir", "x.conf")
			a.plans.put(planID, p)
			return map[string]any{"name": "nginx-vhost", "plan_id": planID, "confirm_token": token}
		}, nil)
	})

	t.Run("目标为符号链接", func(t *testing.T) {
		applyAuditCase(t, "denied", func(t *testing.T, a *app) map[string]any {
			planID, token := seedApplyPlan(t, a, "nginx-vhost")
			p := reseedPlan(t, a, planID)
			link := p.Target
			p.Target = filepath.Join(filepath.Dir(link), "via-symlink.conf")
			a.plans.put(planID, p)
			if err := os.Symlink(filepath.Join(t.TempDir(), "escape.conf"), p.Target); err != nil {
				t.Skipf("符号链接不可用: %v", err)
			}
			return map[string]any{"name": "nginx-vhost", "plan_id": planID, "confirm_token": token}
		}, nil)
	})

	t.Run("蓝图未注册", func(t *testing.T) {
		applyAuditCase(t, "denied", func(t *testing.T, a *app) map[string]any {
			planID, token := seedApplyPlan(t, a, "ghost-blueprint")
			return map[string]any{"name": "ghost-blueprint", "plan_id": planID, "confirm_token": token}
		}, nil)
	})

	t.Run("目标父目录不可解析", func(t *testing.T) {
		applyAuditCase(t, "denied", func(t *testing.T, a *app) map[string]any {
			planID, token := seedApplyPlan(t, a, "nginx-vhost")
			p := reseedPlan(t, a, planID)
			blocker := filepath.Join(a.outputDirs[0], "blocker")
			if err := os.WriteFile(blocker, []byte("我是文件不是目录"), 0o644); err != nil {
				t.Fatal(err)
			}
			p.Target = filepath.Join(blocker, "x.conf")
			a.plans.put(planID, p)
			return map[string]any{"name": "nginx-vhost", "plan_id": planID, "confirm_token": token}
		}, nil)
	})

	t.Run("写入配置失败", func(t *testing.T) {
		// The target is an existing empty directory: the symlink gate and the allowlist
		// gate both pass (the parent is outputDir itself) and the write fails with EISDIR —
		// same result for root and non-root.
		applyAuditCase(t, "error", func(t *testing.T, a *app) map[string]any {
			planID, token := seedApplyPlan(t, a, "nginx-vhost")
			p := reseedPlan(t, a, planID)
			p.Target = filepath.Join(a.outputDirs[0], "a-dir")
			if err := os.Mkdir(p.Target, 0o755); err != nil {
				t.Fatal(err)
			}
			a.plans.put(planID, p)
			return map[string]any{"name": "nginx-vhost", "plan_id": planID, "confirm_token": token}
		}, nil)
	})

	t.Run("post_check 失败", func(t *testing.T) {
		applyAuditCase(t, "error", nil, func(name string, _ []string) error {
			if name == "nginx" {
				return errors.New("nginx -t 语法校验失败")
			}
			return nil
		})
	})

	t.Run("reload 失败", func(t *testing.T) {
		applyAuditCase(t, "error", nil, func(name string, args []string) error {
			if name == "systemctl" && len(args) > 0 && args[0] == "restart" {
				return errors.New("systemctl restart nginx 失败")
			}
			return nil
		})
	})
}

// TestAudit_RemoveOutcomeUsesSharedVocabulary pins blueprint_remove's outcome vocabulary:
// the completion entry moved from legacy "ok" to repo-wide success, rejections record denied.
func TestAudit_RemoveOutcomeUsesSharedVocabulary(t *testing.T) {
	t.Run("被拒记 denied", func(t *testing.T) {
		logPath := newAuditLog(t)
		a := newTestApp(t)
		session, ctx := connectServer(t, a)
		res, _ := callText(t, session, ctx, "blueprint_remove", map[string]any{
			"name": "no-such-blueprint", "plan_id": "p", "confirm_token": "t",
		})
		if !res.IsError {
			t.Fatal("未注册蓝图 remove 应被拒")
		}
		mustSingleEntry(t, logPath, "blueprint_remove", "denied")
	})

	t.Run("完成记 success 且带 config_path", func(t *testing.T) {
		logPath := newAuditLog(t)
		a := newTestApp(t)
		a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
		session, ctx := connectServer(t, a)
		planID, token := seedApplyPlan(t, a, "nginx-vhost")
		in := map[string]any{"name": "nginx-vhost", "plan_id": planID, "confirm_token": token}
		if res, text := callText(t, session, ctx, "blueprint_apply", in); res.IsError {
			t.Fatalf("前置 apply 失败: %s", text)
		}
		applied, ok := a.plans.get(planID)
		if !ok || applied.RemoveToken.Token == "" {
			t.Fatalf("apply 未生成 remove 令牌: %+v", applied)
		}
		// Two calls, two entries (apply success + remove success).
		if res, text := callText(t, session, ctx, "blueprint_remove", map[string]any{
			"name": "nginx-vhost", "plan_id": planID, "confirm_token": applied.RemoveToken.Token,
		}); res.IsError {
			t.Fatalf("remove 失败: %s", text)
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("apply+remove 应恰两条条目, 实得 %d:\n%s", len(lines), raw)
		}
		var e auditEntry
		if err := json.Unmarshal([]byte(lines[1]), &e); err != nil {
			t.Fatal(err)
		}
		if e.Tool != "blueprint_remove" || e.Outcome != "success" {
			t.Errorf("remove 条目结局漂移: %+v", e)
		}
		if e.Args["config_path"] == nil || e.Args["config_path"] == "" {
			t.Errorf("remove 成功条目应带 config_path: %v", e.Args)
		}
		if n, err := audit.Verify(logPath); err != nil || n != 2 {
			t.Errorf("audit.Verify = (%d, %v), want (2, nil)", n, err)
		}
	})
}

// TestAudit_RegisteredToolsAllCovered structural gate: every tool in tools/list must have a
// rejection case in the coverage table (new tool without a choke-point audit → red here).
func TestAudit_RegisteredToolsAllCovered(t *testing.T) {
	// tool -> input that the tool rejects (its outermost validation gate).
	rejections := map[string]map[string]any{
		"blueprint_list":    {},
		"blueprint_inspect": {"name": "no-such-blueprint"},
		"blueprint_render":  {"name": "no-such-blueprint", "params": map[string]any{}},
		"blueprint_status":  {"name": "no-such-blueprint"},
		"blueprint_apply":   {"name": "nginx-vhost", "plan_id": "no-such-plan", "confirm_token": "t"},
		"blueprint_remove":  {"name": "no-such-blueprint", "plan_id": "p", "confirm_token": "t"},
	}

	logPath := newAuditLog(t)
	a := newTestApp(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	session, ctx := connectServer(t, a)

	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list 失败: %v", err)
	}
	if len(listed.Tools) != len(rejections) {
		t.Fatalf("注册工具数 = %d,覆盖表 = %d(新增工具必须补审计用例)", len(listed.Tools), len(rejections))
	}

	// Compare tool by tool: the hash chain cannot be truncated, so after call i entry i
	// must belong to tool i.
	seen := map[string]bool{}
	for i, tool := range listed.Tools {
		args, ok := rejections[tool.Name]
		if !ok {
			t.Fatalf("工具 %s 无审计覆盖用例(须在 handler choke point 落审计并补本表)", tool.Name)
		}
		seen[tool.Name] = true
		if _, text := callText(t, session, ctx, tool.Name, args); text == "" {
			t.Fatalf("工具 %s 无回包", tool.Name)
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if len(lines) != i+1 {
			t.Fatalf("第 %d 次调用后审计条数 = %d(每次调用恰一条):\n%s", i+1, len(lines), raw)
		}
		var e auditEntry
		if err := json.Unmarshal([]byte(lines[i]), &e); err != nil {
			t.Fatal(err)
		}
		if e.Tool != tool.Name || e.Identity != blueprintIdentity {
			t.Errorf("第 %d 条条目漂移: %+v(want tool=%s)", i+1, e, tool.Name)
		}
		// blueprint_list has no input and no rejection gate, so a successful call records
		// success; the rest are denied.
		wantOutcome := "denied"
		if tool.Name == "blueprint_list" {
			wantOutcome = "success"
		}
		if e.Outcome != wantOutcome {
			t.Errorf("%s 条目结局 = %s, want %s(args=%v)", tool.Name, e.Outcome, wantOutcome, e.Args)
		}
	}
	for name := range rejections {
		if !seen[name] {
			t.Errorf("覆盖表里的 %s 未出现在 tools/list", name)
		}
	}
	if n, err := audit.Verify(logPath); err != nil || n != len(rejections) {
		t.Errorf("audit.Verify = (%d, %v), want (%d, nil)", n, err, len(rejections))
	}
}
