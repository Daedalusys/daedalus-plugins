package main

// apply_tool.go — the blueprint_apply tool.
//
// Flow:
//  1. Look up the plan by plan_id in the plan store; absent → reject.
//  2. Check plan.Name matches the name argument (no cross-blueprint reuse).
//  3. Verify the confirm_token (VerifyConfirmToken; a pass consumes it, single use).
//  4. Re-check the target path ∈ outputDirs (defence in depth against a tampered plan store).
//  5. Snapshot the old file → write the rendered result (0o644).
//  6. post_check: parse the cb.postCheckCmd script line by line and dispatch each line
//     as argv (no shell), 30s timeout; stdout/stderr never enter the audit chain (they
//     may leak secrets).
//  7. reload: systemctl restart <ReloadService>, 30s timeout.
//  8. Roll back in reverse on failure: post_check or reload failure → restore old content
//     when there was an old file, otherwise delete the new file.
//  9. Audit entry (via recordAudit at the single handleApply choke point: exactly one
//     per call — every rejection gate records denied, execution faults record error,
//     completion records success; tool="blueprint_apply", args carry no rendered content
//     or token value).
// 10. Return ApplyResult(tx_id="(v1-direct)", applied_at, config_path, post_check_ok, reload_ok).
//
// The v1-direct execution model bypasses the daedalus-tx command chain; both post_check
// and reload child processes go through the a.execCmd seam so tests substitute a fake
// and avoid real system calls.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/confirmation"
	"github.com/Daedalusys/daedalus-sdk/shellpolicy"
)

type applyIn struct {
	Name         string `json:"name" jsonschema:"蓝图 id,如 nginx-vhost。"`
	PlanID       string `json:"plan_id" jsonschema:"blueprint_render 返回的 plan_id。"`
	ConfirmToken string `json:"confirm_token" jsonschema:"blueprint_render 返回的单次有效确认令牌。"`
}

type applyOut struct {
	TxID        string `json:"tx_id"`
	AppliedAt   string `json:"applied_at"`
	ConfigPath  string `json:"config_path"`
	PostCheckOK bool   `json:"post_check_ok"`
	ReloadOK    bool   `json:"reload_ok"`
	// RemoveToken is the single-use token blueprint_remove must present later; it has to be
	// returned to the client, otherwise remove is unreachable forever.
	RemoveToken string `json:"remove_token"`
}

func registerApplyTool(server *mcp.Server, a *app) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "blueprint_apply",
		Description: "经确认令牌应用蓝图:写入渲染配置、执行 post_check 校验、reload 服务。失败自动逆序回滚。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name":          {Type: "string", Description: "蓝图 id,如 nginx-vhost。"},
				"plan_id":       {Type: "string", Description: "blueprint_render 返回的 plan_id。"},
				"confirm_token": {Type: "string", Description: "blueprint_render 返回的单次有效确认令牌。"},
			},
			Required: []string{"name", "plan_id", "confirm_token"},
		},
		Annotations: destructiveAnnotations(),
	}, handleApply(a))
}

// handleApply is the MCP entry for blueprint_apply: the decision logic and audit both
// live in applyOnce; this only shapes the outcome into an MCP result (the UI subcommand
// reuses applyOnce).
func handleApply(a *app) func(context.Context, *mcp.CallToolRequest, applyIn) (*mcp.CallToolResult, any, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in applyIn) (*mcp.CallToolResult, any, error) {
		out, _, outcome, cause := applyOnce(ctx, a, in)
		if outcome != "success" {
			if cause == nil {
				cause = fmt.Errorf("apply 结果序列化失败")
			}
			return toolError(cause), nil, nil
		}
		return jsonResult(out), nil, nil
	}
}

// applyOnce is the decision + audit choke point body of blueprint_apply: it hands the
// decision to applyImpl and only guarantees "exactly one chain entry per call". The audit
// is written beyond the final step too — rejection paths (plan/token/allowlist gates)
// are traces the operator needs to review, and dropping them would leave the agent an
// untraceable trial path. args carries only name / plan_id / target (on success or after
// write); the confirm_token value and rendered content (which may hold secret references)
// never enter the chain.
//
// The UI subcommand and the MCP handler share this function, so their audit accounting
// (one entry per call, vocabulary limited to success/denied/error) cannot drift.
func applyOnce(ctx context.Context, a *app, in applyIn) (applyOut, string, string, error) {
	out, target, outcome, cause := applyImpl(ctx, a, in)
	args := map[string]any{"name": in.Name, "plan_id": in.PlanID}
	if target != "" {
		args["target"] = target
	}
	recordAudit("blueprint_apply", outcome, args, cause)
	return out, target, outcome, cause
}

// applyImpl decides the outcome of one apply and returns (result, target path once the
// write flow was entered, outcome token, cause). Rejection gates are always denied;
// write/post_check/reload/rollback faults are error. Returns business facts only — no
// audit, no MCP result shape.
func applyImpl(ctx context.Context, a *app, in applyIn) (applyOut, string, string, error) {
	plan, ok := a.plans.get(in.PlanID)
	if !ok {
		err := fmt.Errorf("plan %q 不存在(先 blueprint_render)", in.PlanID)
		return applyOut{}, "", "denied", err
	}

	// Anti-reuse: name must match the blueprint recorded in the plan.
	if plan.Name != in.Name {
		err := fmt.Errorf("plan %q 属于蓝图 %q,与入参 %q 不匹配", in.PlanID, plan.Name, in.Name)
		return applyOut{}, "", "denied", err
	}

	// confirm_token check (a pass consumes it; single use). First compare the supplied
	// token against the real token render stored: VerifyConfirmToken only checks
	// "non-empty / plan_id matches / unused / not expired" and does not hold the real
	// token, so the caller must match the token strings first.
	if plan.Token.Token == "" {
		err := fmt.Errorf("plan %q 无关联确认令牌(render 异常)", in.PlanID)
		return applyOut{}, "", "denied", err
	}
	if in.ConfirmToken != plan.Token.Token {
		err := fmt.Errorf("confirm_token 与 plan %q 不匹配", in.PlanID)
		return applyOut{}, "", "denied", err
	}
	if err := confirmation.VerifyConfirmToken(in.PlanID, confirmation.ConfirmToken{
		Token:     in.ConfirmToken,
		SubjectID: in.PlanID,
		Expires:   plan.Token.Expires,
	}); err != nil {
		return applyOut{}, "", "denied", err
	}

	// Target path allowlist (defence in depth against a tampered plan store). Beyond the
	// lexical prefix, symlinks must be resolved to confirm the real path is still inside
	// the allowlist — otherwise a symlink under outputDirs pointing at a sensitive file
	// like /etc/shadow passes the lexical check while the write lands outside.
	if !validateOutputPath(a.outputDirs, plan.Target) {
		err := fmt.Errorf("目标路径 %q 越出允许目录白名单", plan.Target)
		return applyOut{}, "", "denied", err
	}
	if err := validateOutputPathResolved(a.outputDirs, plan.Target); err != nil {
		return applyOut{}, "", "denied", err
	}

	cb, ok := a.reg.get(in.Name)
	if !ok {
		err := fmt.Errorf("blueprint %q 不存在", in.Name)
		return applyOut{}, "", "denied", err
	}

	hadOld := false
	var oldContent []byte
	if data, err := os.ReadFile(plan.Target); err == nil {
		hadOld = true
		oldContent = data
	}
	if err := os.MkdirAll(filepath.Dir(plan.Target), 0o755); err != nil {
		return applyOut{}, plan.Target, "error", fmt.Errorf("创建目标目录失败: %v", err)
	}
	if err := os.WriteFile(plan.Target, []byte(plan.Rendered), 0o644); err != nil {
		return applyOut{}, plan.Target, "error", fmt.Errorf("写入配置失败: %v", err)
	}

	// rollback closure: on failure restore the old snapshot or delete the new file. A
	// rollback error must not be swallowed with `_ =` — it has to reach the caller, or the
	// "config already broken and rollback failed too" disaster would pass silently.
	var rollbackErr error
	rollback := func() {
		if hadOld {
			if err := os.WriteFile(plan.Target, oldContent, 0o644); err != nil {
				rollbackErr = fmt.Errorf("回滚恢复旧文件失败: %w", err)
			}
		} else {
			if err := os.Remove(plan.Target); err != nil && !os.IsNotExist(err) {
				rollbackErr = fmt.Errorf("回滚删除新文件失败: %w", err)
			}
		}
	}

	// post_check (only when the script is non-empty). params comes from plan.Params;
	// inline {param} placeholders are rendered and argv is dispatched directly (no shell).
	if cb.postCheckCmd != "" {
		if err := runPostCheck(ctx, a, cb.postCheckCmd, plan.Params); err != nil {
			rollback()
			if rollbackErr != nil {
				wrapped := fmt.Errorf("post_check 失败(已回滚): %v; 回滚错误: %v", err, rollbackErr)
				return applyOut{}, plan.Target, "error", wrapped
			}
			return applyOut{}, plan.Target, "error", fmt.Errorf("post_check 失败(已回滚): %v", err)
		}
	}

	if err := runReload(ctx, a, cb.Blueprint.ReloadService); err != nil {
		rollback()
		if rollbackErr != nil {
			wrapped := fmt.Errorf("reload 失败(已回滚): %v; 回滚错误: %v", err, rollbackErr)
			return applyOut{}, plan.Target, "error", wrapped
		}
		return applyOut{}, plan.Target, "error", fmt.Errorf("reload 失败(已回滚): %v", err)
	}

	// Success: generate the remove confirmation token for this plan and write it back to
	// the plan store (apply is the only producer of remove tokens; remove compares for the
	// stored RemoveToken), and set the Applied flag that handleRemove reads as "applied".
	plan.RemoveToken = confirmation.GenerateConfirmToken("remove:" + in.Name)
	plan.Applied = true
	a.plans.put(in.PlanID, plan)

	out := applyOut{
		TxID:        "(v1-direct)",
		AppliedAt:   time.Now().UTC().Format(time.RFC3339),
		ConfigPath:  plan.Target,
		PostCheckOK: true,
		ReloadOK:    true,
		RemoveToken: plan.RemoveToken.Token,
	}
	// applyOut is all scalar fields, so serialization cannot really fail; the probe is
	// kept only so a theoretical fault still audits as error.
	if _, err := json.Marshal(out); err != nil {
		return applyOut{}, plan.Target, "error", err
	}
	return out, plan.Target, "success", nil
}

// runPostCheck executes a blueprint post_check command sequence.
//
// post_check never goes through a shell interpreter: static scanning cannot exhaust shell
// semantics, and `evil=$(whoami); $evil` or `sudo whoami` still get through. Instead it
// dispatches **argv directly per line**:
//
//   - each line is one command; the first token is the command name and must be in
//     PostCheckAllowCommands, anything else rejects the whole script;
//   - quoteSplit does quote-aware tokenization, then **tokenize first and render `{param}`
//     placeholders per token after**, then dispatch the whole argv (execCmd). The order
//     matters: if substitution came before tokenization, a value with spaces (e.g.
//     domain = "a b") would split into several argv tokens, equivalent to parameter
//     injection; per-token substitution keeps a value inside its own single token.
//     Variable expansion, command substitution, pipes, redirects and sudo escalation all
//     remain impossible;
//   - the allowlist check runs on the **post-substitution** argv[0] (so a parameter value
//     cannot change the command name itself);
//   - `#` comment lines and blank lines are skipped; any non-zero exit fails the whole run;
//   - trade-off: the capability narrows from "arbitrary shell" to "allowlisted command
//     sequence", which the security boundary requires.
func runPostCheck(ctx context.Context, a *app, script string, params map[string]any) error {
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		argv, err := quoteSplit(line)
		if err != nil {
			return fmt.Errorf("post_check 行解析失败 %q: %w", line, err)
		}
		for i, tok := range argv {
			argv[i] = renderPostCheckToken(tok, params)
		}
		if len(argv) == 0 {
			continue
		}
		base := filepath.Base(argv[0])
		if !shellpolicy.IsPostCheckAllowed(base) {
			return fmt.Errorf("post_check 命令 %q 不在白名单", base)
		}
		runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if _, err := a.execCmd(runCtx, argv[0], argv[1:]...); err != nil {
			cancel()
			return fmt.Errorf("post_check 命令 %q 失败: %w", base, err)
		}
		cancel()
	}
	return nil
}

// renderPostCheckToken substitutes the `{param}` placeholders inside one argv token with
// params values (same convention as output_path_template); an absent param is left as a
// literal so command semantics cannot change silently. Substitution happens after
// tokenization, so spaces in a value never create new tokens.
func renderPostCheckToken(tok string, params map[string]any) string {
	for k, v := range params {
		s, ok := v.(string)
		if !ok {
			continue
		}
		tok = strings.ReplaceAll(tok, "{"+k+"}", s)
	}
	return tok
}

// quoteSplit does quote-aware argv tokenization (no shell): splits on whitespace, and a
// double-quoted `"..."` or single-quoted run becomes one element with no escaping or
// expansion.
func quoteSplit(line string) ([]string, error) {
	var argv []string
	var cur []rune
	inQuote := rune(0) // 0 = no quote; '"' = double; '\'' = single
	flush := func() {
		if len(cur) > 0 {
			argv = append(argv, string(cur))
			cur = cur[:0]
		}
	}
	for _, r := range line {
		switch {
		case inQuote != 0:
			if r == inQuote {
				inQuote = 0
			} else {
				cur = append(cur, r)
			}
		case r == '"' || r == '\'':
			inQuote = r
		case r == ' ' || r == '\t':
			flush()
		default:
			cur = append(cur, r)
		}
	}
	if inQuote != 0 {
		return nil, fmt.Errorf("未闭合引号 %q", string(inQuote))
	}
	flush()
	return argv, nil
}

// runReload reloads a service via systemctl restart (30s timeout) through the a.execCmd
// seam. The reload service name must be in policy's ReloadServices allowlist
// (app.reloadSvcs) so the agent cannot reload arbitrary systemd units through a blueprint.
func runReload(ctx context.Context, a *app, svc string) error {
	if !containsStr(a.reloadSvcs, svc) {
		return fmt.Errorf("reload 服务 %q 不在白名单", svc)
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := a.execCmd(runCtx, "systemctl", "restart", svc); err != nil {
		return err
	}
	return nil
}

func containsStr(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

// validateOutputPathResolved is the symlink-escape gate, covering both the directory and
// the target file itself:
//
// validateOutputPath only does a lexical prefix check — a symlink under outputDirs that
// points outside the allowlist (e.g. at the directory holding /etc/shadow) passes
// lexically while the real write lands outside. This function resolves the target's
// **parent directory** to its real path (EvalSymlinks) and checks the result still sits
// under some resolved outputDir prefix; otherwise it rejects.
//
// The target file itself may not exist yet (before apply), so the parent is resolved;
// but when it **does** exist it must be Lstat-checked: a clean parent does not prove the
// file is not a symlink out of the allowlist — os.WriteFile follows symlinks on write,
// and os.Remove only unlinks the link and leaves the real target. So symlink targets
// are never followed.
func validateOutputPathResolved(outputDirs []string, target string) error {
	if fi, err := os.Lstat(target); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("目标文件 %q 本身为符号链接,拒绝跟随(防写入/删除落到白名单外)", target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查目标文件符号链接失败: %w", err)
	}
	realParent, err := filepath.EvalSymlinks(filepath.Dir(target))
	if err != nil {
		return fmt.Errorf("解析目标目录符号链接失败: %w", err)
	}
	for _, dir := range outputDirs {
		realDir, err := filepath.EvalSymlinks(dir)
		if err != nil {
			continue // this allowlisted dir may not exist yet; skip it
		}
		if realParent == realDir || strings.HasPrefix(realParent, realDir+"/") {
			return nil
		}
	}
	return fmt.Errorf("目标目录 %q 解析为 %q,越出允许目录白名单(符号链接逃逸被拒)", target, realParent)
}
