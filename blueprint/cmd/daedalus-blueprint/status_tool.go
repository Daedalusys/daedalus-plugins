package main

// status_tool.go — the blueprint_status / blueprint_remove tools.
//
// blueprint_status is a read-only deployment query (target path existence, first 12 hex
// chars of the content sha256, active plan count) with no side effects and no child
// process. blueprint_remove deletes the config after the confirm token, reloads via the
// a.execCmd seam, writes exactly one audit entry per call (success/denied/error all go
// through recordAudit), and returns {removed, config_path}.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/confirmation"
)

// statusGlobPattern turns the filename part of output_path_template into a match
// pattern: each `{param}` placeholder becomes `*` and the rest is kept, so
// filepath.Match can approximate "is this blueprint installed" (with no parameter
// context available, only the filename pattern can be matched).
func statusGlobPattern(tmpl string) string {
	base := filepath.Base(tmpl)
	var b strings.Builder
	inPlaceholder := false
	for _, r := range base {
		switch {
		case r == '{':
			inPlaceholder = true
		case r == '}':
			if inPlaceholder {
				b.WriteRune('*')
				inPlaceholder = false
			}
		default:
			if !inPlaceholder {
				b.WriteRune(r)
			}
		}
	}
	// An unclosed `{` swallows its content without producing `*`, so the pattern only
	// matches the literal remainder — with a malformed template we prefer a miss to a
	// false positive.
	return b.String()
}

type statusIn struct {
	Name string `json:"name" jsonschema:"蓝图 id,如 nginx-vhost。"`
}

type statusOut struct {
	Name        string `json:"name"`
	TargetPath  string `json:"target_path"`
	Installed   bool   `json:"installed"`
	ContentHash string `json:"content_hash"` // first 12 chars of sha256; empty when not installed
	ActivePlans int    `json:"active_plans"` // active plan count for this blueprint in the plan store
}

type removeIn struct {
	Name         string `json:"name" jsonschema:"蓝图 id,如 nginx-vhost。"`
	PlanID       string `json:"plan_id" jsonschema:"先前 blueprint_apply 的 plan_id(该 plan 必须已应用)。"`
	ConfirmToken string `json:"confirm_token" jsonschema:"针对 remove:<name> 的单次有效确认令牌。"`
}

type removeOut struct {
	Removed    bool   `json:"removed"`
	ConfigPath string `json:"config_path"`
}

func registerStatusTool(server *mcp.Server, a *app) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "blueprint_status",
		Description: "查询蓝图当前部署状态:目标路径存在性、内容哈希、活动计划数。只读。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name": {Type: "string", Description: "蓝图 id,如 nginx-vhost。"},
			},
			Required: []string{"name"},
		},
		Annotations: readOnlyAnnotations(),
	}, handleStatus(a))
}

// handleStatus is the audit entry for blueprint_status: an unknown blueprint name is an
// input validation rejection (denied), a serialization fault is error, the rest success.
// args records only the input name; read failures during the directory scan are
// tolerated silently and never reach the chain.
func handleStatus(a *app) func(context.Context, *mcp.CallToolRequest, statusIn) (*mcp.CallToolResult, any, error) {
	return func(_ context.Context, _ *mcp.CallToolRequest, in statusIn) (*mcp.CallToolResult, any, error) {
		res, outcome, cause := statusResult(a, in)
		recordAudit("blueprint_status", outcome, map[string]any{"name": in.Name}, cause)
		return res, nil, nil
	}
}

func statusResult(a *app, in statusIn) (*mcp.CallToolResult, string, error) {
	cb, ok := a.reg.get(in.Name)
	if !ok {
		err := fmt.Errorf("blueprint %q 不存在", in.Name)
		return toolError(err), "denied", err
	}

	// No parameter context is available to substitute {param}, so the template filename's
	// `{...}` placeholders become `*` wildcards matched against the outputDirs filenames;
	// a hit rewrites targetPath to the real file. **Only entries matching the template
	// filename count** — the old "any file in any dir" check misreported unrelated configs
	// in the same dir (other domains' vhosts, redis.acl, ...) as this blueprint installed.
	// ReadDir is ordered by filename, so the first hit is stable.
	pattern := statusGlobPattern(cb.Blueprint.OutputPathTmpl)
	targetPath := cb.Blueprint.OutputPathTmpl
	installed := false
	contentHash := ""
scan:
	for _, dir := range a.outputDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ok, err := filepath.Match(pattern, e.Name())
			if err != nil || !ok {
				continue
			}
			full := filepath.Join(dir, e.Name())
			data, err := os.ReadFile(full)
			if err != nil {
				continue
			}
			installed = true
			sum := sha256.Sum256(data)
			contentHash = hex.EncodeToString(sum[:])[:12]
			targetPath = full
			break scan
		}
	}

	activePlans := a.plans.countByName(in.Name)
	out := statusOut{
		Name:        in.Name,
		TargetPath:  targetPath,
		Installed:   installed,
		ContentHash: contentHash,
		ActivePlans: activePlans,
	}
	res := jsonResult(out)
	if res.IsError {
		return res, "error", nil
	}
	return res, "success", nil
}

func registerRemoveTool(server *mcp.Server, a *app) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "blueprint_remove",
		Description: "经确认令牌删除已应用的蓝图配置并 reload 服务。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name":          {Type: "string", Description: "蓝图 id,如 nginx-vhost。"},
				"plan_id":       {Type: "string", Description: "可选 plan_id。"},
				"confirm_token": {Type: "string", Description: "针对 remove:<name> 的单次有效确认令牌。"},
			},
			Required: []string{"name", "plan_id", "confirm_token"},
		},
		Annotations: destructiveAnnotations(),
	}, handleRemove(a))
}

// handleRemove is the audit choke point for the remove tool: exactly one entry per call.
// removeResult decides the outcome, and success/denied/error all land via recordAudit
// (no separate legacy "ok" entry; the whole repo's outcome vocabulary is these three).
// args records only name / plan_id / the deleted config path; the confirm_token value
// never enters the chain.
func handleRemove(a *app) func(context.Context, *mcp.CallToolRequest, removeIn) (*mcp.CallToolResult, any, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in removeIn) (*mcp.CallToolResult, any, error) {
		res, configPath, outcome, cause := removeResult(ctx, a, in)
		args := map[string]any{"name": in.Name, "plan_id": in.PlanID}
		if configPath != "" {
			args["config_path"] = configPath
		}
		recordAudit("blueprint_remove", outcome, args, cause)
		return res, nil, nil
	}
}

// removeResult decides the outcome of a remove call: plan / token gate rejections return
// denied, delete or reload execution faults return error, the completion path returns success.
func removeResult(ctx context.Context, a *app, in removeIn) (*mcp.CallToolResult, string, string, error) {
	// configPath enters the audit only once the plan is known (after the rejection gates),
	// so a rejected call never records a path that never existed.
	configPath := ""
	cb, ok := a.reg.get(in.Name)
	if !ok {
		err := fmt.Errorf("blueprint %q 不存在", in.Name)
		return toolError(err), "", "denied", err
	}

	// remove must reference a **successfully applied** plan, and confirm_token must match
	// the RemoveToken generated at apply time and stored in the plan store **verbatim**
	// (any non-empty string no longer passes); the token is consumed by
	// VerifyConfirmToken (single use, replay protection).
	if in.PlanID == "" {
		err := fmt.Errorf("remove 必须提供 plan_id(先前 blueprint_apply 的 plan)")
		return toolError(err), "", "denied", err
	}
	plan, ok := a.plans.get(in.PlanID)
	if !ok {
		err := fmt.Errorf("plan %q 不存在(先 blueprint_render + apply)", in.PlanID)
		return toolError(err), "", "denied", err
	}
	if plan.Name != in.Name {
		err := fmt.Errorf("plan %q 属于蓝图 %q,与入参 %q 不匹配", in.PlanID, plan.Name, in.Name)
		return toolError(err), "", "denied", err
	}
	configPath = plan.Target
	// Check the plan was applied successfully (the Applied flag set on apply success);
	// do not probe with VerifyConfirmToken — that would consume an unused apply token.
	if !plan.Applied {
		err := fmt.Errorf("plan %q 尚未应用(需先 blueprint_apply)", in.PlanID)
		return toolError(err), "", "denied", err
	}
	// RemoveToken must exist (generated on apply success).
	if plan.RemoveToken.Token == "" {
		err := fmt.Errorf("plan %q 无 remove 令牌(apply 未完成或 plan 过期)", in.PlanID)
		return toolError(err), "", "denied", err
	}
	if in.ConfirmToken != plan.RemoveToken.Token {
		err := fmt.Errorf("confirm_token 与 plan %q 的 remove 令牌不匹配", in.PlanID)
		return toolError(err), "", "denied", err
	}
	if err := confirmation.VerifyConfirmToken("remove:"+in.Name, confirmation.ConfirmToken{
		Token:     in.ConfirmToken,
		SubjectID: "remove:" + in.Name,
		Expires:   plan.RemoveToken.Expires,
	}); err != nil {
		return toolError(err), "", "denied", err
	}

	// Only delete plan.Target. Deleting carries the same risk as writing: beyond the
	// lexical prefix gate it must go through the same validateOutputPathResolved (parent
	// resolution + symlink check on the target itself) — otherwise a symlink target would
	// only lose the link while the real file outside the allowlist survives, and the audit
	// would record "removed".
	if validateOutputPath(a.outputDirs, plan.Target) && validateOutputPathResolved(a.outputDirs, plan.Target) == nil {
		if err := os.Remove(plan.Target); err == nil {
			if err := runReload(ctx, a, cb.Blueprint.ReloadService); err != nil {
				reloadErr := fmt.Errorf("remove 后 reload 失败: %v", err)
				return toolError(reloadErr), configPath, "error", reloadErr
			}
			out := removeOut{Removed: true, ConfigPath: configPath}
			res := jsonResult(out)
			if res.IsError {
				return res, configPath, "error", fmt.Errorf("序列化 remove 结果失败")
			}
			return res, configPath, "success", nil
		}
	}
	err := fmt.Errorf("蓝图 %q 目标文件不存在或不可删除", in.Name)
	return toolError(err), configPath, "error", err
}
