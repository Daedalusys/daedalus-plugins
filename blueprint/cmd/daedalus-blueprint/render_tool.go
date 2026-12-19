package main

// render_tool.go — the blueprint_render tool.
//
// Flow: schema validation → plaintext secret detection → path template {param}
// substitution → target path escape check → config template render (missingkey=error) →
// line diff → plan_id + confirm_token → return and store the plan in the in-process plan
// store for apply/status.
// Each call writes exactly one audit entry at the handleRender choke point (input
// summary only; rendered content and parameter values never enter the chain).
//
// nginx `$var` caveat: Go text/template only treats `{{…}}` as an action, so `$host`,
// postgres `$$` dollar-quoting and `$1` back-references are not variables and survive
// missingkey=error verbatim — no `$` escaping is needed in the render layer.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/blueprint"
	"github.com/Daedalusys/daedalus-sdk/confirmation"
)

type renderIn struct {
	Name   string `json:"name" jsonschema:"蓝图 id。"`
	Params any    `json:"params" jsonschema:"蓝图参数对象(键与 schema.json 字段对应)。"`
}

type renderOut struct {
	PlanID          string   `json:"plan_id"`
	RenderedContent string   `json:"rendered_content"`
	Diff            string   `json:"diff"`
	Warnings        []string `json:"warnings"`
	TargetPath      string   `json:"target_path"`
	ConfirmToken    string   `json:"confirm_token"`
}

func registerRenderTool(server *mcp.Server, a *app) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "blueprint_render",
		Description: "渲染蓝图参数为配置文件文本并预览差异。不写盘，返回 plan_id + rendered_content + diff + confirm_token 供后续 blueprint_apply 引用。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name": {Type: "string", Description: "蓝图 id,如 nginx-vhost。"},
				"params": {
					Type:        "object",
					Description: "蓝图参数对象(键与对应 schema.json 字段一致)。",
				},
			},
			Required: []string{"name", "params"},
		},
		Annotations: readOnlyAnnotations(),
	}, handleRender(a))
}

// handleRender is the MCP entry for blueprint_render: the decision logic and audit
// both live in renderOnce; this only shapes the outcome into an MCP result (the UI
// subcommand reuses renderOnce, not this function).
func handleRender(a *app) func(context.Context, *mcp.CallToolRequest, renderIn) (*mcp.CallToolResult, any, error) {
	return func(_ context.Context, _ *mcp.CallToolRequest, in renderIn) (*mcp.CallToolResult, any, error) {
		out, outcome, cause := renderOnce(a, in)
		if outcome != "success" {
			if cause == nil {
				cause = fmt.Errorf("渲染结果序列化失败")
			}
			return toolError(cause), nil, nil
		}
		return jsonResult(out), nil, nil
	}
}

// renderOnce is the decision + audit choke point body of blueprint_render: exactly one
// chain entry per call. args records only the input summary (name, plus plan_id and the
// "confirm needed" fact on success); rendered content and parameter values — which may
// embed secret:// references or sensitive input — never enter the chain.
// Input / schema / allowlist / template validation rejections record denied, a
// serialization fault records error.
//
// The UI subcommand and the MCP handler share this function, so their audit
// accounting cannot drift.
func renderOnce(a *app, in renderIn) (renderOut, string, error) {
	out, outcome, cause := planBlueprint(a, in)
	args := map[string]any{"name": in.Name}
	if outcome == "success" {
		args["plan_id"] = out.PlanID
		args["confirm_required"] = true
	}
	recordAudit("blueprint_render", outcome, args, cause)
	return out, outcome, cause
}

// planBlueprint is render's pure business core: validate → path → template render →
// line diff → generate plan_id/confirm_token and store the plan. No audit, no MCP shape.
func planBlueprint(a *app, in renderIn) (renderOut, string, error) {
	cb, ok := a.reg.get(in.Name)
	if !ok {
		return renderOut{}, "denied", fmt.Errorf("blueprint %q 不存在", in.Name)
	}
	params, err := normalizeParams(in.Params)
	if err != nil {
		return renderOut{}, "denied", fmt.Errorf("params 解析失败: %v", err)
	}

	// Plaintext secret check (fail-closed, before schema: a security-meaning failure
	// outranks a format-detail failure, so a plaintext password is refused here even if it
	// somehow passes the schema pattern).
	if err := detectPlaintextSecrets(params); err != nil {
		return renderOut{}, "denied", err
	}

	if cb.schemaResolved != nil {
		if err := cb.schemaResolved.Validate(params); err != nil {
			return renderOut{}, "denied", fmt.Errorf("params 校验失败: %v", err)
		}
	}

	data := fillTemplateData(cb.schemaResolved, params)

	target, err := renderPath(cb.Blueprint.OutputPathTmpl, data)
	if err != nil {
		return renderOut{}, "denied", err
	}
	if !validateOutputPath(a.outputDirs, target) {
		return renderOut{}, "denied", fmt.Errorf("目标路径 %q 越出允许目录白名单 (%s)", target, strings.Join(a.outputDirs, ", "))
	}

	var buf bytes.Buffer
	if err := cb.template.Execute(&buf, data); err != nil {
		return renderOut{}, "denied", fmt.Errorf("模板渲染失败: %v", err)
	}
	rendered := buf.String()

	diff := ""
	if existing, err := os.ReadFile(target); err == nil {
		diff = lineDiff(string(existing), rendered)
	}

	planID := newPlanID()
	tok := confirmation.GenerateConfirmToken(planID)

	a.plans.put(planID, renderedPlan{
		Name:     in.Name,
		Params:   data,
		Rendered: rendered,
		Target:   target,
		Token:    tok,
	})

	out := renderOut{
		PlanID:          planID,
		RenderedContent: rendered,
		Diff:            diff,
		Warnings:        nil,
		TargetPath:      target,
		ConfirmToken:    tok.Token,
	}
	// renderOut is all string fields, so serialization cannot really fail; the probe is
	// kept only so a theoretical fault still audits as error rather than success.
	if _, err := json.Marshal(out); err != nil {
		return renderOut{}, "error", err
	}
	return out, "success", nil
}

// normalizeParams turns arbitrary JSON input into map[string]any: params arrives as any,
// so it is normalized via a JSON round-trip here and forced to object shape (arrays and
// scalars are rejected).
func normalizeParams(v any) (map[string]any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("序列化失败: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("params 必须是 JSON 对象: %w", err)
	}
	return m, nil
}

// detectPlaintextSecrets walks params and rejects plaintext secrets:
//   - a value starting with secret:// → blueprint.ValidateSecretRef checks the format;
//   - a password-class key whose value is a string not starting with secret:// → reject.
//
// Plaintext never enters the rendered result or audit args; secret:// references pass
// through (resolution is deferred to apply, and apply likewise never audits plaintext).
func detectPlaintextSecrets(params map[string]any) error {
	var problems []string
	for k, v := range params {
		s, isStr := v.(string)
		if !isStr {
			continue
		}
		if strings.HasPrefix(s, "secret://") {
			if err := blueprint.ValidateSecretRef(s); err != nil {
				return err // a malformed reference is an error in itself (the format line of defence).
			}
			continue
		}
		if isPasswordClassKey(k) {
			problems = append(problems, fmt.Sprintf("字段 %q 提供了明文值(仅接受 secret:// 引用,明文拒绝)", k))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("明文 secret 被拒绝: %s", strings.Join(problems, "; "))
	}
	return nil
}

func isPasswordClassKey(k string) bool {
	lk := strings.ToLower(k)
	for _, kw := range []string{"password", "passwd", "pwd", "secret", "token", "key", "credential"} {
		if strings.Contains(lk, kw) {
			return true
		}
	}
	return false
}

// renderPath substitutes the {param} placeholders in OutputPathTmpl from data; a "{"
// left over after substitution (the template referenced an absent param) is an error
// (fail-closed: never produce an unreliable path).
func renderPath(tmpl string, data map[string]any) (string, error) {
	out := tmpl
	for {
		start := strings.IndexByte(out, '{')
		if start < 0 {
			break
		}
		end := strings.IndexByte(out[start+1:], '}')
		if end < 0 {
			return "", fmt.Errorf("路径模板含未闭合占位符: %q", tmpl)
		}
		end += start + 1
		name := out[start+1 : end]
		if name == "" {
			return "", fmt.Errorf("路径模板含空占位符: %q", tmpl)
		}
		val, ok := data[name]
		if !ok {
			return "", fmt.Errorf("路径模板占位符 {%s} 无对应参数", name)
		}
		out = out[:start] + fmt.Sprintf("%v", val) + out[end+1:]
	}
	return out, nil
}
