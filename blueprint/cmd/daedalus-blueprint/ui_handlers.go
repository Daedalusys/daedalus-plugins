package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/confirmation"
)

// handleIndex 渲染整页。?view=render&name=<id> 直接进预览表单(列表按钮走
// 这个地址,服务端生成 schema 表单,无需前端再拉一次 schema)。
func (s *uiServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	data := s.baseData()
	switch r.URL.Query().Get("view") {
	case "render":
		data.Active = "render"
		if name := r.URL.Query().Get("name"); name != "" {
			s.fillRenderForm(&data, name, nil)
		}
	case "apply":
		data.Active = "apply"
	default:
		data.Active = "list"
	}
	s.renderFull(w, data)
}

// baseData 组装列表页数据。
//
// "管理的资源"列的数据来源(一次性决定):blueprint_list 不返回资源路径,故
// 逐条调用 blueprint_inspect 的等价纯函数 blueprintDetailOf 取
// output_path_template + reload_service。6 条的成本可忽略;单条取不到只让该行
// 显示 "—",绝不让整页 500。
func (s *uiServer) baseData() pageData {
	data := pageData{Bind: s.addr, Render: renderView{NeedPick: true}, Apply: applyView{Empty: true}}
	for _, sum := range blueprintSummaries(s.app) {
		row := uiRow{
			ID:          sum.ID,
			DisplayName: sum.DisplayName,
			Category:    sum.Category,
			Description: sum.Description,
		}
		if detail, ok := s.detailOf(s.app, sum.ID); ok {
			row.OutputPath = detail.OutputPathTemplate
			row.Reload = detail.ReloadService
		}
		data.Blueprints = append(data.Blueprints, row)
	}
	return data
}

// fillRenderForm 按蓝图 schema 生成表单(可带已填值回填)。ok=false 表示
// 蓝图不存在,视图退化为提示。
func (s *uiServer) fillRenderForm(data *pageData, name string, values map[string]string) bool {
	cb, ok := s.app.reg.get(name)
	if !ok {
		data.Render = renderView{NeedPick: true, ErrorMsg: fmt.Sprintf("蓝图 %q 不存在", name)}
		return false
	}
	data.Render = renderView{
		Blueprint: name,
		Display:   cb.Blueprint.DisplayName,
		Reload:    cb.Blueprint.ReloadService,
		Fields:    buildFields(cb, values),
	}
	return true
}

// handleRender 处理 POST /api/render:表单原值(全是字符串)→ 按 schema 归一化
// → renderOnce(与 MCP 共用业务与审计)→ 返回 render + apply 两段片段。
//
// 渲染失败一律 HTTP 200 + 片段(片段里 role="alert" 显示原因,表单保留用户
// 已填的值)——失败态不清空表单是设计稿的明确约定。
func (s *uiServer) handleRender(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeRenderRequest(w, r)
	if !ok {
		return
	}
	data := s.baseData()
	data.Active = "render"
	if !s.fillRenderForm(&data, req.Name, req.Params) {
		s.writeFragments(w, http.StatusOK, data, "render", "apply")
		return
	}
	cb, _ := s.app.reg.get(req.Name)
	params, err := coerceParams(cb, req.Params)
	if err != nil {
		data.Render.ErrorMsg = err.Error()
		s.writeFragments(w, http.StatusOK, data, "render", "apply")
		return
	}
	out, _, cause := renderOnce(s.app, renderIn{Name: req.Name, Params: params})
	if cause != nil {
		data.Render.ErrorMsg = cause.Error()
		s.writeFragments(w, http.StatusOK, data, "render", "apply")
		return
	}
	expires := s.planExpiry(out.PlanID)
	diff, added, removed, newFile := previewDiff(out)
	data.Render.Preview = &renderPreview{
		PlanID:          out.PlanID,
		TargetPath:      out.TargetPath,
		RenderedContent: out.RenderedContent,
		Diff:            diff,
		Added:           added,
		Removed:         removed,
		NewFile:         newFile,
		Warnings:        out.Warnings,
		ConfirmToken:    out.ConfirmToken,
		ExpiresAt:       formatExpiry(expires),
	}
	data.Apply = newApplyView(cb, req.Name, out.PlanID, out.ConfirmToken, out.TargetPath, expires, time.Now())
	data.Apply.CanApply = !data.Apply.Expired
	s.writeFragments(w, http.StatusOK, data, "render", "apply")
}

// handleApply 处理 POST /api/apply。
//
// 过期由服务端判:plan store 里的 Token.Expires 是 render 时
// confirmation.GenerateConfirmToken 记下的 now+15m,浏览器自报的任何时间都不采信。
func (s *uiServer) handleApply(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		PlanID       string `json:"plan_id"`
		ConfirmToken string `json:"confirm_token"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writePlain(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	data := s.baseData()
	data.Active = "apply"

	cb, ok := s.app.reg.get(req.Name)
	if !ok {
		data.Apply = applyView{Blueprint: req.Name, ErrorMsg: fmt.Sprintf("蓝图 %q 不存在", req.Name)}
		s.writeFragments(w, http.StatusForbidden, data, "apply")
		return
	}
	plan, ok := s.app.plans.get(req.PlanID)
	if !ok {
		// 进程内 plan store 重启即失效(与 SDK 令牌登记表语义一致,fail-closed)。
		data.Apply = applyView{
			Blueprint: req.Name, Display: cb.Blueprint.DisplayName,
			Reload:   cb.Blueprint.ReloadService,
			ErrorMsg: "计划不存在或已失效(服务重启后计划即作废),请回到预览重新渲染",
		}
		s.writeFragments(w, http.StatusForbidden, data, "apply")
		return
	}
	// 目标路径与过期时刻都以 plan store 为准(不采信表单回传的任何一项)。
	view := newApplyView(cb, req.Name, req.PlanID, req.ConfirmToken, plan.Target, plan.Token.Expires, time.Now())
	// apply 前再核一次有效期:过期不给"带滚动提示的失败",而是明确 403 +
	// 让操作员回预览页重新渲染。
	if view.Expired {
		view.ErrorMsg = "令牌已过期，请回到预览重新渲染"
		data.Apply = view
		s.writeFragments(w, http.StatusForbidden, data, "apply")
		return
	}

	out, _, outcome, cause := applyOnce(r.Context(), s.app, applyIn{
		Name:         req.Name,
		PlanID:       req.PlanID,
		ConfirmToken: req.ConfirmToken,
	})
	status := http.StatusOK
	if outcome != "success" {
		status = http.StatusForbidden // denied:令牌/plan/白名单拒绝
		if outcome == "error" {
			status = http.StatusOK // 执行故障(已回滚):页面要展示回滚结论
		}
		view.ErrorMsg = cause.Error()
		view.RolledBack = strings.Contains(view.ErrorMsg, "已回滚")
		data.Apply = view
		s.writeFragments(w, status, data, "apply")
		return
	}
	// 成功后令牌已被消费:片段里不再回填 confirm_token,按钮也不可再点。
	view.Result = &applyResultView{
		TxID:        out.TxID,
		AppliedAt:   out.AppliedAt,
		ConfigPath:  out.ConfigPath,
		PostCheckOK: out.PostCheckOK,
		ReloadOK:    out.ReloadOK,
		HasRemove:   out.RemoveToken != "",
	}
	view.TargetPath = out.ConfigPath
	data.Apply = view
	s.writeFragments(w, http.StatusOK, data, "apply")
}

// newApplyView 组装应用视图的非秘密上下文。token 只供模板渲染进 hidden 字段;
// 过期判定与展示时刻都由服务端算(expires 来自 render 时签发的令牌记录)。
func newApplyView(cb *compiledBlueprint, name, planID, token, target string, expires int64, now time.Time) applyView {
	v := applyView{
		Blueprint:    name,
		Display:      cb.Blueprint.DisplayName,
		TargetPath:   target,
		Reload:       cb.Blueprint.ReloadService,
		PostCheck:    cb.postCheckCmd,
		PlanID:       planID,
		ConfirmToken: token,
		ExpiresAt:    formatExpiry(expires),
		Expired:      isExpired(expires, now),
	}
	// CanApply 默认 false:应用表单只在"刚渲染出新令牌"时给出(见 handleRender)。
	// apply 之后一律不再回填令牌 —— 成功时已消费,失败时也可能已消费。
	return v
}

// planExpiry 从 plan store 取 render 时由 SDK 记下的过期时刻(Unix 毫秒)。
// 取不到(理论面)时按当前时刻 + TTL 兜底,仍然由服务端算,不采信客户端。
func (s *uiServer) planExpiry(planID string) int64 {
	if plan, ok := s.app.plans.get(planID); ok && plan.Token.Expires > 0 {
		return plan.Token.Expires
	}
	return time.Now().Add(confirmation.ConfirmTokenTTL).UnixMilli()
}

// formatExpiry 把 Unix 毫秒转成 RFC 3339(模板倒计时用 data-expires-at)。
func formatExpiry(unixMilli int64) string {
	return time.UnixMilli(unixMilli).UTC().Format(time.RFC3339)
}

// isExpired 判定过期时刻是否已过。
func isExpired(unixMilli int64, now time.Time) bool {
	return now.UnixMilli() > unixMilli
}

// renderFormRequest 是 POST /api/render 的请求体:表单原值全是字符串,
// 类型归一化交给 coerceParams(服务端按 schema 转)。
type renderFormRequest struct {
	Name   string            `json:"name"`
	Params map[string]string `json:"params"`
}

// decodeRenderRequest 解析 render 请求体;失败时已写响应,调用方直接返回。
func decodeRenderRequest(w http.ResponseWriter, r *http.Request) (renderFormRequest, bool) {
	var req renderFormRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writePlain(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return req, false
	}
	return req, true
}

// decodeJSON 读取至多 1MiB 的 JSON 请求体。
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	defer func() { _ = r.Body.Close() }()
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

// writePlain 写纯文本应答(仅用于请求体损坏这类无法渲染模板的路径)。
func writePlain(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintln(w, msg)
}

// renderFull 渲染整页。
func (s *uiServer) renderFull(w http.ResponseWriter, data pageData) {
	var buf bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		writePlain(w, http.StatusInternalServerError, "模板渲染失败: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// writeFragments 渲染若干具名模板,每段包在 [data-frag] 容器里供前端原位替换。
// 片段里保留 id 与 data-*,否则前端 JS 找不到节点。
func (s *uiServer) writeFragments(w http.ResponseWriter, status int, data pageData, names ...string) {
	var buf bytes.Buffer
	for _, name := range names {
		buf.WriteString(`<div data-frag="` + name + `">`)
		if err := s.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
			writePlain(w, http.StatusInternalServerError, "模板渲染失败: "+err.Error())
			return
		}
		buf.WriteString("</div>\n")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
