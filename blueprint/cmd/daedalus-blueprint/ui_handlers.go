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

// handleIndex renders the whole page. ?view=render&name=<id> goes straight to the
// preview form (the list button links here; the server builds the schema form so the
// front end does not fetch the schema again).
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

// baseData assembles the list-page data.
//
// Where the "managed resources" column comes from (decided once): blueprint_list does
// not return resource paths, so blueprintDetailOf — the pure equivalent of
// blueprint_inspect — is called per row for output_path_template + reload_service.
// Six rows cost nothing; a row that fails just shows "—" and never 500s the page.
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

// fillRenderForm builds the form from the blueprint schema (with optional echo-back
// values). ok=false means the blueprint does not exist and the view degrades to a note.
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

// handleRender handles POST /api/render: raw form values (all strings) → normalized per
// schema → renderOnce (shared business logic and audit with MCP) → returns the render +
// apply fragments.
//
// A render failure is always HTTP 200 + a fragment (role="alert" shows the reason and
// the form keeps what the user typed) — never clearing the form on failure is an
// explicit contract of the design.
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

// handleApply handles POST /api/apply.
//
// Expiry is decided server-side: Token.Expires in the plan store is the now+15m that
// confirmation.GenerateConfirmToken recorded at render; no time the browser reports is trusted.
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
		// The in-process plan store dies on restart (same semantics as the SDK token
		// registry, fail-closed).
		data.Apply = applyView{
			Blueprint: req.Name, Display: cb.Blueprint.DisplayName,
			Reload:   cb.Blueprint.ReloadService,
			ErrorMsg: "计划不存在或已失效(服务重启后计划即作废),请回到预览重新渲染",
		}
		s.writeFragments(w, http.StatusForbidden, data, "apply")
		return
	}
	// Target path and expiry both come from the plan store (nothing echoed by the form is trusted).
	view := newApplyView(cb, req.Name, req.PlanID, req.ConfirmToken, plan.Target, plan.Token.Expires, time.Now())
	// Re-check expiry before apply: an expired token is not a "failure with a banner" but
	// an explicit 403 sending the operator back to the preview to render again.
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
		status = http.StatusForbidden // denied: token / plan / allowlist rejection
		if outcome == "error" {
			status = http.StatusOK // execution fault (rolled back): the page must show the rollback verdict
		}
		view.ErrorMsg = cause.Error()
		view.RolledBack = strings.Contains(view.ErrorMsg, "已回滚")
		data.Apply = view
		s.writeFragments(w, status, data, "apply")
		return
	}
	// After success the token is consumed: the fragment no longer echoes confirm_token and
	// the button is no longer clickable.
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

// newApplyView assembles the non-secret context of the apply view. The token is only for
// the template's hidden field; expiry and the displayed time are computed server-side
// (expires comes from the token record issued at render).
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
	// CanApply defaults to false: the apply form is only offered when a fresh token was
	// just rendered (see handleRender). After apply the token is never echoed — it was
	// consumed on success and may have been consumed on failure too.
	return v
}

// planExpiry returns the expiry the SDK recorded at render time (Unix ms) from the plan
// store. If unavailable (theoretical), it falls back to now + TTL — still server-computed,
// never the client's.
func (s *uiServer) planExpiry(planID string) int64 {
	if plan, ok := s.app.plans.get(planID); ok && plan.Token.Expires > 0 {
		return plan.Token.Expires
	}
	return time.Now().Add(confirmation.ConfirmTokenTTL).UnixMilli()
}

// formatExpiry turns Unix ms into RFC 3339 (the template countdown uses data-expires-at).
func formatExpiry(unixMilli int64) string {
	return time.UnixMilli(unixMilli).UTC().Format(time.RFC3339)
}

// isExpired reports whether the expiry time has passed.
func isExpired(unixMilli int64, now time.Time) bool {
	return now.UnixMilli() > unixMilli
}

// renderFormRequest is the POST /api/render body: the raw form values are all strings and
// type coercion is left to coerceParams (server-side, from the schema).
type renderFormRequest struct {
	Name   string            `json:"name"`
	Params map[string]string `json:"params"`
}

// decodeRenderRequest decodes the render body; on failure the response is already written
// and the caller just returns.
func decodeRenderRequest(w http.ResponseWriter, r *http.Request) (renderFormRequest, bool) {
	var req renderFormRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writePlain(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return req, false
	}
	return req, true
}

// decodeJSON reads a JSON body of at most 1MiB.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	defer func() { _ = r.Body.Close() }()
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

// writePlain writes a plain-text response (only for paths where a template cannot render,
// such as a broken request body).
func writePlain(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintln(w, msg)
}

// renderFull renders the whole page.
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

// writeFragments renders the named templates, each wrapped in a [data-frag] container for
// in-place replacement by the front end. Fragments keep id and data-* or the JS cannot
// find the nodes.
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
