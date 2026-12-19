package main

// list_tools.go — the two read-only tools blueprint_list / blueprint_inspect: list
// walks the registry and returns summary slices; inspect returns one blueprint's detail.
// Neither touches the plan store or writes state.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type blueprintSummary struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	Version     string `json:"version"`
	Category    string `json:"category"`
	Description string `json:"description"`
}

type blueprintDetail struct {
	ID                 string   `json:"id"`
	DisplayName        string   `json:"display_name"`
	Version            string   `json:"version"`
	Description        string   `json:"description"`
	Category           string   `json:"category"`
	OutputPathTemplate string   `json:"output_path_template"`
	ReloadService      string   `json:"reload_service"`
	RequiredTools      []string `json:"required_tools"`
	Schema             any      `json:"schema"` // raw schema.json, parsed as a JSON object
	TemplatePreview    string   `json:"template_preview"`
	PostCheckPreview   string   `json:"post_check_preview"`
	ReadmeSummary      string   `json:"readme_summary"`
}

func registerListTool(server *mcp.Server, a *app) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "blueprint_list",
		Description: "列出全部可用蓝图(只读摘要:id / display_name / version / category / description)。",
		InputSchema: &jsonschema.Schema{
			Type:       "object",
			Properties: map[string]*jsonschema.Schema{},
		},
		Annotations: readOnlyAnnotations(),
	}, handleList(a))
}

func registerInspectTool(server *mcp.Server, a *app) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "blueprint_inspect",
		Description: "查看单个蓝图完整详情(schema / template 预览 / README 摘要 / required_tools / output_path_template / reload_service)。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name": {Type: "string", Description: "蓝图 id,如 nginx-vhost。"},
			},
			Required: []string{"name"},
		},
		Annotations: readOnlyAnnotations(),
	}, handleInspect(a))
}

// listIn is blueprint_list's input (a map to satisfy the object constraint).
type listIn map[string]any

// blueprintSummaries walks the registry to build the read-only summaries; the MCP
// blueprint_list and the ui subcommand's list page share one projection so the two
// entry points do not each maintain their own field mapping.
func blueprintSummaries(a *app) []blueprintSummary {
	summaries := make([]blueprintSummary, 0, len(a.reg.orderedIDs()))
	for _, id := range a.reg.orderedIDs() {
		cb := a.reg.byID[id]
		b := cb.Blueprint
		summaries = append(summaries, blueprintSummary{
			ID:          b.ID,
			DisplayName: b.DisplayName,
			Version:     b.Version,
			Category:    b.Category,
			Description: b.Description,
		})
	}
	return summaries
}

// handleList is the audit entry for blueprint_list: a pure read-only registry walk,
// always success in practice; a serialization fault (theoretical) records error.
// args is an empty object (best-effort).
func handleList(a *app) func(context.Context, *mcp.CallToolRequest, listIn) (*mcp.CallToolResult, any, error) {
	return func(_ context.Context, _ *mcp.CallToolRequest, _ listIn) (*mcp.CallToolResult, any, error) {
		summaries := blueprintSummaries(a)
		res := jsonResult(summaries)
		outcome := "success"
		if res.IsError {
			outcome = "error"
		}
		recordAudit("blueprint_list", outcome, map[string]any{}, nil)
		return res, nil, nil
	}
}

type inspectIn struct {
	Name string `json:"name" jsonschema:"蓝图 id。"`
}

// handleInspect is the audit entry for blueprint_inspect: an unknown blueprint name is
// an input validation rejection (denied), a serialization fault is error, the rest
// success. args records only the input name.
func handleInspect(a *app) func(context.Context, *mcp.CallToolRequest, inspectIn) (*mcp.CallToolResult, any, error) {
	return func(_ context.Context, _ *mcp.CallToolRequest, in inspectIn) (*mcp.CallToolResult, any, error) {
		res, outcome, cause := inspectResult(a, in)
		recordAudit("blueprint_inspect", outcome, map[string]any{"name": in.Name}, cause)
		return res, nil, nil
	}
}

func inspectResult(a *app, in inspectIn) (*mcp.CallToolResult, string, error) {
	detail, ok := blueprintDetailOf(a, in.Name)
	if !ok {
		err := fmt.Errorf("blueprint %q 不存在", in.Name)
		return toolError(err), "denied", err
	}
	res := jsonResult(detail)
	if res.IsError {
		return res, "error", nil
	}
	return res, "success", nil
}

// blueprintDetailOf returns one blueprint's full detail; ok=false means it does not
// exist. Pure (no audit, no MCP result shape), shared by MCP blueprint_inspect and the
// ui list page (which fetches output_path_template / reload_service per row).
func blueprintDetailOf(a *app, name string) (blueprintDetail, bool) {
	cb, ok := a.reg.get(name)
	if !ok {
		return blueprintDetail{}, false
	}
	b := cb.Blueprint
	detail := blueprintDetail{
		ID:                 b.ID,
		DisplayName:        b.DisplayName,
		Version:            b.Version,
		Description:        b.Description,
		Category:           b.Category,
		OutputPathTemplate: b.OutputPathTmpl,
		ReloadService:      b.ReloadService,
		RequiredTools:      b.RequiredTools,
		TemplatePreview:    cb.templateRaw,
		PostCheckPreview:   cb.postCheckCmd,
		ReadmeSummary:      cb.readmeSummary,
	}
	if len(cb.schemaRaw) > 0 {
		var s any
		if err := json.Unmarshal(cb.schemaRaw, &s); err == nil {
			detail.Schema = s
		}
	}
	return detail, true
}
