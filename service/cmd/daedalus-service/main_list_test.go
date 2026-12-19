// service.list tool-layer tests. systemctl injection reuses main_test.go's
// fakeSystemctl mechanism (KEY=VALUE capture + heredoc printing a fixed
// list-units table), same shape as service.query tests: deterministic fixtures
// and zero contact with host systemd. Split from main_test.go for the 250 pure
// LOC ceiling.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
)

// callListTool calls service.list and returns (result, first text block).
func callListTool(t *testing.T, session *mcp.ClientSession, ctx context.Context, args map[string]any) (*mcp.CallToolResult, string) {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "service.list", Arguments: args})
	if err != nil {
		t.Fatalf("tools/call service.list 传输失败: %v", err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("tools/call service.list 无内容块")
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("tools/call service.list 回包非文本: %T", res.Content[0])
	}
	return res, text.Text
}

// listFixtureOutput is a three-row
// `systemctl list-units --type=service --all --no-legend` fixture: two rows
// with a ● status glyph prefix, one unprefixed (empty glyph slot for an
// inactive unit), a description column containing spaces (verifies only the
// first four UNIT/LOAD/ACTIVE/SUB columns are used), plus a junk line without a
// unit name (must be silently skipped). sshd/nginx rows are loaded active
// running; cron is loaded inactive dead (material for active assertions).
const listFixtureOutput = "● nginx.service loaded active running A high performance web server and a reverse proxy server\n" +
	"  cron.service loaded inactive dead Regular background program processing daemon\n" +
	"● sshd.service loaded active running OpenBSD Secure Shell server\n" +
	"0 tokens processed.\n"

// TestServiceList_Happy end-to-end: fixture has three units → the response is
// a JSON array sorted by ascending Name, with Properties verbatim from the
// fixture (anti-fake: a handler that builds array elements from input fails
// here). nil filter uses default "*": argv is exactly the five flags with NO
// filter argument appended (exact capture equality also rules out shell
// wrapping).
func TestServiceList_Happy(t *testing.T) {
	capture := fakeSystemctl(t, listFixtureOutput)
	session, ctx := connectSession(t)

	res, text := callListTool(t, session, ctx, map[string]any{})
	if res.IsError {
		t.Fatalf("合法列出被误判为错误: %s", text)
	}
	var states []objectmodel.ServiceState
	if err := json.Unmarshal([]byte(text), &states); err != nil {
		t.Fatalf("回包不是合法 JSON 数组: %v\n%s", err, text)
	}
	if len(states) != 3 {
		t.Fatalf("元素数 = %d, want 3(垃圾行应被跳过):\n%s", len(states), text)
	}
	wantNames := []string{"cron.service", "nginx.service", "sshd.service"}
	for i, want := range wantNames {
		if states[i].Name != want {
			t.Errorf("states[%d].Name = %q, want %q(须按 Name 升序)", i, states[i].Name, want)
		}
		if states[i].Kind != "service" || states[i].DesiredState != "" {
			t.Errorf("states[%d] 骨架 = %+v, want kind=service desired_state=\"\"", i, states[i])
		}
	}
	byName := map[string]objectmodel.ServiceState{}
	for _, s := range states {
		byName[s.Name] = s
	}
	for unit, want := range map[string][3]string{
		"sshd.service":  {"loaded", "active", "running"},
		"nginx.service": {"loaded", "active", "running"},
		"cron.service":  {"loaded", "inactive", "dead"},
	} {
		p := byName[unit].Properties
		got := [3]string{p["LoadState"], p["ActiveState"], p["SubState"]}
		if got != want {
			t.Errorf("%s Properties = %v, want %v(夹具逐字)", unit, got, want)
		}
	}
	// Anti-fake hard assertion: response text carries the real fixture key/value
	// (nginx active).
	if !strings.Contains(text, `"ActiveState": "active"`) {
		t.Errorf("回包缺夹具值 \"ActiveState\": \"active\":\n%s", text)
	}
	raw, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("假 systemctl 未被调用: %v", err)
	}
	want := []string{"list-units", "--type=service", "--all", "--no-pager", "--no-legend"}
	if argv := strings.Fields(string(raw)); !slices.Equal(argv, want) {
		t.Errorf("默认 filter 的 argv = %v,\nwant %v(不过滤时不得追加参数)", argv, want)
	}
}

// TestServiceList_ExplicitFilterAppended: explicit filter sshd appends the
// pattern at the end of argv (raw direct argv, no forced .service completion:
// filter is a pattern, not a unit name); explicit "*" matches the default and
// also appends nothing.
func TestServiceList_ExplicitFilterAppended(t *testing.T) {
	cases := []struct {
		filter string
		want   []string
	}{
		{"sshd", []string{"list-units", "--type=service", "--all", "--no-pager", "--no-legend", "sshd"}},
		{"*", []string{"list-units", "--type=service", "--all", "--no-pager", "--no-legend"}},
	}
	for _, tc := range cases {
		capture := fakeSystemctl(t, listFixtureOutput)
		session, ctx := connectSession(t)
		res, text := callListTool(t, session, ctx, map[string]any{"filter": tc.filter})
		if res.IsError {
			t.Fatalf("合法 filter %q 被误判为错误: %s", tc.filter, text)
		}
		raw, err := os.ReadFile(capture)
		if err != nil {
			t.Fatalf("假 systemctl 未被调用: %v", err)
		}
		if argv := strings.Fields(string(raw)); !slices.Equal(argv, tc.want) {
			t.Errorf("filter=%q argv = %v,\nwant %v", tc.filter, argv, tc.want)
		}
	}
}

// TestServiceList_EmptyFilterRejected failure surface (b): explicit empty
// filter → IsError=true and rejected before exec (capture does not exist).
func TestServiceList_EmptyFilterRejected(t *testing.T) {
	capture := fakeSystemctl(t, listFixtureOutput)
	session, ctx := connectSession(t)

	res, text := callListTool(t, session, ctx, map[string]any{"filter": ""})
	if !res.IsError {
		t.Fatalf("空 filter 竟然成功: %s", text)
	}
	if _, err := os.Stat(capture); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("校验失败仍触发了外部命令(capture 存在): %v", err)
	}
}

// TestServiceList_InvalidFiltersNeverExecuted extends the failure surface:
// shell globs, traversal, separators, metacharacters, and non-ASCII all give
// IsError=true with zero execution — "anything other than '*' must pass the
// unit-name character class" is the primary defense against glob injection.
func TestServiceList_InvalidFiltersNeverExecuted(t *testing.T) {
	capture := fakeSystemctl(t, listFixtureOutput)
	session, ctx := connectSession(t)

	for _, filter := range []string{"*.", "sshd*", "../etc", "a/b", "a\\b", "a b", "a;b", "$(id)", "café", "\x00", "a..b"} {
		res, text := callListTool(t, session, ctx, map[string]any{"filter": filter})
		if !res.IsError {
			t.Errorf("非法 filter %q 竟然成功: %s", filter, text)
		}
	}
	if _, err := os.Stat(capture); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("校验失败仍触发了外部命令(capture 存在): %v", err)
	}
}

// TestServiceList_ToolSpec declaration surface: name/description/filter-only
// optional schema (required absent/empty + Default field "*")/four annotations
// matching service.query.
func TestServiceList_ToolSpec(t *testing.T) {
	session, ctx := connectSession(t)
	list := findTool(t, session, ctx, "service.list")

	if !strings.Contains(list.Description, "只读列出") {
		t.Errorf("描述漂移(中文规格): %q", list.Description)
	}
	schema, ok := list.InputSchema.(map[string]any)
	if !ok || schema["type"] != "object" {
		t.Fatalf("InputSchema 非 object: %#v", list.InputSchema)
	}
	if req, ok := schema["required"].([]any); ok && len(req) != 0 {
		t.Errorf("schema required = %v, want 空/缺省(filter 可选)", schema["required"])
	}
	props, _ := schema["properties"].(map[string]any)
	f, ok := props["filter"].(map[string]any)
	if len(props) != 1 || !ok || f["type"] != "string" {
		t.Fatalf("schema properties = %v, want 仅 filter:string", props)
	}
	if f["default"] != "*" {
		t.Errorf("filter default = %v, want \"*\"", f["default"])
	}
	a := list.Annotations
	if a == nil {
		t.Fatal("缺 Annotations")
	}
	if !a.ReadOnlyHint || !a.IdempotentHint || a.DestructiveHint == nil || *a.DestructiveHint ||
		a.OpenWorldHint == nil || *a.OpenWorldHint {
		t.Errorf("注解集应为 只读/非破坏(显式false)/幂等/封闭世界(显式false): %+v", a)
	}
}

// TestValidateListFilter directly pins the pure filter validation function
// (last line of defense before argv construction): rejects empty string, allows
// "*" wildcard, allows the unit-name character class (including full .service
// names and template '@'), rejects glob/traversal/separators/metacharacters.
func TestValidateListFilter(t *testing.T) {
	cases := []struct {
		in      string
		wantErr bool
	}{
		{"*", false}, {"sshd", false}, {"sshd.service", false},
		{"getty@tty1", false}, {"my_unit-2.v1", false},
		{"", true}, {"**", true}, {"sshd*", true}, {"*.service", true},
		{"..", true}, {"a..b", true}, {"a/b", true}, {"a\\b", true},
		{"a b", true}, {"a;b", true}, {"$(id)", true}, {"café", true}, {"x\x00y", true},
	}
	for _, tc := range cases {
		if err := validateListFilter(tc.in); (err != nil) != tc.wantErr {
			t.Errorf("validateListFilter(%q) err = %v, wantErr = %v", tc.in, err, tc.wantErr)
		}
	}
}
