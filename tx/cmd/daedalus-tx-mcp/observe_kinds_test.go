package main

// observe_kinds_test.go —— tx MCP 侧按 kind 取只读观测。
//
// 三条不变量:一是每个 kind 调自己的观测命令(service → service-observe,
// task → task-observe,container → container-observe),绝不拿别的 kind 的观测顶替;
// 二是查不到、字段不全、输出坏掉、CLI 非零退出,一律 known=false —— 半份观测
// 比没有观测更危险;三是表外 kind 一律 known=false,观测面不得乐观假设。

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// observeKindsFakeCLI 是观测面专用的假 daedalus-tx:按子命令回放注入的文档,
// 并把 argv 记进流水(用例据此断言"到底调了哪个观测命令")。
// FAKE_OBSERVE_RC 非空时按该码退出,用来模拟 CLI 失败。
const observeKindsFakeCLI = `printf '%s\n' "$*" >> "$TX_CALL_LOG"
case "$1" in
  service-observe)
    printf '%s\n' "$FAKE_SERVICE_OBSERVE_JSON"
    ;;
  task-observe)
    printf '%s\n' "$FAKE_TASK_OBSERVE_JSON"
    ;;
  container-observe)
    printf '%s\n' "$FAKE_CONTAINER_OBSERVE_JSON"
    ;;
  *)
    printf '%s\n' '{"error":"unexpected subcommand"}'
    exit 2
    ;;
esac
if [ -n "$FAKE_OBSERVE_RC" ]; then exit "$FAKE_OBSERVE_RC"; fi`

// observeKindsFixture 是观测面用例的隔离落点:只用到调用流水。
type observeKindsFixture struct {
	calls string
}

// newObserveKindsFixture 铺好隔离环境并装上观测面假 CLI。三种观测文档默认都是
// "查得到":需要"查不到"的用例自己覆盖环境变量。
func newObserveKindsFixture(t *testing.T) observeKindsFixture {
	t.Helper()
	isolateRuntime(t)
	root := t.TempDir()
	f := observeKindsFixture{calls: filepath.Join(root, "calls.log")}
	t.Setenv("TX_CALL_LOG", f.calls)
	t.Setenv("FAKE_SERVICE_OBSERVE_JSON", `{"unit":"demo.service","enabled":true,"running":false,"known":true}`)
	t.Setenv("FAKE_TASK_OBSERVE_JSON", `{"timer":"demo.timer","enabled_state":"enabled","unit_file_exists":true,"enabled":true,"known":true}`)
	t.Setenv("FAKE_CONTAINER_OBSERVE_JSON", `{"container":"web","exists":true,"state_running":true,"image":"nginx:latest","status":"Up 5 minutes","known":true}`)
	installFakeTxScript(t, observeKindsFakeCLI)
	return f
}

// task 的观测走 task-observe:timer 没有 running 维度 ⇒ running 恒 false。
func TestObserveForKind_TaskCallsTaskObserve(t *testing.T) {
	f := newObserveKindsFixture(t)
	want := observation{enabled: true, running: false, known: true}
	if got := observeForKind(kindTask, "demo.timer"); got != want {
		t.Fatalf("observation = %+v, 期望 %+v", got, want)
	}
	calls := readCalls(t, f.calls)
	if !hasCall(calls, "task-observe --name demo.timer") {
		t.Fatalf("未调 task-observe: %v", calls)
	}
	if hasCall(calls, "service-observe") {
		t.Fatalf("task 的观测调了 service-observe: %v", calls)
	}
}

// container 的观测走 container-observe:已就位(= exists)对应 Attributes.Enabled,
// state_running 对应 Attributes.Running。
func TestObserveForKind_ContainerCallsContainerObserve(t *testing.T) {
	f := newObserveKindsFixture(t)
	want := observation{enabled: true, running: true, known: true}
	if got := observeForKind(kindContainer, "web"); got != want {
		t.Fatalf("observation = %+v, 期望 %+v", got, want)
	}
	calls := readCalls(t, f.calls)
	if !hasCall(calls, "container-observe --name web") {
		t.Fatalf("未调 container-observe: %v", calls)
	}
	if hasCall(calls, "service-observe") {
		t.Fatalf("container 的观测调了 service-observe: %v", calls)
	}
}

// 表外 kind(package/policy 之类)没有观测命令:恒 known=false,且一次都不该调 CLI。
func TestObserveForKind_UnknownKindIsNotKnown(t *testing.T) {
	f := newObserveKindsFixture(t)
	if got := observeForKind("package", "nginx"); got != (observation{}) {
		t.Fatalf("observation = %+v, 期望零值", got)
	}
	if calls := readCalls(t, f.calls); len(calls) != 0 {
		t.Fatalf("表外 kind 不该调任何观测命令: %v", calls)
	}
}

// 半份观测不得当完整观测用:缺键、known=false、坏 JSON、CLI 非零退出,一律 known=false。
func TestObserveForKind_HalfOutputIsNotKnown(t *testing.T) {
	cases := []struct {
		name string
		kind string
		obj  string
		doc  string
		rc   string
	}{
		{"task 缺 known", kindTask, "demo.timer", `{"enabled":true}`, ""},
		{"task 缺 enabled", kindTask, "demo.timer", `{"known":true}`, ""},
		{"task known=false", kindTask, "demo.timer", `{"enabled":true,"known":false}`, ""},
		{"container 缺 exists", kindContainer, "web", `{"state_running":true,"known":true}`, ""},
		{"container 缺 state_running", kindContainer, "web", `{"exists":true,"known":true}`, ""},
		{"container known=false", kindContainer, "web", `{"exists":true,"state_running":true,"known":false}`, ""},
		{"坏 JSON", kindTask, "demo.timer", `not json`, ""},
		{"CLI 非零退出", kindTask, "demo.timer", `{"enabled":true,"known":true}`, "2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			newObserveKindsFixture(t)
			switch tc.kind {
			case kindTask:
				t.Setenv("FAKE_TASK_OBSERVE_JSON", tc.doc)
			case kindContainer:
				t.Setenv("FAKE_CONTAINER_OBSERVE_JSON", tc.doc)
			}
			t.Setenv("FAKE_OBSERVE_RC", tc.rc)
			if got := observeForKind(tc.kind, tc.obj); got != (observation{}) {
				t.Fatalf("observation = %+v, 期望零值", got)
			}
		})
	}
}

// tx_preview 对 task 只调 task-observe:调 service-observe 就是拿错的观测顶替。
// 观测查得到 ⇒ known=true ⇒ 不再命中属性未知闸门(档位由 autonomy 配置决定)。
func TestPreview_TaskKindCallsTaskObserve(t *testing.T) {
	f := newObserveKindsFixture(t)
	view := callPreview(t, map[string]any{
		"kind":          kindTask,
		"name":          "backup.timer",
		"desired_state": "enabled",
	})
	if !view.Attributes.Known {
		t.Fatalf("attributes.known 应为 true: %+v", view.Attributes)
	}
	if view.Tier != string(autonomy.TierConfirm) {
		t.Fatalf("tier = %q, 期望 confirm(出厂预设 systemd:user:enable:*)", view.Tier)
	}
	calls := readCalls(t, f.calls)
	if !hasCall(calls, "task-observe --name backup.timer") {
		t.Fatalf("未调 task-observe: %v", calls)
	}
	if hasCall(calls, "service-observe") {
		t.Fatalf("task 的预览调了 service-observe: %v", calls)
	}
}

// tx_preview 对 container 只调 container-observe。
func TestPreview_ContainerKindCallsContainerObserve(t *testing.T) {
	f := newObserveKindsFixture(t)
	view := callPreview(t, map[string]any{
		"kind":          kindContainer,
		"name":          "web",
		"desired_state": "started",
	})
	if !view.Attributes.Known {
		t.Fatalf("attributes.known 应为 true: %+v", view.Attributes)
	}
	if view.Tier != string(autonomy.TierConfirm) {
		t.Fatalf("tier = %q, 期望 confirm(出厂预设 podman:start:*)", view.Tier)
	}
	calls := readCalls(t, f.calls)
	if !hasCall(calls, "container-observe --name web") {
		t.Fatalf("未调 container-observe: %v", calls)
	}
	if hasCall(calls, "service-observe") {
		t.Fatalf("container 的预览调了 service-observe: %v", calls)
	}
}

// 回滚面同样按 kind 取观测:task 的回滚判定调 task-observe,不是 service-observe。
func TestRollbackTaskCallsTaskObserve(t *testing.T) {
	txID := "0123456789abcdef"
	statusJSON := `{"id":"` + txID + `","created_at":"2026-11-20T10:00:00Z","status":"applied",` +
		`"steps":[{"index":0,"adapter":"task.set","args":{"name":"backup.timer","desired_state":"enabled"}}]}`
	f := newReadFixture(t, obsEnabledRunning, statusJSON)

	_, rej := txRollback(defaultConfig(), rollbackIn{TxID: txID})
	if rej == nil {
		t.Fatal("观测不可得 ⇒ 属性未知 ⇒ 恒第三档 ⇒ 回滚应被拒")
	}
	calls := readCalls(t, f.calls)
	if !hasCall(calls, "task-observe --name backup.timer") {
		t.Fatalf("未调 task-observe: %v", calls)
	}
	if hasCall(calls, "service-observe") {
		t.Fatalf("task 的回滚调了 service-observe: %v", calls)
	}
}

// callPreview 经真实 MCP 会话调一次 tx_preview 并解出判定视图。
func callPreview(t *testing.T, args map[string]any) previewView {
	t.Helper()
	session, closeSession := connectTestSession(t, defaultConfig())
	defer closeSession()

	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "tx_preview",
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tx_preview 不该报错: %v", res.Content)
	}
	var view previewView
	if err := json.Unmarshal([]byte(textOf(t, res)), &view); err != nil {
		t.Fatalf("返回不是 JSON: %v", err)
	}
	return view
}
