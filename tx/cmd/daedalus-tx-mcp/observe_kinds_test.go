package main

// observe_kinds_test.go — tx MCP side selects read-only observation per kind.
//
// Three invariants: each kind calls its own observation command (service → service-observe,
// task → task-observe, container → container-observe), never substituting another kind's; not
// found, missing fields, malformed output, or non-zero CLI exit all yield known=false — a
// partial observation is more dangerous than none; kinds outside the table always yield
// known=false, and the observation surface must not assume optimistically.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// observeKindsFakeCLI is the fake daedalus-tx for the observation surface: replays the
// injected document per subcommand and logs argv to the call log (tests assert "which
// observation command was actually called"). Non-empty FAKE_OBSERVE_RC exits with that code,
// simulating CLI failure.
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

// observeKindsFixture is the isolation location for observation-surface tests: only the call log is used.
type observeKindsFixture struct {
	calls string
}

// newObserveKindsFixture sets up the isolated env and installs the fake CLI. All three
// observation documents default to "found": tests needing "not found" override the env vars.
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

// task observation goes through task-observe: a timer has no running dimension ⇒ running is always false.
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

// container observation goes through container-observe: "present" (= exists) maps to
// Attributes.Enabled, state_running maps to Attributes.Running.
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

// Kinds outside the table (package/policy etc.) have no observation command: always known=false, and the CLI must not be called once.
func TestObserveForKind_UnknownKindIsNotKnown(t *testing.T) {
	f := newObserveKindsFixture(t)
	if got := observeForKind("package", "nginx"); got != (observation{}) {
		t.Fatalf("observation = %+v, 期望零值", got)
	}
	if calls := readCalls(t, f.calls); len(calls) != 0 {
		t.Fatalf("表外 kind 不该调任何观测命令: %v", calls)
	}
}

// A partial observation must not pass as complete: missing keys, known=false, bad JSON, or non-zero CLI exit all yield known=false.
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

// tx_preview calls only task-observe for task: calling service-observe would substitute the
// wrong observation. Observation found ⇒ known=true ⇒ the unknown-attribute gate is no longer
// hit (tier comes from autonomy config).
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

// tx_preview calls only container-observe for container.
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

// The rollback kind gate runs before any observation: a task rollback calls neither
// task-observe nor service-observe, and the CLI rollback subcommand is never invoked.
func TestRollbackTaskRejectedBeforeObservation(t *testing.T) {
	txID := "0123456789abcdef"
	statusJSON := `{"id":"` + txID + `","created_at":"2026-11-20T10:00:00Z","status":"applied",` +
		`"steps":[{"index":0,"adapter":"task.set","args":{"name":"backup.timer","desired_state":"enabled"}}]}`
	f := newReadFixture(t, obsEnabledRunning, statusJSON)

	_, rej := txRollback(defaultConfig(), rollbackIn{TxID: txID})
	if rej == nil {
		t.Fatal("task 事务的回滚应按 kind 被拒")
	}
	if rej.Error != codeRollbackDenied || rej.Tier != string(autonomy.TierHuman) {
		t.Fatalf("rej = %+v", rej)
	}
	calls := readCalls(t, f.calls)
	if hasCall(calls, "task-observe") {
		t.Fatalf("按 kind 拒绝前不应有观测调用: %v", calls)
	}
	if hasCall(calls, "service-observe") {
		t.Fatalf("task 的回滚不应调 service-observe: %v", calls)
	}
	if hasCall(calls, "rollback") {
		t.Fatalf("按 kind 拒绝后不应调 rollback: %v", calls)
	}
}

// callPreview invokes tx_preview once through a real MCP session and decodes the classification view.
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
