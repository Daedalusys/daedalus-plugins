package main

// rollback_kind_gate_test.go — the rollback kind gate is independent of observation.
//
// Unlike readFakeCLI (whose task/container observation fails ⇒ known=false ⇒ tier 3), this
// fixture stubs successful task-observe / container-observe so observation yields known=true.
// The rejection must still hold: the gate is by kind, so it does not drift with the
// observation capability, and the CLI rollback subcommand must never be called.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// kindGateFakeCLI answers every observation subcommand successfully and, like readFakeCLI,
// logs each call so tests can prove rollback was never invoked.
const kindGateFakeCLI = `printf '%s\n' "$*" >> "$TX_CALL_LOG"
case "$1" in
  service-observe)
    printf '%s\n' "$FAKE_OBSERVE_JSON"
    ;;
  task-observe)
    printf '%s\n' '{"enabled":true,"known":true}'
    ;;
  container-observe)
    printf '%s\n' '{"exists":true,"state_running":true,"known":true}'
    ;;
  status)
    printf '%s\n' "$FAKE_STATUS_JSON"
    ;;
  rollback)
    printf '%s\n' '{"id":"0123456789abcdef","status":"rolled_back","steps":[]}'
    ;;
  *)
    printf '%s\n' '{"error":"unexpected subcommand"}'
    exit 2
    ;;
esac`

// newKindGateFixture isolates runtime paths and installs kindGateFakeCLI with observation
// succeeding for every kind.
func newKindGateFixture(t *testing.T, statusJSON string) string {
	t.Helper()
	isolateRuntime(t)
	root := t.TempDir()
	calls := filepath.Join(root, "calls.log")
	txDir := filepath.Join(root, "tx")
	t.Setenv("DAEDALUS_TX_DIR", txDir)
	t.Setenv("DAEDALUS_PENDING_DIR", filepath.Join(root, "pending"))
	t.Setenv(audit.EnvLogPath, filepath.Join(root, "audit.jsonl"))
	t.Setenv("FAKE_OBSERVE_JSON", obsEnabledRunning)
	t.Setenv("FAKE_STATUS_JSON", statusJSON)
	t.Setenv("TX_CALL_LOG", calls)
	installFakeTxScript(t, kindGateFakeCLI)
	if err := os.MkdirAll(txDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return calls
}

// A task transaction is denied by kind even when task-observe succeeds and reports known=true.
func TestRollbackTaskDeniedByKindWithKnownObservation(t *testing.T) {
	txID := "0123456789abcdef"
	statusJSON := `{"id":"` + txID + `","created_at":"2026-11-20T10:00:00Z","status":"applied",` +
		`"steps":[{"index":0,"adapter":"task.set","args":{"name":"backup.timer","desired_state":"enabled"}}]}`
	callsPath := newKindGateFixture(t, statusJSON)

	_, rej := txRollback(defaultConfig(), rollbackIn{TxID: txID})
	if rej == nil {
		t.Fatal("task 事务的回滚应按 kind 被拒")
	}
	if rej.Error != codeRollbackDenied || rej.Tier != string(autonomy.TierHuman) || rej.Outcome != "denied" {
		t.Fatalf("rej = %+v", rej)
	}
	calls := readCalls(t, callsPath)
	if hasCall(calls, "rollback") {
		t.Fatalf("按 kind 拒绝后仍调用了 rollback 子命令: %v", calls)
	}
}

// A container transaction is denied by kind even when container-observe succeeds and reports known=true.
func TestRollbackContainerDeniedByKindWithKnownObservation(t *testing.T) {
	txID := "0123456789abcdef"
	statusJSON := `{"id":"` + txID + `","created_at":"2026-11-20T10:00:00Z","status":"applied",` +
		`"steps":[{"index":0,"adapter":"container.set","args":{"name":"web","desired_state":"started"}}]}`
	callsPath := newKindGateFixture(t, statusJSON)

	_, rej := txRollback(defaultConfig(), rollbackIn{TxID: txID})
	if rej == nil {
		t.Fatal("container 事务的回滚应按 kind 被拒")
	}
	if rej.Error != codeRollbackDenied || rej.Tier != string(autonomy.TierHuman) || rej.Outcome != "denied" {
		t.Fatalf("rej = %+v", rej)
	}
	calls := readCalls(t, callsPath)
	if hasCall(calls, "rollback") {
		t.Fatalf("按 kind 拒绝后仍调用了 rollback 子命令: %v", calls)
	}
}

// A mixed transaction (service step + task step) is rejected as a whole: rollback acts on
// every step and cannot cherry-pick the service one.
func TestRollbackMixedServiceAndTaskDeniedByKind(t *testing.T) {
	txID := "0123456789abcdef"
	statusJSON := `{"id":"` + txID + `","created_at":"2026-11-20T10:00:00Z","status":"applied",` +
		`"steps":[` +
		`{"index":0,"adapter":"service.set","args":{"name":"demo.service","desired_state":"started"}},` +
		`{"index":1,"adapter":"task.set","args":{"name":"backup.timer","desired_state":"enabled"}}` +
		`]}`
	callsPath := newKindGateFixture(t, statusJSON)

	_, rej := txRollback(defaultConfig(), rollbackIn{TxID: txID})
	if rej == nil {
		t.Fatal("混合事务应按 kind 整笔拒绝")
	}
	if rej.Error != codeRollbackDenied || rej.Tier != string(autonomy.TierHuman) || rej.Outcome != "denied" {
		t.Fatalf("rej = %+v", rej)
	}
	calls := readCalls(t, callsPath)
	if hasCall(calls, "rollback") {
		t.Fatalf("按 kind 拒绝后仍调用了 rollback 子命令: %v", calls)
	}
}
