package main

// rollback_kinds_test.go — the rollback surface reverse-looks up kind from the adapter.
//
// Rollback is not a free pass: task/container observation is unavailable (attributes unknown)
// ⇒ always tier 3 ⇒ MCP rollback must reject the whole transaction and never call the CLI's
// rollback subcommand once — failure happens before side effects.

import (
	"testing"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// task.set transaction: reclassification on rollback is always tier 3 (observation
// unavailable ⇒ attributes unknown) ⇒ whole rollback rejected, CLI rollback not called.
func TestRollbackTaskDeniedAsHumanTier(t *testing.T) {
	txID := "0123456789abcdef"
	statusJSON := `{"id":"` + txID + `","created_at":"2026-11-20T10:00:00Z","status":"applied",` +
		`"steps":[{"index":0,"adapter":"task.set","args":{"name":"backup.timer","desired_state":"enabled"}}]}`
	f := newReadFixture(t, obsEnabledRunning, statusJSON)

	_, rej := txRollback(defaultConfig(), rollbackIn{TxID: txID})
	if rej == nil {
		t.Fatal("task 事务的回滚应被拒")
	}
	if rej.Error != codeRollbackDenied {
		t.Fatalf("error = %q, 期望 %q", rej.Error, codeRollbackDenied)
	}
	if rej.Tier != string(autonomy.TierHuman) {
		t.Fatalf("tier = %q, 期望 human", rej.Tier)
	}
	if hasCall(readCalls(t, f.calls), "rollback") {
		t.Fatal("拒绝后仍调用了 rollback 子命令")
	}
}

// container.set transaction: same as above.
func TestRollbackContainerDeniedAsHumanTier(t *testing.T) {
	txID := "0123456789abcdef"
	statusJSON := `{"id":"` + txID + `","created_at":"2026-11-20T10:00:00Z","status":"applied",` +
		`"steps":[{"index":0,"adapter":"container.set","args":{"name":"web","desired_state":"started"}}]}`
	f := newReadFixture(t, obsEnabledRunning, statusJSON)

	_, rej := txRollback(defaultConfig(), rollbackIn{TxID: txID})
	if rej == nil {
		t.Fatal("container 事务的回滚应被拒")
	}
	if rej.Error != codeRollbackDenied {
		t.Fatalf("error = %q, 期望 %q", rej.Error, codeRollbackDenied)
	}
	if rej.Tier != string(autonomy.TierHuman) {
		t.Fatalf("tier = %q, 期望 human", rej.Tier)
	}
	if hasCall(readCalls(t, f.calls), "rollback") {
		t.Fatal("拒绝后仍调用了 rollback 子命令")
	}
}

// service.set's existing behavior unchanged: non-tier-3 targets roll back normally.
func TestRollbackServiceUnchanged(t *testing.T) {
	txID := "0123456789abcdef"
	statusJSON := `{"id":"` + txID + `","created_at":"2026-11-20T10:00:00Z","status":"applied",` +
		`"steps":[{"index":0,"adapter":"service.set","args":{"name":"demo.service","desired_state":"started"}}]}`
	f := newReadFixture(t, obsEnabledRunning, statusJSON)

	view, rej := txRollback(defaultConfig(), rollbackIn{TxID: txID})
	if rej != nil {
		t.Fatalf("期望执行, 收到拒绝 %+v", rej)
	}
	if view.Tier != string(autonomy.TierConfirm) {
		t.Fatalf("tier = %q, 期望 confirm", view.Tier)
	}
	if !hasCall(readCalls(t, f.calls), "rollback "+txID) {
		t.Fatal("未调用 rollback 子命令")
	}
}
