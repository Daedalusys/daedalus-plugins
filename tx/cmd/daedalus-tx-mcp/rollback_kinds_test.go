package main

// rollback_kinds_test.go —— 回滚面按适配器反查 kind。
//
// 回滚不是免票通道:task/container 的观测取不到(属性未知)⇒ 恒第三档 ⇒ 被 MCP
// 回滚时必须整笔拒绝,且一次都不调用 CLI 的 rollback 子命令 —— 失败发生在副作用之前。

import (
	"testing"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// task.set 的事务:回滚时重新判定恒第三档(观测取不到 ⇒ 属性未知)⇒ 整笔拒绝,
// CLI 的 rollback 不被调用。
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

// container.set 的事务:同上。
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

// service.set 的既有行为不变:非第三档目标照常回滚。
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
