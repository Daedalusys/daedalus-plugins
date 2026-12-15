package main

// apply_txid_test.go —— 事务已建而后续步骤失败时,tx id 必须留在审计与拒绝体里。
//
// begin 成功就意味着磁盘上已经有了一条 journal。后面 propose/apply 失败时若把 id
// 丢掉,运维手里就只剩一个「没人指得到」的孤儿事务:既不知道该查哪条,也无法把
// 失败的那次调用与 journal 关联。新 kind 让这条路径更常走(task/container 的
// 目标不存在时 core 的 Propose 会直接拒),所以这条绑定必须钉死。

import (
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/pending"
)

// proposeFakeCLI:begin 正常给 id,propose 直接失败(模拟 core 拒「目标不存在」)。
const proposeFakeCLI = `printf '%s\n' "$*" >> "$TX_CALL_LOG"
case "$1" in
  service-observe)
    printf '%s\n' "$FAKE_OBSERVE_JSON"
    ;;
  begin)
    printf '%s\n' '{"tx_id":"0123456789abcdef"}'
    ;;
  propose)
    printf '%s\n' '{"error":"task file not found"}'
    exit 1
    ;;
  *)
    printf '%s\n' '{"error":"unexpected subcommand"}'
    exit 2
    ;;
esac`

// auto 档(service + 已启用未运行)的 apply 直达 propose:失败时 tx id 不能丢。
func TestTxApplyKeepsTxIDWhenProposeFails(t *testing.T) {
	f := newApplyFixture(t, obsEnabledStopped)
	installFakeTxScript(t, proposeFakeCLI)

	_, rej := txApply(defaultConfig(), applyIn{Kind: kindService, Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != codeTxFailed {
		t.Fatalf("期望 %s, 收到 %+v", codeTxFailed, rej)
	}
	if !strings.Contains(rej.Detail, "0123456789abcdef") {
		t.Fatalf("拒绝详情里应有 tx id: %q", rej.Detail)
	}
	lines := readAuditLines(t, f.auditLog)
	last := lines[len(lines)-1]
	if last.Args["tx_id"] != "0123456789abcdef" {
		t.Fatalf("审计里的 tx_id = %v, 期望 0123456789abcdef", last.Args["tx_id"])
	}
}

// task 的完整路径:人批准后执行才撞上 core 的 Propose 拒绝 —— 批准已被占掉,
// 事务却留在磁盘上。这条路径最需要 tx id:人要知道该去哪条 journal 里收拾残局。
func TestTxApplyKeepsTxIDForTaskAfterHumanApproval(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	installFakeTxScript(t, proposeFakeCLI)

	// 第一次:apply 出待办(第三档)。
	_, rej := txApply(defaultConfig(), applyIn{Kind: kindTask, Name: "backup.timer", DesiredState: "enabled"})
	if rej == nil || rej.PendingID == "" {
		t.Fatalf("第一次 apply 应出待办: %+v", rej)
	}
	pendingID := rej.PendingID
	argv := []string{"systemctl", "--user", "enable", "backup.timer"}
	if pendingID != pending.DeriveID(kindTask, "backup.timer", "enabled", "systemd:user:enable:backup.timer", executorUID) {
		t.Fatalf("待办 id = %q, 与 argv 指纹的派生对不上", pendingID)
	}
	writeApproval(t, f.approvals, pendingID, testArgvSHA256(argv), "root")

	// 第二次:批准被消费,执行撞上 Propose 拒绝。
	_, rej = txApply(defaultConfig(), applyIn{Kind: kindTask, Name: "backup.timer", DesiredState: "enabled"})
	if rej == nil || rej.Error != codeTxFailed {
		t.Fatalf("期望 %s, 收到 %+v", codeTxFailed, rej)
	}
	if !strings.Contains(rej.Detail, "0123456789abcdef") {
		t.Fatalf("拒绝详情里应有 tx id: %q", rej.Detail)
	}
	lines := readAuditLines(t, f.auditLog)
	last := lines[len(lines)-1]
	if last.Args["tx_id"] != "0123456789abcdef" {
		t.Fatalf("审计里的 tx_id = %v, 期望 0123456789abcdef", last.Args["tx_id"])
	}
}
