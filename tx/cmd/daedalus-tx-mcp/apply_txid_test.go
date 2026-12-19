package main

// apply_txid_test.go — when a transaction was created but a later step fails, the tx id must
// remain in the audit and rejection body.
//
// A successful begin already leaves a journal on disk. If propose/apply then fails and the id
// is dropped, operators are left with an orphan transaction nobody can point to: they cannot
// tell which one to inspect, nor tie the failed call to the journal. New kinds make this path
// more common (core's Propose rejects directly when a task/container target does not exist),
// so this binding must be pinned.

import (
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/pending"
)

// proposeFakeCLI: begin returns an id normally, propose fails immediately (simulating core rejecting "target not found").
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

// apply for auto tier (service + enabled not running) goes straight to propose: a failure must not drop the tx id.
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

// Full task path: execution after human approval hits core's Propose rejection — the approval
// is already claimed, yet the transaction stays on disk. This path needs the tx id most:
// humans must know which journal to clean up.
func TestTxApplyKeepsTxIDForTaskAfterHumanApproval(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	installFakeTxScript(t, proposeFakeCLI)

	// First call: apply emits a pending record (tier 3).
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

	// Second call: approval is consumed and execution hits the Propose rejection.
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
