package main

// tools_apply_test.go — tier landing of tx_apply: autonomous execution, grant consumption, pending + approval.
//
// Fixtures always use env vars to point grant/pending/approval/usage/audit locations at temp dirs, and swap txBinary
// for a fake CLI: a real CLI would actually touch systemctl, while this pins down "who is allowed to do what".
// Every grant-validation rejection must be able to turn red on its own — so each test breaks one premise only.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
	"github.com/Daedalusys/daedalus-sdk/grant"
)

// The auto tier must genuinely walk begin/propose/apply; propose's step args use the two-key locked schema.
func TestTxApplyAutoTierApplies(t *testing.T) {
	f := newApplyFixture(t, obsEnabledStopped)

	view, rej := txApply(defaultConfig(), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "started", Actor: "ai-client",
	})
	if rej != nil {
		t.Fatalf("auto 档应执行, 收到拒绝 %+v", rej)
	}
	if view.Tier != string(autonomy.TierAuto) || view.Outcome != "applied" {
		t.Fatalf("tier/outcome = %s/%s, 期望 auto/applied", view.Tier, view.Outcome)
	}
	if view.TxID != "0123456789abcdef" {
		t.Fatalf("tx_id = %q", view.TxID)
	}
	if view.GrantID != "" {
		t.Fatalf("auto 档不该消费条子, grant_id = %q", view.GrantID)
	}

	calls := readCalls(t, f.calls)
	if got, want := subcommands(calls), []string{"service-observe", "begin", "propose", "apply"}; !equalStrings(got, want) {
		t.Fatalf("调用序列 = %v, 期望 %v", got, want)
	}
	// propose <tx-id> service.set <args-json>: args may only be the two keys name + desired_state.
	fields := strings.Fields(calls[2])
	if len(fields) != 4 || fields[1] != "0123456789abcdef" || fields[2] != "service.set" {
		t.Fatalf("propose 调用形态不对: %q", calls[2])
	}
	if fields[3] != `{"name":"demo.service","desired_state":"started"}` {
		t.Fatalf("propose args = %s, 期望两键锁定 schema", fields[3])
	}

	lines := readAuditLines(t, f.auditLog)
	if len(lines) != 1 {
		t.Fatalf("期望 1 条审计, 收到 %d", len(lines))
	}
	line := lines[0]
	if line.Identity != serverName || line.Tool != "tx_apply" || line.Outcome != "success" {
		t.Fatalf("审计身份/工具/结果 = %s/%s/%s", line.Identity, line.Tool, line.Outcome)
	}
	if line.Args["tier"] != "auto" || line.Args["tx_id"] != "0123456789abcdef" {
		t.Fatalf("审计 args = %v", line.Args)
	}
	if line.Args["actor"] != "ai-client" {
		t.Fatalf("actor 线索应原样入审计: %v", line.Args["actor"])
	}
	if _, ok := line.Args["decision_path"]; !ok {
		t.Fatalf("审计缺 decision_path: %v", line.Args)
	}
}

// Tier 2 without a grant: reject and provide required_scope, and never call apply.
func TestTxApplyConfirmTierWithoutGrantIsRejected(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)

	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "restarted"})
	if rej == nil {
		t.Fatal("confirm 档无条子应被拒")
	}
	if rej.Error != "grant_required" {
		t.Fatalf("error = %q, 期望 grant_required", rej.Error)
	}
	if rej.Tier != string(autonomy.TierConfirm) {
		t.Fatalf("tier = %q", rej.Tier)
	}
	if got, want := rej.RequiredScope, []string{"systemd:user:restart:demo.service"}; !equalStrings(got, want) {
		t.Fatalf("required_scope = %v, 期望 %v", got, want)
	}
	if rej.Reason == "" {
		t.Fatal("拒绝必须带可读理由")
	}
	requireNoChanges(t, readCalls(t, f.calls))
	lines := readAuditLines(t, f.auditLog)
	if len(lines) != 1 || lines[0].Outcome != "denied" {
		t.Fatalf("拒绝必须落 denied 审计: %+v", lines)
	}
}

// Tier 2 with a matching grant: execute, audit carries grant_id, usage recorded to disk, and grant plaintext never enters audit.
func TestTxApplyConfirmTierWithGrantApplies(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261120-aaaaaaaa", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	g.Note = "半夜挂了就重启-不该进审计"
	writeGrantFile(t, f.grantsDir, g)

	view, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
	})
	if rej != nil {
		t.Fatalf("有匹配条子应执行, 收到拒绝 %+v", rej)
	}
	if view.Outcome != "applied" || view.GrantID != g.ID || view.TxID == "" {
		t.Fatalf("view = %+v", view)
	}
	if appliedIn(t, readCalls(t, f.calls)) != 1 {
		t.Fatal("apply 应恰好被调用一次")
	}

	lines := readAuditLines(t, f.auditLog)
	if len(lines) != 1 {
		t.Fatalf("期望 1 条审计, 收到 %d", len(lines))
	}
	if lines[0].Args["grant_id"] != g.ID || lines[0].Args["tier"] != "confirm" {
		t.Fatalf("审计 args = %v", lines[0].Args)
	}
	raw, err := os.ReadFile(f.auditLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), g.Note) {
		t.Fatal("条子明文(note)不得进审计链")
	}

	usage, err := os.ReadFile(filepath.Join(f.txDir, grant.UsageFileNameFor(executorUID)))
	if err != nil {
		t.Fatalf("用量记账未落盘: %v", err)
	}
	if !strings.Contains(string(usage), g.ID) {
		t.Fatalf("用量记账缺条子 id: %s", usage)
	}
}

// Forged grant: JSON claims root, but the file owner is a normal user not in the issuer allowlist ⇒ reject.
// This test is meaningless under root (root can always sign), so skip it explicitly.
func TestTxApplyRejectsForgedGrant(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 恒可签, 伪造签发者身份无从构造")
	}
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261120-bbbbbbbb", "systemd:user:restart:demo.service", 1, 30*time.Minute)
	g.IssuedBy = "root" // Tamper with the self-reported identity; the consuming side does not trust it
	writeGrantFile(t, f.grantsDir, g)

	_, rej := txApply(defaultConfig(), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
	})
	if rej == nil {
		t.Fatal("伪造签发者的条子必须被拒")
	}
	if rej.Error != "grant_unauthorized" {
		t.Fatalf("error = %q, 期望 grant_unauthorized", rej.Error)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Forged grant: the issuer hand-writes a grant exceeding its own authorization (scope or TTL out of bounds) ⇒ consuming side rejects.
// This test proves "validation at issuance time" is not sufficient: the consuming side re-evaluates everything.
func TestTxApplyRejectsGrantBeyondSignerAuthority(t *testing.T) {
	t.Run("beyond max_scope", func(t *testing.T) {
		f := newApplyFixture(t, obsEnabledRunning)
		cfg := autonomy.Default()
		signer, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		cfg.Signers = []autonomy.Signer{{
			User:     signer.Username,
			MaxScope: []string{"systemd:user:start:*"},
			MaxTTL:   time.Hour,
			MaxUses:  5,
		}}
		g := makeGrant("g-20261120-66666666", "systemd:user:restart:demo.service", 1, 30*time.Minute)
		writeGrantFile(t, f.grantsDir, g)

		_, rej := txApply(&cfg, applyIn{
			Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
		})
		if rej == nil || rej.Error != "grant_unauthorized" {
			t.Fatalf("期望 grant_unauthorized, 收到 %+v", rej)
		}
		requireNoChanges(t, readCalls(t, f.calls))
	})

	t.Run("beyond max_ttl", func(t *testing.T) {
		f := newApplyFixture(t, obsEnabledRunning)
		cfg := autonomy.Default()
		signer, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		cfg.Signers = []autonomy.Signer{{
			User:     signer.Username,
			MaxScope: []string{"systemd:user:restart:*"},
			MaxTTL:   10 * time.Minute,
			MaxUses:  5,
		}}
		g := makeGrant("g-20261120-77777777", "systemd:user:restart:demo.service", 1, 40*time.Minute)
		writeGrantFile(t, f.grantsDir, g)

		_, rej := txApply(&cfg, applyIn{
			Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
		})
		if rej == nil || rej.Error != "grant_unauthorized" {
			t.Fatalf("期望 grant_unauthorized, 收到 %+v", rej)
		}
		requireNoChanges(t, readCalls(t, f.calls))
	})
}

// Grant filename and content id differ: the two sources of truth disagree, do not trust either.
func TestTxApplyRejectsGrantWithMismatchedFileID(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261120-88888888", "systemd:user:restart:demo.service", 1, 30*time.Minute)
	// Deliberately write under another filename while the id in content stays g.ID.
	data, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	other := "g-20261120-99999999"
	if err := os.WriteFile(filepath.Join(f.grantsDir, other+".json"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	_, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: other,
	})
	if rej == nil || rej.Error != "grant_invalid" {
		t.Fatalf("期望 grant_invalid, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Expired grant: an independently distinguishable reason, not confused with "exhausted / scope mismatch / revoked".
func TestTxApplyRejectsExpiredGrant(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261120-cccccccc", "systemd:user:restart:demo.service", 1, -30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)

	_, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
	})
	if rej == nil || rej.Error != "grant_expired" {
		t.Fatalf("期望 grant_expired, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Exhausted grant: the usage ledger already has max_uses consumptions ⇒ reject, and write no new record.
func TestTxApplyRejectsExhaustedGrant(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261120-dddddddd", "systemd:user:restart:demo.service", 1, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)
	if err := os.MkdirAll(f.txDir, 0o755); err != nil {
		t.Fatal(err)
	}
	seed := fmt.Sprintf("{\"grant_id\":%q,\"used_at\":%q}\n",
		g.ID, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano))
	if err := os.WriteFile(filepath.Join(f.txDir, grant.UsageFileNameFor(executorUID)), []byte(seed), 0o640); err != nil {
		t.Fatal(err)
	}

	_, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
	})
	if rej == nil || rej.Error != "grant_exhausted" {
		t.Fatalf("期望 grant_exhausted, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Scope mismatch: the grant was signed for restart while this action is stop ⇒ reject, and the reason must mention "scope".
func TestTxApplyRejectsScopeMismatch(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261120-eeeeeeee", "systemd:user:restart:*", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)

	_, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "stopped", GrantID: g.ID,
	})
	if rej == nil || rej.Error != "grant_scope_mismatch" {
		t.Fatalf("期望 grant_scope_mismatch, 收到 %+v", rej)
	}
	if !strings.Contains(rej.Reason, "作用域") {
		t.Fatalf("理由应提到作用域: %q", rej.Reason)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Revoked grant: the file has been deleted (revocation = deleting the file), distinguishable from "no grant supplied".
func TestTxApplyRejectsRevokedGrant(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)

	_, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: "g-20261120-ffffffff",
	})
	if rej == nil || rej.Error != "grant_revoked" {
		t.Fatalf("期望 grant_revoked, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Accounting failure must fail closed: accounting happens before execution, and if it cannot record, do not execute.
func TestTxApplyFailsClosedWhenUsageRecordingFails(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261120-11111111", "systemd:user:restart:demo.service", 1, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)
	// An empty override variable is misconfiguration (dirs explicitly rejects it), so resolving the usage log path fails.
	t.Setenv("DAEDALUS_TX_DIR", "")

	_, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
	})
	if rej == nil || rej.Error != "grant_usage_failed" {
		t.Fatalf("期望 grant_usage_failed, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Single-use must hold under in-process concurrency: the SDK only offers "read count / append count",
// and "read→decide→record" is guarded by the consuming side's single mutex; otherwise 8 concurrent calls could spend one single-use grant.
func TestTxApplyGrantSingleUseUnderConcurrency(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261120-22222222", "systemd:user:restart:demo.service", 1, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)
	cfg := signerConfig(t)

	const workers = 8
	views := make([]applyView, workers)
	rejs := make([]*applyRejection, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			defer wg.Done()
			views[i], rejs[i] = txApply(cfg, applyIn{
				Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
			})
		}(i)
	}
	wg.Wait()

	applied, exhausted := 0, 0
	for i := 0; i < workers; i++ {
		switch {
		case rejs[i] == nil && views[i].Outcome == "applied":
			applied++
		case rejs[i] != nil && rejs[i].Error == "grant_exhausted":
			exhausted++
		default:
			t.Fatalf("并发结果不在预期集合: view=%+v rej=%+v", views[i], rejs[i])
		}
	}
	if applied != 1 || exhausted != workers-1 {
		t.Fatalf("applied=%d exhausted=%d, 期望 1/%d", applied, exhausted, workers-1)
	}
	if got := appliedIn(t, readCalls(t, f.calls)); got != 1 {
		t.Fatalf("apply 被调用 %d 次, 期望 1", got)
	}
}

// Tier 3 only emits a pending record: writes pending (with argv), writes no approval record, does not execute.
func TestTxApplyHumanTierWritesPending(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)

	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil {
		t.Fatal("human 档应被拒(不执行)")
	}
	if rej.Error != "human_approval_required" || rej.Tier != string(autonomy.TierHuman) {
		t.Fatalf("rejection = %+v", rej)
	}
	if rej.PendingID == "" {
		t.Fatal("human 档必须给出 pending_id")
	}
	if got, want := rej.Argv, []string{"systemctl", "--user", "start", "demo.service"}; !equalStrings(got, want) {
		t.Fatalf("argv = %v, 期望 %v", got, want)
	}
	// A proposal must carry the argv fingerprint: it is what humans copy into approve --expect-sha256.
	if rej.ArgvSHA256 != testArgvSHA256(rej.Argv) {
		t.Fatalf("argv_sha256 = %q, 期望 %q", rej.ArgvSHA256, testArgvSHA256(rej.Argv))
	}

	data, err := os.ReadFile(filepath.Join(userPendingDir(f.pending), rej.PendingID+".json"))
	if err != nil {
		t.Fatalf("待办未落盘: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("待办不是 JSON: %v", err)
	}
	for _, key := range []string{"id", "kind", "name", "desired_state", "argv", "scope", "reason", "created_at", "expires_at"} {
		if _, ok := doc[key]; !ok {
			t.Fatalf("待办缺字段 %q: %s", key, data)
		}
	}
	if doc["id"] != rej.PendingID || doc["scope"] != "systemd:user:start:demo.service" {
		t.Fatalf("待办内容 = %s", data)
	}

	entries, err := os.ReadDir(f.approvals)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("AI 不能给自己写批准记录: %v", entries)
	}
	requireNoChanges(t, readCalls(t, f.calls))
	// Emitting a pending record is not a rejection: audit records proposed, with tier=human.
	lines := readAuditLines(t, f.auditLog)
	if len(lines) != 1 || lines[0].Outcome != "proposed" || lines[0].Args["tier"] != "human" {
		t.Fatalf("审计 = %+v", lines)
	}
	if lines[0].Args["pending_id"] != rej.PendingID {
		t.Fatalf("审计 pending_id = %v", lines[0].Args["pending_id"])
	}
}

// Tier 3 never executes even with a valid grant: a grant does not grant permission for the human tier.
func TestTxApplyHumanTierIgnoresValidGrant(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	g := makeGrant("g-20261120-33333333", "systemd:user:start:demo.service", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)

	_, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "started", GrantID: g.ID,
	})
	if rej == nil || rej.Error != "human_approval_required" {
		t.Fatalf("期望 human_approval_required, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Approval record present and argv verbatim identical ⇒ execute as the caller's identity (not root on their behalf).
func TestTxApplyHumanTierWithApprovalExecutes(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	argv := []string{"systemctl", "--user", "start", "demo.service"}

	// First call obtains a deterministic pending id (the AI emits pending).
	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.PendingID == "" {
		t.Fatalf("第一次调用应出待办: %+v", rej)
	}
	pendingID := rej.PendingID
	writeApproval(t, f.approvals, pendingID, testArgvSHA256(argv), "root")

	view, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej != nil {
		t.Fatalf("批准后应执行, 收到拒绝 %+v", rej)
	}
	if view.Outcome != "applied" || view.Tier != string(autonomy.TierHuman) || view.ApprovedBy != "root" {
		t.Fatalf("view = %+v", view)
	}
	if view.PendingID != pendingID {
		t.Fatalf("pending_id = %q, 期望 %q", view.PendingID, pendingID)
	}
	calls := readCalls(t, f.calls)
	if appliedIn(t, calls) != 1 {
		t.Fatalf("apply 应被调用一次: %v", calls)
	}
	lines := readAuditLines(t, f.auditLog)
	last := lines[len(lines)-1]
	if last.Outcome != "success" || last.Args["approved_by"] != "root" || last.Args["tier"] != "human" {
		t.Fatalf("审计 = %+v", last)
	}
}

// Approval binds the concrete argv: fingerprint mismatch ⇒ reject; changed parameters are a new action.
func TestTxApplyHumanTierWithMismatchedApprovalIsRejected(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.PendingID == "" {
		t.Fatalf("第一次调用应出待办: %+v", rej)
	}
	// The human approved another argv (restart), which is a different action from the start to run here.
	wrong := testArgvSHA256([]string{"systemctl", "--user", "restart", "demo.service"})
	writeApproval(t, f.approvals, rej.PendingID, wrong, "root")

	_, rej = txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != "approval_mismatch" {
		t.Fatalf("期望 approval_mismatch, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Idempotent: already in desired state ⇒ noop, no transaction, no apply call, but audit still leaves a trace.
func TestTxApplyIsIdempotentWhenAlreadyInDesiredState(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)

	view, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej != nil {
		t.Fatalf("幂等路径不该被拒: %+v", rej)
	}
	if view.Outcome != "noop" || view.TxID != "" {
		t.Fatalf("view = %+v", view)
	}
	requireNoChanges(t, readCalls(t, f.calls))
	lines := readAuditLines(t, f.auditLog)
	if len(lines) != 1 || lines[0].Outcome != "noop" {
		t.Fatalf("幂等路径必须落 noop 审计: %+v", lines)
	}
}

// The unit name must end in .service: no implicit suffixing; observation and propose consume the same literal.
func TestTxApplyRejectsNonServiceUnitName(t *testing.T) {
	f := newApplyFixture(t, obsEnabledStopped)
	for _, name := range []string{"demo.timer", "demo"} {
		_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: name, DesiredState: "started"})
		if rej == nil || rej.Error != "invalid_name" {
			t.Fatalf("name=%q 期望 invalid_name, 收到 %+v", name, rej)
		}
	}
	// Name gate runs before observation: not even service-observe should be called.
	if calls := readCalls(t, f.calls); len(calls) != 0 {
		t.Fatalf("非法单元名不该触发任何 CLI 调用: %v", calls)
	}
}

// End-to-end through a real MCP session: tx_apply is no longer a placeholder and returns a structured view on success.
func TestTxApplyThroughMCPSessionApplies(t *testing.T) {
	f := newApplyFixture(t, obsEnabledStopped)
	session, closeSession := connectTestSession(t, defaultConfig())
	defer closeSession()

	res := callToolText(t, session, "tx_apply", map[string]any{
		"kind": "service", "name": "demo.service", "desired_state": "started",
	})
	if res.IsError {
		t.Fatalf("auto 档经 MCP 应成功: %s", res.text)
	}
	var view applyView
	if err := json.Unmarshal([]byte(res.text), &view); err != nil {
		t.Fatalf("返回不是 JSON: %v\n%s", err, res.text)
	}
	if view.Outcome != "applied" || view.Tier != "auto" || view.TxID == "" {
		t.Fatalf("view = %+v", view)
	}
	if appliedIn(t, readCalls(t, f.calls)) != 1 {
		t.Fatal("apply 应被调用一次")
	}
}

// Rejections through MCP must also carry a machine-readable code and required_scope.
func TestTxApplyThroughMCPSessionReturnsStructuredRejection(t *testing.T) {
	newApplyFixture(t, obsEnabledRunning)
	session, closeSession := connectTestSession(t, defaultConfig())
	defer closeSession()

	res := callToolText(t, session, "tx_apply", map[string]any{
		"kind": "service", "name": "demo.service", "desired_state": "restarted",
	})
	if !res.IsError {
		t.Fatal("confirm 档无条子必须标记 isError")
	}
	var rej applyRejection
	if err := json.Unmarshal([]byte(res.text), &rej); err != nil {
		t.Fatalf("拒绝不是结构化 JSON: %v\n%s", err, res.text)
	}
	if rej.Error != "grant_required" || rej.Tier != "confirm" || len(rej.RequiredScope) != 1 {
		t.Fatalf("rejection = %+v", rej)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// toolText is a compact view of a single-text-block tool result.
type toolText struct {
	text    string
	IsError bool
}

func callToolText(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) toolText {
	t.Helper()
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool %s: %v", name, err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("%s 期望单文本块, 收到 %d 块", name, len(res.Content))
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("%s 内容类型 = %T", name, res.Content[0])
	}
	return toolText{text: text.Text, IsError: res.IsError}
}

// requireNoPending asserts there is no new pending record under the executor: an untrusted approval must not degenerate into "request again".
func requireNoPending(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(userPendingDir(root))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("不该写出待办: %v", entries)
	}
}

// Approvals dir swapped for a symlink: approval untrusted ⇒ reject, and do not emit a new pending record.
func TestTxApplyRejectsSymlinkedApprovalsDir(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	realDir := filepath.Join(t.TempDir(), "real-approvals")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, f.approvals); err != nil {
		t.Fatal(err)
	}

	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != "approval_untrusted" {
		t.Fatalf("期望 approval_untrusted, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
	requireNoPending(t, f.pending)
}

// Approvals dir group/other writable: this gate no longer exists, so reject as approval untrusted.
func TestTxApplyRejectsWritableApprovalsDir(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	if err := os.MkdirAll(f.approvals, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.approvals, 0o777); err != nil {
		t.Fatal(err)
	}

	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != "approval_untrusted" {
		t.Fatalf("期望 approval_untrusted, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Approvals dir owner is not root: files inside are no longer guaranteed to be written only by root, approval invalid.
func TestTxApplyRejectsUnexpectedApprovalsDirOwner(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	if err := os.MkdirAll(f.approvals, 0o755); err != nil {
		t.Fatal(err)
	}
	approvalDirOwnerUID = uint32(os.Geteuid()) + 1

	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != "approval_untrusted" {
		t.Fatalf("期望 approval_untrusted, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Approval record swapped for a symlink: content comes from outside the approvals dir, reject as approval untrusted.
func TestTxApplyRejectsSymlinkedApprovalRecord(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.PendingID == "" {
		t.Fatalf("第一次调用应出待办: %+v", rej)
	}
	argv := []string{"systemctl", "--user", "start", "demo.service"}
	realPath := filepath.Join(t.TempDir(), "approval.json")
	rec := fmt.Sprintf(`{"id":%q,"argv_sha256":%q,"requested_by_uid":%d,"approved_by":"root","approved_at":%q}`,
		rej.PendingID, testArgvSHA256(argv), executorUID, time.Now().UTC().Format(time.RFC3339))
	if err := os.WriteFile(realPath, []byte(rec), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(f.approvals, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPath, filepath.Join(f.approvals, rej.PendingID+".json")); err != nil {
		t.Fatal(err)
	}

	_, rej = txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != "approval_untrusted" {
		t.Fatalf("期望 approval_untrusted, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Tool descriptions are the human-facing side: must state the shapes of all three kinds and "not found ⇒ human tier",
// otherwise clients would guess the other two kinds from service's shape.
func TestToolDescriptionsCoverTaskAndContainer(t *testing.T) {
	session, closeSession := connectTestSession(t, defaultConfig())
	defer closeSession()

	res, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	descriptions := map[string]string{}
	fields := map[string]map[string]string{}
	for _, tool := range res.Tools {
		descriptions[tool.Name] = tool.Description
		fields[tool.Name] = map[string]string{}
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatalf("序列化 %s 的 inputSchema: %v", tool.Name, err)
		}
		var schema struct {
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatalf("解析 %s 的 inputSchema: %v", tool.Name, err)
		}
		for name, prop := range schema.Properties {
			fields[tool.Name][name] = prop.Description
		}
	}

	for _, name := range []string{"tx_preview", "tx_apply"} {
		desc, ok := descriptions[name]
		if !ok {
			t.Fatalf("未见工具 %s", name)
		}
		for _, want := range []string{"service", "task", "container"} {
			if !strings.Contains(desc, want) {
				t.Fatalf("%s 的描述未提到 %s: %q", name, want, desc)
			}
		}
		if !strings.Contains(desc, "human") {
			t.Fatalf("%s 的描述未点明 human 档: %q", name, desc)
		}
		kindDesc := fields[name]["kind"]
		for _, want := range []string{"service", "task", "container"} {
			if !strings.Contains(kindDesc, want) {
				t.Fatalf("%s 的 kind 字段描述未提到 %s: %q", name, want, kindDesc)
			}
		}
		stateDesc := fields[name]["desired_state"]
		for _, want := range []string{"enabled", "disabled", "started", "stopped", "absent"} {
			if !strings.Contains(stateDesc, want) {
				t.Fatalf("%s 的 desired_state 字段描述未提到 %s: %q", name, want, stateDesc)
			}
		}
	}
}
