package main

// apply_approval_ttl_test.go — the freshness window for human approvals: an approval is not
// a long-lived pass.
//
// An approval binds "you may do this one thing within this small window": approved_at + window
// > now only. Past the window it is void; request and approve again — what was approved at 2am
// "this once" must not become tomorrow's unlimited replay credential.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeApprovalAt writes an approval record with a chosen approved time: shape matches
// daedalus-tx approve verbatim, only approved_at is controllable — freshness cases need to pin
// "how long an approval counts".
func writeApprovalAt(t *testing.T, dir, id, argvSHA, approvedBy string, approvedAt time.Time) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rec := map[string]any{
		"id":          id,
		"argv_sha256": argvSHA,
		// Requester authority = the pending file's stat owner; the test process writes pending, so the requester is itself.
		"requested_by_uid": executorUID,
		"approved_by":      approvedBy,
		"approved_at":      approvedAt.UTC().Format(time.RFC3339),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, id+".json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// approvalFixture walks to the "pending emitted, awaiting approval" step, returning the pending id and the approved argv.
func approvalFixture(t *testing.T) (string, []string) {
	t.Helper()
	argv := []string{"systemctl", "--user", "start", "demo.service"}
	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.PendingID == "" {
		t.Fatalf("第一次调用应出待办: %+v", rej)
	}
	return rej.PendingID, argv
}

// Freshness window: expired ⇒ reject (separate code approval_stale), within window ⇒
// execute normally. Boundary cases take "one minute inside the window" (approved 59 minutes
// ago still counts) and exactly the window edge.
func TestTxApplyApprovalFreshnessWindow(t *testing.T) {
	cases := []struct {
		name       string
		approvedAt time.Duration
		wantStale  bool
	}{
		{name: "两小时前批准已过期", approvedAt: 2 * time.Hour, wantStale: true},
		{name: "窗口边界内侧仍有效", approvedAt: 59 * time.Minute, wantStale: false},
		{name: "三十分钟前批准有效", approvedAt: 30 * time.Minute, wantStale: false},
		{name: "恰好等于窗口即过期", approvedAt: time.Hour, wantStale: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newApplyFixture(t, obsUnknown)
			pendingID, argv := approvalFixture(t)
			writeApprovalAt(t, f.approvals, pendingID, testArgvSHA256(argv), "root", time.Now().Add(-c.approvedAt))

			_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
			if c.wantStale {
				if rej == nil || rej.Error != "approval_stale" {
					t.Fatalf("期望 approval_stale, 收到 %+v", rej)
				}
				// Expired is not "no approval": never execute, and never quietly turn it into "human approval required".
				requireNoChanges(t, readCalls(t, f.calls))
				lines := readAuditLines(t, f.auditLog)
				last := lines[len(lines)-1]
				if last.Outcome != "denied" || last.Args["error"] != "approval_stale" {
					t.Fatalf("过期批准必须落 denied 审计: %+v", last)
				}
				return
			}
			if rej != nil {
				t.Fatalf("窗口内的批准应执行, 收到拒绝 %+v", rej)
			}
			if got := appliedIn(t, readCalls(t, f.calls)); got != 1 {
				t.Fatalf("apply 应被调用一次, 实际 %d 次", got)
			}
		})
	}
}

// The freshness window can be overridden by env; empty means unset (falls back to default window), not "zero window".
func TestTxApplyApprovalFreshnessWindowEnvOverride(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	pendingID, argv := approvalFixture(t)

	// Window shrunk to 10 minutes: a record approved 20 minutes ago must be stale.
	t.Setenv(envApprovalTTL, "10m")
	writeApprovalAt(t, f.approvals, pendingID, testArgvSHA256(argv), "root", time.Now().Add(-20*time.Minute))
	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != "approval_stale" {
		t.Fatalf("窗口 10m 下 20 分钟前的批准应过期, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))

	// Empty value means unset: fall back to the default window (1 hour), same approval still valid.
	t.Setenv(envApprovalTTL, "")
	f2 := newApplyFixture(t, obsUnknown)
	pendingID2, argv2 := approvalFixture(t)
	writeApprovalAt(t, f2.approvals, pendingID2, testArgvSHA256(argv2), "root", time.Now().Add(-30*time.Minute))
	if _, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"}); rej != nil {
		t.Fatalf("空覆盖值应回落到默认窗口, 收到拒绝 %+v", rej)
	}
}

// Malformed override ⇒ fail-closed: an unparseable window forbids execution instead of treating the window as infinite.
func TestTxApplyApprovalFreshnessWindowInvalidEnvIsRejected(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	pendingID, argv := approvalFixture(t)
	t.Setenv(envApprovalTTL, "不是时长")
	writeApprovalAt(t, f.approvals, pendingID, testArgvSHA256(argv), "root", time.Now())

	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != "approval_stale" {
		t.Fatalf("期望 approval_stale, 收到 %+v", rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}
