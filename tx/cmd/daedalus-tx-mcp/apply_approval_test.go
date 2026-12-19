package main

// apply_approval_test.go — the two approval gates: who it was approved for, and how many
// times it can be used.
//
// The fingerprint blocks "approved command ≠ executed command", and the requester check
// blocks "approved, but not your request". Without the latter, someone else's pending record
// on the same id could be approved and executed here on a matching fingerprint — the approval
// becoming an ownerless argv. The third gate is the consumption marker: an approval is
// single-use, and replay must be distinguishable from "command changed", else clients cannot
// know how to recover.
//
// A non-root test process cannot create "someone else's directory/request", so both
// privilege cases are reproduced by identity mismatch: swap the executor uid while the
// on-disk owner / requester in the approval record stays the original identity.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// pendingFromApply runs one tx_apply to get a deterministic pending id (the AI-emits-pending step).
func pendingFromApply(t *testing.T) string {
	t.Helper()
	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.PendingID == "" {
		t.Fatalf("第一次调用应出待办: %+v", rej)
	}
	return rej.PendingID
}

// writeApprovalRecord writes one approval record with the requester uid chosen by the caller —
// that decides "approved for whom"; the rest of the shape matches daedalus-tx approve verbatim.
func writeApprovalRecord(t *testing.T, dir, id, argvSHA string, requestedByUID uint32, approvedAt time.Time) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rec := map[string]any{
		"id":               id,
		"argv_sha256":      argvSHA,
		"requested_by_uid": requestedByUID,
		"approved_by":      "root",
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

// An approval for someone else must not execute: even when argv is verbatim identical and the
// fingerprint matches. This gate is independent of the fingerprint — the fingerprint stops
// "command changed", not "same command but not approved for you".
func TestApprovalForOtherUserRejected(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	argv := []string{"systemctl", "--user", "start", "demo.service"}
	pendingID := pendingFromApply(t)
	// The approval record is for another executor's request, while this executor is the test identity.
	writeApprovalRecord(t, f.approvals, pendingID, testArgvSHA256(argv), executorUID+1, time.Now())
	// Remove this pending record first: a request with "never approved" writes it to disk
	// again, which proves the rejection below did not degrade into "emit a new pending".
	if err := os.Remove(filepath.Join(userPendingDir(f.pending), pendingID+".json")); err != nil {
		t.Fatal(err)
	}

	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != codeApprovalForOtherUser {
		t.Fatalf("期望 %s, 收到 %+v", codeApprovalForOtherUser, rej)
	}
	// The rejection reason must name who it was approved for: both the approver and the agent must see "this is not mine".
	if !strings.Contains(rej.Detail, "不是你的") {
		t.Fatalf("理由应点明请求者不是本人: %q", rej.Detail)
	}
	requireNoChanges(t, readCalls(t, f.calls))
	// Someone else was approved = you have not been approved: must not degenerate into "emit a new pending", nor burn the consumption marker.
	requireNoPending(t, f.pending)
	if entries, err := os.ReadDir(consumedDirFor(executorUID)); err == nil && len(entries) != 0 {
		t.Fatalf("请求者不符不该消费批准: %v", entries)
	}
	lines := readAuditLines(t, f.auditLog)
	last := lines[len(lines)-1]
	if last.Outcome != "denied" || last.Args["error"] != codeApprovalForOtherUser {
		t.Fatalf("审计 = %+v", last)
	}
}

// uid 0 is root itself, not "unspecified": when the executor is root, an approval with
// requested_by_uid=0 must pass to later checks, not be treated as a bad record.
func TestApprovalRootIsRequesterNotUnspecified(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	argv := []string{"systemctl", "--user", "start", "demo.service"}
	pendingID := pendingFromApply(t)
	swapExecutor(t, 0)
	writeApprovalRecord(t, f.approvals, pendingID, testArgvSHA256(argv), 0, time.Now())

	status, approval, err := loadApproval(pendingID, argv, time.Now())
	if status != approvalTrusted {
		t.Fatalf("root 自己签给 root 的批准应可信, 收到 status=%v err=%v", status, err)
	}
	if approval.RequestedByUID == nil || *approval.RequestedByUID != 0 {
		t.Fatalf("requested_by_uid = %v, 期望 0", approval.RequestedByUID)
	}
}

// An approval record missing requested_by_uid is rejected at parse time: missing does not
// mean root, otherwise every "no requester" record would apply to root's agent.
func TestApprovalMissingRequesterRejected(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	argv := []string{"systemctl", "--user", "start", "demo.service"}
	pendingID := pendingFromApply(t)

	rec := map[string]any{
		"id":          pendingID,
		"argv_sha256": testArgvSHA256(argv),
		"approved_by": "root",
		"approved_at": time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(f.approvals, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.approvals, pendingID+".json"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	status, _, lerr := loadApproval(pendingID, argv, time.Now())
	if status != approvalUntrusted {
		t.Fatalf("缺请求者的批准必须按坏记录拒, 收到 status=%v err=%v", status, lerr)
	}
	if !strings.Contains(shortErrText(lerr), "requested_by_uid") {
		t.Fatalf("错误串应点明缺 requested_by_uid: %v", lerr)
	}

	// Run the full path: must not execute once, nor read a "bad record" as "no approval".
	_, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != codeApprovalUntrusted {
		t.Fatalf("期望 %s, 收到 %+v", codeApprovalUntrusted, rej)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Second use of the same approval ⇒ approval_consumed, with argv identical between the two
// calls: the reason is "already used", not "changed command" (that is approval_mismatch).
func TestApprovalConsumedOnSecondUse(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	argv := []string{"systemctl", "--user", "start", "demo.service"}
	pendingID := pendingFromApply(t)
	writeApprovalRecord(t, f.approvals, pendingID, testArgvSHA256(argv), executorUID, time.Now())

	view, rej := txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej != nil {
		t.Fatalf("第一次用这份批准应执行, 收到拒绝 %+v", rej)
	}
	if view.Outcome != "applied" || view.PendingID != pendingID {
		t.Fatalf("view = %+v", view)
	}
	if got := appliedIn(t, readCalls(t, f.calls)); got != 1 {
		t.Fatalf("apply 应被调用一次, 实际 %d 次", got)
	}

	_, rej = txApply(defaultConfig(), applyIn{Kind: "service", Name: "demo.service", DesiredState: "started"})
	if rej == nil || rej.Error != codeApprovalConsumed {
		t.Fatalf("期望 %s, 收到 %+v", codeApprovalConsumed, rej)
	}
	// Replay must not execute a second time: single-use is "claim then burn", not "look at the fingerprint again".
	if got := appliedIn(t, readCalls(t, f.calls)); got != 1 {
		t.Fatalf("重放又执行了一次: apply 共 %d 次", got)
	}
	lines := readAuditLines(t, f.auditLog)
	last := lines[len(lines)-1]
	if last.Outcome != "denied" || last.Args["error"] != codeApprovalConsumed {
		t.Fatalf("审计 = %+v", last)
	}
}

// O_EXCL is the atomicity source of this mechanism: two concurrent claims on the same approval must succeed exactly once.
func TestClaimApprovalAtomic(t *testing.T) {
	newApplyFixture(t, obsUnknown)
	const id = "p-0123456789abcdef"

	errs := make([]error, 2)
	done := make(chan int, len(errs))
	for i := range errs {
		go func(i int) {
			errs[i] = claimApproval(id)
			done <- i
		}(i)
	}
	for range errs {
		<-done
	}

	claimed, consumed := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			claimed++
		case errors.Is(err, errApprovalConsumed):
			consumed++
		default:
			t.Fatalf("并发占批准出现意外错误: %v", err)
		}
	}
	if claimed != 1 || consumed != len(errs)-1 {
		t.Fatalf("成功=%d 已消费=%d, 期望 1/%d", claimed, consumed, len(errs)-1)
	}
}

// Consumed dir owned by someone else ⇒ fail closed, and no taking over or chmod: what markers
// live in another user's dir is up to them, so "used / unused" cannot be decided there.
func TestConsumedDirForeignOwnerFailsClosed(t *testing.T) {
	newApplyFixture(t, obsUnknown)
	// Swap the executor identity: the dir is created by the current identity, so it is "someone else's dir" to the new executor.
	swapExecutor(t, executorUID+1)
	dir := consumedDirFor(executorUID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	before := ownerOf(t, dir)
	beforeInfo, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}

	cerr := claimApproval("p-0123456789abcdef")
	if cerr == nil {
		t.Fatal("消费目录属主不符必须 fail-closed")
	}
	if errors.Is(cerr, errApprovalConsumed) {
		t.Fatal("属主不符不是\"已消费\":环境坏了与重放必须分得开")
	}
	if !strings.Contains(cerr.Error(), "sudo rm -rf "+dir) {
		t.Fatalf("错误串应给出处置步骤: %v", cerr)
	}
	if got := ownerOf(t, dir); got != before {
		t.Fatalf("消费目录属主被改动了: %d → %d", before, got)
	}
	afterInfo, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if afterInfo.Mode().Perm() != beforeInfo.Mode().Perm() {
		t.Fatalf("消费目录模式被改动了: %o → %o", beforeInfo.Mode().Perm(), afterInfo.Mode().Perm())
	}
	// Also must not write the marker elsewhere to "bypass" this dir.
	entries, err := os.ReadDir(filepath.Dir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("消费根目录下多出了东西(标记被写到别处?): %v", entries)
	}
}

// ownerOf is defined in apply_pending_test.go; this only uses it to read owner/mode, also
// keeping the fixture's owner lookup consistent across both files.

// A regular file blocking the consumed dir path ⇒ claimApproval fails (fail-closed), not
// "never consumed so allow".
func TestClaimApprovalRejectsNonDirectoryConsumedPath(t *testing.T) {
	newApplyFixture(t, obsUnknown)
	dir := consumedDirFor(executorUID)
	if err := os.WriteFile(dir, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := claimApproval("p-0123456789abcdef"); err == nil {
		t.Fatal("消费路径不是目录时必须 fail-closed")
	}
	// After the fix claiming works normally: failure leaves no "consumed" illusion.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := claimApproval("p-0123456789abcdef"); err != nil {
		t.Fatalf("消费目录恢复后应能占住: %v", err)
	}
}

// Ownership checking of the consumption-marker dir uses the same ensureUserDir: a new dir
// must belong to the current executor and be 0700.
func TestClaimApprovalCreatesOwnedPrivateDir(t *testing.T) {
	newApplyFixture(t, obsUnknown)
	if err := claimApproval("p-0123456789abcdef"); err != nil {
		t.Fatalf("占住失败: %v", err)
	}
	dir := consumedDirFor(executorUID)
	if got := ownerOf(t, dir); got != executorUID {
		t.Fatalf("消费目录属主 = %d, 期望 %d", got, executorUID)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Fatalf("消费目录模式 = %o, 期望 0700", perm)
	}
	marker, err := os.Lstat(filepath.Join(dir, "p-0123456789abcdef"))
	if err != nil {
		t.Fatalf("消费标记未落盘: %v", err)
	}
	if perm := marker.Mode().Perm(); perm != 0o600 {
		t.Fatalf("消费标记模式 = %o, 期望 0600", perm)
	}
	stat, ok := marker.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != executorUID {
		t.Fatalf("消费标记属主 = %v, 期望 %d", marker.Sys(), executorUID)
	}
}
