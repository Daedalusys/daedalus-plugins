package main

// apply_kinds_test.go — the apply surface for the task/container kinds.
//
// Two invariants: observation is selected per kind, and missing observation ⇒ unknown
// attributes ⇒ always tier 3 (no attribute is available for downgrading); and a request must
// never go through service-observe (using service observation as task attributes would
// wrongly downgrade).

import (
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// task apply: observation unavailable ⇒ attributes unknown ⇒ always human_approval_required,
// with pending_id and argv. (The fake CLI has no task-observe, equivalent to "not found".)
func TestTxApplyTaskRequiresHumanApproval(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	_, rej := txApply(defaultConfig(), applyIn{Kind: kindTask, Name: "backup.timer", DesiredState: "enabled"})
	if rej == nil {
		t.Fatal("task 的 apply 必须出待办, 不该直接执行")
	}
	if rej.Error != codeApprovalRequired {
		t.Fatalf("error = %q, 期望 %q", rej.Error, codeApprovalRequired)
	}
	if rej.Tier != string(autonomy.TierHuman) {
		t.Fatalf("tier = %q, 期望 human", rej.Tier)
	}
	if rej.PendingID == "" {
		t.Fatal("应带 pending_id")
	}
	want := []string{"systemctl", "--user", "enable", "backup.timer"}
	if !equalStrings(rej.Argv, want) {
		t.Fatalf("argv = %v, 期望 %v", rej.Argv, want)
	}
	// Pending emitted but not executed: begin/propose/apply must not happen once.
	requireNoChanges(t, readCalls(t, f.calls))
}

// container apply: likewise observation unavailable ⇒ always tier 3, argv shaped like podman start <name>.
func TestTxApplyContainerRequiresHumanApproval(t *testing.T) {
	f := newApplyFixture(t, obsUnknown)
	_, rej := txApply(defaultConfig(), applyIn{Kind: kindContainer, Name: "web", DesiredState: "started"})
	if rej == nil {
		t.Fatal("container 的 apply 必须出待办, 不该直接执行")
	}
	if rej.Error != codeApprovalRequired {
		t.Fatalf("error = %q, 期望 %q", rej.Error, codeApprovalRequired)
	}
	if rej.Tier != string(autonomy.TierHuman) {
		t.Fatalf("tier = %q, 期望 human", rej.Tier)
	}
	want := []string{"podman", "start", "web"}
	if !equalStrings(rej.Argv, want) {
		t.Fatalf("argv = %v, 期望 %v", rej.Argv, want)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Non-service kinds never call service-observe: the observation command only understands
// .service units, and taking its result as task/container attributes would read "not found"
// as "known", wrongly downgrading. Positive side pinned too: each kind must call its own
// observation command and must not fall back to "always-empty observation".
func TestTxApplyNeverObservesNonServiceKinds(t *testing.T) {
	for _, tc := range []struct {
		kind        string
		in          applyIn
		wantObserve string
	}{
		{kindTask, applyIn{Kind: kindTask, Name: "backup.timer", DesiredState: "enabled"}, "task-observe --name backup.timer"},
		{kindContainer, applyIn{Kind: kindContainer, Name: "web", DesiredState: "started"}, "container-observe --name web"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			f := newApplyFixture(t, obsEnabledStopped)
			_, rej := txApply(defaultConfig(), tc.in)
			if rej == nil || rej.Error != codeApprovalRequired {
				t.Fatalf("期望 %s, 收到 %+v", codeApprovalRequired, rej)
			}
			calls := readCalls(t, f.calls)
			for _, call := range calls {
				if strings.HasPrefix(call, "service-observe") {
					t.Fatalf("%s 的 apply 调用了 service-observe: %q", tc.kind, call)
				}
			}
			if !hasCall(calls, tc.wantObserve) {
				t.Fatalf("%s 的 apply 未调 %q: %v", tc.kind, tc.wantObserve, calls)
			}
		})
	}
}
