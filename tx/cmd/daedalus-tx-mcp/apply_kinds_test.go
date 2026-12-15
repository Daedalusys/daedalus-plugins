package main

// apply_kinds_test.go —— task/container 两种 kind 的 apply 面。
//
// 两条不变量:一是恒第三档(没有只读观测就没有可降档的属性),二是一次申请
// 走 service-observe 都不行(拿 service 的观测当 task 的属性会误降档)。

import (
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// task 的 apply:恒 human_approval_required,带 pending_id 与 argv。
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
	// 出了待办但没执行:begin/propose/apply 一次都不该发生。
	requireNoChanges(t, readCalls(t, f.calls))
}

// container 的 apply:同样是恒第三档,argv 形如 podman start <name>。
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

// 非 service 的 kind 绝不调用 service-observe:观测命令只认 .service 单元,
// 拿它的结果当 task/容器属性会把"查不到"读成"已知",从而错误降档。
func TestTxApplyNeverObservesNonServiceKinds(t *testing.T) {
	for _, tc := range []struct {
		kind string
		in   applyIn
	}{
		{kindTask, applyIn{Kind: kindTask, Name: "backup.timer", DesiredState: "enabled"}},
		{kindContainer, applyIn{Kind: kindContainer, Name: "web", DesiredState: "started"}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			f := newApplyFixture(t, obsEnabledStopped)
			_, rej := txApply(defaultConfig(), tc.in)
			if rej == nil || rej.Error != codeApprovalRequired {
				t.Fatalf("期望 %s, 收到 %+v", codeApprovalRequired, rej)
			}
			for _, call := range readCalls(t, f.calls) {
				if strings.HasPrefix(call, "service-observe") {
					t.Fatalf("%s 的 apply 调用了 service-observe: %q", tc.kind, call)
				}
			}
		})
	}
}
