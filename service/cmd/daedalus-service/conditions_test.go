// Condition derivation tests: the ActiveState → Ready mapping, replayability
// of read-only query responses, and that Conditions are actually present in
// service.query (not just in the type and empty at runtime).
package main

import (
	"encoding/json"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
)

// TestDeriveConditions pins the derivation table: active→True and everything
// else False; Reason carries raw SubState; missing keys do not fabricate values
// (empty string is still returned), and transition time stays zero.
func TestDeriveConditions(t *testing.T) {
	cases := []struct {
		name       string
		props      map[string]string
		wantStatus string
		wantReason string
	}{
		{"active", map[string]string{"ActiveState": "active", "SubState": "running"}, objectmodel.ConditionTrue, "running"},
		{"inactive", map[string]string{"ActiveState": "inactive", "SubState": "dead"}, objectmodel.ConditionFalse, "dead"},
		{"failed", map[string]string{"ActiveState": "failed", "SubState": "failed"}, objectmodel.ConditionFalse, "failed"},
		{"键缺失", map[string]string{}, objectmodel.ConditionFalse, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := deriveConditions(tc.props)
			if len(got) != 1 {
				t.Fatalf("派生条件数 = %d, want 1", len(got))
			}
			c := got[0]
			if c.Type != conditionReady || c.Status != tc.wantStatus || c.Reason != tc.wantReason {
				t.Fatalf("派生结果 = %#v, want type=%s status=%s reason=%q",
					c, conditionReady, tc.wantStatus, tc.wantReason)
			}
			if !c.LastTransitionTime.IsZero() {
				t.Fatalf("只读观测不得伪造转换时刻: %s", c.LastTransitionTime)
			}
		})
	}
}

// TestServiceQuery_CarriesConditions end-to-end: the fixture reports
// ActiveState=inactive, asserting the response's Conditions contain Ready=False
// (anti-fake: a handler that only adds the type without populating it fails
// here). Also pins replayability: two calls with the same fixture must return
// byte-identical responses.
func TestServiceQuery_CarriesConditions(t *testing.T) {
	fakeSystemctl(t, happyFixtureOutput)
	session, ctx := connectSession(t)

	res, first := callTool(t, session, ctx, map[string]any{"name": "sshd"})
	if res.IsError {
		t.Fatalf("合法查询被误判为错误: %s", first)
	}
	_, second := callTool(t, session, ctx, map[string]any{"name": "sshd"})
	if first != second {
		t.Fatalf("只读查询回包不可重放:\n%s\n%s", first, second)
	}

	var state objectmodel.ServiceState
	if err := json.Unmarshal([]byte(first), &state); err != nil {
		t.Fatalf("回包不是合法 JSON: %v\n%s", err, first)
	}

	obj := state.Object()
	c, ok := obj.Status.GetCondition(conditionReady)
	if !ok {
		t.Fatalf("回包未携带 %s 条件: %s", conditionReady, first)
	}
	if c.Status != objectmodel.ConditionFalse || c.Reason != "dead" {
		t.Fatalf("条件派生与夹具不符: %#v", c)
	}
}
