package main

// apply_argv_binding_test.go — structural binding between the approved fingerprint and the
// transaction's two keys.
//
// Humans approve argv, while transactions use two keys (name + desired_state). If the two
// tables compute independently, one edit yields "approved one command, executed another".
// Hence the two keys must be parsed from argv, not copied from the request — per-verb
// round-trip cases pin that binding down.

import (
	"fmt"
	"strings"
	"testing"
)

// serviceVerbCases is the expected mapping of the verb table: hard-coded literals, not derived
// from the production table — the test must prove the contract, not that the implementation
// agrees with itself.
var serviceVerbCases = []struct {
	desiredState string
	verb         string
}{
	{desiredState: "started", verb: "start"},
	{desiredState: "stopped", verb: "stop"},
	{desiredState: "restarted", verb: "restart"},
	{desiredState: "enabled", verb: "enable"},
	{desiredState: "disabled", verb: "disable"},
}

// Per verb: desired state→verb, verb→desired state, argv→two keys must all close.
// Breaking any mapping must turn this test red.
func TestServiceVerbTableRoundTrip(t *testing.T) {
	for _, c := range serviceVerbCases {
		t.Run(c.desiredState, func(t *testing.T) {
			verb, ok := verbForDesiredState(c.desiredState)
			if !ok || verb != c.verb {
				t.Fatalf("期望状态 %q 应翻成动词 %q, 实际 %q(存在=%v)", c.desiredState, c.verb, verb, ok)
			}
			back, ok := desiredStateForVerb(c.verb)
			if !ok || back != c.desiredState {
				t.Fatalf("动词 %q 应翻回期望状态 %q, 实际 %q(存在=%v)", c.verb, c.desiredState, back, ok)
			}

			view, serr := buildPreview(kindService, c.desiredState, "demo.service", domainUser, defaultConfig(),
				observation{enabled: true, running: false, known: true})
			if serr != nil {
				t.Fatalf("判定失败: %+v", serr)
			}
			want := []string{"systemctl", "--user", c.verb, "demo.service"}
			if !equalStrings(view.Argv, want) {
				t.Fatalf("argv = %v, 期望 %v", view.Argv, want)
			}

			intent, ok := intentFromArgv(kindService, view.Argv)
			if !ok {
				t.Fatalf("argv %v 反解不出两键", view.Argv)
			}
			if intent.Name != "demo.service" || intent.DesiredState != c.desiredState {
				t.Fatalf("argv 反解 = %+v, 期望 name=demo.service desired_state=%s", intent, c.desiredState)
			}
		})
	}
}

// The transaction's two keys must come from the approved argv: tamper with the two keys in
// view, and propose's args must still be the argv-derived ones — this is the "execute what was
// approved" binding.
func TestTransactionKeysAreDerivedFromArgv(t *testing.T) {
	for _, c := range serviceVerbCases {
		t.Run(c.desiredState, func(t *testing.T) {
			f := newApplyFixture(t, obsEnabledStopped)
			view, serr := buildPreview(kindService, c.desiredState, "demo.service", domainUser, defaultConfig(),
				observation{enabled: true, running: false, known: true})
			if serr != nil {
				t.Fatalf("判定失败: %+v", serr)
			}
			// Simulate "two keys not from the same source as argv": the request side is changed to another action.
			view.Name = "tampered.service"
			view.DesiredState = "tampered"

			if _, rej := runTransaction(view, map[string]any{}); rej != nil {
				t.Fatalf("事务应执行: %+v", rej)
			}
			propose := ""
			for _, call := range readCalls(t, f.calls) {
				if strings.HasPrefix(call, "propose ") {
					propose = call
				}
			}
			if propose == "" {
				t.Fatalf("未见 propose 调用: %v", readCalls(t, f.calls))
			}
			want := fmt.Sprintf(`{"name":"demo.service","desired_state":%q}`, c.desiredState)
			if !strings.Contains(propose, want) {
				t.Fatalf("propose args = %s, 期望含 %s", propose, want)
			}
			if strings.Contains(propose, "tampered") {
				t.Fatalf("propose args 用了请求里的字面量,没有绑定 argv: %s", propose)
			}
		})
	}
}

// Any argv whose two keys cannot be parsed is rejected: never fall back to the request's desired state to guess.
func TestTransactionRejectsArgvWithoutTwoKeys(t *testing.T) {
	f := newApplyFixture(t, obsEnabledStopped)
	view, serr := buildPreview(kindService, "started", "demo.service", domainUser, defaultConfig(),
		observation{enabled: true, running: false, known: true})
	if serr != nil {
		t.Fatalf("判定失败: %+v", serr)
	}
	view.Argv = []string{"systemctl", "--user", "reload", "demo.service"}

	if _, rej := runTransaction(view, map[string]any{}); rej == nil {
		t.Fatal("反解不出两键的 argv 必须被拒")
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// Argv parsing for all three kinds must close: canonical argv → intent → the same argv.
// Parsing is the execution side of "execute what was approved"; failure to parse fails closed.
func TestIntentFromArgvRoundTripPerKind(t *testing.T) {
	cases := []struct {
		kind         string
		desiredState string
		name         string
		argv         []string
	}{
		{kindService, "started", "demo.service", []string{"systemctl", "--user", "start", "demo.service"}},
		{kindTask, "enabled", "backup.timer", []string{"systemctl", "--user", "enable", "backup.timer"}},
		{kindContainer, "started", "web", []string{"podman", "start", "web"}},
		{kindContainer, "absent", "web", []string{"podman", "rm", "--force", "web"}},
	}
	for _, c := range cases {
		t.Run(c.kind+"/"+c.desiredState, func(t *testing.T) {
			got, ok := intentFromArgv(c.kind, c.argv)
			if !ok {
				t.Fatalf("argv %v 反解不出意图", c.argv)
			}
			if got.Kind != c.kind || got.Name != c.name || got.DesiredState != c.desiredState {
				t.Fatalf("反解 = %+v, 期望 kind=%s name=%s desired_state=%s", got, c.kind, c.name, c.desiredState)
			}
			spec, ok := lookupKind(c.kind)
			if !ok {
				t.Fatalf("kind %q 应在表内", c.kind)
			}
			back, ok := spec.Argv(got.DesiredState, got.Name)
			if !ok || !equalStrings(back, c.argv) {
				t.Fatalf("回组 argv = %v, 期望 %v", back, c.argv)
			}
		})
	}
}

// The input to parsing is "text awaiting approval", not trusted input: an extra token, verb
// off the table, name failing the gate, or kind/argv shape mismatch all fail to parse.
func TestIntentFromArgvRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		kind string
		argv []string
	}{
		{"多一个 token", kindService, []string{"systemctl", "--user", "start", "demo.service", "extra"}},
		{"动词不在表内", kindService, []string{"systemctl", "--user", "reload", "demo.service"}},
		{"task 名字不过门", kindTask, []string{"systemctl", "--user", "enable", "backup.service"}},
		{"task 动词不匹配", kindTask, []string{"systemctl", "--user", "start", "backup.timer"}},
		{"kind 与 argv 形态不符", kindService, []string{"podman", "start", "web"}},
		{"kind 与 argv 形态不符(容器)", kindContainer, []string{"systemctl", "--user", "start", "demo.service"}},
		{"容器名不过门", kindContainer, []string{"podman", "start", "-web"}},
		{"容器 rm 缺 --force", kindContainer, []string{"podman", "rm", "web"}},
		{"未知 kind", "package", []string{"dnf", "install", "nginx"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := intentFromArgv(tc.kind, tc.argv); ok {
				t.Fatalf("不应反解成功, 实际 %+v", got)
			}
		})
	}
}
