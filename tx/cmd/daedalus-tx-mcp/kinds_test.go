package main

// kinds_test.go —— kind 描述表的契约:适配器、动词表、名称门、作用域与 argv。
//
// 期望值一律写字面量:用例要能证明契约,而不是证明实现自己跟自己对得上。
// 三种 kind 共用一张表,所以这里的断言对每一个 kind 逐条成立。

import (
	"testing"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// TestLookupKindTable:三种 kind 各自认一个适配器;表外的 kind(package/policy)
// 一律不接 —— "不认识就不做"。
func TestLookupKindTable(t *testing.T) {
	cases := []struct {
		kind    string
		adapter string
	}{
		{kindService, adapterServiceSet},
		{kindTask, adapterTaskSet},
		{kindContainer, adapterContainerSet},
	}
	for _, c := range cases {
		spec, ok := lookupKind(c.kind)
		if !ok {
			t.Fatalf("kind %q 应在表内", c.kind)
		}
		if spec.Kind != c.kind || spec.Adapter != c.adapter {
			t.Fatalf("kind %q 的描述 = %+v, 期望 adapter=%s", c.kind, spec, c.adapter)
		}
		byAdapter, ok := kindForAdapter(c.adapter)
		if !ok || byAdapter.Kind != c.kind {
			t.Fatalf("适配器 %s 应反查回 kind %q, 实际 %+v(存在=%v)", c.adapter, c.kind, byAdapter, ok)
		}
	}
	for _, kind := range []string{"package", "policy", ""} {
		if _, ok := lookupKind(kind); ok {
			t.Fatalf("kind %q 不在本批范围内, 应被拒", kind)
		}
	}
	if _, ok := kindForAdapter("package.set"); ok {
		t.Fatal("package.set 不在本批范围内, 不该反查出 kind")
	}
}

// TestKindVerbTables:期望状态→动作的映射逐 kind 冻结;表外值一律失败。
func TestKindVerbTables(t *testing.T) {
	cases := []struct {
		kind  string
		verbs map[string]string
	}{
		{kindService, map[string]string{
			"started": "start", "stopped": "stop", "restarted": "restart",
			"enabled": "enable", "disabled": "disable",
		}},
		{kindTask, map[string]string{
			"enabled": "enable", "disabled": "disable",
		}},
		{kindContainer, map[string]string{
			"started": "start", "stopped": "stop", "absent": "remove",
		}},
	}
	for _, c := range cases {
		spec, ok := lookupKind(c.kind)
		if !ok {
			t.Fatalf("kind %q 应在表内", c.kind)
		}
		if len(spec.Verbs) != len(c.verbs) {
			t.Fatalf("kind %q 的动词表 = %v, 期望 %v", c.kind, spec.Verbs, c.verbs)
		}
		for desiredState, verb := range c.verbs {
			got, ok := spec.Verbs[desiredState]
			if !ok || got != verb {
				t.Fatalf("kind %q 的 %q 应翻成 %q, 实际 %q(存在=%v)", c.kind, desiredState, verb, got, ok)
			}
		}
	}
	// 本批不接的状态:表外值取不到动词。
	for _, c := range []struct{ kind, desiredState string }{
		{kindTask, "absent"},
		{kindContainer, "present"},
		{kindContainer, "enabled"},
		{kindService, "reload"},
	} {
		spec, _ := lookupKind(c.kind)
		if _, ok := spec.Verbs[c.desiredState]; ok {
			t.Fatalf("kind %q 的 %q 不在词表内, 不该取到动词", c.kind, c.desiredState)
		}
	}
}

// TestKindNameGates:名称门逐 kind 冻结。三种 kind 都不做隐式补后缀 ——
// 观测、提议、执行必须吃同一个字符串。
func TestKindNameGates(t *testing.T) {
	cases := []struct {
		kind   string
		name   string
		accept bool
	}{
		{kindService, "x.service", true},
		{kindService, "x", false},
		{kindService, "x.timer", false},
		{kindService, "", false},
		{kindService, "a/b.service", false},
		{kindService, "-x.service", false},

		{kindTask, "foo.timer", true},
		{kindTask, "foo", false},
		{kindTask, "foo.service", false},
		{kindTask, "a/b.timer", false},
		{kindTask, "-x.timer", false},
		{kindTask, "", false},

		{kindContainer, "web", true},
		{kindContainer, "web-1_x", true},
		{kindContainer, "web/x", false},
		{kindContainer, "-web", false},
		{kindContainer, ".web", false},
		{kindContainer, "", false},
	}
	for _, c := range cases {
		spec, ok := lookupKind(c.kind)
		if !ok {
			t.Fatalf("kind %q 应在表内", c.kind)
		}
		got, err := spec.Normalize(c.name)
		if c.accept {
			if err != nil {
				t.Fatalf("kind %q 应接受 %q: %v", c.kind, c.name, err)
			}
			if got != c.name {
				t.Fatalf("kind %q 的 %q 被改写成 %q(不该隐式补后缀)", c.kind, c.name, got)
			}
			continue
		}
		if err == nil {
			t.Fatalf("kind %q 应拒绝 %q, 实际放行为 %q", c.kind, c.name, got)
		}
	}
}

// TestKindScopeStrings:作用域串逐 kind 冻结,且必须能被 autonomy.ParseScope
// 解析回同一个 Scope —— 域只挂在 systemd 上,container 的作用域恒三段。
func TestKindScopeStrings(t *testing.T) {
	cases := []struct {
		kind         string
		desiredState string
		want         string
	}{
		{kindService, "started", "systemd:user:start:demo.service"},
		{kindTask, "enabled", "systemd:user:enable:foo.timer"},
		{kindTask, "disabled", "systemd:user:disable:foo.timer"},
		{kindContainer, "started", "podman:start:web"},
		{kindContainer, "stopped", "podman:stop:web"},
		{kindContainer, "absent", "podman:remove:web"},
	}
	for _, c := range cases {
		spec, ok := lookupKind(c.kind)
		if !ok {
			t.Fatalf("kind %q 应在表内", c.kind)
		}
		verb, ok := spec.Verbs[c.desiredState]
		if !ok {
			t.Fatalf("kind %q 的 %q 不在词表内", c.kind, c.desiredState)
		}
		name := "demo.service"
		switch c.kind {
		case kindTask:
			name = "foo.timer"
		case kindContainer:
			name = "web"
		}
		scope := spec.scope(verb, name)
		if got := scope.String(); got != c.want {
			t.Fatalf("kind %q 的作用域串 = %q, 期望 %q", c.kind, got, c.want)
		}
		parsed, err := autonomy.ParseScope(c.want)
		if err != nil {
			t.Fatalf("作用域 %q 解析失败: %v", c.want, err)
		}
		if parsed != scope {
			t.Fatalf("作用域 %q 解析回 %+v, 期望 %+v", c.want, parsed, scope)
		}
	}
}

// TestKindArgvShapes:argv 逐 kind 冻结 —— 它就是被批准、被指纹、被反解的那一条。
func TestKindArgvShapes(t *testing.T) {
	cases := []struct {
		kind         string
		desiredState string
		name         string
		want         []string
	}{
		{kindService, "started", "demo.service", []string{"systemctl", "--user", "start", "demo.service"}},
		{kindTask, "enabled", "foo.timer", []string{"systemctl", "--user", "enable", "foo.timer"}},
		{kindTask, "disabled", "foo.timer", []string{"systemctl", "--user", "disable", "foo.timer"}},
		{kindContainer, "started", "web", []string{"podman", "start", "web"}},
		{kindContainer, "stopped", "web", []string{"podman", "stop", "web"}},
		{kindContainer, "absent", "web", []string{"podman", "rm", "--force", "web"}},
	}
	for _, c := range cases {
		spec, ok := lookupKind(c.kind)
		if !ok {
			t.Fatalf("kind %q 应在表内", c.kind)
		}
		argv, ok := spec.Argv(c.desiredState, c.name)
		if !ok {
			t.Fatalf("kind %q 的 %q 取不到 argv", c.kind, c.desiredState)
		}
		if len(argv) != len(c.want) {
			t.Fatalf("kind %q 的 argv = %v, 期望 %v", c.kind, argv, c.want)
		}
		for i := range c.want {
			if argv[i] != c.want[i] {
				t.Fatalf("kind %q 的 argv = %v, 期望 %v", c.kind, argv, c.want)
			}
		}
		// 表外期望状态取不到 argv。
		if _, ok := spec.Argv("__out_of_table__", c.name); ok {
			t.Fatalf("kind %q 的表外期望状态不该取到 argv", c.kind)
		}
	}
}
