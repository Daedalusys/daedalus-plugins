package main

// kinds_test.go — the kind descriptor table contract: adapter, verb table, name gates,
// scope, and argv.
//
// Expected values are written as literals: the test must prove the contract, not that the
// implementation agrees with itself. All three kinds share one table, so assertions here hold
// per kind.

import (
	"testing"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// TestLookupKindTable: each of the three kinds maps to its own adapter; kinds outside the
// table (package/policy) are never accepted — "unknown means do nothing".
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

// TestKindVerbTables: the desired-state→action mapping is frozen per kind; out-of-table values always fail.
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
	// States not accepted in this batch: out-of-table values yield no verb.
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

// TestKindNameGates: name gates are frozen per kind. None of the three kinds append a suffix
// implicitly — observation, proposal, and execution must consume the same string.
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

// TestKindScopeStrings: scope strings are frozen per kind and must parse back through
// autonomy.ParseScope to the same Scope — domain hangs only on systemd, container scope is
// always three segments.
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

// TestKindArgvShapes: argv is frozen per kind — it is what gets approved, fingerprinted, and parsed back.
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
		// Out-of-table desired states yield no argv.
		if _, ok := spec.Argv("__out_of_table__", c.name); ok {
			t.Fatalf("kind %q 的表外期望状态不该取到 argv", c.kind)
		}
	}
}
