package main

// preview_test.go — classification surface of tx_preview: three tiers, argv, attribute snapshot, and high-risk list merge.
// Fixtures inject tier-table/policy paths through env vars, never touching the host's real /etc and /opt.

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// testPolicyTOML satisfies all required fields of policy.Load, pinning the high-risk list to sshd;
// the rest use conservative placeholders (real values are irrelevant to this plugin's classification).
const testPolicyTOML = `[shell]
allowed_commands = ["systemctl"]
binary_dirs = ["/usr/bin"]
allowed_path_prefixes = ["/tmp"]
blocked_paths = ["/etc/shadow"]
clean_env = { PATH = "/usr/bin:/bin" }
timeout_ms = 1000
max_output_bytes = 1048576

[fs]
allowed_dirs = ["/tmp"]
max_read_bytes = 1048576

[audit]
log_path = "/tmp/audit.jsonl"
max_size_mb = 1
retain_days = 30

[state]
max_size_mb = 1

[objectmodel]
enabled_kinds = ["service"]

[blueprints]
output_dirs = ["/tmp"]
post_check_commands = ["true"]
reload_services = ["nginx"]
secret_sources = ["credstore"]

[fleet]
high_risk_packages = ["kernel"]
high_risk_path_prefixes = ["/etc"]
high_risk_services = ["sshd"]
high_risk_adapters = ["bootc.switch"]
transient_retry_max = 1
heartbeat_timeout_seconds = 1
`

// isolateRuntime points both config injection points at a temp dir: missing tier table ⇒ factory default,
// a minimal usable policy fixture is written ⇒ loadRuntime returns normally (missing policy refusing startup is covered by dedicated tests).
func isolateRuntime(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(autonomy.EnvPath, filepath.Join(dir, "agent-autonomy.toml"))
	policyPath := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(policyPath, []byte(testPolicyTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DAEDALUS_POLICY_PATH", policyPath)
}

func defaultConfig() *autonomy.Config {
	cfg := autonomy.Default()
	return &cfg
}

func TestBuildPreviewAutoWhenEnabledButNotRunning(t *testing.T) {
	cfg := defaultConfig()
	v, serr := buildPreview(kindService, "started", "demo.service", domainUser, cfg,
		observation{enabled: true, running: false, known: true})
	if serr != nil {
		t.Fatalf("期望判定成功, 收到 %+v", serr)
	}
	if v.Tier != string(autonomy.TierAuto) || v.Reason != autonomy.ReasonPreset {
		t.Fatalf("期望 auto/preset, 收到 %s/%s", v.Tier, v.Reason)
	}
	if want := []string{"systemctl", "--user", "start", "demo.service"}; !reflect.DeepEqual(v.Argv, want) {
		t.Fatalf("argv = %v, 期望 %v", v.Argv, want)
	}
	if v.Scope != "systemd:user:start:demo.service" {
		t.Fatalf("scope = %q", v.Scope)
	}
	if v.Adapter != adapterServiceSet {
		t.Fatalf("adapter = %q", v.Adapter)
	}
	if len(v.RequiredScope) != 0 {
		t.Fatalf("auto 档不该要条子, required_scope = %v", v.RequiredScope)
	}
	if v.Attributes.Domain != domainUser || !v.Attributes.Known || v.Attributes.HighRisk {
		t.Fatalf("attributes = %+v", v.Attributes)
	}
}

func TestBuildPreviewConfirmCarriesRequiredScope(t *testing.T) {
	cfg := defaultConfig()
	v, serr := buildPreview(kindService, "restarted", "demo.service", domainUser, cfg,
		observation{enabled: true, running: true, known: true})
	if serr != nil {
		t.Fatalf("期望判定成功, 收到 %+v", serr)
	}
	if v.Tier != string(autonomy.TierConfirm) || v.Reason != autonomy.ReasonPreset {
		t.Fatalf("期望 confirm/preset, 收到 %s/%s", v.Tier, v.Reason)
	}
	if want := []string{"systemd:user:restart:demo.service"}; !reflect.DeepEqual(v.RequiredScope, want) {
		t.Fatalf("required_scope = %v, 期望 %v", v.RequiredScope, want)
	}
	if want := []string{"systemctl", "--user", "restart", "demo.service"}; !reflect.DeepEqual(v.Argv, want) {
		t.Fatalf("argv = %v, 期望 %v", v.Argv, want)
	}
}

// Domain gate: the system domain is always tier 3. The domain must be assigned explicitly by the caller — this test also pins
// "Domain not left unfilled" (an unfilled domain falls to fallback instead of domain; both are human but differ in reason).
func TestBuildPreviewClassifiesSystemDomainAsHuman(t *testing.T) {
	cfg := defaultConfig()
	v, serr := buildPreview(kindService, "started", "nginx.service", domainSystem, cfg,
		observation{enabled: true, running: false, known: true})
	if serr != nil {
		t.Fatalf("期望判定成功, 收到 %+v", serr)
	}
	if v.Tier != string(autonomy.TierHuman) || v.Reason != autonomy.ReasonDomain {
		t.Fatalf("期望 human/domain, 收到 %s/%s", v.Tier, v.Reason)
	}
	// The system domain appears only in tier-3 proposals for humans: dropping --user yields the directly executable form.
	if want := []string{"systemctl", "start", "nginx.service"}; !reflect.DeepEqual(v.Argv, want) {
		t.Fatalf("argv = %v, 期望 %v", v.Argv, want)
	}
}

// Unknown attributes are always tier 3, user rules included (downgrade criteria do not hold).
func TestBuildPreviewUnknownObservationIsHuman(t *testing.T) {
	cfg := defaultConfig()
	cfg.Rules = []autonomy.Rule{{Scope: "systemd:user:start:*", Tier: autonomy.TierAuto}}
	v, serr := buildPreview(kindService, "started", "demo.service", domainUser, cfg, observation{})
	if serr != nil {
		t.Fatalf("期望判定成功, 收到 %+v", serr)
	}
	if v.Tier != string(autonomy.TierHuman) || v.Reason != autonomy.ReasonFallback {
		t.Fatalf("期望 human/fallback, 收到 %s/%s", v.Tier, v.Reason)
	}
	if v.Attributes.Known {
		t.Fatal("attributes.known 应如实为 false")
	}
}

func TestPreparePreviewValidation(t *testing.T) {
	cases := []struct {
		name    string
		in      previewIn
		wantErr string
		wantOur string
	}{
		{"non-service kind", previewIn{Kind: "package", Name: "nginx.service", DesiredState: "started"}, "unsupported_kind", ""},
		{"reload not in vocabulary", previewIn{Kind: "service", Name: "nginx.service", DesiredState: "reload"}, "unsupported_desired_state", ""},
		{"empty name", previewIn{Kind: "service", Name: "", DesiredState: "started"}, "invalid_name", ""},
		{"path separator", previewIn{Kind: "service", Name: "a/b.service", DesiredState: "started"}, "invalid_name", ""},
		{"leading dash", previewIn{Kind: "service", Name: "-x.service", DesiredState: "started"}, "invalid_name", ""},
		{"other unit suffix", previewIn{Kind: "service", Name: "backup.timer", DesiredState: "started"}, "invalid_name", ""},
		{"bare name rejected (no implicit suffix)", previewIn{Kind: "service", Name: "nginx", DesiredState: "started"}, "invalid_name", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unit, serr := preparePreview(tc.in)
			if tc.wantErr != "" {
				if serr == nil || serr.Error != tc.wantErr {
					t.Fatalf("期望错误 %q, 收到 %+v", tc.wantErr, serr)
				}
				return
			}
			if serr != nil {
				t.Fatalf("期望通过, 收到 %+v", serr)
			}
			if unit != tc.wantOur {
				t.Fatalf("unit = %q, 期望 %q", unit, tc.wantOur)
			}
		})
	}
}

// policy.toml's [fleet].high_risk_services must merge into deny_names: on the same machine
// sshd is "high-risk on touch", while ordinary user units still follow presets (auto/confirm).
func TestHighRiskServiceFromPolicyBecomesDenyName(t *testing.T) {
	isolateRuntime(t)
	policyPath := filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(policyPath, []byte(testPolicyTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DAEDALUS_POLICY_PATH", policyPath)

	cfg, err := loadRuntime(&bytes.Buffer{})
	if err != nil {
		t.Fatalf("loadRuntime: %v", err)
	}
	found := false
	for _, name := range cfg.DenyNames {
		if name == "sshd" {
			found = true
		}
	}
	if !found {
		t.Fatalf("policy 的高危名单未并入 deny_names: %v", cfg.DenyNames)
	}

	v, serr := buildPreview(kindService, "started", "sshd.service", domainUser, cfg,
		observation{enabled: true, running: false, known: true})
	if serr != nil {
		t.Fatalf("期望判定成功, 收到 %+v", serr)
	}
	if v.Tier != string(autonomy.TierHuman) || v.Reason != autonomy.ReasonDeny {
		t.Fatalf("期望 human/deny, 收到 %s/%s", v.Tier, v.Reason)
	}
	if !v.Attributes.HighRisk {
		t.Fatal("attributes.high_risk 应如实为 true")
	}

	// Under the same config, non-high-risk units are not deactivated by the merge.
	v, serr = buildPreview(kindService, "started", "demo.service", domainUser, cfg,
		observation{enabled: true, running: false, known: true})
	if serr != nil {
		t.Fatalf("期望判定成功, 收到 %+v", serr)
	}
	if v.Tier != string(autonomy.TierAuto) {
		t.Fatalf("demo.service 期望 auto, 收到 %s/%s", v.Tier, v.Reason)
	}
}

// Missing tier table ⇒ factory default (not an error); corrupt tier table ⇒ error (caller exits 2).
func TestLoadRuntimeAutonomyFallbackAndFailure(t *testing.T) {
	isolateRuntime(t)
	cfg, err := loadRuntime(&bytes.Buffer{})
	if err != nil {
		t.Fatalf("档位表缺失应回退出厂默认, 收到 %v", err)
	}
	if len(cfg.Presets) == 0 {
		t.Fatal("回退后应带出厂预设")
	}

	bad := filepath.Join(t.TempDir(), "agent-autonomy.toml")
	if err := os.WriteFile(bad, []byte("unknown_key = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(autonomy.EnvPath, bad)
	if _, err := loadRuntime(&bytes.Buffer{}); err == nil {
		t.Fatal("档位表含未知键必须报错(fail-closed), 不能静默退默认")
	}
}

// The high-risk list is a required input: missing policy.toml ⇒ refuse startup (exit code 2), not "warn and continue".
func TestPluginRefusesToStartOnMissingPolicy(t *testing.T) {
	dir := t.TempDir()
	var stderr bytes.Buffer
	code := runHelperProcess(t, []string{
		autonomy.EnvPath + "=" + filepath.Join(dir, "agent-autonomy.toml"),
		"DAEDALUS_POLICY_PATH=" + filepath.Join(dir, "policy.toml"),
	}, &stderr)
	if code != exitStartupFailure {
		t.Fatalf("退出码 = %d, 期望 %d", code, exitStartupFailure)
	}
	if !strings.Contains(stderr.String(), "危险名单不可用") || !strings.Contains(stderr.String(), "拒绝启动") {
		t.Fatalf("stderr 未说明拒启原因: %q", stderr.String())
	}
}

// A corrupt policy file (unknown key) and a missing one both fail closed: strict load failure ⇒ exit code 2.
func TestPluginRefusesToStartOnBrokenPolicy(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(broken, []byte(testPolicyTOML+"unknown_key = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	code := runHelperProcess(t, []string{
		autonomy.EnvPath + "=" + filepath.Join(dir, "agent-autonomy.toml"),
		"DAEDALUS_POLICY_PATH=" + broken,
	}, &stderr)
	if code != exitStartupFailure {
		t.Fatalf("退出码 = %d, 期望 %d", code, exitStartupFailure)
	}
	if !strings.Contains(stderr.String(), "危险名单不可用") || !strings.Contains(stderr.String(), "拒绝启动") {
		t.Fatalf("stderr 未说明拒启原因: %q", stderr.String())
	}
}

// Refusing startup at boot is process behavior: run main() in a subprocess and assert exit code 2. A usable policy is provided here,
// so failure can only come from the tier table — otherwise a missing policy would stop the process first and the test would miss its point.
func TestPluginRefusesToStartOnBadAutonomyFile(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "agent-autonomy.toml")
	if err := os.WriteFile(bad, []byte("[[rule]]\nscope = \"systemd:user:start:*\"\ntier = \"auto\"\nbogus = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	goodPolicy := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(goodPolicy, []byte(testPolicyTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	code := runHelperProcess(t, []string{
		autonomy.EnvPath + "=" + bad,
		"DAEDALUS_POLICY_PATH=" + goodPolicy,
	}, &stderr)
	if code != exitStartupFailure {
		t.Fatalf("退出码 = %d, 期望 %d", code, exitStartupFailure)
	}
	if !strings.Contains(stderr.String(), "启动失败") {
		t.Fatalf("stderr 未说明拒启原因: %q", stderr.String())
	}
}

// observeUnit accepts only observations with "rc=0 + known=true + enabled/running present"; everything else
// folds to not-found (a partial observation is more dangerous than none).
func TestObserveUnitFailsClosedOnIncompleteObservation(t *testing.T) {
	cases := []struct {
		name string
		body string
		want observation
	}{
		{
			name: "完整观测",
			body: `printf '%s\n' '{"enabled":true,"running":false,"known":true}'`,
			want: observation{enabled: true, running: false, known: true},
		},
		{
			name: "缺 enabled",
			body: `printf '%s\n' '{"running":false,"known":true}'`,
			want: observation{},
		},
		{
			name: "known=false",
			body: `printf '%s\n' '{"enabled":true,"running":false,"known":false}'`,
			want: observation{},
		},
		{
			name: "rc 非零",
			body: `printf '%s\n' '{"enabled":true,"running":false,"known":true}'; exit 1`,
			want: observation{},
		},
		{
			name: "坏 JSON",
			body: `printf '%s\n' 'unknown unit'`,
			want: observation{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			installFakeTxScript(t, tc.body)
			if got := observeUnit("demo.service"); got != tc.want {
				t.Fatalf("observation = %+v, 期望 %+v", got, tc.want)
			}
		})
	}
}

// Process-level failure (binary missing) is also not-found, not a tool error.
func TestObserveUnitFailsClosedWhenBinaryMissing(t *testing.T) {
	old := txBinary
	txBinary = filepath.Join(t.TempDir(), "daedalus-tx")
	t.Cleanup(func() { txBinary = old })
	if got := observeUnit("demo.service"); got != (observation{}) {
		t.Fatalf("observation = %+v, 期望零值", got)
	}
}

func TestRunTxPassesArgvVerbatim(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "calls.log")
	installFakeTxScript(t, `printf '%s\n' "$*" >> "$TX_CALL_LOG"`)
	t.Setenv("TX_CALL_LOG", logPath)
	if _, _, rc, err := runTx("service-observe", "--unit", "demo.service"); err != nil || rc != 0 {
		t.Fatalf("runTx: rc=%d err=%v", rc, err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(data)); got != "service-observe --unit demo.service" {
		t.Fatalf("argv = %q", got)
	}
}

// installFakeTxScript swaps txBinary for a shell script: production code never goes through a shell,
// but a shell is simplest for test fixtures.
func installFakeTxScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "daedalus-tx")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := txBinary
	txBinary = path
	t.Cleanup(func() { txBinary = old })
	return path
}

// Task/container kinds share the same descriptor table: input validation selects the name gate and verb table per kind,
// and out-of-table states (task.absent / container.present) are structurally rejected.
func TestPreparePreviewAcceptsTaskAndContainer(t *testing.T) {
	cases := []struct {
		name     string
		in       previewIn
		wantErr  string
		wantName string
	}{
		{"task enabled", previewIn{Kind: kindTask, Name: "backup.timer", DesiredState: "enabled"}, "", "backup.timer"},
		{"container started", previewIn{Kind: kindContainer, Name: "web", DesiredState: "started"}, "", "web"},
		{"task absent", previewIn{Kind: kindTask, Name: "backup.timer", DesiredState: "absent"}, "unsupported_desired_state", ""},
		{"container present", previewIn{Kind: kindContainer, Name: "web", DesiredState: "present"}, "unsupported_desired_state", ""},
		{"package still rejected", previewIn{Kind: "package", Name: "nginx", DesiredState: "started"}, "unsupported_kind", ""},
		{"task bare name rejected", previewIn{Kind: kindTask, Name: "backup", DesiredState: "enabled"}, "invalid_name", ""},
		{"task .service rejected", previewIn{Kind: kindTask, Name: "backup.service", DesiredState: "enabled"}, "invalid_name", ""},
		{"container leading dash rejected", previewIn{Kind: kindContainer, Name: "-web", DesiredState: "started"}, "invalid_name", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, serr := preparePreview(tc.in)
			if tc.wantErr != "" {
				if serr == nil || serr.Error != tc.wantErr {
					t.Fatalf("期望错误 %q, 收到 %+v", tc.wantErr, serr)
				}
				return
			}
			if serr != nil {
				t.Fatalf("期望通过, 收到 %+v", serr)
			}
			if got != tc.wantName {
				t.Fatalf("归一后名字 = %q, 期望 %q", got, tc.wantName)
			}
		})
	}
}

// Unknown attributes (Known=false) hit the unknown-attribute gate ⇒ always tier 3 (human).
func TestBuildPreviewTaskIsHumanTier(t *testing.T) {
	v, serr := buildPreview(kindTask, "enabled", "backup.timer", domainUser, defaultConfig(), observation{})
	if serr != nil {
		t.Fatalf("判定失败: %+v", serr)
	}
	if v.Tier != string(autonomy.TierHuman) || v.Reason != autonomy.ReasonFallback {
		t.Fatalf("期望 human/fallback, 收到 %s/%s", v.Tier, v.Reason)
	}
	if v.Scope != "systemd:user:enable:backup.timer" {
		t.Fatalf("scope = %q", v.Scope)
	}
	if v.Adapter != adapterTaskSet {
		t.Fatalf("adapter = %q", v.Adapter)
	}
	if want := []string{"systemctl", "--user", "enable", "backup.timer"}; !reflect.DeepEqual(v.Argv, want) {
		t.Fatalf("argv = %v, 期望 %v", v.Argv, want)
	}
	if v.Attributes.Known {
		t.Fatal("attributes.known 应如实为 false")
	}
}

// Container scope is always three segments (no domain); otherwise autonomy.ParseScope fails directly.
func TestBuildPreviewContainerIsHumanTier(t *testing.T) {
	v, serr := buildPreview(kindContainer, "started", "web", domainUser, defaultConfig(), observation{})
	if serr != nil {
		t.Fatalf("判定失败: %+v", serr)
	}
	if v.Tier != string(autonomy.TierHuman) {
		t.Fatalf("期望 human, 收到 %s/%s", v.Tier, v.Reason)
	}
	if v.Scope != "podman:start:web" {
		t.Fatalf("scope = %q", v.Scope)
	}
	if v.Adapter != adapterContainerSet {
		t.Fatalf("adapter = %q", v.Adapter)
	}
	if v.Attributes.Domain != domainUser || v.Attributes.Known {
		t.Fatalf("attributes = %+v", v.Attributes)
	}
	if want := []string{"podman", "start", "web"}; !reflect.DeepEqual(v.Argv, want) {
		t.Fatalf("argv = %v, 期望 %v", v.Argv, want)
	}
	if _, err := autonomy.ParseScope(v.Scope); err != nil {
		t.Fatalf("container 作用域 %q 不可解析: %v", v.Scope, err)
	}
}

// Regression assertion for existing service behavior: enabled + not running ⇒ auto/preset, argv and scope unchanged.
func TestBuildPreviewServiceUnchanged(t *testing.T) {
	v, serr := buildPreview(kindService, "started", "demo.service", domainUser, defaultConfig(),
		observation{enabled: true, running: false, known: true})
	if serr != nil {
		t.Fatalf("判定失败: %+v", serr)
	}
	if v.Tier != string(autonomy.TierAuto) || v.Reason != autonomy.ReasonPreset {
		t.Fatalf("期望 auto/preset, 收到 %s/%s", v.Tier, v.Reason)
	}
	if v.Adapter != adapterServiceSet || v.Kind != kindService {
		t.Fatalf("kind/adapter = %s/%s", v.Kind, v.Adapter)
	}
	if want := []string{"systemctl", "--user", "start", "demo.service"}; !reflect.DeepEqual(v.Argv, want) {
		t.Fatalf("argv = %v, 期望 %v", v.Argv, want)
	}
}
