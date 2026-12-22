// Tests for the self-applied Landlock sandbox of daedalus-sysinfo: rule set
// shape, child-process enforcement, fail-closed startup, and the real binary
// served over MCP stdio.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/sandbox"
	"github.com/Daedalusys/daedalus-sdk/sysinfo"
)

const (
	sandboxTestRoleEnv    = "DAEDALUS_SYSINFO_SANDBOX_TEST_ROLE"
	sandboxTestProbeEnv   = "DAEDALUS_SYSINFO_SANDBOX_TEST_PROBE"
	sandboxTestRoleChild  = "child"
	sandboxTestLinePrefix = "sysinfo-sandbox-test "
)

// TestMain in main_test.go replaces DAEDALUS_AUDIT_LOG_PATH before tests run.
// Capture the value inherited from the parent test process during package
// init so the child branch can restore the parent-provided audit path.
var sandboxTestInheritedAuditPath string

func init() {
	sandboxTestInheritedAuditPath = os.Getenv(audit.EnvLogPath)
}

func sandboxTestWithEnv(base []string, kv ...string) []string {
	if len(kv)%2 != 0 {
		panic("sandboxTestWithEnv requires key/value pairs")
	}
	updates := map[string]string{}
	var order []string
	for i := 0; i < len(kv); i += 2 {
		k := kv[i]
		if _, seen := updates[k]; !seen {
			order = append(order, k)
		}
		updates[k] = kv[i+1]
	}
	out := make([]string, 0, len(base)+len(order))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replace := updates[k]; replace {
				continue
			}
		}
		out = append(out, entry)
	}
	for _, k := range order {
		out = append(out, k+"="+updates[k])
	}
	return out
}

func sandboxTestRequireABI(t *testing.T) {
	t.Helper()
	abi, err := sandbox.ABI()
	if err != nil {
		if errors.Is(err, sandbox.ErrUnsupported) {
			t.Skipf("Landlock is not supported on this kernel: %v", err)
		}
		t.Fatalf("sandbox.ABI: %v", err)
	}
	t.Logf("Landlock ABI=%d mode=%s", abi, sandbox.SelectMode(abi))
}

func TestBuildSandboxRules_RequiredPaths(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv(audit.EnvLogPath, auditPath)

	rules, err := buildSandboxRules()
	if err != nil {
		t.Fatalf("buildSandboxRules: %v", err)
	}

	want := map[string]sandbox.Access{
		"/etc/os-release":     sandbox.AccessRead,
		"/usr/lib/os-release": sandbox.AccessRead,
		"/proc/cpuinfo":       sandbox.AccessRead,
		"/proc/meminfo":       sandbox.AccessRead,
		"/usr/sbin/ip":        sandbox.AccessReadExec,
		"/usr/bin/ip":         sandbox.AccessReadExec,
		"/proc/self/net":      sandbox.AccessRead,
		"/lib64":              sandbox.AccessReadExec,
		"/dev/null":           sandbox.AccessRead,
		"/etc/localtime":      sandbox.AccessRead,
		"/etc/nsswitch.conf":  sandbox.AccessRead,
		"/sys/kernel/mm/transparent_hugepage/hpage_pmd_size": sandbox.AccessRead,
		filepath.Dir(audit.DefaultLogPath()):                 sandbox.AccessReadWrite,
	}

	seen := map[string]sandbox.Access{}
	for _, rule := range rules {
		if _, dup := seen[rule.Path]; dup {
			t.Errorf("duplicate rule path %q", rule.Path)
		}
		seen[rule.Path] = rule.Access
	}
	if len(seen) != len(want) {
		t.Errorf("rule count = %d, want %d; rules = %+v", len(seen), len(want), rules)
	}
	for path, access := range want {
		got, ok := seen[path]
		if !ok {
			t.Errorf("missing rule for %q", path)
			continue
		}
		if got != access {
			t.Errorf("rule %q access = %d, want %d", path, got, access)
		}
	}
}

func sandboxTestFail(t *testing.T, format string, args ...any) {
	t.Helper()
	msg := strings.ReplaceAll(fmt.Sprintf(format, args...), "\n", " ")
	fmt.Printf("%serror=%s\n", sandboxTestLinePrefix, msg)
	t.Fatalf("%s", msg)
}

func sandboxTestChild(t *testing.T) {
	t.Helper()

	if sandboxTestInheritedAuditPath == "" {
		sandboxTestFail(t, "missing inherited %s", audit.EnvLogPath)
	}
	if err := os.Setenv(audit.EnvLogPath, sandboxTestInheritedAuditPath); err != nil {
		sandboxTestFail(t, "restore %s: %v", audit.EnvLogPath, err)
	}

	forbiddenProbe := os.Getenv(sandboxTestProbeEnv)
	if forbiddenProbe == "" {
		sandboxTestFail(t, "missing %s", sandboxTestProbeEnv)
	}

	if err := sandboxStartup(); err != nil {
		sandboxTestFail(t, "sandboxStartup: %v", err)
	}

	svc := sysinfo.NewService(nil, "", nil)

	osRelease := svc.OSRelease()
	if len(osRelease) == 0 {
		sandboxTestFail(t, "os_release returned an empty map")
	}
	if v, ok := osRelease["error"]; ok {
		sandboxTestFail(t, "os_release failed: %v", v)
	}

	hardware := svc.HardwareInfo()
	if len(hardware) == 0 {
		sandboxTestFail(t, "hardware_info returned an empty map")
	}
	if v, ok := hardware["error"]; ok {
		sandboxTestFail(t, "hardware_info failed: %v", v)
	}
	for _, section := range []string{"cpu", "memory", "disk"} {
		sub, ok := hardware[section].(map[string]any)
		if !ok || len(sub) == 0 {
			sandboxTestFail(t, "hardware_info section %s is empty or malformed: %v", section, hardware[section])
		}
		if v, ok := sub["error"]; ok {
			sandboxTestFail(t, "hardware_info section %s failed: %v", section, v)
		}
	}

	network := svc.NetworkStatus(context.Background())
	if len(network) == 0 {
		sandboxTestFail(t, "network_status returned an empty map")
	}
	if v, ok := network["error"]; ok {
		sandboxTestFail(t, "network_status failed: %v", v)
	}
	if _, ok := network["interfaces"]; !ok {
		if _, ok := network["raw_output"]; !ok {
			sandboxTestFail(t, "network_status returned neither interfaces nor raw_output: %v", network)
		}
	}

	if _, err := audit.LogAudit(audit.Entry{
		Identity: serverName,
		Tool:     "os_release",
		Outcome:  "success",
	}); err != nil {
		sandboxTestFail(t, "audit write: %v", err)
	}

	f, err := os.Open(forbiddenProbe)
	if err == nil {
		_ = f.Close()
		sandboxTestFail(t, "forbidden probe %s opened despite sandbox", forbiddenProbe)
	}
	if !errors.Is(err, syscall.EACCES) {
		sandboxTestFail(t, "forbidden probe open error = %v, want EACCES", err)
	}

	fmt.Printf("%sprobe=denied os_release=ok hardware_info=ok network_status=ok audit=ok\n", sandboxTestLinePrefix)
}

func sandboxTestParseLine(t *testing.T, output string) map[string]string {
	t.Helper()
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, sandboxTestLinePrefix) {
			continue
		}
		t.Logf("child line: %s", line)
		fields := map[string]string{}
		for _, tok := range strings.Fields(strings.TrimPrefix(line, sandboxTestLinePrefix)) {
			k, v, ok := strings.Cut(tok, "=")
			if ok {
				fields[k] = v
			}
		}
		return fields
	}
	t.Fatalf("child output has no %q line:\n%s", sandboxTestLinePrefix, output)
	return nil
}

func TestSandbox_EnforcesAndToolsStillWork(t *testing.T) {
	sandboxTestRequireABI(t)

	if os.Getenv(sandboxTestRoleEnv) == sandboxTestRoleChild {
		sandboxTestChild(t)
		return
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	forbiddenPath := filepath.Join(t.TempDir(), "forbidden.txt")
	if err := os.WriteFile(forbiddenPath, []byte("forbidden\n"), 0o600); err != nil {
		t.Fatalf("write forbidden fixture: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestSandbox_EnforcesAndToolsStillWork$")
	cmd.Env = sandboxTestWithEnv(os.Environ(),
		sandboxTestRoleEnv, sandboxTestRoleChild,
		audit.EnvLogPath, auditPath,
		sandboxTestProbeEnv, forbiddenPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandbox child failed: %v\n%s", err, out)
	}

	fields := sandboxTestParseLine(t, string(out))
	if v, ok := fields["error"]; ok {
		t.Fatalf("sandbox child reported error: %s\n%s", v, out)
	}
	want := map[string]string{
		"probe":          "denied",
		"os_release":     "ok",
		"hardware_info":  "ok",
		"network_status": "ok",
		"audit":          "ok",
	}
	for key, value := range want {
		if fields[key] != value {
			t.Errorf("child field %s = %q, want %q; output:\n%s", key, fields[key], value, out)
		}
	}

	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatalf("audit file %s: %v", auditPath, err)
	}
	if info.Size() == 0 {
		t.Fatalf("audit file %s is empty", auditPath)
	}
}

func TestSandboxStartup_FailClosedOnForgedMarkerCount2(t *testing.T) {
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe.txt")
	if err := os.WriteFile(probe, []byte("probe\n"), 0o600); err != nil {
		t.Fatalf("write probe fixture: %v", err)
	}

	t.Setenv("DAEDALUS_SANDBOX_APPLIED", "2")
	t.Setenv("DAEDALUS_SANDBOX_PROBE", probe)
	t.Setenv(audit.EnvLogPath, filepath.Join(dir, "audit.jsonl"))

	err := sandboxStartup()
	if !errors.Is(err, sandbox.ErrNotEnforced) {
		t.Fatalf("sandboxStartup() error = %v, want ErrNotEnforced", err)
	}
	if sandbox.Enforced() {
		t.Fatal("Enforced() = true after failed startup, want false")
	}
}

func sandboxTestPackageDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate sandbox_test.go")
	}
	return filepath.Dir(file)
}

func sandboxTestBuildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "daedalus-sysinfo")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = sandboxTestPackageDir(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}
	return bin
}

func TestBinary_SandboxedEndToEnd(t *testing.T) {
	sandboxTestRequireABI(t)

	bin := sandboxTestBuildBinary(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var stderr bytes.Buffer
	cmd := exec.Command(bin)
	cmd.Env = sandboxTestWithEnv(os.Environ(), audit.EnvLogPath, auditPath)
	cmd.Stderr = &stderr

	client := mcp.NewClient(&mcp.Implementation{Name: "sysinfo-e2e-client", Version: "0.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connect: %v\nstderr:\n%s", err, stderr.String())
	}

	for _, tool := range []string{"os_release", "hardware_info", "network_status"} {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool})
		if err != nil {
			t.Fatalf("tools/call %s: %v\nstderr:\n%s", tool, err, stderr.String())
		}
		if res.IsError {
			t.Fatalf("tools/call %s returned error result: %+v", tool, res.Content)
		}
		if len(res.Content) == 0 {
			t.Fatalf("tools/call %s returned no content", tool)
		}
		text, ok := res.Content[0].(*mcp.TextContent)
		if !ok || strings.TrimSpace(text.Text) == "" {
			t.Fatalf("tools/call %s content = %#v, want non-empty text", tool, res.Content)
		}
		t.Logf("tools/call %s ok (%d bytes)", tool, len(text.Text))
	}

	if err := session.Close(); err != nil {
		t.Fatalf("close session: %v\nstderr:\n%s", err, stderr.String())
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log %s: %v", auditPath, err)
	}
	lines := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			lines++
		}
	}
	if lines < 3 {
		t.Fatalf("audit log has %d lines, want at least 3:\n%s", lines, data)
	}
	t.Logf("audit log lines = %d", lines)
}

func TestBinary_FailsClosedWhenNotEnforced(t *testing.T) {
	bin := sandboxTestBuildBinary(t)
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe.txt")
	if err := os.WriteFile(probe, []byte("probe\n"), 0o600); err != nil {
		t.Fatalf("write probe fixture: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = sandboxTestWithEnv(os.Environ(),
		"DAEDALUS_SANDBOX_APPLIED", "2",
		"DAEDALUS_SANDBOX_PROBE", probe,
		audit.EnvLogPath, filepath.Join(dir, "audit.jsonl"),
	)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("binary did not exit quickly: %v\n%s", ctx.Err(), out)
	}
	if err == nil {
		t.Fatalf("binary exited 0, want non-zero; output:\n%s", out)
	}
	if !strings.Contains(string(out), "sandbox") {
		t.Errorf("output = %q, want mention of sandbox", out)
	}
}
