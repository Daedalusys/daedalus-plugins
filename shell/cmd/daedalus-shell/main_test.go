// Behavior tests for daedalus-shell: real MCP handshakes assert the tool spec
// and end-to-end verify allowlist denial (126), real execution, clean
// environment, process-group timeout (124) and audit persistence.
package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/shellpolicy"
)

// testConfig builds a server config pointing at an isolated audit file (default allowlist + 30s timeout).
func testConfig(t *testing.T, allowEnv string) serverConfig {
	t.Helper()
	return serverConfig{
		allow:          shellpolicy.ResolveAllowCommands(allowEnv),
		auditPath:      mustCreateAuditFile(t),
		timeout:        shellpolicy.Timeout,
		maxOutputBytes: policy.Default().Shell.MaxOutputBytes,
	}
}

// mustCreateAuditFile returns a fresh existing audit file path for a test config.
func mustCreateAuditFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("创建审计文件失败: %v", err)
	}
	_ = f.Close()
	return path
}

func connectSession(t *testing.T, cfg serverConfig) (*mcp.ClientSession, context.Context) {
	t.Helper()
	server := newServer(cfg)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Run(ctx, serverTransport) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "shell-test-client", Version: "0.0.0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("MCP 握手失败: %v", err)
	}
	t.Cleanup(func() {
		if err := session.Close(); err != nil {
			t.Errorf("关闭会话失败: %v", err)
		}
		if err := <-serverDone; err != nil {
			t.Errorf("服务器退出异常: %v", err)
		}
	})
	return session, ctx
}

// callShell calls shell_exec through a real JSON-RPC round trip and parses the text JSON reply.
func callShell(t *testing.T, session *mcp.ClientSession, ctx context.Context, command string, args []string) (execResult, bool) {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "shell_exec",
		Arguments: toolArgs(command, args),
	})
	if err != nil {
		t.Fatalf("tools/call shell_exec 传输失败: %v", err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("回包内容块数量 = %d, want 1", len(res.Content))
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("回包非文本: %T", res.Content[0])
	}
	var parsed execResult
	if err := json.Unmarshal([]byte(text.Text), &parsed); err != nil {
		t.Fatalf("回包 JSON 解析失败: %v\n原文: %s", err, text.Text)
	}
	return parsed, res.IsError
}

// TestShellToolsList_MatchesDenoSpec asserts the single tool's name/description/annotations/schema.
func TestShellToolsList_MatchesDenoSpec(t *testing.T) {
	session, ctx := connectSession(t, testConfig(t, ""))
	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list 失败: %v", err)
	}
	if len(res.Tools) != 1 {
		t.Fatalf("工具数量 = %d, want 1", len(res.Tools))
	}
	tool := res.Tools[0]

	if tool.Name != "shell_exec" {
		t.Errorf("工具名 = %q", tool.Name)
	}
	// Verbatim against shell_server.ts.
	wantDesc := "Execute an allowlisted command with arguments safely (read-only / diagnostic). Restricted to an argv allowlist with strict argument path validation and 30s timeout."
	if tool.Description != wantDesc {
		t.Errorf("描述漂移:\n got %q\nwant %q", tool.Description, wantDesc)
	}

	a := tool.Annotations
	if a == nil {
		t.Fatal("缺 Annotations")
	}
	if a.ReadOnlyHint != true || a.IdempotentHint != true {
		t.Errorf("readOnly/idempotent = %v/%v, want true/true", a.ReadOnlyHint, a.IdempotentHint)
	}
	if a.DestructiveHint == nil || *a.DestructiveHint != false {
		t.Errorf("destructiveHint = %v, want false", a.DestructiveHint)
	}
	if a.OpenWorldHint == nil || *a.OpenWorldHint != false {
		t.Errorf("openWorldHint = %v, want false", a.OpenWorldHint)
	}

	schema, ok := tool.InputSchema.(map[string]any)
	if !ok {
		t.Fatalf("inputSchema 类型异常: %T", tool.InputSchema)
	}
	req, _ := schema["required"].([]any)
	if len(req) != 1 || req[0] != "command" {
		t.Errorf(`required = %v, want ["command"]`, req)
	}
	props, _ := schema["properties"].(map[string]any)
	if _, ok := props["command"]; !ok {
		t.Error("properties 缺 command")
	}
	argsSchema, ok := props["args"].(map[string]any)
	if !ok {
		t.Fatalf("properties 缺 args: %v", props)
	}
	// Go's nil slice is inferred by the SDK as the union type ["null","array"].
	// This is a Go type reflection artifact, not semantic drift: the TS version's
	// handling of args:null (shell_server.ts, Array.isArray fails → []) in fact
	// requires the schema to accept explicit null, so the union is closer to TS
	// behavior than the literal "array". The assertion set must contain "array"
	// and no other unexpected member.
	gotTypes := schemaTypes(argsSchema["type"])
	if !slices.Contains(gotTypes, "array") || len(gotTypes) > 2 || (len(gotTypes) == 2 && !slices.Contains(gotTypes, "null")) {
		t.Errorf("args type = %v, want array(可含 null)", gotTypes)
	}
	if items, ok := argsSchema["items"].(map[string]any); !ok || items["type"] != "string" {
		t.Errorf("args items 异常: %v", argsSchema["items"])
	}
}

// schemaTypes normalizes a JSON Schema type field (string or string array).
func schemaTypes(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, s := range t {
			if str, ok := s.(string); ok {
				out = append(out, str)
			}
		}
		slices.Sort(out)
		return out
	default:
		return nil
	}
}

// toolArgs builds tools/call arguments: nil omits the args key entirely
// (matching the TS handler that normalizes missing args to []).
func toolArgs(command string, args []string) map[string]any {
	m := map[string]any{"command": command}
	if args != nil {
		m["args"] = args
	}
	return m
}

// TestShellExec_Rejections covers denial paths: rm/bash commands, non-system
// bin dirs, blocked path arguments, and overriding allowlist.
func TestShellExec_Rejections(t *testing.T) {
	tests := []struct {
		name    string
		allow   string
		command string
		args    []string
		wantIn  string // substring required in stderr
	}{
		{"rm 不在白名单", "", "rm", []string{"-rf", "/"}, "Command 'rm' is not in ALLOW_COMMANDS allowlist"},
		{"bash 不在白名单", "", "bash", []string{"-c", "echo hi"}, "not in ALLOW_COMMANDS allowlist"},
		{"usr-local-bin 拒绝", "", "/usr/local/bin/df", nil, "not in a valid system bin directory"},
		{"受阻路径参数", "", "cat", []string{"/etc/shadow"}, "Access to blocked path"},
		{"flag等号受阻路径", "", "ls", []string{"--file=/etc/shadow"}, "Access to blocked path"},
		{"ALLOW_COMMANDS 替换后 cat 被拒", "df,ls", "cat", []string{"/etc/os-release"}, "Command 'cat' is not in ALLOW_COMMANDS allowlist"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			session, ctx := connectSession(t, testConfig(t, tc.allow))
			res, isErr := callShell(t, session, ctx, tc.command, tc.args)
			if !isErr {
				t.Fatalf("拒绝路径 isError=false: %+v", res)
			}
			if res.Outcome != shellpolicy.OutcomeDenied {
				t.Errorf("outcome = %q, want denied", res.Outcome)
			}
			if res.Returncode != shellpolicy.ValidationRejectionCode {
				t.Errorf("returncode = %d, want 126", res.Returncode)
			}
			if res.Stdout != "" {
				t.Errorf("stdout = %q, want 空", res.Stdout)
			}
			if !strings.HasPrefix(res.Stderr, "Command validation failed:") && !strings.HasPrefix(res.Stderr, "Argument validation failed:") {
				t.Errorf("stderr 前缀漂移: %q", res.Stderr)
			}
			if res.Error == nil || !strings.Contains(*res.Error, tc.wantIn) {
				t.Errorf("error = %v, 应含 %q", res.Error, tc.wantIn)
			}
		})
	}
}

// TestShellExec_RealCommands proves the success path and exit-code passthrough with real commands.
func TestShellExec_RealCommands(t *testing.T) {
	session, ctx := connectSession(t, testConfig(t, ""))

	res, isErr := callShell(t, session, ctx, "uname", []string{"-s"})
	if isErr || res.Returncode != 0 {
		t.Fatalf("uname -s 失败: %+v", res)
	}
	if strings.TrimSpace(res.Stdout) != "Linux" {
		t.Errorf("uname stdout = %q, want Linux", res.Stdout)
	}
	if res.Error != nil {
		t.Errorf("成功路径不应带 error 字段: %v", res.Error)
	}

	// ls on a missing path → real GNU ls exit code 2, passed through unchanged
	// (not 126/1); the command actually ran, so it is not an MCP error and
	// outcome is ran_and_failed.
	res, isErr = callShell(t, session, ctx, "ls", []string{"/tmp/definitely-missing-daedalus-test"})
	if isErr || res.Returncode != 2 {
		t.Fatalf("非零退出码透传失败: %+v", res)
	}
	if res.Outcome != shellpolicy.OutcomeRanAndFailed {
		t.Errorf("outcome = %q, want ran_and_failed", res.Outcome)
	}
	if !strings.Contains(res.Stderr, "cannot access") && !strings.Contains(res.Stderr, "No such file") {
		t.Errorf("ls stderr 异常: %q", res.Stderr)
	}

	// Empty args (nil) is equivalent to omitted; the command runs normally.
	res, _ = callShell(t, session, ctx, "whoami", nil)
	if res.Returncode != 0 {
		t.Errorf("whoami 失败: %+v", res)
	}
}

// loadPolicyFixture loads a testdata policy fixture and performs package-level
// injection (the same applyPolicy entry as main), returning the policy to build
// a cfg; restores Default at test end to avoid polluting same-package tests.
func loadPolicyFixture(t *testing.T, name string) *policy.Policy {
	t.Helper()
	t.Setenv(policy.EnvPolicyPath, filepath.Join("testdata", name))
	p, err := applyPolicy()
	if err != nil {
		t.Fatalf("applyPolicy 加载 %s 失败: %v", name, err)
	}
	t.Cleanup(func() { shellpolicy.WithPolicy(policy.Default()) })
	return p
}

// configFor builds a server config from an already-injected policy (audit goes to an isolated temp file).
func configFor(t *testing.T, p *policy.Policy) serverConfig {
	t.Helper()
	return serverConfig{
		allow:          policy.AllocCommands(p),
		auditPath:      mustCreateAuditFile(t),
		timeout:        shellpolicy.Timeout,
		maxOutputBytes: p.Shell.MaxOutputBytes,
	}
}

// TestShellExec_OutcomeMatrix pins the mapping between the four outcome states
// and isError: only denied and timeout are MCP errors; a false command's rc=1
// and startup failure are both ran_and_failed, i.e. normal results. Uses the
// fast-timeout fixture so the timeout case need not wait a full 5s.
func TestShellExec_OutcomeMatrix(t *testing.T) {
	p := loadPolicyFixture(t, "policy-fast-timeout.toml")
	session, ctx := connectSession(t, configFor(t, p))

	tests := []struct {
		name        string
		command     string
		args        []string
		wantOutcome string
		wantRC      int
		wantIsErr   bool
		wantStderr  string // non-empty: prefix assertion
	}{
		{"ok", "echo", []string{"outcome-ok"}, shellpolicy.OutcomeOK, 0, false, ""},
		{"真实非零退出码", "false", nil, shellpolicy.OutcomeRanAndFailed, 1, false, ""},
		{"启动失败", "not-a-real-binary", nil, shellpolicy.OutcomeRanAndFailed, 1, false, "Execution failed:"},
		{"命令不在白名单", "rm", []string{"-rf", "/"}, shellpolicy.OutcomeDenied, 126, true, "Command validation failed:"},
		{"参数路径越界", "ls", []string{"/etc/shadow"}, shellpolicy.OutcomeDenied, 126, true, "Argument validation failed:"},
		{"按命令拒绝参数表", "journalctl", []string{"-f"}, shellpolicy.OutcomeDenied, 126, true, "Argument validation failed:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, isErr := callShell(t, session, ctx, tc.command, tc.args)
			if res.Outcome != tc.wantOutcome {
				t.Errorf("outcome = %q, want %q", res.Outcome, tc.wantOutcome)
			}
			if res.Returncode != tc.wantRC {
				t.Errorf("returncode = %d, want %d", res.Returncode, tc.wantRC)
			}
			if isErr != tc.wantIsErr {
				t.Errorf("isError = %v, want %v(%+v)", isErr, tc.wantIsErr, res)
			}
			if tc.wantStderr != "" && !strings.HasPrefix(res.Stderr, tc.wantStderr) {
				t.Errorf("stderr 前缀漂移: %q", res.Stderr)
			}
			if res.StdoutTruncated || res.StderrTruncated {
				t.Errorf("短输出不应截断: %+v", res)
			}
		})
	}

	// Timeout: a hanging sleep is SIGKILLed by process group, outcome=timeout and
	// it is an MCP error.
	res, isErr := callShell(t, session, ctx, "sleep", []string{"30"})
	if !isErr || res.Outcome != shellpolicy.OutcomeTimeout || res.Returncode != 124 {
		t.Fatalf("超时用例失败: isErr=%v %+v", isErr, res)
	}
	if res.Stdout != "" {
		t.Errorf("超时后 stdout 应丢弃,得 %q", res.Stdout)
	}
	if !strings.HasPrefix(res.Stderr, "Command timed out after") {
		t.Errorf("超时消息漂移: %q", res.Stderr)
	}
}

// TestShellExec_OutputTruncated pins output-cap semantics: stdout and stderr
// each keep at most max_output_bytes bytes, excess is dropped and flags
// truncated — not an error, execution is not interrupted.
func TestShellExec_OutputTruncated(t *testing.T) {
	p := loadPolicyFixture(t, "policy.toml")
	cfg := configFor(t, p)
	if cfg.maxOutputBytes != 64 {
		t.Fatalf("夹具 max_output_bytes 应为 64,得 %d", cfg.maxOutputBytes)
	}
	session, ctx := connectSession(t, cfg)

	// stdout over limit: echo prints 200 a's + newline = 201 bytes, first 64
	// bytes kept.
	long := strings.Repeat("a", 200)
	res, isErr := callShell(t, session, ctx, "echo", []string{long})
	if isErr || res.Returncode != 0 || res.Outcome != shellpolicy.OutcomeOK {
		t.Fatalf("截断不应改变成功语义: isErr=%v %+v", isErr, res)
	}
	if !res.StdoutTruncated || res.StderrTruncated {
		t.Errorf("truncated 标记漂移: stdout=%v stderr=%v", res.StdoutTruncated, res.StderrTruncated)
	}
	if res.Stdout != long[:64] {
		t.Errorf("stdout 应为前 64 字节,得 %d 字节", len(res.Stdout))
	}

	// stderr over limit: ls several missing paths, stderr well over 64 bytes;
	// real exit code 2 is still passed through.
	missing := []string{
		"/tmp/daedalus-missing-a", "/tmp/daedalus-missing-b",
		"/tmp/daedalus-missing-c", "/tmp/daedalus-missing-d",
	}
	res, isErr = callShell(t, session, ctx, "ls", missing)
	if isErr || res.Returncode != 2 || res.Outcome != shellpolicy.OutcomeRanAndFailed {
		t.Fatalf("stderr 截断用例失败: isErr=%v %+v", isErr, res)
	}
	if !res.StderrTruncated || res.StdoutTruncated {
		t.Errorf("truncated 标记漂移: stdout=%v stderr=%v", res.StdoutTruncated, res.StderrTruncated)
	}
	if len(res.Stderr) != 64 {
		t.Errorf("stderr 应为 64 字节,得 %d", len(res.Stderr))
	}
}

// TestShellExec_CleanEnvOnly verifies the execute layer directly: the child
// environment is exactly the two CLEAN_ENV entries, zero inheritance (HOME/USER/
// PATH overrides are all invisible).
func TestShellExec_CleanEnvOnly(t *testing.T) {
	if _, err := os.Stat("/usr/bin/env"); err != nil {
		t.Skipf("无 /usr/bin/env: %v", err)
	}
	// "env" is not on the allowlist, so validation would reject it; test execute
	// directly (the seam decoupling validation from execution).
	res := execute(context.Background(), 10*time.Second, policy.Default().Shell.MaxOutputBytes, "/usr/bin/env", nil)
	if res.Returncode != 0 {
		t.Fatalf("env 执行失败: %+v", res)
	}
	lines := strings.FieldsFunc(res.Stdout, func(r rune) bool { return r == '\n' })
	want := []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C.UTF-8"}
	got := slices.Clone(lines)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("子进程环境 = %v, want 恰为 %v(零继承)", lines, want)
	}
}

// TestShellExec_ProcessGroupTimeout proves timeout returns 124 and Setpgid +
// group SIGKILL eliminates background grandchildren (poll /proc to confirm every
// sleep carrying the unique marker is gone), leaving no orphan.
func TestShellExec_ProcessGroupTimeout(t *testing.T) {
	// Use a unique "invalid" duration number as a marker: sleep accepts fractional
	// seconds, so it does not exit immediately like garbage arguments would.
	const marker = "1234.567891"
	start := time.Now()
	// sh -c starts two background sleeps: killing only sh leaves orphans; killing
	// the process group removes all of them.
	res := execute(
		context.Background(),
		time.Second,
		policy.Default().Shell.MaxOutputBytes,
		"/usr/bin/sh",
		[]string{"-c", "sleep " + marker + " & sleep " + marker + " & wait"},
	)
	if res.Returncode != shellpolicy.TimeoutRejectionCode {
		t.Fatalf("超时 returncode = %d, want 124 (%+v)", res.Returncode, res)
	}
	if res.Outcome != shellpolicy.OutcomeTimeout {
		t.Errorf("outcome = %q, want timeout", res.Outcome)
	}
	if !strings.Contains(res.Stderr, "Command timed out after 1 seconds") {
		t.Errorf("超时消息漂移: %q", res.Stderr)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Errorf("超时回收耗时 %v,疑似僵尸/孤儿等待", elapsed)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		if !procMarkerAlive(t, marker) {
			return // whole group confirmed dead
		}
		if time.Now().After(deadline) {
			t.Fatal("进程组超时后 5s 仍存活的 sleep —— 组 SIGKILL 失效")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// procMarkerAlive scans /proc/*/cmdline for a process containing the unique marker (Linux only).
func procMarkerAlive(t *testing.T, marker string) bool {
	t.Helper()
	procs, err := filepath.Glob("/proc/[0-9]*/cmdline")
	if err != nil {
		t.Fatalf("扫描 /proc 失败: %v", err)
	}
	for _, p := range procs {
		data, err := os.ReadFile(p)
		if err != nil {
			continue // process just exited: ignore race
		}
		if strings.Contains(string(data), marker) {
			return true
		}
	}
	return false
}

// TestShellExec_AuditLines verifies that a success and a denial audit line
// match the internal/audit hash-chain schema (daedalus-shell identity +
// shell_exec tool name + derived outcome) and share the chain with other
// identities such as daedalus-copilot / daedalus-host / daedalus-audit, so
// daedalus-audit verify passes after any tool call (the chain must not break).
func TestShellExec_AuditLines(t *testing.T) {
	cfg := testConfig(t, "")
	session, ctx := connectSession(t, cfg)

	if _, isErr := callShell(t, session, ctx, "uname", []string{"-s"}); isErr {
		t.Fatal("uname 应成功")
	}
	if _, isErr := callShell(t, session, ctx, "rm", []string{"-rf", "/"}); !isErr {
		t.Fatal("rm 应被拒")
	}

	data, err := os.ReadFile(cfg.auditPath)
	if err != nil {
		t.Fatalf("读审计文件失败: %v", err)
	}
	lines := strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' })
	if len(lines) != 2 {
		t.Fatalf("审计行数 = %d, want 2:\n%s", len(lines), data)
	}

	// Full chain verification: daedalus-audit verify should accept both entries
	// without error.
	if n, err := audit.Verify(cfg.auditPath); err != nil || n != 2 {
		t.Fatalf("哈希链应通过 2 条,得 n=%d err=%v\n%s", n, err, data)
	}

	// First line: success path. Top-level schema is fixed; the nested args
	// object keeps its fields.
	var ok map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &ok); err != nil {
		t.Fatalf("成功审计行非法 JSON: %v\n%s", err, lines[0])
	}
	for k, want := range map[string]string{
		"identity": "daedalus-shell",
		"tool":     "shell_exec",
		"outcome":  "success",
	} {
		if got, _ := ok[k].(string); got != want {
			t.Errorf("顶层 %s 应为 %q,得 %v", k, want, ok[k])
		}
	}
	if ok["prev_hash"] == "" || ok["entry_hash"] == "" || ok["timestamp"] == "" {
		t.Errorf("哈希链字段缺失或为空: %v", ok)
	}
	// File lines are serialized with sort_keys=True (byte-compatible with Python
	// json.dumps(sort_keys=True), keeping the hash chain stable across
	// languages); the first key is alphabetically smallest args, so no HasPrefix
	// assertion here. stdout's IndentJSON uses insertion order, where key order
	// can be asserted.
	for _, want := range []string{`"args":`, `"entry_hash":`, `"identity":`, `"outcome":`, `"policy_version":`, `"prev_hash":`, `"timestamp":`, `"tool":`} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("成功审计行缺顶层字段 %s: %s", want, lines[0])
		}
	}
	args, ok2 := ok["args"].(map[string]any)
	if !ok2 {
		t.Fatalf("args 应为对象,得 %T: %v", ok["args"], ok["args"])
	}
	if args["command"] != "uname" {
		t.Errorf("args.command 应为 uname,得 %v", args["command"])
	}
	if arr, _ := args["args"].([]any); len(arr) != 1 || arr[0] != "-s" {
		t.Errorf("args.args 应为 [-s],得 %v", args["args"])
	}
	if args["allowed"] != true {
		t.Errorf("args.allowed 应为 true,得 %v", args["allowed"])
	}
	if rc, _ := args["returncode"].(float64); rc != 0 {
		t.Errorf("args.returncode 应为 0,得 %v", args["returncode"])
	}

	// Second line: denial path. outcome=denied, command/returncode embedded in args.
	var bad map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &bad); err != nil {
		t.Fatalf("拒绝审计行非法 JSON: %v\n%s", err, lines[1])
	}
	if bad["outcome"] != "denied" {
		t.Errorf("拒绝行 outcome 应为 denied,得 %v", bad["outcome"])
	}
	badArgs, _ := bad["args"].(map[string]any)
	if badArgs["command"] != "rm" {
		t.Errorf("拒绝行 args.command 应为 rm,得 %v", badArgs["command"])
	}
	if badArgs["allowed"] != false {
		t.Errorf("拒绝行 args.allowed 应为 false,得 %v", badArgs["allowed"])
	}
	if rc, _ := badArgs["returncode"].(float64); rc != 126 {
		t.Errorf("拒绝行 args.returncode 应为 126,得 %v", badArgs["returncode"])
	}
}

// TestRecordAudit_CreatesFileAndChainsHash verifies recordAudit creates the file
// when it does not exist (via internal/audit.LogAudit's O_CREATE mode) and the
// written entry immediately enters the hash chain; also proves a single entry
// verifies independently (the old TS create:false semantics are deprecated and
// incompatible with the new hash-chain format; keeping the old behavior would
// make daedalus-shell tool calls perpetually break the chain).
func TestRecordAudit_CreatesFileAndChainsHash(t *testing.T) {
	cfg := serverConfig{
		allow:          shellpolicy.ResolveAllowCommands(""),
		auditPath:      filepath.Join(t.TempDir(), "created-on-demand.jsonl"),
		timeout:        shellpolicy.Timeout,
		maxOutputBytes: policy.Default().Shell.MaxOutputBytes,
	}
	res := shellExec(context.Background(), cfg, "uname", []string{"-s"})
	if res.Returncode != 0 {
		t.Errorf("审计缺失不应影响执行: %+v", res)
	}
	if _, err := os.Stat(cfg.auditPath); err != nil {
		t.Fatalf("recordAudit 应在文件缺失时创建之: %v", err)
	}
	if n, err := audit.Verify(cfg.auditPath); err != nil || n != 1 {
		t.Fatalf("新建文件 1 条 entry 哈希链应通过,得 n=%d err=%v", n, err)
	}
}

// policy.toml single-source-of-truth wiring test: DAEDALUS_POLICY_PATH points
// at testdata, applyPolicy is called, and the test asserts the allowlist/path
// rules/timeout follow the policy file verbatim; restores package defaults at
// test end.

// TestPolicyInjection_FollowsPolicyToml proves policy injection works end to
// end: uname, on the default allowlist, is removed by policy → 126 denial; echo
// added by policy → really executes; blocked/prefix rules follow the [shell]
// table; timeout follows timeout_ms.
func TestPolicyInjection_FollowsPolicyToml(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, filepath.Join("testdata", "policy.toml"))
	p, err := applyPolicy()
	if err != nil {
		t.Fatalf("applyPolicy 加载 testdata 策略失败: %v", err)
	}
	t.Cleanup(func() { shellpolicy.WithPolicy(policy.Default()) })

	if shellpolicy.Timeout != 5*time.Second {
		t.Fatalf("timeout_ms 未注入: %v, want 5s", shellpolicy.Timeout)
	}
	// Path rules follow policy: blocked=/root takes effect, blocked=/etc/shadow is
	// no longer special (but is still outside the allowlist), and the only prefix
	// is /tmp.
	if _, err := shellpolicy.ValidatePath("/root/.ssh/id_rsa"); err == nil ||
		!strings.Contains(err.Error(), "blocked path") {
		t.Errorf("策略 blocked_paths=[/root] 未生效: %v", err)
	}
	if _, err := shellpolicy.ValidatePath("/etc/shadow"); err == nil ||
		!strings.Contains(err.Error(), "outside allowed directories") {
		t.Errorf("现状 blocked 移除后应落入 outside 分支: %v", err)
	}

	cfg := serverConfig{
		allow:          policy.AllocCommands(p),
		auditPath:      mustCreateAuditFile(t),
		timeout:        shellpolicy.Timeout,
		maxOutputBytes: p.Shell.MaxOutputBytes,
	}
	res := shellExec(context.Background(), cfg, "uname", nil)
	if res.Returncode != shellpolicy.ValidationRejectionCode {
		t.Fatalf("策略移除 uname 后应 126 拒绝: %+v", res)
	}
	res = shellExec(context.Background(), cfg, "echo", []string{"policy-ok"})
	if res.Returncode != 0 || strings.TrimSpace(res.Stdout) != "policy-ok" {
		t.Fatalf("策略新增 echo 应真实执行: %+v", res)
	}
}

// TestPolicyInjection_AllowCommandsEnvReplacesPolicy proves ALLOW_COMMANDS still
// keeps REPLACE (not union) semantics on top of the policy file source.
func TestPolicyInjection_AllowCommandsEnvReplacesPolicy(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, filepath.Join("testdata", "policy.toml"))
	p, err := applyPolicy()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shellpolicy.WithPolicy(policy.Default()) })
	t.Setenv(policy.EnvAllowCommands, "date")

	allow := policy.AllocCommands(p)
	if len(allow) != 1 {
		t.Fatalf("env 应整体替换为 1 项, got %v", allow)
	}
	cfg := serverConfig{allow: allow, auditPath: mustCreateAuditFile(t), timeout: shellpolicy.Timeout, maxOutputBytes: p.Shell.MaxOutputBytes}
	if res := shellExec(context.Background(), cfg, "echo", nil); res.Returncode != shellpolicy.ValidationRejectionCode {
		t.Errorf("被 env 替换掉的 echo 应拒绝: %+v", res)
	}
	if res := shellExec(context.Background(), cfg, "date", nil); res.Returncode != 0 {
		t.Errorf("env 保留的 date 应放行: %+v", res)
	}
}

// TestPolicyInjection_CorruptRefusesStartup pins fail-closed: corrupt TOML makes
// applyPolicy return an error and the server's main refuses to start on it;
// strictly distinct from "missing file defaults to fail-closed refusal".
func TestPolicyInjection_CorruptRefusesStartup(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, filepath.Join("testdata", "corrupt.toml"))
	if _, err := applyPolicy(); err == nil {
		t.Fatal("损坏策略竟然加载成功(应拒绝启动)")
	}
}

// TestPolicyInjection_MissingFailClosed pins missing semantics: with no
// policy.toml, LoadOrDefault defaults to fail-closed refusal; only explicit
// DAEDALUS_POLICY_MODE=development opts into Default, which matches the default
// 16 commands.
func TestPolicyInjection_MissingFailClosed(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, filepath.Join(t.TempDir(), "absent.toml"))
	// Explicit path to a missing file → hard error (no silent downgrade):
	if _, err := policy.Load(""); err == nil {
		t.Fatal("显式指向缺失应报 IO 错误")
	}
	// After clearing env, verify missing-policy fail-closed and development
	// fallback when dev fallback lookup is unavailable (chdir to a temp dir,
	// restored automatically at test end):
	t.Setenv(policy.EnvPolicyPath, "")
	t.Chdir(t.TempDir())
	if _, err := os.Stat(policy.ProductionPath); err == nil {
		t.Skip("本机存在生产策略,跳过缺失演练")
	}
	if _, err := policy.LoadOrDefault(); err == nil {
		t.Fatal("缺失应 fail-closed 拒绝启动,而非静默回退 Default")
	}
	t.Setenv(policy.EnvPolicyMode, policy.PolicyModeDevelopment)
	p, err := policy.LoadOrDefault()
	if err != nil {
		t.Fatalf("development opt-in 应回退 Default: %v", err)
	}
	if len(p.Shell.AllowedCommands) != 16 {
		t.Fatalf("Default 命令数 = %d, want 16", len(p.Shell.AllowedCommands))
	}
}
