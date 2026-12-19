// Behavior tests for daedalus-fs: real MCP handshakes over
// NewInMemoryTransports assert that tools/list matches the TS spec and
// end-to-end verify allowlist semantics for all 4 tools.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/pathguard"
	"github.com/Daedalusys/daedalus-sdk/policy"
)

// TestMain points the audit chain at a temp file: write_file/move_file fail
// closed, and keeping the default /var/log destination would make a test
// environment without write permission misclassify normal operations as a
// broken chain.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "daedalus-fs-audit-main-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "创建审计临时目录失败: %v\n", err)
		os.Exit(1)
	}
	os.Setenv(audit.EnvLogPath, filepath.Join(dir, "audit.jsonl"))
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// connectSession builds an in-memory client/server session following the
// measured shape in cmd/daedalus-smoke, and at test end verifies the server
// exits gracefully when the connection closes.
func connectSession(t *testing.T) (*mcp.ClientSession, context.Context) {
	t.Helper()
	server := newServer()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Run(ctx, serverTransport) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "fs-test-client", Version: "0.0.0"}, nil)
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

// callToolText calls a tool and returns (result, first text block content).
func callToolText(t *testing.T, session *mcp.ClientSession, ctx context.Context, tool string, args map[string]any) (*mcp.CallToolResult, string) {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("tools/call %s 传输失败: %v", tool, err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("tools/call %s 无内容块", tool)
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("tools/call %s 回包非文本: %T", tool, res.Content[0])
	}
	return res, text.Text
}

// wantAnnotation is the expected value for tools/list annotation assertions (verbatim against fs_server.ts).
type wantAnnotation struct {
	name        string
	description string
	readOnly    bool
	destructive bool
	idempotent  bool
	openWorld   bool
	required    []string
	properties  []string
}

// TestToolsList_MatchesDenoSpec asserts tool count, names, descriptions, annotations and parameter schema.
func TestToolsList_MatchesDenoSpec(t *testing.T) {
	session, ctx := connectSession(t)
	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list 失败: %v", err)
	}
	if len(res.Tools) != 4 {
		t.Fatalf("工具数量 = %d, want 4", len(res.Tools))
	}

	wants := []wantAnnotation{
		{
			name: "read_file", description: "Read text content from a file within allowed directories (/home, /var/log, /tmp).",
			readOnly: true, destructive: false, idempotent: true, openWorld: false,
			required: []string{"path"}, properties: []string{"path"},
		},
		{
			name: "write_file", description: "Write or overwrite text content to a file within allowed directories (/home, /var/log, /tmp). Automatically creates parent directories if they do not exist.",
			readOnly: false, destructive: true, idempotent: true, openWorld: false,
			required: []string{"path", "content"}, properties: []string{"content", "path"},
		},
		{
			name: "list_dir", description: "List contents of a directory within allowed directories (/home, /var/log, /tmp).",
			readOnly: true, destructive: false, idempotent: true, openWorld: false,
			required: []string{"path"}, properties: []string{"path"},
		},
		{
			name: "move_file", description: "Move or rename a file or directory within allowed directories (/home, /var/log, /tmp). Both source and destination must be strictly inside the allowed whitelist.",
			readOnly: false, destructive: true, idempotent: false, openWorld: false,
			required: []string{"src", "dst"}, properties: []string{"dst", "src"},
		},
	}

	byName := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		byName[tool.Name] = tool
	}
	for _, want := range wants {
		tool, ok := byName[want.name]
		if !ok {
			t.Errorf("缺少工具 %q", want.name)
			continue
		}
		if tool.Description != want.description {
			t.Errorf("%s 描述漂移:\n got %q\nwant %q", want.name, tool.Description, want.description)
		}
		a := tool.Annotations
		if a == nil {
			t.Fatalf("%s 无 Annotations", want.name)
		}
		if a.ReadOnlyHint != want.readOnly {
			t.Errorf("%s readOnlyHint = %v, want %v", want.name, a.ReadOnlyHint, want.readOnly)
		}
		if a.DestructiveHint == nil || *a.DestructiveHint != want.destructive {
			t.Errorf("%s destructiveHint = %v, want %v", want.name, a.DestructiveHint, want.destructive)
		}
		if a.IdempotentHint != want.idempotent {
			t.Errorf("%s idempotentHint = %v, want %v", want.name, a.IdempotentHint, want.idempotent)
		}
		if a.OpenWorldHint == nil || *a.OpenWorldHint != want.openWorld {
			t.Errorf("%s openWorldHint = %v, want %v", want.name, a.OpenWorldHint, want.openWorld)
		}

		schema, ok := tool.InputSchema.(map[string]any)
		if !ok {
			t.Fatalf("%s inputSchema 类型异常: %T", want.name, tool.InputSchema)
		}
		wantRequired := slices.Clone(want.required)
		slices.Sort(wantRequired)
		if got := schemaStringSlice(schema, "required"); !slices.Equal(got, wantRequired) {
			t.Errorf("%s required = %v, want %v", want.name, got, wantRequired)
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("%s properties 缺失: %v", want.name, schema["properties"])
		}
		names := make([]string, 0, len(props))
		for k := range props {
			names = append(names, k)
		}
		slices.Sort(names)
		if !slices.Equal(names, want.properties) {
			t.Errorf("%s properties = %v, want %v", want.name, names, want.properties)
		}
	}
}

// schemaStringSlice extracts a string-array field (such as required) from a JSON Schema map.
func schemaStringSlice(schema map[string]any, key string) []string {
	raw, ok := schema[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func TestReadFile_InsideAllowlist(t *testing.T) {
	session, ctx := connectSession(t)
	base := mustTempDir(t)
	file := filepath.Join(base, "hello.txt")
	if err := os.WriteFile(file, []byte("hello daedalus"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, text := callToolText(t, session, ctx, "read_file", map[string]any{"path": file})
	if res.IsError {
		t.Fatalf("read_file 白名单内文件失败: %s", text)
	}
	if text != "hello daedalus" {
		t.Errorf("内容 = %q, want %q", text, "hello daedalus")
	}
}

func TestReadFile_OutsideAllowlist(t *testing.T) {
	session, ctx := connectSession(t)
	res, text := callToolText(t, session, ctx, "read_file", map[string]any{"path": "/etc/shadow"})
	if !res.IsError {
		t.Fatalf("/etc/shadow 竟然读取成功: %q", text)
	}
	if !strings.HasPrefix(text, "Error: ") || !strings.Contains(text, "outside allowed directories") {
		t.Errorf("错误形态漂移(应 Error: 前缀 + outside): %q", text)
	}
}

func TestReadFile_SymlinkEscape(t *testing.T) {
	session, ctx := connectSession(t)
	base := mustTempDir(t)
	link := filepath.Join(base, "escape")
	if err := os.Symlink("/etc", link); err != nil {
		t.Fatal(err)
	}
	res, text := callToolText(t, session, ctx, "read_file", map[string]any{"path": filepath.Join(link, "passwd")})
	if !res.IsError || !strings.Contains(text, "outside allowed directories") {
		t.Errorf("symlink 逃逸未被拦截: isError=%v text=%q", res.IsError, text)
	}
}

func TestReadFile_DirectoryTarget(t *testing.T) {
	session, ctx := connectSession(t)
	base := mustTempDir(t)
	res, text := callToolText(t, session, ctx, "read_file", map[string]any{"path": base})
	if !res.IsError || !strings.Contains(text, "Target is a directory, not a file") {
		t.Errorf("目录目标错误形态漂移: isError=%v text=%q", res.IsError, text)
	}
}

// TestWriteFile_MkdirListMove covers write_file parent creation, UTF-16
// counting, list_dir's JSON array shape and sorting, and the full move_file loop.
func TestWriteFile_MkdirListMove(t *testing.T) {
	session, ctx := connectSession(t)
	base := mustTempDir(t)

	nested := filepath.Join(base, "sub", "deep", "a.txt")
	res, text := callToolText(t, session, ctx, "write_file", map[string]any{"path": nested, "content": "abc"})
	if res.IsError {
		t.Fatalf("write_file 失败: %s", text)
	}
	if want := fmt.Sprintf("Successfully wrote 3 characters to %s", nested); text != want {
		t.Errorf("write 消息 = %q, want %q", text, want)
	}

	// Non-BMP characters occupy 2 UTF-16 code units (TS content.length semantics): 🙂=2 + "ab"=2 → 4.
	emoji := filepath.Join(base, "b.txt")
	_, text = callToolText(t, session, ctx, "write_file", map[string]any{"path": emoji, "content": "🙂ab"})
	if want := fmt.Sprintf("Successfully wrote 4 characters to %s", emoji); text != want {
		t.Errorf("UTF-16 计数消息 = %q, want %q", text, want)
	}

	res, text = callToolText(t, session, ctx, "list_dir", map[string]any{"path": filepath.Join(base, "sub", "deep")})
	if res.IsError {
		t.Fatalf("list_dir 失败: %s", text)
	}
	var wantJSON, gotJSON []byte
	wantJSON, _ = json.MarshalIndent([]string{"a.txt"}, "", "  ")
	gotJSON = []byte(text)
	if string(gotJSON) != string(wantJSON) {
		t.Errorf("list_dir 输出 = %q, want %q", text, wantJSON)
	}

	dst := filepath.Join(base, "moved.txt")
	res, text = callToolText(t, session, ctx, "move_file", map[string]any{"src": nested, "dst": dst})
	if res.IsError {
		t.Fatalf("move_file 失败: %s", text)
	}
	if want := fmt.Sprintf("Successfully moved %s to %s", nested, dst); text != want {
		t.Errorf("move 消息 = %q, want %q", text, want)
	}
	if _, err := os.Stat(nested); !os.IsNotExist(err) {
		t.Errorf("源文件仍存在: %v", err)
	}
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "abc" {
		t.Errorf("目标文件内容异常: %q, %v", data, err)
	}
}

func TestWriteFile_RejectedOutside(t *testing.T) {
	session, ctx := connectSession(t)
	res, text := callToolText(t, session, ctx, "write_file", map[string]any{"path": "/etc/daedalus_evil", "content": "x"})
	if !res.IsError || !strings.Contains(text, "outside allowed directories") {
		t.Errorf("越界写入未被拦截: isError=%v text=%q", res.IsError, text)
	}
	if _, err := os.Stat("/etc/daedalus_evil"); !os.IsNotExist(err) {
		t.Error("/etc 下出现了不应存在的文件")
	}
}

// TestNullByteAndMissingArgs covers malformed input: null-byte paths and missing required arguments.
func TestNullByteAndMissingArgs(t *testing.T) {
	session, ctx := connectSession(t)

	res, text := callToolText(t, session, ctx, "read_file", map[string]any{"path": "/tmp/a\x00b"})
	if !res.IsError || !strings.Contains(text, "null bytes are forbidden") {
		t.Errorf("null 字节未被拦截: isError=%v text=%q", res.IsError, text)
	}

	// Missing required=path: the SDK schema validation layer rejects it, also
	// returned as an isError result.
	res, text = callToolText(t, session, ctx, "read_file", map[string]any{})
	if !res.IsError {
		t.Errorf("缺失 path 竟然成功: %q", text)
	}
	if !strings.Contains(text, "path") {
		t.Errorf("缺失参数错误消息未提及 path: %q", text)
	}
}

// mustTempDir creates an isolated temp directory under the fs allowlist dir /tmp and registers cleanup.
func mustTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "daedalus-fs-test-*")
	if err != nil {
		t.Fatalf("创建临时目录失败: %v", err)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("解析临时目录失败: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(real) })
	return real
}

// policy.toml single-source-of-truth wiring test: DAEDALUS_POLICY_PATH points
// at testdata, applyPolicy is called, and the test asserts [fs].allowed_dirs
// lands verbatim in pathguard and takes effect in a real MCP round trip.

// TestPolicyInjection_FollowsPolicyToml proves policy injection works end to
// end: testdata shrinks the allowlist to /tmp only, then /tmp is allowed while
// /var/log and /etc are denied, and the denial message echoes the policy
// allowlist (proving the validator reads the injected value rather than a constant).
func TestPolicyInjection_FollowsPolicyToml(t *testing.T) {
	orig := slices.Clone(pathguard.AllowedDirs)
	t.Cleanup(func() { pathguard.WithAllowedDirs(orig) })

	t.Setenv(policy.EnvPolicyPath, filepath.Join("testdata", "policy.toml"))
	if err := applyPolicy(); err != nil {
		t.Fatalf("applyPolicy 加载 testdata 策略失败: %v", err)
	}
	if !slices.Equal(pathguard.AllowedDirs, []string{"/tmp"}) {
		t.Fatalf("allowed_dirs 未注入: %v", pathguard.AllowedDirs)
	}

	session, ctx := connectSession(t)
	base := mustTempDir(t)
	file := filepath.Join(base, "p.txt")
	if res, text := callToolText(t, session, ctx, "write_file", map[string]any{"path": file, "content": "ok"}); res.IsError {
		t.Fatalf("注入 /tmp-only 后写 /tmp 应放行: %s", text)
	}

	res, text := callToolText(t, session, ctx, "list_dir", map[string]any{"path": "/var/log"})
	if !res.IsError || !strings.Contains(text, "outside allowed directories") {
		t.Fatalf("注入 /tmp-only 后 /var/log 应被拒: isError=%v text=%q", res.IsError, text)
	}
	// The allowlist echoed in the denial must come from the injected value (the
	// default echo includes /home and /var/log).
	if !strings.Contains(text, "outside allowed directories (/tmp)") {
		t.Errorf("拒绝消息未回显策略白名单 /tmp: %q", text)
	}
	if strings.Contains(text, "/home") {
		t.Errorf("拒绝消息仍含未注入的默认目录(校验器读了常量而非策略): %q", text)
	}
}

// TestPolicyInjection_CorruptRefusesStartup pins fail-closed: corrupt TOML
// makes applyPolicy return an error (main refuses to start on it).
func TestPolicyInjection_CorruptRefusesStartup(t *testing.T) {
	t.Setenv(policy.EnvPolicyPath, filepath.Join("testdata", "corrupt.toml"))
	if err := applyPolicy(); err == nil {
		t.Fatal("损坏策略竟然加载成功(应拒绝启动)")
	}
}

// TestPolicyInjection_MissingFailClosed pins missing-policy semantics: an
// explicit missing path is a hard error (no silent downgrade); a wholly missing
// policy defaults to fail-closed refusal, and only
// DAEDALUS_POLICY_MODE=development opts into Default (3-dir allowlist).
func TestPolicyInjection_MissingFailClosed(t *testing.T) {
	orig := slices.Clone(pathguard.AllowedDirs)
	t.Cleanup(func() { pathguard.WithAllowedDirs(orig) })

	t.Setenv(policy.EnvPolicyPath, filepath.Join(t.TempDir(), "absent.toml"))
	if err := applyPolicy(); err == nil {
		t.Fatal("显式指向缺失应报错(不得静默回退)")
	}

	t.Setenv(policy.EnvPolicyPath, "")
	if _, err := os.Stat(policy.ProductionPath); err == nil {
		t.Skip("本机存在生产策略,跳过缺失演练")
	}
	t.Chdir(t.TempDir()) // an empty dir cannot walk up into a repo fallback path
	if err := applyPolicy(); err == nil {
		t.Fatal("全缺失应 fail-closed 拒绝启动")
	}
	t.Setenv(policy.EnvPolicyMode, policy.PolicyModeDevelopment)
	if err := applyPolicy(); err != nil {
		t.Fatalf("development opt-in 应回退 Default 并成功: %v", err)
	}
	if !slices.Equal(pathguard.AllowedDirs, []string{"/home", "/var/log", "/tmp"}) {
		t.Errorf("Default 回退后白名单异常: %v", pathguard.AllowedDirs)
	}
}

// auditLine is the minimal parsed shape of one hash-chain log line.
type auditLine struct {
	Identity  string         `json:"identity"`
	Tool      string         `json:"tool"`
	Args      map[string]any `json:"args"`
	Outcome   string         `json:"outcome"`
	PrevHash  string         `json:"prev_hash"`
	EntryHash string         `json:"entry_hash"`
}

// TestAuditLog_SuccessAndDenied pins fs audit behavior: a successful write_file
// and a denied out-of-scope read_file each append an entry; the write entry
// records only path/bytes (body content must never enter the chain), the denied
// entry carries an error summary; hash-chain fields are complete and Verify passes.
func TestAuditLog_SuccessAndDenied(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv(audit.EnvLogPath, logPath)

	session, ctx := connectSession(t)
	base := mustTempDir(t)
	file := filepath.Join(base, "audited.txt")
	secret := "正文严禁出现在审计链中的哨兵串"
	if res, text := callToolText(t, session, ctx, "write_file", map[string]any{"path": file, "content": secret}); res.IsError {
		t.Fatalf("write_file 失败: %s", text)
	}
	if res, text := callToolText(t, session, ctx, "read_file", map[string]any{"path": "/etc/shadow"}); !res.IsError {
		t.Fatalf("/etc/shadow 竟然读取成功: %s", text)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("读取审计日志失败: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("审计条数 = %d, want 2:\n%s", len(lines), raw)
	}
	var entries [2]auditLine
	for i, line := range lines {
		if err := json.Unmarshal([]byte(line), &entries[i]); err != nil {
			t.Fatalf("第 %d 行解析失败: %v\n%s", i+1, err, line)
		}
	}

	w := entries[0]
	if w.Identity != "daedalus-fs" || w.Tool != "write_file" || w.Outcome != "success" {
		t.Errorf("write 条目字段漂移: %+v", w)
	}
	if w.Args["path"] != file {
		t.Errorf("write args.path = %v, want %v", w.Args["path"], file)
	}
	if got, ok := w.Args["bytes"].(float64); !ok || int(got) != len(secret) {
		t.Errorf("write args.bytes = %v, want %d", w.Args["bytes"], len(secret))
	}
	if strings.Contains(lines[0], secret) {
		t.Error("文件内容泄漏进审计链")
	}

	r := entries[1]
	if r.Identity != "daedalus-fs" || r.Tool != "read_file" || r.Outcome != "denied" {
		t.Errorf("denied 条目字段漂移: %+v", r)
	}
	if msg, ok := r.Args["error"].(string); !ok || msg == "" {
		t.Errorf("denied 条目 args.error 缺失: %v", r.Args["error"])
	}
	if r.Args["path"] != "/etc/shadow" {
		t.Errorf("denied args.path = %v, want /etc/shadow", r.Args["path"])
	}

	for i, e := range entries {
		if e.EntryHash == "" || e.PrevHash == "" {
			t.Errorf("第 %d 条链字段缺失: %+v", i+1, e)
		}
	}
	if n, err := audit.Verify(logPath); err != nil || n != 2 {
		t.Errorf("audit.Verify = (%d, %v), want (2, nil)", n, err)
	}
}

// useTestdataPolicy injects the policy fixture into package state and restores
// the allowlist after the test: the fixture shrinks the allowlist to /tmp only,
// so not restoring it would pollute later tests.
func useTestdataPolicy(t *testing.T) {
	t.Helper()
	origDirs := slices.Clone(pathguard.AllowedDirs)
	t.Cleanup(func() { pathguard.WithAllowedDirs(origDirs) })

	t.Setenv(policy.EnvPolicyPath, filepath.Join("testdata", "policy.toml"))
	if err := applyPolicy(); err != nil {
		t.Fatalf("applyPolicy 加载 testdata 策略失败: %v", err)
	}
}

// TestReadFile_TruncatesAboveLimit pins the over-limit read contract: the
// response starts with a machine-parseable truncation header followed by the
// truncated body, whose length is exactly the policy cap.
func TestReadFile_TruncatesAboveLimit(t *testing.T) {
	useTestdataPolicy(t)

	session, ctx := connectSession(t)
	base := mustTempDir(t)
	file := filepath.Join(base, "big.txt")
	content := strings.Repeat("x", 200)
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	res, text := callToolText(t, session, ctx, "read_file", map[string]any{"path": file})
	if res.IsError {
		t.Fatalf("read_file 超限读取失败: %s", text)
	}
	header := "daedalus: truncated=true total_bytes=200 read_bytes=64\n"
	if !strings.HasPrefix(text, header) {
		t.Fatalf("截断头 = %q, want 前缀 %q", text, header)
	}
	body := strings.TrimPrefix(text, header)
	if len(body) != 64 {
		t.Errorf("正文长度 = %d, want 64", len(body))
	}
	if body != content[:64] {
		t.Errorf("正文 = %q, want %q", body, content[:64])
	}
}

// TestReadFile_UnderLimitIsByteIdentical pins byte identity when not truncated:
// the returned value is the file verbatim with no truncation marker (existing
// callers' read behavior must not change).
func TestReadFile_UnderLimitIsByteIdentical(t *testing.T) {
	useTestdataPolicy(t)

	session, ctx := connectSession(t)
	base := mustTempDir(t)
	file := filepath.Join(base, "small.txt")
	content := "0123456789"
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	res, text := callToolText(t, session, ctx, "read_file", map[string]any{"path": file})
	if res.IsError {
		t.Fatalf("read_file 失败: %s", text)
	}
	if text != content {
		t.Errorf("内容 = %q, want %q", text, content)
	}
	if strings.Contains(text, "truncated=") {
		t.Errorf("未截断却带截断标记: %q", text)
	}
}
