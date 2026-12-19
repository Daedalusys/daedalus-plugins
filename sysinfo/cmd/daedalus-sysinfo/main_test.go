// Behavior tests for daedalus-sysinfo: in-memory MCP round trips assert
// tools/list matches sysinfo_server.py in names/descriptions/annotations, and
// use a testdata root + injected exec/disk for unprivileged end-to-end
// verification with no ip/rpm dependency.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/sysinfo"
)

// TestMain points the audit chain at a temp file so tool calls during tests do
// not try writing the default /var/log destination and emit unrelated warning
// noise.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "daedalus-sysinfo-audit-main-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "创建审计临时目录失败: %v\n", err)
		os.Exit(1)
	}
	os.Setenv(audit.EnvLogPath, filepath.Join(dir, "audit.jsonl"))
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// fakeExec is a scripted command double (repeats the last step after exhaustion).
type fakeExec struct {
	calls [][]string
	steps []fakeStep
	idx   int
}

type fakeStep struct {
	stdout, stderr string
	code           int
	err            error
}

func (f *fakeExec) run(_ context.Context, name string, args []string) (string, string, int, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	s := f.steps[f.idx]
	if f.idx < len(f.steps)-1 {
		f.idx++
	}
	return s.stdout, s.stderr, s.code, s.err
}

// connectSession builds an in-memory client/server session (same shape as smoke).
func connectSession(t *testing.T, svc *sysinfo.Service) (*mcp.ClientSession, context.Context) {
	t.Helper()
	server := newServer(svc)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Run(ctx, serverTransport) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "sysinfo-test-client", Version: "0.0.0"}, nil)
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

// callToolJSON calls a no-arg tool, asserts non-error and parses the text block into a JSON map.
func callToolJSON(t *testing.T, session *mcp.ClientSession, ctx context.Context, tool string) map[string]any {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool})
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
	if res.IsError {
		t.Fatalf("tools/call %s 返回错误: %s", tool, text.Text)
	}
	// The py version's tools return dict → the text must be a valid JSON object
	// (indent=2 serialized).
	var out map[string]any
	if err := json.Unmarshal([]byte(text.Text), &out); err != nil {
		t.Fatalf("tools/call %s 回包非 JSON 对象: %v (%q)", tool, err, text.Text)
	}
	return out
}

// testdataRoot locates daedalus-sdk/sysinfo/testdata/<name> (single fixture
// source, moved into the SDK with the package to avoid copying testdata in cmd
// tests). Searches upward from this test file's directory and returns the first
// ancestor containing the fixture; compatible with the local three-repo sibling
// layout (4 levels up) and CI where the SDK sits in a workspace subdirectory (3
// levels up).
func testdataRoot(t *testing.T, name string) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("无法定位本测试文件")
	}
	rel := filepath.Join("daedalus-sdk", "sysinfo", "testdata", name)
	for dir := filepath.Dir(thisFile); ; dir = filepath.Dir(dir) {
		candidate := filepath.Join(dir, rel)
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		if parent := filepath.Dir(dir); parent == dir {
			break
		}
	}
	t.Fatalf("未找到 daedalus-sdk/sysinfo/testdata/%s(自 %s 向上搜索到根)", name, filepath.Dir(thisFile))
	return ""
}

// TestToolsList_MatchesPySpec asserts the 3 tools have the same names as the py
// functions, read-only annotations are present and the no-arg schema is
// {"type":"object"}.
func TestToolsList_MatchesPySpec(t *testing.T) {
	session, ctx := connectSession(t, sysinfo.NewService(nil, testdataRoot(t, "root"), nil))
	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list 失败: %v", err)
	}
	if len(res.Tools) != 3 {
		t.Fatalf("工具数量 = %d, want 3", len(res.Tools))
	}

	names := make([]string, 0, 3)
	byName := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		byName[tool.Name] = tool
	}
	slices.Sort(names)
	// Verbatim against sysinfo_server.py function names.
	if want := []string{"hardware_info", "network_status", "os_release"}; !slices.Equal(names, want) {
		t.Errorf("工具名 = %v, want %v", names, want)
	}

	for _, tool := range res.Tools {
		a := tool.Annotations
		if a == nil || !a.ReadOnlyHint {
			t.Errorf("%s 注解缺失或非只读: %+v", tool.Name, a)
		}
		if a != nil && (a.DestructiveHint == nil || *a.DestructiveHint != false) {
			t.Errorf("%s destructiveHint 应为显式 false: %+v", tool.Name, a.DestructiveHint)
		}
		schema, ok := tool.InputSchema.(map[string]any)
		if !ok || schema["type"] != "object" {
			t.Errorf("%s 无参 schema 异常: %v", tool.Name, tool.InputSchema)
		}
	}

	// Description key sentences.
	if !strings.Contains(byName["os_release"].Description, "解析并返回操作系统发行版信息（只读）。") {
		t.Errorf("os_release 描述漂移: %q", byName["os_release"].Description)
	}
	if !strings.Contains(byName["hardware_info"].Description, "返回 CPU、内存和磁盘使用信息（只读）。") {
		t.Errorf("hardware_info 描述漂移: %q", byName["hardware_info"].Description)
	}
	if !strings.Contains(byName["network_status"].Description, "返回网络接口和地址状态（只读）。") {
		t.Errorf("network_status 描述漂移: %q", byName["network_status"].Description)
	}
}

// TestOSRelease_EndToEnd verifies the os_release tool reply equals the testdata parse result.
func TestOSRelease_EndToEnd(t *testing.T) {
	session, ctx := connectSession(t, sysinfo.NewService(nil, testdataRoot(t, "root"), nil))
	out := callToolJSON(t, session, ctx, "os_release")
	if out["ID"] != "daedalus" || out["NAME"] != "Daedalus OS" {
		t.Errorf("os_release 回包 = %v", out)
	}
	if _, ok := out["error"]; ok {
		t.Errorf("正常样本不应有 error: %v", out["error"])
	}
}

// TestHardwareInfo_EndToEnd verifies the three-layer structure, memory allowlist and disk's dual GB/bytes shape.
func TestHardwareInfo_EndToEnd(t *testing.T) {
	const gib = 1024 * 1024 * 1024
	svc := sysinfo.NewService(nil, testdataRoot(t, "root"), func(string) (sysinfo.DiskUsage, error) {
		return sysinfo.DiskUsage{Total: 100 * gib, Used: 32 * gib, Free: 68 * gib}, nil
	})
	session, ctx := connectSession(t, svc)
	out := callToolJSON(t, session, ctx, "hardware_info")

	cpu, _ := out["cpu"].(map[string]any)
	if cpu["model"] != "Fake Test CPU @ 3.50GHz" || cpu["cores"] != float64(3) {
		t.Errorf("cpu = %v", out["cpu"])
	}
	mem, _ := out["memory"].(map[string]any)
	if len(mem) != 5 {
		t.Errorf("memory 键数 = %d, want 5(白名单): %v", len(mem), mem)
	}
	disk, _ := out["disk"].(map[string]any)
	if disk["path"] != "/" ||
		disk["total_bytes"] != float64(100*gib) ||
		disk["total_gb"] != 100.0 || disk["used_gb"] != 32.0 || disk["free_gb"] != 68.0 {
		t.Errorf("disk = %v", disk)
	}
}

// TestNetworkStatus_EndToEnd_FallbackToNetDev: with no ip environment
// (injected startup error), end-to-end falls back to the /proc/net/dev sample.
func TestNetworkStatus_EndToEnd_FallbackToNetDev(t *testing.T) {
	fe := &fakeExec{steps: []fakeStep{{err: errors.New(`exec: "ip": executable file not found in $PATH`)}}}
	svc := sysinfo.NewService(fe.run, testdataRoot(t, "root"), nil)
	session, ctx := connectSession(t, svc)
	out := callToolJSON(t, session, ctx, "network_status")

	ifaces, ok := out["interfaces"].(map[string]any)
	if !ok {
		t.Fatalf("应回退到 /proc/net/dev: %v", out)
	}
	lo, _ := ifaces["lo"].(map[string]any)
	if lo["rx_bytes"] != float64(11111) || lo["tx_bytes"] != float64(22222) {
		t.Errorf("lo = %v", ifaces["lo"])
	}
	// Both ip levels are tried before falling to the third.
	want := [][]string{{"ip", "-j", "addr", "show"}, {"ip", "addr", "show"}}
	if !slices.EqualFunc(fe.calls, want, slices.Equal) {
		t.Errorf("调用序列 = %v, want %v", fe.calls, want)
	}
}

// TestNetworkStatus_EndToEnd_IpJson: a first-level hit returns the interfaces array directly.
func TestNetworkStatus_EndToEnd_IpJson(t *testing.T) {
	fe := &fakeExec{steps: []fakeStep{{stdout: `[{"ifname":"eth0","operstate":"UP"}]`, code: 0}}}
	svc := sysinfo.NewService(fe.run, testdataRoot(t, "emptyroot"), nil)
	session, ctx := connectSession(t, svc)
	out := callToolJSON(t, session, ctx, "network_status")
	list, ok := out["interfaces"].([]any)
	if !ok || len(list) != 1 {
		t.Fatalf("interfaces = %v", out["interfaces"])
	}
	if len(fe.calls) != 1 {
		t.Errorf("命中后仍继续回退: %v", fe.calls)
	}
}

// TestNetworkStatus_MisleadingSuccessSentinel adversarial: when all fallbacks
// fail, must supply the py error key rather than an empty/success illusion.
func TestNetworkStatus_MisleadingSuccessSentinel(t *testing.T) {
	fe := &fakeExec{steps: []fakeStep{{code: 127, stderr: "not found"}}}
	svc := sysinfo.NewService(fe.run, testdataRoot(t, "emptyroot"), nil)
	session, ctx := connectSession(t, svc)
	out := callToolJSON(t, session, ctx, "network_status")
	if want := "Unable to determine network status"; out["error"] != want {
		t.Errorf("error = %v, want %q", out["error"], want)
	}
}

// TestHostOsReleaseReadable smoke: when an os-release candidate is readable
// under the real "/" root, the tool must return distro info containing ID or
// NAME (proving injection did not break production path shape).
func TestHostOsReleaseReadable(t *testing.T) {
	if _, err := os.Stat("/usr/lib/os-release"); err != nil {
		if _, err2 := os.Stat("/etc/os-release"); err2 != nil {
			t.Skip("宿主无 os-release,跳过")
		}
	}
	svc := sysinfo.NewService(nil, "/", nil)
	got := svc.OSRelease()
	if _, ok := got["error"]; ok {
		t.Fatalf("宿主 os-release 读取失败: %v", got["error"])
	}
	if got["ID"] == nil && got["NAME"] == nil {
		t.Errorf("宿主 os-release 缺 ID/NAME: %v", got)
	}
}
