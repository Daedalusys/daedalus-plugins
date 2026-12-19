package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/autonomy"
	"github.com/Daedalusys/daedalus-sdk/grant"
)

// applyFakeCLI 是假 daedalus-tx:观测结果由 FAKE_OBSERVE_JSON 注入,begin 返回固定
// tx-id,propose/apply 回空文档。每次调用先把 argv 追加到 TX_CALL_LOG,用例据此断言
// "哪些子命令真的被调用了"。
const applyFakeCLI = `printf '%s\n' "$*" >> "$TX_CALL_LOG"
case "$1" in
  service-observe)
    printf '%s\n' "$FAKE_OBSERVE_JSON"
    ;;
  begin)
    printf '%s\n' '{"tx_id":"0123456789abcdef"}'
    ;;
  propose|apply)
    printf '%s\n' '{}'
    ;;
  *)
    printf '%s\n' '{"error":"unexpected subcommand"}'
    exit 2
    ;;
esac`

// 观测快照:三种判定入口。auto 要求 start + enabled + !running + known。
const (
	obsEnabledStopped = `{"unit":"demo.service","active_state":"inactive","unit_file_state":"enabled","enabled":true,"running":false,"known":true}`
	obsEnabledRunning = `{"unit":"demo.service","active_state":"active","unit_file_state":"enabled","enabled":true,"running":true,"known":true}`
	obsUnknown        = `{"unit":"demo.service","active_state":"unknown","unit_file_state":"unknown","enabled":false,"running":false,"known":false}`
)

// applyFixture 是每个用例独立的落点集合:所有路径都在临时目录里,互不干扰。
type applyFixture struct {
	calls     string
	txDir     string
	grantsDir string
	pending   string
	approvals string
	consumed  string
	auditLog  string
}

// newApplyFixture 铺好隔离环境并装上假 CLI。observeJSON 决定档位判定看到的属性。
func newApplyFixture(t *testing.T, observeJSON string) applyFixture {
	t.Helper()
	isolateRuntime(t)
	root := t.TempDir()
	f := applyFixture{
		calls:     filepath.Join(root, "calls.log"),
		txDir:     filepath.Join(root, "tx"),
		grantsDir: filepath.Join(root, "grants"),
		pending:   filepath.Join(root, "pending"),
		approvals: filepath.Join(root, "approvals"),
		consumed:  filepath.Join(root, "consumed"),
		auditLog:  filepath.Join(root, "audit.jsonl"),
	}
	t.Setenv("DAEDALUS_TX_DIR", f.txDir)
	t.Setenv("DAEDALUS_GRANTS_DIR", f.grantsDir)
	t.Setenv("DAEDALUS_PENDING_DIR", f.pending)
	t.Setenv("DAEDALUS_APPROVALS_DIR", f.approvals)
	t.Setenv("DAEDALUS_CONSUMED_DIR", f.consumed)
	t.Setenv(audit.EnvLogPath, f.auditLog)
	t.Setenv("FAKE_OBSERVE_JSON", observeJSON)
	t.Setenv("TX_CALL_LOG", f.calls)
	installFakeTxScript(t, applyFakeCLI)
	if err := os.MkdirAll(f.grantsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 待办与消费标记的根目录在生产由 systemd-tmpfiles 以 1777 建好:夹具按同一
	// 形状铺好,插件自己只建 <根>/<uid> 那层。
	for _, dir := range []string{f.pending, f.consumed} {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
			t.Fatal(err)
		}
	}
	// 用量折叠是进程级状态:每个用例从空账本开始,否则前一个用例的消费会漏进来。
	grantUsage = newUsageLedger()
	// 批准目录要求 root 属主;测试进程不是 root,把"预期的属主"对齐到当前用户,
	// 让"批准可信 ⇒ 执行"这条路径可测。属主不符的拒绝由专门用例覆盖。
	oldUID := approvalDirOwnerUID
	approvalDirOwnerUID = uint32(os.Geteuid())
	t.Cleanup(func() { approvalDirOwnerUID = oldUID })
	return f
}

// signerConfig 给出出厂预设 + 一个能签本机用户的签发者。
// 非 root 测试用户必须显式出现在名单里 —— 这正是"伪造 issued_by 无效"的前提。
func signerConfig(t *testing.T) *autonomy.Config {
	t.Helper()
	cfg := autonomy.Default()
	signer, err := user.Current()
	if err != nil {
		t.Fatalf("取当前用户失败: %v", err)
	}
	cfg.Signers = []autonomy.Signer{{
		User:     signer.Username,
		MaxScope: []string{"systemd:user:start:*", "systemd:user:stop:*", "systemd:user:restart:*"},
		MaxTTL:   time.Hour,
		MaxUses:  5,
	}}
	return &cfg
}

// writeGrantFile 落一张条子:文件属主天然是当前测试用户,也就是消费侧认定的签发者。
func writeGrantFile(t *testing.T, dir string, g grant.Grant) string {
	t.Helper()
	data, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("序列化条子: %v", err)
	}
	path := filepath.Join(dir, g.ID+".json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("写条子 %s: %v", path, err)
	}
	return path
}

// makeGrant 造一张形态合法的条子。到期时间早于签发时间时自动把签发时间再往前挪,
// 这样"过期条子"用例不会先倒在 Parse 的时序校验上。
func makeGrant(id, scope string, maxUses int, expiresIn time.Duration) grant.Grant {
	now := time.Now().UTC()
	expiresAt := now.Add(expiresIn)
	issuedAt := now.Add(-time.Minute)
	if !expiresAt.After(issuedAt) {
		issuedAt = expiresAt.Add(-time.Minute)
	}
	return grant.Grant{
		ID:        id,
		Scope:     []string{scope},
		IssuedBy:  "lofibass",
		IssuedAt:  issuedAt,
		ExpiresAt: expiresAt,
		MaxUses:   maxUses,
	}
}

// writeApproval 落一条批准记录:与 daedalus-tx approve 的线上形状逐字一致。
func writeApproval(t *testing.T, dir, id, argvSHA, approvedBy string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rec := map[string]any{
		"id":          id,
		"argv_sha256": argvSHA,
		// 请求者权威 = 待办文件的 stat 属主;测试进程写待办,所以请求者就是自己。
		"requested_by_uid": executorUID,
		"approved_by":      approvedBy,
		"approved_at":      time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, id+".json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// testArgvSHA256 独立复刻"被批准的是哪条 argv"的指纹算法(NUL 连接后 sha256)。
// 刻意不复用生产代码的助手:用例要能证明契约,而不是证明实现自己跟自己对得上。
func testArgvSHA256(argv []string) string {
	sum := sha256.Sum256([]byte(strings.Join(argv, "\x00")))
	return hex.EncodeToString(sum[:])
}

type auditLine struct {
	Identity string         `json:"identity"`
	Tool     string         `json:"tool"`
	Outcome  string         `json:"outcome"`
	Args     map[string]any `json:"args"`
}

func readAuditLines(t *testing.T, path string) []auditLine {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读审计 %s: %v", path, err)
	}
	var lines []auditLine
	for _, raw := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var line auditLine
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("审计行不是 JSON: %v (%s)", err, raw)
		}
		lines = append(lines, line)
	}
	return lines
}

// readCalls 读假 CLI 的调用流水(每行一条 argv)。
func readCalls(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("读调用流水 %s: %v", path, err)
	}
	var out []string
	for _, raw := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if raw != "" {
			out = append(out, raw)
		}
	}
	return out
}

// subcommands 只留每条 argv 的子命令名,便于断言执行路径。
func subcommands(calls []string) []string {
	out := make([]string, 0, len(calls))
	for _, line := range calls {
		out = append(out, strings.Fields(line)[0])
	}
	return out
}

func hasCall(calls []string, prefix string) bool {
	for _, line := range calls {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func requireNoChanges(t *testing.T, calls []string) {
	t.Helper()
	for _, line := range calls {
		if strings.HasPrefix(line, "begin") || strings.HasPrefix(line, "propose") || strings.HasPrefix(line, "apply") {
			t.Fatalf("期望不执行任何变更子命令, 实际调用: %q", line)
		}
	}
}

func appliedIn(t *testing.T, calls []string) int {
	t.Helper()
	n := 0
	for _, line := range calls {
		if strings.HasPrefix(line, "apply ") {
			n++
		}
	}
	return n
}
