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

// applyFakeCLI is a fake daedalus-tx: observation results come from FAKE_OBSERVE_JSON, begin returns a fixed
// tx-id, propose/apply return empty documents. Each call first appends argv to TX_CALL_LOG; tests use it to assert
// "which subcommands were actually called".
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

// Observation snapshots: three classification inputs. auto requires start + enabled + !running + known.
const (
	obsEnabledStopped = `{"unit":"demo.service","active_state":"inactive","unit_file_state":"enabled","enabled":true,"running":false,"known":true}`
	obsEnabledRunning = `{"unit":"demo.service","active_state":"active","unit_file_state":"enabled","enabled":true,"running":true,"known":true}`
	obsUnknown        = `{"unit":"demo.service","active_state":"unknown","unit_file_state":"unknown","enabled":false,"running":false,"known":false}`
)

// applyFixture is a per-test isolated set of locations: all paths are in a temp dir, non-interfering.
type applyFixture struct {
	calls     string
	txDir     string
	grantsDir string
	pending   string
	approvals string
	consumed  string
	auditLog  string
}

// newApplyFixture sets up the isolated env and installs the fake CLI. observeJSON decides the attributes seen by classification.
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
	// The pending and consumed roots are created as 1777 by systemd-tmpfiles in production: the fixture lays them out
	// with the same shape; the plugin itself creates only the <root>/<uid> layer.
	for _, dir := range []string{f.pending, f.consumed} {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
			t.Fatal(err)
		}
	}
	// Usage folding is process-level state: each test starts from an empty ledger, otherwise consumption from an earlier test would leak in.
	grantUsage = newUsageLedger()
	// The approvals dir requires root ownership; the test process is not root, so align the "expected owner" to the current user
	// to make the "trusted approval ⇒ execute" path testable. Owner-mismatch rejection is covered by dedicated tests.
	oldUID := approvalDirOwnerUID
	approvalDirOwnerUID = uint32(os.Geteuid())
	t.Cleanup(func() { approvalDirOwnerUID = oldUID })
	return f
}

// signerConfig returns the factory presets + one signer allowed to sign for the local user.
// The non-root test user must appear explicitly in the allowlist — this is the premise of "forged issued_by is invalid".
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

// writeGrantFile writes one grant: the file owner is naturally the current test user, which is the issuer recognized by the consuming side.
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

// makeGrant builds a shape-valid grant. If expiry precedes issue time, issue time is moved earlier automatically,
// so "expired grant" tests do not fail early on Parse's ordering check.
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

// writeApproval writes an approval record: verbatim match with the wire shape of daedalus-tx approve.
func writeApproval(t *testing.T, dir, id, argvSHA, approvedBy string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rec := map[string]any{
		"id":          id,
		"argv_sha256": argvSHA,
		// Requester authority = the pending file's stat owner; the test process writes pending, so the requester is itself.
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

// testArgvSHA256 independently replicates the fingerprint algorithm for "which argv was approved" (sha256 over NUL-joined elements).
// Deliberately does not reuse production helpers: the test must prove the contract, not that the implementation agrees with itself.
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

// readCalls reads the fake CLI call log (one argv per line).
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

// subcommands keeps only the subcommand name of each argv, making execution-path assertions easy.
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
