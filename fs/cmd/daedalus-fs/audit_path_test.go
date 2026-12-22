// audit_path_test.go — the audit log destination of the fs cap (core#252).
//
// The configured [audit].log_path is a CANDIDATE, not caller intent: the SDK
// probes it and falls over to the per-user path under $HOME when it is not
// writable, so an unprivileged client still lands its entries on a chain. The
// env override keeps winning verbatim, and the candidate-vs-fallback decision
// is taken once per process so one cap never splits its own chain.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/audit"
)

// unwritableAuditPath returns an audit path whose parent can never be created
// (a dangling symlink), so opening it fails with ENOENT for every uid.
func unwritableAuditPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	link := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "absent"), link); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}
	return filepath.Join(link, "audit.jsonl")
}

// perUserAuditPath is the SDK's per-user fallback location under $HOME.
func perUserAuditPath(home string) string {
	return filepath.Join(home, ".local", "share", "daedalus", "audit.jsonl")
}

// usePolicyAuditPath points the cap at a policy [audit].log_path candidate and
// restores the previous value after the test.
func usePolicyAuditPath(t *testing.T, path string) {
	t.Helper()
	orig := policyAuditLogPath
	policyAuditLogPath = path
	t.Cleanup(func() { policyAuditLogPath = orig })
}

// auditChainLine is the hash-chain part of one audit log line.
type auditChainLine struct {
	Outcome   string `json:"outcome"`
	PrevHash  string `json:"prev_hash"`
	EntryHash string `json:"entry_hash"`
}

// readAuditChain reads the chain fields of every line in an audit log.
func readAuditChain(t *testing.T, path string) []auditChainLine {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log %s: %v", path, err)
	}
	var out []auditChainLine
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		var parsed auditChainLine
		if err := json.Unmarshal([]byte(line), &parsed); err != nil {
			t.Fatalf("parse audit line %q: %v", line, err)
		}
		out = append(out, parsed)
	}
	return out
}

// TestAuditPath_EnvOverrideWinsVerbatim: the env override is caller intent --
// it is used exactly as given and no per-user fallback file is created.
func TestAuditPath_EnvOverrideWinsVerbatim(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	envPath := filepath.Join(t.TempDir(), "env-audit.jsonl")
	t.Setenv(audit.EnvLogPath, envPath)
	usePolicyAuditPath(t, filepath.Join(t.TempDir(), "policy-audit.jsonl"))

	if err := recordAudit("probe", "success", map[string]any{"tool": "probe"}, nil); err != nil {
		t.Fatalf("audit write: %v", err)
	}

	chain := readAuditChain(t, envPath)
	if len(chain) != 1 {
		t.Fatalf("entries at the env path = %d, want 1", len(chain))
	}
	if _, err := os.Stat(perUserAuditPath(home)); !os.IsNotExist(err) {
		t.Fatalf("the env override must not create the per-user fallback: %v", err)
	}
}

// TestAuditPath_WritableCandidateIsUsedAsIs: a configured candidate that is
// writable is used as is -- the chain does not move to the per-user path.
func TestAuditPath_WritableCandidateIsUsedAsIs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(audit.EnvLogPath, "")
	candidate := filepath.Join(t.TempDir(), "candidate-audit.jsonl")
	usePolicyAuditPath(t, candidate)

	if err := recordAudit("probe", "success", map[string]any{"tool": "probe"}, nil); err != nil {
		t.Fatalf("audit write: %v", err)
	}

	if chain := readAuditChain(t, candidate); len(chain) != 1 {
		t.Fatalf("entries at the candidate path = %d, want 1", len(chain))
	}
	if _, err := os.Stat(perUserAuditPath(home)); !os.IsNotExist(err) {
		t.Fatalf("a writable candidate must not create the per-user fallback: %v", err)
	}
}

// TestAuditPath_UnwritableCandidateFallsBackToPerUserPath: a candidate that
// cannot be written falls over to $HOME/.local/share/daedalus/audit.jsonl and
// the chain stays intact there.
func TestAuditPath_UnwritableCandidateFallsBackToPerUserPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(audit.EnvLogPath, "")
	candidate := unwritableAuditPath(t)
	usePolicyAuditPath(t, candidate)

	if err := recordAudit("first", "success", map[string]any{"tool": "probe"}, nil); err != nil {
		t.Fatalf("first audit write: %v", err)
	}
	if err := recordAudit("second", "success", map[string]any{"tool": "probe"}, nil); err != nil {
		t.Fatalf("second audit write: %v", err)
	}

	chain := readAuditChain(t, perUserAuditPath(home))
	if len(chain) != 2 {
		t.Fatalf("entries in the per-user chain = %d, want 2", len(chain))
	}
	if chain[1].PrevHash != chain[0].EntryHash {
		t.Fatalf("the per-user chain is broken: prev_hash=%s, entry_hash=%s", chain[1].PrevHash, chain[0].EntryHash)
	}
	if _, err := os.Stat(candidate); !os.IsNotExist(err) {
		t.Fatalf("the candidate path must stay untouched: %v", err)
	}
}

// TestAuditPath_NoHomeNoFallbackFailsNamingCandidate: without HOME there is
// no per-user fallback, so the write fails and the failure names the
// configured candidate instead of landing on another chain.
func TestAuditPath_NoHomeNoFallbackFailsNamingCandidate(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv(audit.EnvLogPath, "")
	candidate := unwritableAuditPath(t)
	usePolicyAuditPath(t, candidate)

	err := recordAudit("probe", "success", map[string]any{"tool": "probe"}, nil)
	if err == nil {
		t.Fatal("the audit write must fail when no audit location is writable")
	}
	if !strings.Contains(err.Error(), candidate) {
		t.Fatalf("the failure must name the candidate path %s, got %v", candidate, err)
	}
	if _, statErr := os.Stat(candidate); !os.IsNotExist(statErr) {
		t.Fatalf("nothing may be written to the candidate path: %v", statErr)
	}
}

// TestAuditPath_DecisionIsMadeOncePerProcess: the candidate-vs-fallback
// decision is taken once per process, so a later HOME change cannot split the
// chain across two files.
func TestAuditPath_DecisionIsMadeOncePerProcess(t *testing.T) {
	homeA := t.TempDir()
	homeB := t.TempDir()
	t.Setenv("HOME", homeA)
	t.Setenv(audit.EnvLogPath, "")
	candidate := unwritableAuditPath(t)
	usePolicyAuditPath(t, candidate)

	if err := recordAudit("first", "success", map[string]any{"tool": "probe"}, nil); err != nil {
		t.Fatalf("first audit write: %v", err)
	}
	t.Setenv("HOME", homeB)
	if err := recordAudit("second", "success", map[string]any{"tool": "probe"}, nil); err != nil {
		t.Fatalf("second audit write: %v", err)
	}

	chain := readAuditChain(t, perUserAuditPath(homeA))
	if len(chain) != 2 {
		t.Fatalf("entries in the first per-user chain = %d, want 2", len(chain))
	}
	if chain[1].PrevHash != chain[0].EntryHash {
		t.Fatalf("the chain is broken across the two writes: prev_hash=%s, entry_hash=%s", chain[1].PrevHash, chain[0].EntryHash)
	}
	if _, err := os.Stat(perUserAuditPath(homeB)); !os.IsNotExist(err) {
		t.Fatalf("a later HOME must not relocate the chain: %v", err)
	}
}

// TestWriteFile_AuditFailureLeavesTargetUntouched: the audit evidence is
// written BEFORE the mutation, so a chain that cannot be written refuses the
// write: the target is neither created nor modified and the tool says the
// write was not applied.
func TestWriteFile_AuditFailureLeavesTargetUntouched(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv(audit.EnvLogPath, "")
	usePolicyAuditPath(t, unwritableAuditPath(t))

	session, ctx := connectSession(t)
	base := mustTempDir(t)
	target := filepath.Join(base, "not-written.txt")

	res, text := callToolText(t, session, ctx, "write_file", map[string]any{"path": target, "content": "payload"})
	if !res.IsError {
		t.Fatalf("write_file must fail when the chain cannot be written: %q", text)
	}
	if !strings.Contains(text, "not applied") {
		t.Fatalf("the error must say the write was not applied: %q", text)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("the target must not exist: %v", err)
	}
}

// TestWriteFile_ExistingFileUntouchedWhenAuditFails: the same refusal for a
// target that already exists -- its content must survive untouched.
func TestWriteFile_ExistingFileUntouchedWhenAuditFails(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv(audit.EnvLogPath, "")
	usePolicyAuditPath(t, unwritableAuditPath(t))

	session, ctx := connectSession(t)
	base := mustTempDir(t)
	target := filepath.Join(base, "existing.txt")
	if err := os.WriteFile(target, []byte("original"), 0o644); err != nil {
		t.Fatalf("write original: %v", err)
	}

	res, text := callToolText(t, session, ctx, "write_file", map[string]any{"path": target, "content": "overwritten"})
	if !res.IsError {
		t.Fatalf("write_file must fail when the chain cannot be written: %q", text)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "original" {
		t.Fatalf("the existing content must survive, got %q (err=%v)", data, err)
	}
}

// TestWriteFile_SuccessKeepsFileAndChainEntry: the success path is unchanged --
// a successful write produces both the file and the chain entry.
func TestWriteFile_SuccessKeepsFileAndChainEntry(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv(audit.EnvLogPath, logPath)
	t.Setenv("HOME", t.TempDir())

	session, ctx := connectSession(t)
	base := mustTempDir(t)
	target := filepath.Join(base, "written.txt")

	res, text := callToolText(t, session, ctx, "write_file", map[string]any{"path": target, "content": "payload"})
	if res.IsError {
		t.Fatalf("write_file failed: %s", text)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "payload" {
		t.Fatalf("the written content = %q (err=%v), want payload", data, err)
	}
	chain := readAuditChain(t, logPath)
	if len(chain) != 1 {
		t.Fatalf("chain entries = %d, want 1", len(chain))
	}
	if chain[0].Outcome != "success" {
		t.Fatalf("the chain outcome = %q, want success", chain[0].Outcome)
	}
}
