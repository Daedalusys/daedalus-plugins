// audit_path_test.go — the audit log destination (core#252).
//
// The configured [audit].log_path is a CANDIDATE, not caller intent: the SDK
// probes it and falls over to the per-user path under $HOME when it is not
// writable, so an unprivileged client still lands its entries on a chain. The
// env override keeps winning verbatim, and the candidate-vs-fallback decision
// is taken once per process so one cap never splits its own chain.
package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/policy"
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

// auditPolicyFor returns a minimal policy whose [audit].log_path is candidate.
func auditPolicyFor(candidate string) *policy.Policy {
	return &policy.Policy{Audit: policy.Audit{LogPath: candidate}}
}

// writeShellAudit appends one entry through recordAudit at the path resolved
// for candidate, mirroring the server startup wiring.
func writeShellAudit(candidate string) {
	rc := 0
	recordAudit(auditPath(auditPolicyFor(candidate)), newAuditEntry("echo", []string{"probe"}, true, &rc, nil))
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

// captureStderr runs fn with os.Stderr redirected to a pipe and returns what fn
// wrote there: the audit failure path only reports through stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	orig := os.Stderr
	os.Stderr = w
	captured := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		captured <- string(b)
	}()
	fn()
	os.Stderr = orig
	_ = w.Close()
	out := <-captured
	_ = r.Close()
	return out
}

// TestAuditPath_EnvOverrideWinsVerbatim: the env override is caller intent --
// it is used exactly as given and no per-user fallback file is created.
func TestAuditPath_EnvOverrideWinsVerbatim(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	envPath := filepath.Join(t.TempDir(), "env-audit.jsonl")
	t.Setenv(audit.EnvLogPath, envPath)
	candidate := filepath.Join(t.TempDir(), "policy-audit.jsonl")

	if got := auditPath(auditPolicyFor(candidate)); got != envPath {
		t.Fatalf("auditPath() = %q, want the env path %q verbatim", got, envPath)
	}
	writeShellAudit(candidate)

	if chain := readAuditChain(t, envPath); len(chain) != 1 {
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

	if got := auditPath(auditPolicyFor(candidate)); got != candidate {
		t.Fatalf("auditPath() = %q, want the writable candidate %q", got, candidate)
	}
	writeShellAudit(candidate)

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

	if got, want := auditPath(auditPolicyFor(candidate)), perUserAuditPath(home); got != want {
		t.Fatalf("auditPath() = %q, want the per-user fallback %q", got, want)
	}
	writeShellAudit(candidate)
	writeShellAudit(candidate)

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

	if got := auditPath(auditPolicyFor(candidate)); got != candidate {
		t.Fatalf("auditPath() = %q, want the candidate %q when no location is writable", got, candidate)
	}
	out := captureStderr(t, func() { writeShellAudit(candidate) })
	if !strings.Contains(out, candidate) {
		t.Fatalf("the audit failure must name the candidate path %s, got %q", candidate, out)
	}
	if _, err := os.Stat(candidate); !os.IsNotExist(err) {
		t.Fatalf("nothing may be written to the candidate path: %v", err)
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

	writeShellAudit(candidate)
	t.Setenv("HOME", homeB)
	writeShellAudit(candidate)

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
