// Unit tests for the trace scan layer: path resolution chain, line parsing,
// cursor pagination, time bounds, and validation pure functions. Two-track
// fixtures — real hash-chain lines generated via audit.LogAudit (same source as
// the emitter), handwritten lines only exercise view parsing (the view does not
// recompute hashes, so timestamps can be pinned).
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/audit"
)

// appendAuditLine manually appends one line in Python json.dumps on-disk shape
// (view parsing only; hash-chain consistency is not required — integrity
// belongs to audit.Verify).
func appendAuditLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("追加夹具行失败: %v", err)
	}
	defer f.Close()
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatalf("写入夹具行失败: %v", err)
	}
}

// handLine builds a valid record line for the given
// identity/tool/outcome/timestamp.
func handLine(identity, tool, outcome, timestamp string) string {
	return `{"args": {}, "entry_hash": "e-` + identity + `", "identity": "` + identity +
		`", "outcome": "` + outcome + `", "policy_version": "1.0", "prev_hash": "p",` +
		` "timestamp": "` + timestamp + `", "tool": "` + tool + `"}`
}

func TestResolveAuditLog_EnvAndHome(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if _, err := audit.LogAudit(audit.Entry{Identity: "cli", Tool: "t", LogPath: path}); err != nil {
		t.Fatalf("夹具日志生成失败: %v", err)
	}

	t.Setenv(audit.EnvLogPath, path)
	if got, err := resolveAuditLog(); err != nil || got != path {
		t.Fatalf("env 覆盖解析 = (%q, %v), want %q", got, err, path)
	}

	t.Setenv(audit.EnvLogPath, filepath.Join(dir, "missing.jsonl"))
	if _, err := resolveAuditLog(); err == nil {
		t.Fatal("env 指向不可读路径必须报错(fail-closed,不静默降级)")
	}

	// No env: if a system log exists on this host, skip the home-fallback
	// assertion (the view tool cannot manipulate host /var/log; a clean CI
	// environment always takes the fallback branch).
	t.Setenv(audit.EnvLogPath, "")
	if usableAuditLog(systemAuditLogPath) {
		t.Skip("宿主存在系统审计日志,home 兜底分支不可测")
	}
	home := t.TempDir()
	homeLog := filepath.Join(home, ".local", "share", "daedalus", "audit.jsonl")
	if err := os.MkdirAll(filepath.Dir(homeLog), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.LogAudit(audit.Entry{Identity: "cli", Tool: "t", LogPath: homeLog}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	if got, err := resolveAuditLog(); err != nil || got != homeLog {
		t.Fatalf("home 兜底解析 = (%q, %v), want %q", got, err, homeLog)
	}
}

func TestResolveAuditLog_NoUsable(t *testing.T) {
	t.Setenv(audit.EnvLogPath, "")
	if usableAuditLog(systemAuditLogPath) {
		t.Skip("宿主存在系统审计日志")
	}
	t.Setenv("HOME", t.TempDir()) // empty home, no fallback file
	if _, err := resolveAuditLog(); err == nil {
		t.Fatal("全部候选不可读必须显式报错,绝不回落静默路径")
	}
}

func TestParseTraceEntry_ValidAndMalformed(t *testing.T) {
	rec, err := audit.LogAudit(audit.Entry{
		Identity: "cli", Tool: "fs.read_file", LogPath: filepath.Join(t.TempDir(), "a.jsonl"),
		Args: audit.NewObject(), TxID: "tx-7", TxStep: 2, TxPrevHash: "abcd",
	})
	if err != nil {
		t.Fatalf("LogAudit 失败: %v", err)
	}
	e, ok := parseTraceEntry(rec.Line(), 42)
	if !ok {
		t.Fatalf("真实记录行被判损坏: %s", rec.Line())
	}
	if e.LineNo != 42 || e.Identity != "cli" || e.Tool != "fs.read_file" ||
		e.TxID != "tx-7" || e.TxStep == nil || *e.TxStep != 2 || e.TxPrevHash != "abcd" ||
		e.EntryHash != rec.EntryHash || e.Args != "{}" {
		t.Errorf("字段还原漂移: %+v", e)
	}

	for _, bad := range []string{
		"", "0 tokens processed.", "[]", `"plain string"`,
		`{"identity":"cli"}`, // missing required string
		`{"timestamp":"t","identity":"c","tool":"t","outcome":"s","prev_hash":"p","entry_hash":"e"}`, // missing args
	} {
		if _, ok := parseTraceEntry(bad, 1); ok {
			t.Errorf("损坏行被接受: %s", bad)
		}
	}
}

func TestScanAuditLog_CursorPagination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for i := 0; i < 5; i++ {
		appendAuditLine(t, path, handLine("cli", "t", "success", "2026-01-01T00:00:0"+string(rune('0'+i))+"+00:00"))
	}
	out, err := scanAuditLog(path, 0, viewFilter{}, 2)
	if err != nil {
		t.Fatalf("首扫失败: %v", err)
	}
	if len(out.Entries) != 2 || out.NextCursor != 2 || out.MatchedTotal != 5 {
		t.Fatalf("首扫 = (%d 条, cursor %d, total %d), want (2, 2, 5)",
			len(out.Entries), out.NextCursor, out.MatchedTotal)
	}
	out2, err := scanAuditLog(path, out.NextCursor, viewFilter{}, 2)
	if err != nil {
		t.Fatalf("续扫失败: %v", err)
	}
	if len(out2.Entries) != 2 || out2.NextCursor != 4 || out2.Entries[0].LineNo != 3 {
		t.Fatalf("续扫 = (%d 条, cursor %d, 首行 %d), want (2, 4, 3)",
			len(out2.Entries), out2.NextCursor, out2.Entries[0].LineNo)
	}
	out3, err := scanAuditLog(path, out2.NextCursor, viewFilter{}, 2)
	if err != nil {
		t.Fatalf("尾扫失败: %v", err)
	}
	if len(out3.Entries) != 1 || out3.NextCursor != 0 {
		t.Fatalf("尾扫 = (%d 条, cursor %d), want (1, 0 扫尽)", len(out3.Entries), out3.NextCursor)
	}
}

func TestScanAuditLog_FiltersAndMalformed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	appendAuditLine(t, path, handLine("cli", "fs.read_file", "success", "2026-01-01T10:00:00+00:00"))
	appendAuditLine(t, path, "garbage line")
	appendAuditLine(t, path, handLine("daedalus-copilot", "shell_exec", "denied", "2026-02-01T10:00:00+00:00"))
	appendAuditLine(t, path, handLine("daedalus-copilot", "shell_exec", "success", "2026-03-01T10:00:00+00:00"))

	out, err := scanAuditLog(path, 0, viewFilter{sessionID: "daedalus-copilot"}, maxLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 2 || out.MalformedSkip != 1 || out.ScannedLines != 4 {
		t.Fatalf("session 过滤 = %v(malformed %d, lines %d)", out.Entries, out.MalformedSkip, out.ScannedLines)
	}
	// Time bounds: [2026-01-15, 2026-02-15) contains only the denied row;
	// malformed-timestamp rows are excluded fail-closed under time bounds.
	since, _ := parseTimeBound("since", "2026-01-15T00:00:00Z")
	until, _ := parseTimeBound("until", "2026-02-15T00:00:00Z")
	out, err = scanAuditLog(path, 0, viewFilter{toolName: "shell_exec", since: since, until: until}, maxLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 1 || out.Entries[0].Outcome != "denied" {
		t.Fatalf("时间界过滤 = %+v, want 仅 denied 行", out.Entries)
	}
	if _, err := scanAuditLog(filepath.Join(t.TempDir(), "none.jsonl"), 0, viewFilter{}, 10); err == nil {
		t.Fatal("日志文件缺失必须报错")
	}
}

func TestValidateViewIDAndTimeBound(t *testing.T) {
	for _, bad := range []string{"", strings.Repeat("x", 129), "a\nb", "a\x00b", "a\rb"} {
		if err := validateViewID("session_id", bad); err == nil {
			t.Errorf("非法标识被放行: %q", bad)
		}
	}
	if err := validateViewID("session_id", "daedalus-copilot"); err != nil {
		t.Errorf("合法标识被误拒: %v", err)
	}
	if _, err := parseTimeBound("since", "2026-01-01 00:00:00"); err == nil {
		t.Error("非 RFC3339 时间界必须拒绝")
	}
	tt, err := parseTimeBound("since", "2026-01-01T00:00:00+08:00")
	if err != nil || !tt.Equal(time.Date(2025, 12, 31, 16, 0, 0, 0, time.UTC)) {
		t.Errorf("+08:00 偏移归一 = (%v, %v), want UTC 2025-12-31T16:00", tt, err)
	}
}

// === audit/state-rotation: cross-archive read ===
//
// TestScanAuditLog_CrossesArchives: write records into 1 archived segment +
// the active file; scanAuditLog should return all records across segments (an
// old implementation reading only the active file would lose history).
func TestScanAuditLog_CrossesArchives(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	ar := filepath.Join(dir, "archive")
	os.MkdirAll(ar, 0o750)
	// Write 1 archived segment (through the real audit.Rotate flow)
	appendAuditLine(t, logPath, handLine("cli", "t1", "success", "2026-01-01T00:00:00+00:00"))
	if _, err := audit.Rotate(audit.RotateOptions{LogPath: logPath, ArchiveDir: ar, Force: true}); err != nil {
		t.Fatal(err)
	}
	appendAuditLine(t, logPath, handLine("cli", "t2", "success", "2026-01-02T00:00:00+00:00"))
	out, err := scanAuditLog(logPath, 0, viewFilter{}, maxLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 2 {
		t.Fatalf("跨归档应得 2 条, got %d (out=%+v)", len(out.Entries), out.Entries)
	}
}
