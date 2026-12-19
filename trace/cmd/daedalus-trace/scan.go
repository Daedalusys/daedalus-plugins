// Read-only replay scan of audit.jsonl: path resolution (env → system →
// $HOME), line-by-line streaming parse (audit.ParseValue), filtering
// (session/tool/tx/time bounds), and line-number cursor pagination. The view
// layer tolerates and skips corrupt lines (integrity verification belongs to
// audit.Verify; the view does not take it over); this file has zero writes and
// zero exec.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/audit"
)

// Audit log path resolution-chain constants: env override reuses the SDK's
// audit.EnvLogPath; the system and home paths match the SDK's private defaults
// verbatim (the SDK exports DefaultLogPath, not the constants).
const (
	systemAuditLogPath = "/var/log/daedalus/audit.jsonl"
	homeAuditLogRel    = ".local/share/daedalus/audit.jsonl"
)

// ErrNoUsableAuditLog means none of the env/system/$HOME candidates is
// readable — report explicitly, never silently fall back to a nonexistent path
// and return an empty view.
var ErrNoUsableAuditLog = errors.New("trace: 无可读审计日志(env/系统/$HOME 均不可用)")

// resolveAuditLog resolves the data source for read-only views:
//  1. DAEDALUS_AUDIT_LOG_PATH set → use it directly (same semantics as SDK
//     DefaultLogPath), but it must be readable; unreadable is an error
//     (misconfiguration never degrades silently);
//  2. system path /var/log/daedalus/audit.jsonl readable → use it;
//  3. $HOME/.local/share/daedalus/audit.jsonl readable → use it (user-level
//     fallback);
//  4. none available → ErrNoUsableAuditLog.
func resolveAuditLog() (string, error) {
	if v := os.Getenv(audit.EnvLogPath); v != "" {
		if usableAuditLog(v) {
			return v, nil
		}
		return "", fmt.Errorf("trace: 环境变量 %s 指向的日志不可读: %s", audit.EnvLogPath, v)
	}
	candidates := []string{systemAuditLogPath}
	if home := os.Getenv("HOME"); home != "" {
		candidates = append(candidates, home+"/"+homeAuditLogRel)
	}
	for _, c := range candidates {
		if usableAuditLog(c) {
			return c, nil
		}
	}
	return "", fmt.Errorf("%w(候选: %v)", ErrNoUsableAuditLog, candidates)
}

// usableAuditLog is a readability probe: open/close only, never creates or
// truncates files.
func usableAuditLog(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	return f.Close() == nil
}

// traceEntry is one readable replay entry in the timeline. Fields map
// one-to-one to the on-disk record; Args is the canonical text from the same
// hash payload (ArgsString), shown as-is by the view.
type traceEntry struct {
	LineNo     int64  `json:"line_no"`
	Timestamp  string `json:"timestamp"`
	Identity   string `json:"identity"`
	Tool       string `json:"tool"`
	Outcome    string `json:"outcome"`
	Args       string `json:"args"`
	TxID       string `json:"tx_id,omitempty"`
	TxStep     *int64 `json:"tx_step,omitempty"`
	TxPrevHash string `json:"tx_prev_hash,omitempty"`
	EntryHash  string `json:"entry_hash"`
}

// viewFilter collects the filter dimensions of the four tools; zero-valued
// fields mean unrestricted. Since/Until use time.Time zero-value semantics (not
// supplied = no clipping).
type viewFilter struct {
	sessionID string
	toolName  string
	txID      string
	since     time.Time
	until     time.Time
}

// scanOutcome is the complete result of one scan: matched entries,
// continuation cursor, and counters.
type scanOutcome struct {
	Entries       []traceEntry `json:"entries"`
	NextCursor    int64        `json:"next_cursor"` // 0 = exhausted; >0 = continue with cursor=this value
	ScannedLines  int64        `json:"scanned_lines"`
	MatchedTotal  int64        `json:"matched_total"` // includes matches truncated by limit, excludes lines skipped by cursor
	MalformedSkip int64        `json:"malformed_skipped"`
}

// maxLineBytes matches audit.Verify: audit lines may carry long args, so the
// per-line ceiling is 4 MiB.
const maxLineBytes = 4 * 1024 * 1024

// scanAuditLog streams logPath: lines before cursor are skipped without
// parsing; lines matching filter enter Entries until limit is reached, after
// which only counting continues (MatchedTotal stays real, and NextCursor comes
// from the truncation point). Blank lines and lines that fail to parse, are not
// objects, or miss required string fields count toward MalformedSkip and are
// skipped.
func scanAuditLog(logPath string, cursor int64, f viewFilter, limit int) (*scanOutcome, error) {
	r, err := audit.OpenLog(logPath, audit.OldestFirst)
	if err != nil {
		return nil, fmt.Errorf("trace: 打开审计日志失败: %w", err)
	}
	defer r.Close()

	out := &scanOutcome{Entries: []traceEntry{}}
	truncated := false
	for lineNo := int64(1); ; lineNo++ {
		rec, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		out.ScannedLines = lineNo
		if err != nil {
			out.MalformedSkip++
			continue
		}
		if lineNo <= cursor {
			continue
		}
		entry := recordToTraceEntry(rec, lineNo)
		if !entryMatches(entry, f) {
			continue
		}
		out.MatchedTotal++
		if len(out.Entries) < limit {
			out.Entries = append(out.Entries, entry)
		} else {
			truncated = true
		}
	}
	if truncated {
		out.NextCursor = out.Entries[len(out.Entries)-1].LineNo
	}
	return out, nil
}

// recordToTraceEntry builds a view entry from an SDK Record, avoiding an extra
// deserialization round.
func recordToTraceEntry(rec audit.Record, lineNo int64) traceEntry {
	e := traceEntry{
		LineNo:    lineNo,
		Timestamp: rec.Timestamp,
		Identity:  rec.Identity,
		Tool:      rec.Tool,
		Outcome:   rec.Outcome,
		EntryHash: rec.EntryHash,
		Args:      rec.Args.ArgsString(),
	}
	if rec.TxID != "" {
		e.TxID = rec.TxID
		step := int64(rec.TxStep)
		e.TxStep = &step
		e.TxPrevHash = rec.TxPrevHash
	}
	return e
}

// parseTraceEntry restores one JSON line to a view entry; any missing required
// string field (timestamp/identity/tool/outcome/prev_hash/entry_hash) or a
// missing args key marks the line unreplayable (ok=false). Missing or
// non-numeric tx_step is tolerated as a non-tx row.
func parseTraceEntry(line string, lineNo int64) (traceEntry, bool) {
	if line == "" {
		return traceEntry{}, false
	}
	v, err := audit.ParseValue(line)
	if err != nil || !v.IsObject() {
		return traceEntry{}, false
	}
	e := traceEntry{LineNo: lineNo}
	for _, spec := range []struct {
		key string
		dst *string
	}{
		{"timestamp", &e.Timestamp}, {"identity", &e.Identity}, {"tool", &e.Tool},
		{"outcome", &e.Outcome}, {"entry_hash", &e.EntryHash},
	} {
		s, ok := v.LookupString(spec.key)
		if !ok {
			return traceEntry{}, false
		}
		*spec.dst = s
	}
	args, ok := v.Lookup("args")
	if !ok {
		return traceEntry{}, false
	}
	e.Args = args.ArgsString()
	// prev_hash is a required key for a valid record (same criterion as Verify's
	// requiredFields), but the view does not recompute hashes; it discards the
	// value after lookup, keeping only its veto role: missing key = corrupt.
	if _, ok := v.LookupString("prev_hash"); !ok {
		return traceEntry{}, false
	}
	e.TxID, _ = v.LookupString("tx_id")
	if e.TxID != "" {
		txPrev, _ := v.LookupString("tx_prev_hash")
		e.TxPrevHash = txPrev
		if step, ok := v.Lookup("tx_step"); ok && step != nil {
			if n, err := parseIntValue(step); err == nil {
				e.TxStep = &n
			}
		}
	}
	return e, true
}

// parseIntValue reads the integer form of audit.Value: Value does not export
// kind, so take the canonical decimal text via ArgsString and parse it with
// strconv (non-integer text errors).
func parseIntValue(v *audit.Value) (int64, error) {
	return strconv.ParseInt(v.ArgsString(), 10, 64)
}

// entryMatches decides whether an entry belongs to the current filtered view.
// Time-bound comparison uses the RFC3339 time parsed from the record's own
// text; lines with unparseable timestamps are excluded fail-closed under any
// time-bound filter (an entry whose interval cannot be located must not
// masquerade as data inside the interval).
func entryMatches(e traceEntry, f viewFilter) bool {
	if f.sessionID != "" && e.Identity != f.sessionID {
		return false
	}
	if f.toolName != "" && e.Tool != f.toolName {
		return false
	}
	if f.txID != "" && e.TxID != f.txID {
		return false
	}
	if !f.since.IsZero() || !f.until.IsZero() {
		ts, err := time.Parse(time.RFC3339, e.Timestamp)
		if err != nil {
			return false
		}
		if !f.since.IsZero() && ts.Before(f.since) {
			return false
		}
		if !f.until.IsZero() && ts.After(f.until) {
			return false
		}
	}
	return true
}

// parseTimeBound parses since/until inputs (RFC3339; Z or ±offset accepted).
func parseTimeBound(name, value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("trace: %s 不是合法 RFC3339 时间: %q", name, value)
	}
	return t.UTC(), nil
}

// validateViewID validates session/tool/transaction filter identifiers. Filter
// values only do string equality and never enter exec or paths, so no
// character-class whitelist is imposed; the floor is non-empty, a length
// ceiling, and rejection of control characters (to keep noise like newlines and
// backspaces out of responses and statistics).
func validateViewID(kind, id string) error {
	if id == "" {
		return fmt.Errorf("trace: %s 不能为空", kind)
	}
	if len(id) > 128 {
		return fmt.Errorf("trace: %s 超长(>128): %q", kind, id)
	}
	if strings.ContainsAny(id, "\x00\n\r") {
		return fmt.Errorf("trace: %s 含控制字符: %q", kind, id)
	}
	return nil
}
