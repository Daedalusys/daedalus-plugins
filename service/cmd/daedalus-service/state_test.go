// State-memory wiring tests (Happy/Failure QA prefix TestStateWiring):
// successful service.query (including not-found observations) and service.list
// each write one state entry, rejected calls write nothing, and a stateLog
// error is best-effort (tool result byte-identical + one Chinese line on
// stderr). systemctl injection reuses main_test.go's fakeSystemctl, and the
// state path is pointed via t.Setenv(dirs.EnvStatePath) at a t.TempDir()
// private file so exact counts are not polluted by other tests' writes.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/dirs"
	"github.com/Daedalusys/daedalus-sdk/objectmodel"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/state"
)

// TestMain fixes DAEDALUS_STATE_PATH and DAEDALUS_AUDIT_LOG_PATH baselines for
// the whole package: every successful query/list really appends to
// state.jsonl, and without isolation the dirs resolution chain would land in
// /var/lib/daedalus or $HOME/.local/share/daedalus — one test run would pollute
// the developer's real state memory (test isolation discipline); audit likewise
// must not go to default /var/log. Individual tests override these baselines
// with t.Setenv.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "daedalus-service-state-*")
	if err != nil {
		os.Exit(1)
	}
	os.Setenv(dirs.EnvStatePath, filepath.Join(dir, "state.jsonl"))
	os.Setenv(audit.EnvLogPath, filepath.Join(dir, "audit.jsonl"))
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// useTempState points the state file at a new private path for this test and
// returns it (t.Setenv restores automatically).
func useTempState(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state.jsonl")
	t.Setenv(dirs.EnvStatePath, p)
	return p
}

// readState reads the whole state file back (tolerant-reader semantics:
// missing file → zero entries, no error).
func readState(t *testing.T) []state.StateEntry {
	t.Helper()
	entries, err := state.Read(time.Time{})
	if err != nil {
		t.Fatalf("state.Read 失败: %v", err)
	}
	return entries
}

// TestStateWiring_QueryAppendsEntry Happy: successful query sshd → exactly one
// entry, exact Kind/Name, recent ObservedAt, and Payload deserializes back to
// ServiceState carrying the real fixture properties (anti-fake: a stub payload
// built from input fails here). Also asserts the read-back entry point
// state.LatestByKind("service").
func TestStateWiring_QueryAppendsEntry(t *testing.T) {
	fakeSystemctl(t, happyFixtureOutput)
	useTempState(t)
	session, ctx := connectSession(t)

	start := time.Now().UTC().Add(-time.Minute)
	res, text := callTool(t, session, ctx, map[string]any{"name": "sshd"})
	if res.IsError {
		t.Fatalf("合法查询被误判为错误: %s", text)
	}

	entries := readState(t)
	if len(entries) != 1 {
		t.Fatalf("state 条目数 = %d, want 1(每次成功 query 恰一条)", len(entries))
	}
	e := entries[0]
	if e.Kind != "service" || e.Name != "sshd.service" {
		t.Errorf("条目骨架 = kind=%q name=%q, want kind=service name=sshd.service", e.Kind, e.Name)
	}
	if e.ObservedAt.Before(start) || e.ObservedAt.After(time.Now().UTC().Add(time.Minute)) {
		t.Errorf("ObservedAt = %v, want 近期时刻", e.ObservedAt)
	}

	var got objectmodel.ServiceState
	if err := json.Unmarshal(e.Payload, &got); err != nil {
		t.Fatalf("Payload 反序列化失败: %v\n%s", err, e.Payload)
	}
	if got.Properties["ActiveState"] != "inactive" || got.Name != "sshd.service" || got.Kind != "service" {
		t.Errorf("Payload round-trip = %+v, want 夹具原文 ActiveState=inactive", got)
	}

	latest, err := state.LatestByKind("service")
	if err != nil {
		t.Fatalf("LatestByKind 失败: %v", err)
	}
	if len(latest) != 1 || latest[0].Name != "sshd.service" {
		t.Errorf("LatestByKind(service) = %+v, want 恰一条 sshd.service", latest)
	}
}

// TestStateWiring_ListSingleEntryPerCall pins the list semantics reading: the
// contract verbatim "one state entry per successful service.query /
// service.list **call**" — list writes one entry per call, not per unit;
// Name = effective filter (default "*"), Payload is the full array JSON equal
// in value to the tool response.
func TestStateWiring_ListSingleEntryPerCall(t *testing.T) {
	fakeSystemctl(t, listFixtureOutput)
	useTempState(t)
	session, ctx := connectSession(t)

	res, text := callListTool(t, session, ctx, map[string]any{"filter": "sshd"})
	if res.IsError {
		t.Fatalf("合法列出被误判为错误: %s", text)
	}
	entries := readState(t)
	if len(entries) != 1 {
		t.Fatalf("state 条目数 = %d, want 1(单次 list 调用不分单元)", len(entries))
	}
	e := entries[0]
	if e.Kind != "service" || e.Name != "sshd" {
		t.Errorf("条目骨架 = kind=%q name=%q, want service/sshd(Name=过滤模式)", e.Kind, e.Name)
	}
	var states []objectmodel.ServiceState
	if err := json.Unmarshal(e.Payload, &states); err != nil {
		t.Fatalf("Payload 非数组: %v\n%s", err, e.Payload)
	}
	if len(states) != 3 || states[2].Name != "sshd.service" || states[2].Properties["ActiveState"] != "active" {
		t.Errorf("Payload 数组 = %+v, want 夹具三单元(sshd active)", states)
	}
	// Payload and tool response must be the same JSON value (value assertion
	// unaffected by indentation/compact formatting differences).
	var fromText, fromPayload any
	if err := json.Unmarshal([]byte(text), &fromText); err != nil {
		t.Fatalf("回包解析失败: %v", err)
	}
	if err := json.Unmarshal(e.Payload, &fromPayload); err != nil {
		t.Fatalf("载荷解析失败: %v", err)
	}
	if !reflect.DeepEqual(fromText, fromPayload) {
		t.Errorf("Payload 与工具回包不同值:\ntext=%s\npayload=%s", text, e.Payload)
	}

	// Default filter (not supplied → "*") likewise writes one entry, with Name
	// pinned to "*".
	res2, text2 := callListTool(t, session, ctx, map[string]any{})
	if res2.IsError {
		t.Fatalf("缺省 filter 列出被误判为错误: %s", text2)
	}
	entries = readState(t)
	if len(entries) != 2 {
		t.Fatalf("两次调用后条目数 = %d, want 2", len(entries))
	}
	if entries[1].Name != "*" {
		t.Errorf("缺省调用条目 Name = %q, want \"*\"", entries[1].Name)
	}
}

// TestStateWiring_RejectedInputsWriteNothing covers only the real failure
// surface: invalid names and empty filters write no entries; not-found is now
// an observation covered by the next case.
func TestStateWiring_RejectedInputsWriteNothing(t *testing.T) {
	fakeSystemctl(t, "LoadState=not-found\n")
	p := useTempState(t)
	session, ctx := connectSession(t)

	if res, text := callTool(t, session, ctx, map[string]any{"name": "a b"}); !res.IsError {
		t.Fatalf("非法名竟然成功: %s", text)
	}
	if res, text := callListTool(t, session, ctx, map[string]any{"filter": ""}); !res.IsError {
		t.Fatalf("空 filter 竟然成功: %s", text)
	}
	if entries := readState(t); len(entries) != 0 {
		t.Errorf("失败调用产生了条目: %+v", entries)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("失败调用创建了状态文件: %v", err)
	}
}

// TestStateWiring_NotFoundObservationRecorded: not-found is an observation,
// so it writes one state entry.
func TestStateWiring_NotFoundObservationRecorded(t *testing.T) {
	fakeSystemctl(t, "LoadState=not-found\n")
	useTempState(t)
	session, ctx := connectSession(t)

	if res, text := callTool(t, session, ctx, map[string]any{"name": "missing"}); res.IsError {
		t.Fatalf("not-found 被当成工具错误: %s", text)
	}
	entries := readState(t)
	if len(entries) != 1 || entries[0].Name != "missing.service" {
		t.Fatalf("条目 = %+v, want 一条 name=missing.service", entries)
	}
	// drift's indexState parses payload as ServiceState: not-found observations
	// must still deserialize.
	var st objectmodel.ServiceState
	if err := json.Unmarshal(entries[0].Payload, &st); err != nil {
		t.Fatalf("Payload 不是 ServiceState 兼容 JSON(drift 会跳过该行): %v", err)
	}
	if st.Properties["LoadState"] != "not-found" {
		t.Errorf("Payload LoadState = %q, want not-found", st.Properties["LoadState"])
	}
}

// TestStateWiring_StateWriteFailureKeepsResult best-effort semantics: after
// overriding stateLog with an always-error stub, the tool result is
// byte-for-byte identical to the pre-injection success baseline and IsError
// stays false; the only observable difference is one Chinese line on stderr,
// and the failed call leaves no partial line.
func TestStateWiring_StateWriteFailureKeepsResult(t *testing.T) {
	fakeSystemctl(t, happyFixtureOutput)
	useTempState(t)
	session, ctx := connectSession(t)

	// Baseline: response bytes of one normal successful call before injection.
	_, want := callTool(t, session, ctx, map[string]any{"name": "sshd"})

	orig := stateLog
	stateLog = func(state.StateEntry) error { return errors.New("模拟写盘失败") }
	t.Cleanup(func() { stateLog = orig })

	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("建 stderr 捕获管道失败: %v", err)
	}
	os.Stderr = w
	res, text := callTool(t, session, ctx, map[string]any{"name": "sshd"})
	// CallTool waits synchronously until the handler returns, so Fprintf has
	// happened; restore stderr first, then drain the pipe.
	os.Stderr = origStderr
	_ = w.Close()
	captured, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("读取 stderr 捕获失败: %v", err)
	}

	if res.IsError {
		t.Fatalf("状态写失败泄漏进工具结果: %s", text)
	}
	if text != want {
		t.Errorf("工具结果字节变了:\ngot  %q\nwant %q", text, want)
	}
	msg := string(captured)
	if !strings.Contains(msg, "daedalus-service: 状态写入失败:") || !strings.Contains(msg, "模拟写盘失败") {
		t.Errorf("stderr 提示缺失/内容漂移: %q", msg)
	}
	// The failed call wrote no entry: only the baseline entry is in the file.
	if entries := readState(t); len(entries) != 1 {
		t.Errorf("条目数 = %d, want 1(仅基线那次;写失败不留行)", len(entries))
	}
}

// === Rotation wiring (2026-10-14 audit-state-rotation) ===

// TestConfigureStateRotationFromPolicy_SetsCap verifies that startup loads
// policy and installs [state].max_size_mb into the state package global, and
// that unavailable policy does not block startup.
func TestConfigureStateRotationFromPolicy_SetsCap(t *testing.T) {
	orig := state.MaxSizeBytes()
	t.Cleanup(func() { state.SetMaxSizeBytes(orig) })

	loaded := &policy.Policy{State: policy.State{MaxSizeMB: 128}}
	origLoad := loadPolicyForState
	t.Cleanup(func() { loadPolicyForState = origLoad })
	loadPolicyForState = func() (*policy.Policy, error) { return loaded, nil }

	configureStateRotationFromPolicy()
	if got := state.MaxSizeBytes(); got != 128*1024*1024 {
		t.Fatalf("want 128 MiB, got %d", got)
	}

	// Error path: startup does not fail and the cap keeps its old value (64 MiB
	// default fallback).
	loadPolicyForState = func() (*policy.Policy, error) { return nil, errors.New("no policy") }
	configureStateRotationFromPolicy()
	if got := state.MaxSizeBytes(); got != 128*1024*1024 {
		t.Fatalf("policy 错误时不应改 cap, got %d", got)
	}
}
