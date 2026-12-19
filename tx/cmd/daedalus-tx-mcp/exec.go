// exec.go — direct-argv wrapper around core's daedalus-tx CLI.
//
// Never goes through sh -c: arguments are passed as a slice, unit names already passed a
// character-set gate at the source, so there is no shell-interpretation surface.
// txBinary is a package variable: production uses the install path, tests swap in a fake CLI.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// txBinary is the installed path of the core CLI. Absolute path instead of PATH lookup:
// host env vars are untrusted, and changing PATH could point "controlled change" at any binary.
var txBinary = "/usr/local/bin/daedalus-tx"

// txTimeout caps a single CLI call: a stuck observation must not hang the MCP session.
const txTimeout = 15 * time.Second

// runTx issues one CLI call directly. rc is the CLI's business exit code; err only means a
// process-level fault (cannot start / timeout / killed by signal). Keeping them separate lets
// the caller distinguish "CLI says not found" from "CLI cannot run at all".
func runTx(args ...string) (stdout, stderr string, rc int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), txTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, txBinary, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	runErr := cmd.Run()
	if runErr == nil {
		return outBuf.String(), errBuf.String(), 0, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return outBuf.String(), errBuf.String(), -1, fmt.Errorf("daedalus-tx 超时/取消: %w", ctxErr)
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		return outBuf.String(), errBuf.String(), exitErr.ExitCode(), nil
	}
	return outBuf.String(), errBuf.String(), -1, runErr
}

// txIDPattern matches the core CLI shape gate verbatim: 16 lowercase hex digits. CLI stdout
// is validated against it too — splicing a malformed tx-id into the next argv would guess a transaction.
var txIDPattern = regexp.MustCompile(`^[a-f0-9]{16}$`)

// setStep is the step args: a two-key locked schema (service/task/container share the shape).
// A struct rather than a map keeps key order stable (propose's argv is byte-reproducible) and
// prevents accidentally writing an extra key the adapter would reject.
type setStep struct {
	Name         string `json:"name"`
	DesiredState string `json:"desired_state"`
}

// runSetTransaction runs the core CLI's three-step transaction: begin → propose → apply.
// The adapter comes from the kind descriptor table; returns the tx-id for audit linkage. Any
// step failure returns an error: a partially successful transaction must not be reported as
// success; callers read tx-status to check the actual state. Returns (txID, err): txID is
// non-empty once begin succeeded — even when propose/apply fails it must be returned to the
// caller, otherwise an orphan transaction on disk has no id reachable from the audit.
func runSetTransaction(adapter, name, desiredState string) (string, error) {
	stdout, stderrText, rc, err := runTx("begin")
	if err != nil {
		return "", fmt.Errorf("daedalus-tx begin 进程故障: %w", err)
	}
	if rc != 0 {
		return "", cliFailure("begin", rc, stdout, stderrText)
	}
	var begin struct {
		TxID string `json:"tx_id"`
	}
	if err := json.Unmarshal([]byte(stdout), &begin); err != nil {
		return "", fmt.Errorf("daedalus-tx begin 的输出不是 JSON: %w", err)
	}
	if !txIDPattern.MatchString(begin.TxID) {
		return "", fmt.Errorf("daedalus-tx begin 返回的 tx_id 非法: %q", begin.TxID)
	}

	stepJSON, err := json.Marshal(setStep{Name: name, DesiredState: desiredState})
	if err != nil {
		return begin.TxID, fmt.Errorf("序列化事务步骤参数失败: %w", err)
	}
	stdout, stderrText, rc, err = runTx("propose", begin.TxID, adapter, string(stepJSON))
	if err != nil {
		return begin.TxID, fmt.Errorf("daedalus-tx propose 进程故障: %w", err)
	}
	if rc != 0 {
		return begin.TxID, cliFailure("propose", rc, stdout, stderrText)
	}

	stdout, stderrText, rc, err = runTx("apply", begin.TxID)
	if err != nil {
		return begin.TxID, fmt.Errorf("daedalus-tx apply 进程故障: %w", err)
	}
	if rc != 0 {
		return begin.TxID, cliFailure("apply", rc, stdout, stderrText)
	}
	return begin.TxID, nil
}

// cliFailure turns the CLI's {"error":...} into a Go error. Only the error field is taken;
// whole stdout/stderr is not echoed back: a transaction log can be long and would flow into
// client logs via tool errors.
func cliFailure(sub string, rc int, stdout, stderrText string) error {
	var doc struct {
		Error string `json:"error"`
	}
	msg := ""
	if err := json.Unmarshal([]byte(stdout), &doc); err == nil {
		msg = doc.Error
	}
	if msg == "" {
		msg = strings.TrimSpace(stderrText)
	}
	if msg == "" {
		return fmt.Errorf("daedalus-tx %s 失败(rc=%d)", sub, rc)
	}
	return fmt.Errorf("daedalus-tx %s 失败(rc=%d): %s", sub, rc, truncateRunes(msg, 240))
}
