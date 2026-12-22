// Command daedalus-shell is the shell capability MCP server (stdio JSON-RPC).
//
// Behavior spec source: shell_server.ts (production implementation). It exposes
// a single tool shell_exec: command and arguments pass the shellpolicy
// allowlist, then run via os/exec **direct argv** (never through sh -c); the
// environment is the two CLEAN_ENV vars (no inheritance), and a 30s timeout
// SIGKILLs the whole process group. Denial semantics match TS shellExec:
// validation failure returns a result object (126), not a protocol error.
//
// Policy source: allowlist/path/env/timeout are loaded from shared/policy.toml
// and injected into shellpolicy at startup; a missing or corrupt file refuses
// to start (fail-closed; falling back to Default requires explicit
// DAEDALUS_POLICY_MODE=development); ALLOW_COMMANDS keeps REPLACE semantics.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/shellpolicy"
	"github.com/Daedalusys/daedalus-sdk/version"
)

// serverName is the Go server identity; the Go implementation uses the name without the -deno suffix.
const serverName = "daedalus-shell"

// waitGracePeriod maps to os/exec WaitDelay: if grandchildren still hold pipes
// after SIGKILL, force-close I/O after this long so Wait always returns and no
// zombie leaks.
const waitGracePeriod = 2 * time.Second

// serverConfig collects the shell server's injectable dependencies; main parses
// the environment once, and tests construct it directly to avoid process-level
// env races.
type serverConfig struct {
	allow     map[string]struct{}
	auditPath string
	timeout   time.Duration
	// maxOutputBytes is the max bytes kept for stdout and stderr each, injected
	// from [shell].max_output_bytes (policy validation guarantees >0); excess is
	// dropped and flagged.
	maxOutputBytes int64
}

// shellExecIn matches inputSchema in shell_server.ts: command is required, args optional.
type shellExecIn struct {
	Command string   `json:"command" jsonschema:"The command name to execute (must be in ALLOW_COMMANDS)."`
	Args    []string `json:"args,omitempty" jsonschema:"List of command-line arguments to pass."`
}

// execResult is the wire reply for shell_exec: field order is JSON key order;
// the first four keys keep existing caller contracts, and outcome plus
// truncation flags are appended at the end. outcome is the cross-language
// outcome vocabulary (shellpolicy.Outcome* four states): a nonzero exit code is
// no longer equivalent to an MCP error, and outcome distinguishes "ran but
// failed" from "denied/timed out"; the error key appears only on denial,
// timeout or startup failure.
type execResult struct {
	Stdout          string  `json:"stdout"`
	Stderr          string  `json:"stderr"`
	Returncode      int     `json:"returncode"`
	Error           *string `json:"error,omitempty"`
	Outcome         string  `json:"outcome"`
	StdoutTruncated bool    `json:"stdout_truncated"`
	StderrTruncated bool    `json:"stderr_truncated"`
}

// auditEntry matches the JSON key order and nullability of TS recordAudit: returncode/error are always present.
type auditEntry struct {
	Timestamp  float64  `json:"timestamp"`
	Tool       string   `json:"tool"`
	Command    string   `json:"command"`
	Args       []string `json:"args"`
	Allowed    bool     `json:"allowed"`
	Returncode *int     `json:"returncode"`
	Error      *string  `json:"error"`
}

func main() {
	// Single source of truth: shared/policy.toml is read at startup and injected
	// into shellpolicy. Missing, corrupt or incomplete policy fails closed and
	// refuses to start (only development opt-in falls back to Default()).
	p, err := applyPolicy()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}

	cfg := serverConfig{
		// ALLOW_COMMANDS keeps REPLACE semantics (whole-list replacement, not union).
		allow:          policy.AllocCommands(p),
		auditPath:      auditPath(p),
		timeout:        shellpolicy.Timeout,
		maxOutputBytes: p.Shell.MaxOutputBytes,
	}
	server := newServer(cfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}
}

// applyPolicy loads policy (missing defaults to fail-closed; only development
// opt-in falls back to Default) and injects shellpolicy package-level values so
// allowlist, path prefixes, blocked list, sanitized environment and timeout all
// follow policy.toml; shared with tests through the same entry point (tests
// point DAEDALUS_POLICY_PATH at testdata).
func applyPolicy() (*policy.Policy, error) {
	p, err := policy.LoadOrDefault()
	if err != nil {
		return nil, fmt.Errorf("policy load failed, refusing to start: %w", err)
	}
	shellpolicy.WithPolicy(p)
	return p, nil
}

// isCleanShutdown recognizes normal termination: the stdin client disconnecting
// (context.Canceled / EOF) and the SDK's internal jsonrpc2.ErrServerClosing
// ("server is closing: ..."). The TS runServer exits its loop normally (code 0)
// on stdin EOF and the Go side aligns with it; ErrServerClosing lives in an
// internal package and cannot be matched with errors.Is, so it is classified by
// message prefix.
func isCleanShutdown(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return true
	}
	return strings.HasPrefix(err.Error(), "server is closing")
}

// auditPath resolves the audit log destination: DAEDALUS_AUDIT_LOG_PATH wins
// verbatim (matching shell_server.ts semantics and preserving caller
// compatibility); otherwise [audit].log_path is a CANDIDATE -- the SDK probes
// it and falls back to the per-user path under $HOME when it is not writable,
// so an unprivileged client still lands its entries on a chain (core#252).
//
// When the SDK reports that no location is writable (no HOME fallback, or a
// non-permission errno) the candidate is returned unchanged: the write then
// fails naming the configured path instead of quietly landing on another
// chain.
func auditPath(p *policy.Policy) string {
	if v := os.Getenv(shellpolicy.AuditPathEnv); v != "" {
		return v
	}
	if resolved := audit.ResolveLogPathFrom(p.Audit.LogPath); resolved != "" {
		return resolved
	}
	return p.Audit.LogPath
}

// newServer registers the single shell_exec tool (annotations verbatim against shell_server.ts).
func newServer(cfg serverConfig) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: version.Version,
	}, nil)

	nonDestructive := false
	closedWorld := false

	mcp.AddTool(server, &mcp.Tool{
		Name: "shell_exec",
		Description: "Execute an allowlisted command with arguments safely (read-only / diagnostic). " +
			"Restricted to an argv allowlist with strict argument path validation and 30s timeout.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: &nonDestructive,
			IdempotentHint:  true,
			OpenWorldHint:   &closedWorld,
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in shellExecIn) (*mcp.CallToolResult, any, error) {
		// Consistent with TS: anything other than an Array is treated as an empty argument list.
		if in.Args == nil {
			in.Args = []string{}
		}
		res := shellExec(ctx, cfg, in.Command, in.Args)
		encoded, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return nil, nil, fmt.Errorf("序列化执行结果失败: %w", err)
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}},
			// Only denied and timeout are MCP-level errors; a command that ran with a
			// nonzero exit is a normal result (outcome=ran_and_failed), so outcome
			// rather than rc decides isError.
			IsError: res.Outcome == shellpolicy.OutcomeDenied || res.Outcome == shellpolicy.OutcomeTimeout,
		}, nil, nil
	})

	return server
}

// shellExec ports shell_server.ts shellExec branch for branch: validate command
// then args, any failure → audit (allowed=false, 126) and return 126; timeout →
// 124; startup failure → 1; normal run → actual exit code (the last three audit
// as allowed=true). outcome is set explicitly at each return point rather than
// inferred from rc: 126 is both the rejection code and a possible real command
// exit code.
func shellExec(ctx context.Context, cfg serverConfig, command string, args []string) execResult {
	if args == nil {
		args = []string{}
	}

	cmdToRun, err := shellpolicy.ValidateCommand(command, cfg.allow)
	if err != nil {
		return reject(cfg, command, args, "Command validation failed", err)
	}
	// ValidateArgs also checks the per-command denied argument list (e.g.
	// journalctl -f) beyond per-path validation; ValidateArg alone would miss
	// arguments that are valid paths but hang the command.
	if err := shellpolicy.ValidateArgs(cmdToRun, args); err != nil {
		return reject(cfg, command, args, "Argument validation failed", err)
	}

	res := execute(ctx, cfg.timeout, cfg.maxOutputBytes, cmdToRun, args)
	// execute sets Error exactly on timeout and startup failure, so using it as
	// the error payload matches TS branch for branch.
	rc := res.Returncode
	recordAudit(cfg.auditPath, newAuditEntry(command, args, true, &rc, res.Error))
	return res
}

func reject(cfg serverConfig, command string, args []string, prefix string, cause error) execResult {
	msg := cause.Error()
	rc := shellpolicy.ValidationRejectionCode
	recordAudit(cfg.auditPath, newAuditEntry(command, args, false, &rc, &msg))
	return execResult{
		Stdout:     "",
		Stderr:     fmt.Sprintf("%s: %s", prefix, msg),
		Returncode: rc,
		Error:      &msg,
		Outcome:    shellpolicy.OutcomeDenied,
	}
}

// cappedBuffer is a bounded io.Writer: bytes beyond the limit are silently
// dropped and set truncated, and it always returns len(p), nil — exceeding the
// output limit is not an execution failure, and must not interrupt the child
// because a pipe write failed.
type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int64
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.limit <= 0 {
		// Policy validation guarantees >0; zero appears only without injection,
		// where it is treated as unlimited rather than swallowing all output.
		return c.buf.Write(p)
	}
	remain := c.limit - int64(c.buf.Len())
	if remain <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if int64(len(p)) > remain {
		_, _ = c.buf.Write(p[:remain])
		c.truncated = true
		return len(p), nil
	}
	_, _ = c.buf.Write(p)
	return len(p), nil
}

func (c *cappedBuffer) String() string { return c.buf.String() }

// outcomeForExit is only for the "process actually ran" branch: rc==0 → ok,
// otherwise ran_and_failed. Denial, timeout and startup failure are marked
// explicitly at their return points.
func outcomeForExit(rc int) string {
	if rc == 0 {
		return shellpolicy.OutcomeOK
	}
	return shellpolicy.OutcomeRanAndFailed
}

// execute runs the command via os/exec with direct argv (never through sh -c).
// Branch semantics: success (including nonzero exit) returns the real exit code;
// deadline reached → 124; cannot start → 1 with "Execution failed: " prefix.
// stdout/stderr each keep at most maxOutputBytes bytes.
func execute(ctx context.Context, timeout time.Duration, maxOutputBytes int64, cmdToRun string, args []string) execResult {
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, cmdToRun, args...)
	cmd.Env = shellpolicy.CleanEnv // whole replacement: zero inherited env vars
	// Separate process group plus SIGKILL to the group leader on Cancel: on
	// timeout the whole group dies and no orphan remains.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		// The process may already have exited (ignore ESRCH); always return nil to
		// avoid polluting Wait's error semantics.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return nil
	}
	cmd.WaitDelay = waitGracePeriod

	stdout := &cappedBuffer{limit: maxOutputBytes}
	stderr := &cappedBuffer{limit: maxOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()

	switch {
	case runErr == nil:
		rc := cmd.ProcessState.ExitCode()
		return execResult{
			Stdout:          stdout.String(),
			Stderr:          stderr.String(),
			Returncode:      rc,
			Outcome:         outcomeForExit(rc),
			StdoutTruncated: stdout.truncated,
			StderrTruncated: stderr.truncated,
		}

	case errors.Is(execCtx.Err(), context.DeadlineExceeded):
		// Same as TS: stdout is discarded after SIGKILL, and the message includes
		// the timeout seconds.
		msg := fmt.Sprintf("Command timed out after %d seconds", int(timeout/time.Second))
		return execResult{Stdout: "", Stderr: msg, Returncode: shellpolicy.TimeoutRejectionCode, Error: &msg, Outcome: shellpolicy.OutcomeTimeout}

	default:
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) && exitErr.ExitCode() >= 0 {
			// Exited normally but nonzero: return the real exit code like TS, not
			// treated as an error branch.
			rc := exitErr.ExitCode()
			return execResult{
				Stdout:          stdout.String(),
				Stderr:          stderr.String(),
				Returncode:      rc,
				Outcome:         outcomeForExit(rc),
				StdoutTruncated: stdout.truncated,
				StderrTruncated: stderr.truncated,
			}
		}
		// Same as the TS outer catch: start/wait failure → "Execution failed: ..." + 1.
		msg := runErr.Error()
		return execResult{
			Stdout:     "",
			Stderr:     fmt.Sprintf("Execution failed: %s", msg),
			Returncode: shellpolicy.ExecutionFailureCode,
			Error:      &msg,
			Outcome:    shellpolicy.OutcomeRanAndFailed,
		}
	}
}

func newAuditEntry(command string, args []string, allowed bool, returncode *int, errMsg *string) auditEntry {
	return auditEntry{
		Timestamp:  float64(time.Now().UnixNano()) / float64(time.Second),
		Tool:       "shell_exec",
		Command:    command,
		Args:       args,
		Allowed:    allowed,
		Returncode: returncode,
		Error:      errMsg,
	}
}

// recordAudit best-effort appends one hash-chain audit entry (via
// internal/audit.LogAudit, O_CREATE|O_APPEND; a write failure logs a stderr
// warning and never blocks the tool result). daedalus-shell must share the
// chain with other identities and cannot skip LogAudit for a shortcut JSON
// format. The args field is embedded as a JSON object in audit.Entry.Args,
// identity is fixed "daedalus-shell" and tool fixed "shell_exec"; outcome is
// derived from the entry: validation denial → "denied", runtime failures
// carrying Error (timeout/startup failure) → "error", otherwise → "success".
func recordAudit(path string, entry auditEntry) {
	outcome := "success"
	switch {
	case !entry.Allowed:
		outcome = "denied"
	case entry.Error != nil:
		outcome = "error"
	}
	// A temporary struct is serialized to keep field order and key names stable,
	// then parsed via audit.ParseValue into *audit.Value so LogAudit applies
	// sort_keys + ensure_ascii canonicalization, byte-compatible with Python
	// audit-log.py.
	argsJSON, err := json.Marshal(struct {
		Command    string   `json:"command"`
		Args       []string `json:"args,omitempty"`
		Allowed    bool     `json:"allowed"`
		Returncode *int     `json:"returncode"`
		Error      *string  `json:"error,omitempty"`
	}{
		Command:    entry.Command,
		Args:       entry.Args,
		Allowed:    entry.Allowed,
		Returncode: entry.Returncode,
		Error:      entry.Error,
	})
	if err != nil {
		return
	}
	argsVal, err := audit.ParseValue(string(argsJSON))
	if err != nil {
		argsVal = audit.NewObject() // parse failure falls back to an empty object so audit never blocks exec
	}
	if _, err := audit.LogAudit(audit.Entry{
		Identity: "daedalus-shell",
		Tool:     "shell_exec",
		Args:     argsVal,
		Outcome:  outcome,
		LogPath:  path,
	}); err != nil {
		// Silently swallowing a write failure would leave a broken-chain incident
		// untraceable; at least one stderr clue is kept.
		fmt.Fprintf(os.Stderr, "%s: 审计写入失败: %v\n", serverName, err)
	}
}
