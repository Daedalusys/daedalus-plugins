// Command daedalus-fs is the filesystem capability MCP server (stdio JSON-RPC).
//
// Behavior spec source: fs_server.ts (production implementation). It exposes 4
// tools (read_file / write_file / list_dir / move_file); every path passes the
// pathguard allowlist check (defaults: /home, /var/log, /tmp). Go has no
// runtime permission flag, so the security boundary is enforced entirely
// in-code. At startup the allowlist is loaded from shared/policy.toml and
// injected: missing or corrupt policy fails closed and refuses to start
// (falling back to Default requires explicit DAEDALUS_POLICY_MODE=development).
//
// Tool descriptions, parameter names (path/content/src/dst), required lists
// and ToolAnnotations match fs_server.ts verbatim; error results match the
// catch branch of its handleJsonRpcMessage: isError=true and text starts with
// "Error: ". The single source of truth for the manifest resources field
// schema is daedalus/core/internal/objectmodel/objectmodel.go (JSON manifests
// cannot carry comments, so the reference lives in this file header).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf16"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/pathguard"
	"github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/Daedalusys/daedalus-sdk/version"
)

// serverName matches serverInfo.name in fs_server.ts.
const serverName = "daedalus-fs"

// Tool input types: field names and required lists match fs_server.ts
// MCP_TOOLS inputSchema; jsonschema tags are the parameter descriptions.
type (
	readFileIn struct {
		Path string `json:"path" jsonschema:"Absolute path to the file to read."`
	}
	writeFileIn struct {
		Path    string `json:"path" jsonschema:"Absolute path to the destination file."`
		Content string `json:"content" jsonschema:"Text content to write into the file."`
	}
	listDirIn struct {
		Path string `json:"path" jsonschema:"Absolute path to the directory."`
	}
	moveFileIn struct {
		Src string `json:"src" jsonschema:"Absolute path to the source file or directory."`
		Dst string `json:"dst" jsonschema:"Absolute path to the destination file or directory."`
	}
)

func main() {
	// Single source of truth: shared/policy.toml is read at startup and injected
	// into pathguard. A missing file, or one that is corrupt or missing fields,
	// fails closed and refuses to start (only explicit
	// DAEDALUS_POLICY_MODE=development opts into Default()).
	if err := applyPolicy(); err != nil {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}

	server := newServer()

	// SIGINT/SIGTERM trigger graceful shutdown; errors from Run go to stderr so
	// the stdout JSON-RPC stream stays intact (matching fs_server.ts).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		os.Exit(1)
	}
}

// policyMaxReadBytes holds [fs].max_read_bytes captured by applyPolicy at
// startup, the per-read body limit for read_file. Production always goes
// through applyPolicy and policy validation requires >0; 0 appears only in unit
// tests that never loaded a policy, where readCapped falls back to reading whole.
var policyMaxReadBytes int64

// applyPolicy loads policy (missing defaults to fail-closed; only development
// opt-in falls back to Default), injects [fs].allowed_dirs into pathguard's
// package-level allowlist and [fs].max_read_bytes into the read cap. Shared
// with tests through the same entry point: a test sets DAEDALUS_POLICY_PATH to
// testdata and calls this function to exercise allowlist following.
func applyPolicy() error {
	p, err := policy.LoadOrDefault()
	if err != nil {
		return fmt.Errorf("policy load failed, refusing to start: %w", err)
	}
	pathguard.WithAllowedDirs(p.FS.AllowedDirs)
	policyAuditLogPath = p.Audit.LogPath
	policyMaxReadBytes = p.FS.MaxReadBytes
	return nil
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

func newServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: version.Version,
	}, nil)

	// In go-sdk v1.7.0 DestructiveHint/OpenWorldHint are *bool and the SDK
	// exports no address-of helper, so locals are used for the addresses.
	nonDestructive := false
	destructive := true
	closedWorld := false

	mcp.AddTool(server, &mcp.Tool{
		Name:        "read_file",
		Description: "Read text content from a file within allowed directories (/home, /var/log, /tmp).",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: &nonDestructive,
			IdempotentHint:  true,
			OpenWorldHint:   &closedWorld,
		},
	}, handleReadFile)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "write_file",
		Description: "Write or overwrite text content to a file within allowed directories (/home, /var/log, /tmp). Automatically creates parent directories if they do not exist.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: &destructive,
			IdempotentHint:  true,
			OpenWorldHint:   &closedWorld,
		},
	}, handleWriteFile)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_dir",
		Description: "List contents of a directory within allowed directories (/home, /var/log, /tmp).",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: &nonDestructive,
			IdempotentHint:  true,
			OpenWorldHint:   &closedWorld,
		},
	}, handleListDir)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "move_file",
		Description: "Move or rename a file or directory within allowed directories (/home, /var/log, /tmp). Both source and destination must be strictly inside the allowed whitelist.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: &destructive,
			IdempotentHint:  false,
			OpenWorldHint:   &closedWorld,
		},
	}, handleMoveFile)

	return server
}

// handleReadFile ports readFileTool from fs_server.ts. Audit for read-only
// tools is best effort: failure only leaves a stderr clue and never changes the
// tool result.
func handleReadFile(_ context.Context, _ *mcp.CallToolRequest, in readFileIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := readFileResult(in)
	_ = recordAudit("read_file", outcome, map[string]any{"path": in.Path}, cause)
	return res, nil, nil
}

func readFileResult(in readFileIn) (*mcp.CallToolResult, string, error) {
	safePath, err := pathguard.ValidatePath(in.Path, false)
	if err != nil {
		return toolError(err), "denied", err
	}
	info, err := os.Stat(safePath)
	if err != nil {
		return toolError(err), "error", err
	}
	if info.IsDir() {
		e := fmt.Errorf("Target is a directory, not a file: %s", in.Path)
		return toolError(e), "denied", e
	}
	data, truncated, err := readCapped(safePath, info.Size())
	if err != nil {
		return toolError(err), "error", err
	}
	if truncated {
		// The truncation header is one machine-parseable line so callers can tell
		// they did not get the full text; the untruncated path adds no marker and
		// stays byte-identical to before.
		header := fmt.Sprintf("daedalus: truncated=true total_bytes=%d read_bytes=%d\n", info.Size(), len(data))
		return textResult(header + string(data)), "success", nil
	}
	return textResult(string(data)), "success", nil
}

// readCapped reads at most policyMaxReadBytes bytes and decides truncation from
// the total file size.
//
// Why not read the whole file: doing so would scale the plugin process's memory
// with file size, and the MCP reply is serialized into memory anyway.
// Truncation is decided from Stat's Size rather than "the buffer got full",
// because a file exactly equal to the limit is not truncated.
//
// With no policy injected (<=0) it reads whole: this is not a production path,
// and an absent cap would silently turn "policy forgot to load" into "read the
// whole file", so it only happens in unit tests.
func readCapped(safePath string, size int64) (data []byte, truncated bool, err error) {
	if policyMaxReadBytes <= 0 {
		data, err = os.ReadFile(safePath)
		return data, false, err
	}
	readLen := policyMaxReadBytes
	if size >= 0 && size < readLen {
		// The file is known to be smaller than the limit: size the buffer to the
		// actual file to avoid allocating the full cap for a small file.
		readLen = size
	}
	f, err := os.Open(safePath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close() // read-only handle; a close failure cannot affect bytes already read

	buf := make([]byte, readLen)
	n, err := io.ReadFull(f, buf)
	switch {
	case err == nil:
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		// The file shrank after Stat, or the buffer is exactly the limit and the file
		// is smaller: take whatever was read.
	default:
		return nil, false, err
	}
	return buf[:n], size > int64(n), nil
}

// handleWriteFile ports writeFileTool from fs_server.ts. Mutating tools fail
// closed, and the audit evidence is written BEFORE the mutation: a chain that
// cannot be written refuses the write, so the target is neither created nor
// modified and the tool reports that the write was not applied. args records
// only path and byte count; file contents never enter the chain.
func handleWriteFile(_ context.Context, _ *mcp.CallToolRequest, in writeFileIn) (*mcp.CallToolResult, any, error) {
	args := map[string]any{"path": in.Path, "bytes": len(in.Content)}
	// Phase 1 -- validate: nothing has been touched yet, so a denial needs no
	// rollback and the chain records the rejection.
	if _, err := prepareWriteTarget(in.Path); err != nil {
		if aerr := recordAudit("write_file", "denied", args, err); aerr != nil {
			return auditBrokenResult("write_file", aerr), nil, nil
		}
		return toolError(err), nil, nil
	}
	// Phase 2 -- the chain entry goes in before the mutation: an unauthorized
	// write must never leave a side effect without evidence.
	if aerr := recordAudit("write_file", "success", args, nil); aerr != nil {
		return auditNotAppliedResult("write_file", aerr), nil, nil
	}
	// Phase 3 -- apply the mutation. writeFileResult re-validates and writes:
	// it is the mutation primitive, and re-running the (cheap, side-effect
	// free) validation keeps it usable on its own.
	res, outcome, cause := writeFileResult(in)
	if outcome != "success" {
		// The chain already carries the attempt; the corrective entry keeps it
		// from reading as a completed write.
		_ = recordAudit("write_file", outcome, args, cause)
	}
	return res, nil, nil
}

// prepareWriteTarget validates the destination of write_file without touching
// the filesystem: the audit evidence has to be written before the mutation, so
// the handler needs the validation verdict first.
func prepareWriteTarget(path string) (string, error) {
	safePath, err := validateWriteTarget(path)
	if err != nil {
		return "", err
	}
	if info, statErr := os.Stat(safePath); statErr == nil && info.IsDir() {
		return "", fmt.Errorf("Target is a directory: %s", path)
	}
	return safePath, nil
}

// Write paths must pass the second tier: the allowlist can be widened by policy
// (operator-defined policy), so relying on the first tier alone would expose a
// widened /etc or /proc as writable; the second tier is the last line independent
// of the allowlist.
func writeFileResult(in writeFileIn) (*mcp.CallToolResult, string, error) {
	safePath, err := prepareWriteTarget(in.Path)
	if err != nil {
		return toolError(err), "denied", err
	}
	// Create parent directories automatically; existing or failed creation is
	// silent like TS (its empty catch).
	mkdirParent(safePath)
	if err := os.WriteFile(safePath, []byte(in.Content), 0o644); err != nil {
		return toolError(err), "error", err
	}
	// TS content.length is the number of UTF-16 code units; Go replicates this
	// explicitly so messages are byte-equivalent.
	return textResult(fmt.Sprintf("Successfully wrote %d characters to %s", utf16Length(in.Content), in.Path)), "success", nil
}

// handleListDir ports listDirTool from fs_server.ts: directory entry names are
// sorted and returned as a JSON array (indent=2) in text (TS JSON.stringify).
func handleListDir(_ context.Context, _ *mcp.CallToolRequest, in listDirIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := listDirResult(in)
	_ = recordAudit("list_dir", outcome, map[string]any{"path": in.Path}, cause)
	return res, nil, nil
}

func listDirResult(in listDirIn) (*mcp.CallToolResult, string, error) {
	safePath, err := pathguard.ValidatePath(in.Path, false)
	if err != nil {
		return toolError(err), "denied", err
	}
	info, err := os.Stat(safePath)
	if err != nil {
		return toolError(err), "error", err
	}
	if !info.IsDir() {
		e := fmt.Errorf("Target is not a directory: %s", in.Path)
		return toolError(e), "denied", e
	}
	dirEntries, err := os.ReadDir(safePath)
	if err != nil {
		return toolError(err), "error", err
	}
	names := make([]string, 0, len(dirEntries))
	for _, e := range dirEntries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	encoded, err := json.MarshalIndent(names, "", "  ")
	if err != nil {
		return toolError(err), "error", err
	}
	return textResult(string(encoded)), "success", nil
}

// handleMoveFile ports moveFileTool from fs_server.ts. Mutating tools fail
// closed, with the same semantics as handleWriteFile: the chain entry is
// written before the rename, so a chain that cannot be written leaves both
// ends untouched.
func handleMoveFile(_ context.Context, _ *mcp.CallToolRequest, in moveFileIn) (*mcp.CallToolResult, any, error) {
	args := map[string]any{"src": in.Src, "dst": in.Dst}
	if _, _, err := prepareMoveTarget(in); err != nil {
		if aerr := recordAudit("move_file", "denied", args, err); aerr != nil {
			return auditBrokenResult("move_file", aerr), nil, nil
		}
		return toolError(err), nil, nil
	}
	if aerr := recordAudit("move_file", "success", args, nil); aerr != nil {
		return auditNotAppliedResult("move_file", aerr), nil, nil
	}
	res, outcome, cause := moveFileResult(in)
	if outcome != "success" {
		_ = recordAudit("move_file", outcome, args, cause)
	}
	return res, nil, nil
}

// prepareMoveTarget validates both ends of move_file without touching the
// filesystem, so the handler can write the chain entry before the rename.
func prepareMoveTarget(in moveFileIn) (string, string, error) {
	safeSrc, err := pathguard.ValidateWritePath(in.Src)
	if err != nil {
		return "", "", err
	}
	safeDst, err := validateWriteTarget(in.Dst)
	if err != nil {
		return "", "", err
	}
	return safeSrc, safeDst, nil
}

// Moving is "read + delete", so the source end is also write semantics:
// guarding only the destination would leave a read-side gap that lets
// /etc/shadow be moved away, so both ends pass the second tier.
func moveFileResult(in moveFileIn) (*mcp.CallToolResult, string, error) {
	safeSrc, safeDst, err := prepareMoveTarget(in)
	if err != nil {
		return toolError(err), "denied", err
	}
	mkdirParent(safeDst)
	if err := os.Rename(safeSrc, safeDst); err != nil {
		return toolError(err), "error", err
	}
	return textResult(fmt.Sprintf("Successfully moved %s to %s", in.Src, in.Dst)), "success", nil
}

// validateWriteTarget is the second-tier check on the destination end of
// write_file / move_file.
//
// The destination may be a new file that does not exist yet (create or rename),
// and the second tier requires a full realpath and rejects nonexistent paths;
// applying it directly would break the main path of creating a new file inside
// the allowlist. So first normalize through the first-tier ValidatePath and
// enforce the allowlist, then run the second tier on the destination itself
// (when it exists, symlinks resolve with it) or on its deepest existing
// ancestor — judging the real destination, so creating into a sensitive
// directory is denied too. Dangling symlink targets are therefore denied: a
// write must know which inode it lands on.
func validateWriteTarget(pathStr string) (string, error) {
	canonical, err := pathguard.ValidatePath(pathStr, false)
	if err != nil {
		return "", err
	}
	probe := canonical
	for {
		if _, statErr := os.Lstat(probe); statErr == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	if _, err := pathguard.ValidateWritePath(probe); err != nil {
		return "", err
	}
	return canonical, nil
}

// mkdirParent mirrors TS's "take the parent directory before the last '/' and
// mkdir -p, ignoring failure": safePath has already been normalized by
// ValidatePath, so it always starts with '/' and is not bare "/".
func mkdirParent(safePath string) {
	parentDir := safePath[:strings.LastIndex(safePath, "/")]
	if parentDir != "" {
		_ = os.MkdirAll(parentDir, 0o755)
	}
}

// utf16Length counts UTF-16 code units, equivalent to JS string.length.
func utf16Length(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
}

// toolError mirrors the catch branch of handleJsonRpcMessage in TS:
// isError=true and text is "Error: " + error message.
func toolError(err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "Error: " + err.Error()}},
		IsError: true,
	}
}
