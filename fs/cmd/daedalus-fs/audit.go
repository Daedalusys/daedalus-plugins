// audit.go — fs hash-chain audit write surface: path resolution, recordAudit,
// and the fail-closed result for mutating tools. Family convention: each server
// keeps its own local copy of the helper instead of sharing it across plugins.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// policyAuditLogPath holds [audit].log_path captured by applyPolicy at startup.
// Splitting one identity across chains makes daedalus-audit verify fail its
// chain check, so every plugin resolves the chain the same way.
var policyAuditLogPath string

// resolveAuditPath resolves the audit log destination:
// DAEDALUS_AUDIT_LOG_PATH wins, then policy [audit].log_path; when both are
// empty LogAudit falls back to DefaultLogPath(). Same order as auditPath in daedalus-shell.
func resolveAuditPath() string {
	if v := os.Getenv(audit.EnvLogPath); v != "" {
		return v
	}
	return policyAuditLogPath
}

// recordAudit appends a hash-chain audit entry and returns any write error; on
// failure it always logs a stderr warning first (a broken chain must leave a
// trace). Read-only tools ignore the return (best effort); mutating tools fail
// closed on it. args carries only tool input fields; file contents never enter the chain.
func recordAudit(tool, outcome string, args map[string]any, cause error) error {
	if cause != nil {
		args["error"] = shortErrText(cause)
	}
	var v *audit.Value
	data, err := json.Marshal(args)
	if err == nil {
		v, err = audit.ParseValue(string(data))
	}
	if err == nil {
		_, err = audit.LogAudit(audit.Entry{
			Identity: serverName,
			Tool:     tool,
			Args:     v,
			Outcome:  outcome,
			LogPath:  resolveAuditPath(),
		})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: 审计写入失败: %v\n", serverName, err)
	}
	return err
}

// auditBrokenResult is the uniform fail-closed error for mutating tools: when
// audit evidence never reached the chain, the operation's effect cannot be
// proven to compliance, so it is always reported as "outcome unknown, do not
// blindly retry".
func auditBrokenResult(op string, cause error) *mcp.CallToolResult {
	return toolError(fmt.Errorf(
		"%s 的审计证据未能写入哈希链(%v):该操作的实际结果未经合规确证、可能未知,禁止盲目重试", op, cause))
}

// shortErrText truncates error text so long subprocess/IO output cannot flood the hash payload.
func shortErrText(err error) string {
	const maxRunes = 200
	r := []rune(err.Error())
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return string(r)
}
