// audit.go — diskclean hash-chain audit write surface: path resolution and
// recordAudit. Family convention: each server keeps its own local copy of the
// helper rather than sharing it across plugins.
//
// Of diskclean's 4 tools, disk_scan / disk_estimate / disk_explain are
// read-only (audit is best effort: write failure only leaves a stderr clue and
// never changes the tool result); disk_clean is mutating, so its audit outcome
// must faithfully record success / denied / error and args carries only plan_id
// and tx_id (path lists and confirm_token must never enter the chain).
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Daedalusys/daedalus-sdk/audit"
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

// recordAudit appends one hash-chain audit entry; args carries only tool input
// fields, denied/error include a truncated error summary, and failure always
// logs one stderr warning line. confirm_token and path lists must never enter
// args (load-bearing security constraint).
func recordAudit(tool, outcome string, args map[string]any, cause error) {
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
}

// shortErrText truncates error text so long I/O output cannot flood the hash payload.
func shortErrText(err error) string {
	const maxRunes = 200
	r := []rune(err.Error())
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return string(r)
}
