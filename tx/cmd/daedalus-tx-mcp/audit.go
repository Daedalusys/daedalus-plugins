// audit.go — hash-chain audit writer for tx_apply: resolving the log location and recordAudit.
// Family convention: each server keeps its own copy of helpers; no cross-plugin sharing.
//
// Every write-path attempt (execute / idempotent / reject / fail) must leave evidence carrying
// a tier; an unwritable audit log only warns and does not change the tool result — matching the
// rest of the family. Missing evidence is discovered by operators from stderr and rx write
// failures, rather than letting the write path silently stop when the audit disk is full.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Daedalusys/daedalus-sdk/audit"
)

// policyAuditLogPath is the policy [audit].log_path captured by loadRuntime at startup.
// The same identity splitting writes across multiple chains would make daedalus-audit verify
// always fail the chain, so the whole plugin resolves one chain.
var policyAuditLogPath string

// resolveAuditPath resolves the audit log location: DAEDALUS_AUDIT_LOG_PATH
// wins verbatim (caller intent is never relocated); otherwise policy
// [audit].log_path is a CANDIDATE -- the SDK probes it and falls back to the
// per-user path under $HOME when it is not writable, so an unprivileged client
// still lands its entries on a chain (core#252).
//
// When the SDK reports that no location is writable (no HOME fallback, or a
// non-permission errno) the candidate is returned unchanged: the write then
// fails naming the configured path instead of quietly landing on another
// chain.
func resolveAuditPath() string {
	if v := os.Getenv(audit.EnvLogPath); v != "" {
		return v
	}
	if resolved := audit.ResolveLogPathFrom(policyAuditLogPath); resolved != "" {
		return resolved
	}
	return policyAuditLogPath
}

// recordAudit appends a hash-chain entry. args carries only decision and addressing fields:
// grant plaintext and argv never enter the chain (the reproducible criterion is
// tier / grant_id / tx_id / decision_path).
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

// shortErrText truncates error messages so oversized CLI output cannot flood hash payloads.
func shortErrText(err error) string {
	if err == nil {
		return ""
	}
	return truncateRunes(err.Error(), 240)
}

// truncateRunes truncates by rune (not byte), avoiding split multibyte characters producing invalid UTF-8.
func truncateRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}
