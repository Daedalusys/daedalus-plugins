// audit.go — the hash-chain audit write surface for blueprint. Family convention: each
// server keeps its own local copy of the helper instead of sharing it across plugins; the
// log path goes through resolveAuditPath (env verbatim > policy [audit].log_path as a
// candidate with the SDK's per-user fallback).
// All six tools audit through recordAudit in this file at their handler's choke point —
// tool logic only returns an outcome token and must not open its own write entry in a
// branch (apply/remove's former legacy writeBlueprintAudit is what dropped rejection
// paths).
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Daedalusys/daedalus-sdk/audit"
)

// recordAudit appends one hash-chain audit entry (best-effort): denied = input validation /
// schema / allowlist / token rejection, error = render or execution fault, success otherwise.
// A write failure only prints one stderr warning and never changes the tool result.
// args carries only an input summary; rendered content and parameter values never enter the chain.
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
			Identity: blueprintIdentity,
			Tool:     tool,
			Args:     v,
			Outcome:  outcome,
			LogPath:  resolveAuditPath(),
		})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: 审计写入失败: %v\n", blueprintIdentity, err)
	}
}

// shortErrText truncates the error message so long params or child-process output cannot flood the hash payload.
func shortErrText(err error) string {
	const maxRunes = 200
	r := []rune(err.Error())
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return string(r)
}
