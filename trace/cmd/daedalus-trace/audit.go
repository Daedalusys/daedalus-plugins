// audit.go — hash-chain audit writer for trace. Family convention: each server
// keeps its own local copy of the helper; it is not shared across plugins.
// This plugin does not load policy.toml or pass LogPath, so LogAudit falls back
// to DefaultLogPath() (env → /var/log/daedalus), the same resolution chain this
// server uses to read the audit chain; trace's own calls therefore also appear
// in the replay views.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Daedalusys/daedalus-sdk/audit"
)

// recordAudit appends a hash-chain audit entry (read-only tool, best effort):
// input-validation rejection maps to denied, unreadable data source or scan
// failure to error, and the rest to success. Failures only write a one-line
// stderr warning and never change the tool result.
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
		})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: 审计写入失败: %v\n", serverName, err)
	}
}

// putOpt records only optional arguments explicitly supplied by the client
// (nil means absent and stays out of the chain).
func putOpt[T any](args map[string]any, key string, v *T) {
	if v != nil {
		args[key] = *v
	}
}

// shortErrText truncates error messages so oversized line content cannot flood
// the hash payload.
func shortErrText(err error) string {
	const maxRunes = 200
	r := []rune(err.Error())
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return string(r)
}
