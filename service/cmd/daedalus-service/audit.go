// audit.go — hash-chain audit writer for service. Family convention: each
// server keeps its own local copy of the helper; it is not shared across
// plugins. This plugin does not load policy.toml, so it does not pass LogPath
// and LogAudit falls back to DefaultLogPath() (matching daedalus-shell's
// resolution chain).
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Daedalusys/daedalus-sdk/audit"
)

// recordAudit appends a hash-chain audit entry (read-only tool, best effort):
// denied = input-validation rejection, error = systemctl execution failure;
// not-found/masked are observations and map to success. Failures only write a
// one-line stderr warning and never change the tool result.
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

// shortErrText truncates error messages so long systemctl stderr cannot flood
// the hash payload.
func shortErrText(err error) string {
	const maxRunes = 200
	r := []rune(err.Error())
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return string(r)
}
