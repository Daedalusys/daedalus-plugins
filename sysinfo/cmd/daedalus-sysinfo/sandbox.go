// Self-applied Landlock sandbox wiring for daedalus-sysinfo: parse the
// embedded base rule set, add the audit directory at runtime, and enforce
// fail-closed at process startup.
package main

import (
	_ "embed"
	"os"
	"path/filepath"

	"github.com/Daedalusys/daedalus-sdk/audit"
	"github.com/Daedalusys/daedalus-sdk/sandbox"
)

//go:embed sandbox_rules.txt
var embeddedSandboxRules string

// buildSandboxRules parses the embedded rules and appends the audit directory
// with read+write: the SDK audit log is opened O_RDWR to read the chain tail,
// so a read-only rule would let tools succeed while the audit file stays empty.
func buildSandboxRules() ([]sandbox.Rule, error) {
	rules, err := sandbox.ParseRules([]byte(embeddedSandboxRules))
	if err != nil {
		return nil, err
	}
	auditDir := filepath.Dir(audit.DefaultLogPath())
	_ = os.MkdirAll(auditDir, 0o755)
	rules = append(rules, sandbox.Rule{Path: auditDir, Access: sandbox.AccessReadWrite})
	return sandbox.MergeRules(rules), nil
}

// sandboxStartup enforces the rule set on this process. Any error is fatal for
// the caller: the server must never serve MCP without enforcement.
func sandboxStartup() error {
	rules, err := buildSandboxRules()
	if err != nil {
		return err
	}
	_, err = sandbox.Apply(sandbox.Config{Rules: rules})
	return err
}
