// config.go — startup config: tier table + high-risk list. Both are read once and not re-read
// at runtime (tier-table changes take effect at process restart, avoiding inconsistent rules
// within one process).
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
	"github.com/Daedalusys/daedalus-sdk/policy"
)

// loadRuntime reads the tier table and high-risk list and merges them. Both are required
// inputs: either unavailable ⇒ error, and the caller refuses startup with exit code 2.
//
// The high-risk list cannot degrade to "warn only": without it the factory presets classify
// an enabled && !running high-risk unit (e.g. sshd.service) as auto, and the AI would make
// autonomous changes on a machine whose list was unreadable while the client only sees a
// stderr line — refusing startup is the only design without that gap.
func loadRuntime(stderr io.Writer) (*autonomy.Config, error) {
	cfg, err := autonomy.LoadConfigured()
	switch {
	case err == nil:
	case errors.Is(err, autonomy.ErrNotFound):
		def := autonomy.Default()
		cfg = &def
	default:
		return nil, err
	}

	p, perr := policy.Load(policyPath())
	if perr != nil {
		// Emit to stderr first: refusing startup is the only human-visible signal on this path, so the wording must point directly at the decision.
		fmt.Fprintf(stderr, "%s: 危险名单不可用 ⇒ 拒绝启动(AI 不得在缺名单时自主变更): %v\n", serverName, perr)
		return nil, fmt.Errorf("危险名单不可用: %w", perr)
	}
	// Audit and classification read the same policy: one identity split across multiple chains would make verify fail.
	policyAuditLogPath = p.Audit.LogPath
	// [fleet].high_risk_services has the same semantics as the tier table's deny_names
	// (bare-name prefix); after merging, Classify's first gate handles both uniformly.
	// It stays flat on purpose (applies to every kind): moving it into the kind dimension
	// would stop sshd.timer from being denied and weaken an existing boundary.
	cfg.DenyNames = append(cfg.DenyNames, p.Fleet.HighRiskServices...)
	// The task/container lists are kind-scoped: a timer name must not deny a service and a
	// container name must not deny a timer. The tier table file format never carries this
	// dimension and assigning into a nil map panics, so the map is allocated here.
	if len(p.Fleet.HighRiskTasks) > 0 || len(p.Fleet.HighRiskContainers) > 0 {
		if cfg.DenyNamesByKind == nil {
			cfg.DenyNamesByKind = map[string][]string{}
		}
		if len(p.Fleet.HighRiskTasks) > 0 {
			cfg.DenyNamesByKind[kindTask] = p.Fleet.HighRiskTasks
		}
		if len(p.Fleet.HighRiskContainers) > 0 {
			cfg.DenyNamesByKind[kindContainer] = p.Fleet.HighRiskContainers
		}
	}
	return cfg, nil
}

// policyPath accepts only an explicit injection point and the in-image production path; no
// cwd fallback — the high-risk list decides "which objects the AI may never change
// autonomously" and must not change because the current directory happens to contain a test
// policy file.
func policyPath() string {
	if p := os.Getenv(policy.EnvPolicyPath); p != "" {
		return p
	}
	return policy.ProductionPath
}
