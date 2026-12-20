// preview.go — classification surface of tx_preview: input validation, scope addressing,
// attribute snapshot, and argv assembly.
//
// This file only does read-only observation (selected per kind: service-observe /
// task-observe / container-observe) and pure classification (autonomy.Classify), never
// executing change commands — the same input always yields the same tier, keeping audit
// tiers reproducible.
//
// known=true only lifts the "unknown attribute" gate; the actual tier comes from autonomy
// config (the image ships no agent-autonomy.toml ⇒ factory presets); failed observation ⇒
// known=false ⇒ always the strictest tier.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

const (
	// Domain only takes these two literals: Classify recognizes only the literal "user", and
	// everything else (including empty string and case variants) is treated as strictest, so
	// Attributes must be assigned explicitly.
	domainUser = "user"
	// system is only for contract pinning: tier-3 proposal text and tests use it to prove
	// "system domain always requires a human"; the MCP surface does not address the system domain.
	domainSystem = "system"
)

// unitNamePattern matches core's service.set name gate verbatim: alphanumerics, underscore,
// dot, @, hyphen. The first char excludes '-' — a leading dash would be parsed by systemctl
// as an option (removing the argv injection surface at the source).
var unitNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.@][A-Za-z0-9_.@-]*$`)

type previewIn struct {
	Kind         string `json:"kind"`
	Name         string `json:"name"`
	DesiredState string `json:"desired_state"`
}

// previewAttributes is the attribute snapshot actually fed to Classify, returned verbatim to
// the client so "why this tier" can be audited offline.
type previewAttributes struct {
	Domain   string `json:"domain"`
	HighRisk bool   `json:"high_risk"`
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	Known    bool   `json:"known"`
}

type previewView struct {
	Kind          string            `json:"kind"`
	Name          string            `json:"name"`
	DesiredState  string            `json:"desired_state"`
	Adapter       string            `json:"adapter"`
	Scope         string            `json:"scope"`
	Tier          string            `json:"tier"`
	Reason        string            `json:"reason"`
	RequiredScope []string          `json:"required_scope"`
	Argv          []string          `json:"argv"`
	Attributes    previewAttributes `json:"attributes"`
}

// structuredError is the machine-readable rejection shape: clients branch on error, not string matching.
type structuredError struct {
	Error  string `json:"error"`
	Detail string `json:"detail,omitempty"`
}

// observation holds the three attributes needed for tier classification; known=false means not found, treated as strictest.
type observation struct {
	enabled bool
	running bool
	known   bool
}

// preparePreview validates input and returns the normalized target name. kind, verb set, and
// name gate all come from the kind descriptor table: unknown kind or unknown desired state is
// structurally rejected; names are echoed verbatim (no suffix appended).
func preparePreview(in previewIn) (name string, serr *structuredError) {
	spec, ok := lookupKind(in.Kind)
	if !ok {
		return "", &structuredError{
			Error:  "unsupported_kind",
			Detail: fmt.Sprintf("本批只接 kind=service/task/container,收到 %q", in.Kind),
		}
	}
	if _, ok := spec.Verbs[in.DesiredState]; !ok {
		return "", &structuredError{
			Error:  "unsupported_desired_state",
			Detail: fmt.Sprintf("kind=%s 的期望状态词表为 %v,收到 %q", in.Kind, verbList(spec), in.DesiredState),
		}
	}
	name, err := spec.Normalize(in.Name)
	if err != nil {
		return "", &structuredError{Error: "invalid_name", Detail: err.Error()}
	}
	return name, nil
}

// verbList renders a kind's desired-state vocabulary as a readable list (for rejection details).
func verbList(spec kindSpec) []string {
	states := make([]string, 0, len(spec.Verbs))
	for desiredState := range spec.Verbs {
		states = append(states, desiredState)
	}
	sort.Strings(states)
	return states
}

// buildPreview is pure classification: scope and attributes are supplied by the caller. kind
// determines scope shape, argv shape, and adapter; the attribute domain is always user (the
// domain gate relies on it), and Known comes from the caller-supplied observation.
//
// domain only matters for service: the system domain appears only in tier-3 proposals for
// humans, and dropping --user yields the directly executable form. task is always user domain,
// container scope has no domain (three-segment string).
func buildPreview(kind, desiredState, name, domain string, cfg *autonomy.Config, obs observation) (previewView, *structuredError) {
	spec, ok := lookupKind(kind)
	if !ok {
		return previewView{}, &structuredError{
			Error:  "unsupported_kind",
			Detail: fmt.Sprintf("本批只接 kind=service/task/container,收到 %q", kind),
		}
	}
	verb, ok := spec.Verbs[desiredState]
	if !ok {
		// Defensive for direct callers: authoritative input validation is in tools.go's input
		// surface; this only guarantees the classification function itself cannot assemble a
		// seemingly executable argv with an empty verb.
		return previewView{}, &structuredError{
			Error:  "unsupported_desired_state",
			Detail: fmt.Sprintf("kind=%s 的期望状态词表为 %v,收到 %q", kind, verbList(spec), desiredState),
		}
	}

	scope := spec.scope(verb, name)
	// Kind selects the kind-scoped high-risk list; an empty kind would apply none, so it is
	// always filled from the descriptor table (never guessed by the caller).
	attrs := autonomy.Attributes{
		Kind:    spec.Kind,
		Domain:  domainUser,
		Enabled: obs.enabled,
		Running: obs.running,
		Known:   obs.known,
	}
	if spec.Kind == kindService {
		// service is the only kind with a selectable domain: the system domain appears only in tier-3 proposals.
		scope.Domain = domain
		attrs.Domain = domain
	}
	decision := cfg.Classify(scope, attrs)

	required := decision.RequiredScope
	if required == nil {
		required = []string{}
	}
	argv, ok := spec.Argv(desiredState, name)
	if !ok {
		return previewView{}, &structuredError{
			Error:  "unsupported_desired_state",
			Detail: fmt.Sprintf("kind=%s 的期望状态词表为 %v,收到 %q", kind, verbList(spec), desiredState),
		}
	}
	if spec.Kind == kindService && domain != domainUser {
		argv = systemctlArgv(domain, verb, name)
	}
	return previewView{
		Kind:          spec.Kind,
		Name:          name,
		DesiredState:  desiredState,
		Adapter:       spec.Adapter,
		Scope:         scope.String(),
		Tier:          string(decision.Tier),
		Reason:        decision.Reason,
		RequiredScope: required,
		Argv:          argv,
		Attributes: previewAttributes{
			Domain: attrs.Domain,
			// reason==deny currently is equivalent to "hit the high-risk list": Classify emits deny
			// only on a list hit. This inference depends on SDK reason uniqueness; if that stops
			// holding, switch to an explicit hit check.
			HighRisk: decision.Reason == autonomy.ReasonDeny,
			Enabled:  obs.enabled,
			Running:  obs.running,
			Known:    obs.known,
		},
	}, nil
}

// systemctlArgv assembles the argv to execute. The user domain always carries --user (same
// domain as the service.set adapter); system-domain commands appear only in tier-3 proposals
// for humans, and dropping --user is the directly executable form.
func systemctlArgv(domain, verb, unit string) []string {
	if domain == domainUser {
		return []string{"systemctl", "--user", verb, unit}
	}
	return []string{"systemctl", verb, unit}
}

// normalizeUnitName is the unit name gate: accepts only names ending in .service, returned
// verbatim.
//
// No implicit rewriting: turning foo.timer into foo.timer.service would "observe A while
// changing B"; appending .service to a bare name is likewise a rewrite, and service-observe
// accepts only the .service literal. Observation, propose, and systemctl must consume the
// same string, so suffixing is the caller's responsibility.
func normalizeUnitName(name string) (string, error) {
	if name == "" || !unitNamePattern.MatchString(name) {
		return "", fmt.Errorf("单元名非法: %q(仅允许字母数字与 _ . @ -)", name)
	}
	if !strings.HasSuffix(name, ".service") {
		return "", fmt.Errorf("v1 只接受 .service 单元名: %q(不做隐式补后缀)", name)
	}
	return name, nil
}

// observeUnit calls daedalus-tx service-observe (read-only, zero side effects). Process
// failure, non-zero exit, bad JSON, or missing fields all fold to known=false — a partial
// observation treated as complete could read "not found" as "not enabled".
func observeUnit(unit string) observation {
	stdout, stderrText, rc, err := runTx("service-observe", "--unit", unit)
	if err != nil || rc != 0 {
		reportObserveFailure(unit, "%s: service-observe %s 失败(按查不到处理): rc=%d err=%v stderr=%s\n",
			serverName, unit, rc, err, strings.TrimSpace(stderrText))
		return observation{}
	}
	// Pointer fields distinguish "key absent" from "value false": a missing key is a partial observation.
	var wire struct {
		Enabled *bool `json:"enabled"`
		Running *bool `json:"running"`
		Known   *bool `json:"known"`
	}
	if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
		reportObserveFailure(unit, "%s: service-observe 输出无法解析(按查不到处理): %v\n", serverName, err)
		return observation{}
	}
	if wire.Known == nil || !*wire.Known || wire.Enabled == nil || wire.Running == nil {
		return observation{}
	}
	return observation{enabled: *wire.Enabled, running: *wire.Running, known: true}
}

// observeForKind selects read-only observation per kind: service goes to service-observe,
// task to task-observe, container to container-observe. Failed observation is always
// known=false — "not found" must reach the tier gate (strictest tier), never optimistically assumed.
func observeForKind(kind, name string) observation {
	switch kind {
	case kindService:
		return observeUnit(name)
	case kindTask:
		return observeTask(name)
	case kindContainer:
		return observeContainer(name)
	default:
		return observation{}
	}
}

// observeTask calls daedalus-tx task-observe. A timer has no running dimension, so running
// is always false; autonomy's canDowngrade applies only to action=start, while task actions
// are enable/disable and unaffected.
func observeTask(timer string) observation {
	stdout, stderrText, rc, err := runTx("task-observe", "--name", timer)
	if err != nil || rc != 0 {
		reportObserveFailure(timer, "%s: task-observe %s 失败(按查不到处理): rc=%d err=%v stderr=%s\n",
			serverName, timer, rc, err, strings.TrimSpace(stderrText))
		return observation{}
	}
	var wire struct {
		Enabled *bool `json:"enabled"`
		Known   *bool `json:"known"`
	}
	if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
		reportObserveFailure(timer, "%s: task-observe 输出无法解析(按查不到处理): %v\n", serverName, err)
		return observation{}
	}
	if wire.Known == nil || !*wire.Known || wire.Enabled == nil {
		return observation{}
	}
	return observation{enabled: *wire.Enabled, running: false, known: true}
}

// observeContainer calls daedalus-tx container-observe. In container context
// Attributes.Enabled maps to "container exists": the container must exist to be started, and
// existing-but-not-running is exactly the "one step before target state" that canDowngrade recognizes.
func observeContainer(name string) observation {
	stdout, stderrText, rc, err := runTx("container-observe", "--name", name)
	if err != nil || rc != 0 {
		reportObserveFailure(name, "%s: container-observe %s 失败(按查不到处理): rc=%d err=%v stderr=%s\n",
			serverName, name, rc, err, strings.TrimSpace(stderrText))
		return observation{}
	}
	var wire struct {
		Exists       *bool `json:"exists"`
		StateRunning *bool `json:"state_running"`
		Known        *bool `json:"known"`
	}
	if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
		reportObserveFailure(name, "%s: container-observe 输出无法解析(按查不到处理): %v\n", serverName, err)
		return observation{}
	}
	if wire.Known == nil || !*wire.Known || wire.Exists == nil || wire.StateRunning == nil {
		return observation{}
	}
	return observation{enabled: *wire.Exists, running: *wire.StateRunning, known: true}
}

// observeFailureSeen remembers units already warned about: tx_preview is a high-frequency
// read-only call, and printing a line for the same missing unit every time turns stderr into
// noise that drowns real faults. Record only the first time, never cleared by later success —
// the same unit missing again is the same event.
var (
	observeFailureMu   sync.Mutex
	observeFailureSeen = map[string]bool{}
)

// reportObserveFailure prints only the first failure per unit, staying silent after that.
func reportObserveFailure(unit, format string, args ...any) {
	observeFailureMu.Lock()
	seen := observeFailureSeen[unit]
	observeFailureSeen[unit] = true
	observeFailureMu.Unlock()
	if seen {
		return
	}
	fmt.Fprintf(os.Stderr, format, args...)
}
