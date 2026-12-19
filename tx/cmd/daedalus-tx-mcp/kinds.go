// kinds.go — kind descriptor table: single source of truth for adapter, verb table, name
// gates, scope, and argv.
//
// preview / apply / rollback all take facts from here; unknown kinds or unknown desired
// states are rejected, and name gates never append a suffix implicitly (that would "observe A
// while changing B").
package main

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

const (
	kindService   = "service"
	kindTask      = "task"
	kindContainer = "container"

	adapterServiceSet   = "service.set"
	adapterTaskSet      = "task.set"
	adapterContainerSet = "container.set"
)

// containerNamePattern is copied verbatim from core's podmanNamePattern: both gates must
// agree, otherwise the plugin allows what core then rejects. The leading character class
// excludes - and . (argv injection and hidden-file semantics).
var containerNamePattern = regexp.MustCompile(`^[A-Za-z0-9_@][A-Za-z0-9_.@-]*$`)

// kindSpec describes one controlled-change object: adapter, runtime/domain for scopes,
// desired-state→action table, name gate, argv assembly, and argv parsing.
type kindSpec struct {
	Kind      string
	Adapter   string
	Runtime   string
	Domain    string
	Verbs     map[string]string
	Normalize func(string) (string, error)
	Argv      func(desiredState, name string) ([]string, bool)
	Intent    func(argv []string) (name, desiredState string, ok bool)
}

// scope builds the scope from the kind's runtime and domain. Domain hangs only on systemd:
// container's Domain is empty, producing a three-segment string (a domain would make
// autonomy.ParseScope fail directly).
func (s kindSpec) scope(verb, name string) autonomy.Scope {
	return autonomy.Scope{Runtime: s.Runtime, Domain: s.Domain, Action: verb, Target: name}
}

var (
	serviceKindVerbs = map[string]string{
		"started":   "start",
		"stopped":   "stop",
		"restarted": "restart",
		"enabled":   "enable",
		"disabled":  "disable",
	}
	taskKindVerbs = map[string]string{
		"enabled":  "enable",
		"disabled": "disable",
	}
	// absent's scope action is remove (autonomy vocabulary); podman's actual subcommand is rm --force.
	containerKindVerbs = map[string]string{
		"started": "start",
		"stopped": "stop",
		"absent":  "remove",
	}
)

var serviceKindSpec = kindSpec{
	Kind:      kindService,
	Adapter:   adapterServiceSet,
	Runtime:   "systemd",
	Domain:    domainUser,
	Verbs:     serviceKindVerbs,
	Normalize: normalizeUnitName,
	Argv: func(desiredState, name string) ([]string, bool) {
		verb, ok := serviceKindVerbs[desiredState]
		if !ok {
			return nil, false
		}
		return systemctlArgv(domainUser, verb, name), true
	},
	Intent: func(argv []string) (string, string, bool) {
		if len(argv) != 4 || argv[0] != "systemctl" || argv[1] != "--user" {
			return "", "", false
		}
		desiredState, ok := desiredStateForVerbIn(serviceKindVerbs, argv[2])
		if !ok {
			return "", "", false
		}
		unit, err := normalizeUnitName(argv[3])
		if err != nil {
			return "", "", false
		}
		return unit, desiredState, true
	},
}

var taskKindSpec = kindSpec{
	Kind:      kindTask,
	Adapter:   adapterTaskSet,
	Runtime:   "systemd",
	Domain:    domainUser,
	Verbs:     taskKindVerbs,
	Normalize: normalizeTimerName,
	Argv: func(desiredState, name string) ([]string, bool) {
		verb, ok := taskKindVerbs[desiredState]
		if !ok {
			return nil, false
		}
		return []string{"systemctl", "--user", verb, name}, true
	},
	Intent: func(argv []string) (string, string, bool) {
		if len(argv) != 4 || argv[0] != "systemctl" || argv[1] != "--user" {
			return "", "", false
		}
		desiredState, ok := desiredStateForVerbIn(taskKindVerbs, argv[2])
		if !ok {
			return "", "", false
		}
		timer, err := normalizeTimerName(argv[3])
		if err != nil {
			return "", "", false
		}
		return timer, desiredState, true
	},
}

var containerKindSpec = kindSpec{
	Kind:      kindContainer,
	Adapter:   adapterContainerSet,
	Runtime:   "podman",
	Domain:    "",
	Verbs:     containerKindVerbs,
	Normalize: normalizeContainerName,
	Argv: func(desiredState, name string) ([]string, bool) {
		switch desiredState {
		case "started":
			return []string{"podman", "start", name}, true
		case "stopped":
			return []string{"podman", "stop", name}, true
		case "absent":
			return []string{"podman", "rm", "--force", name}, true
		default:
			return nil, false
		}
	},
	Intent: func(argv []string) (string, string, bool) {
		if len(argv) < 3 || argv[0] != "podman" {
			return "", "", false
		}
		var desiredState string
		switch {
		case len(argv) == 3 && (argv[1] == "start" || argv[1] == "stop"):
			desiredState, _ = desiredStateForVerbIn(containerKindVerbs, argv[1])
		case len(argv) == 4 && argv[1] == "rm" && argv[2] == "--force":
			desiredState = "absent"
		default:
			return "", "", false
		}
		name, err := normalizeContainerName(argv[len(argv)-1])
		if err != nil {
			return "", "", false
		}
		return name, desiredState, true
	},
}

var kindSpecs = []kindSpec{serviceKindSpec, taskKindSpec, containerKindSpec}

// lookupKind returns the descriptor for kind; unknown kinds (including package/policy) return false.
func lookupKind(kind string) (kindSpec, bool) {
	for _, spec := range kindSpecs {
		if spec.Kind == kind {
			return spec, true
		}
	}
	return kindSpec{}, false
}

// kindForAdapter returns the descriptor by adapter (for rollback): journals only record the adapter name.
func kindForAdapter(adapter string) (kindSpec, bool) {
	for _, spec := range kindSpecs {
		if spec.Adapter == adapter {
			return spec, true
		}
	}
	return kindSpec{}, false
}

// verbForDesiredState maps a desired state to the systemctl verb; anything outside the table is rejected.
func verbForDesiredState(desiredState string) (string, bool) {
	verb, ok := serviceKindVerbs[desiredState]
	return verb, ok
}

// desiredStateForVerb maps a systemctl verb back to a desired state. The execution side uses
// this to parse intent from "the approved argv"; it is the inverse of verbForDesiredState.
func desiredStateForVerb(verb string) (string, bool) {
	return desiredStateForVerbIn(serviceKindVerbs, verb)
}

func desiredStateForVerbIn(verbs map[string]string, verb string) (string, bool) {
	for desiredState, v := range verbs {
		if v == verb {
			return desiredState, true
		}
	}
	return "", false
}

// intent is the execution intent parsed from "the approved argv": kind + target name + desired state.
type intent struct {
	Kind         string
	Name         string
	DesiredState string
}

// intentFromArgv parses the two transaction keys from the argv to execute, by kind.
//
// This is the structural binding point between "approval" and "execution": humans approve
// argv, while transactions use two keys; computing each separately would let one edit approve
// a different action. If parsing fails return false — callers must fail closed and never fall
// back to desired_state from the request.
func intentFromArgv(kind string, argv []string) (intent, bool) {
	spec, ok := lookupKind(kind)
	if !ok {
		return intent{}, false
	}
	name, desiredState, ok := spec.Intent(argv)
	if !ok {
		return intent{}, false
	}
	return intent{Kind: spec.Kind, Name: name, DesiredState: desiredState}, true
}

// normalizeTimerName is the task name gate: must explicitly end in .timer, returned verbatim.
//
// core's normalizeTimerName appends .timer implicitly; the plugin must not do the same —
// observation, proposal, and execution must consume the same string, and implicit suffixing
// would "observe A while changing B".
func normalizeTimerName(name string) (string, error) {
	if name == "" || !unitNamePattern.MatchString(name) {
		return "", fmt.Errorf("timer 名非法: %q(仅允许字母数字与 _ . @ -)", name)
	}
	if !strings.HasSuffix(name, ".timer") {
		return "", fmt.Errorf("task 只接受 .timer 名称: %q(不做隐式补后缀)", name)
	}
	return name, nil
}

// normalizeContainerName is the container name gate; its regex matches core's podmanNamePattern verbatim.
func normalizeContainerName(name string) (string, error) {
	if name == "" || !containerNamePattern.MatchString(name) {
		return "", fmt.Errorf("容器名非法: %q(仅允许字母数字与 _ . @ -)", name)
	}
	return name, nil
}
