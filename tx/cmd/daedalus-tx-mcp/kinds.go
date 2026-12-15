// kinds.go —— kind 描述表:适配器、动词表、名称门、作用域与 argv 的唯一事实源。
//
// preview / apply / rollback 三个面都从这里取事实;表外 kind 或表外期望状态一律
// 拒绝,名称门不做任何隐式补后缀(补了就会"观测 A、实际改 B")。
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

// containerNamePattern 逐字照抄 core 的 podmanNamePattern:两处门必须一致,
// 否则插件放行、core 才拒。首字符类排除 - 与 .(argv 注入与隐藏文件语义)。
var containerNamePattern = regexp.MustCompile(`^[A-Za-z0-9_@][A-Za-z0-9_.@-]*$`)

// kindSpec 描述一种受控变更对象:适配器、作用域运行时/域、期望状态→动作表、
// 名称门、argv 组装与 argv 反解。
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

// scope 按 kind 的运行时与域组装作用域。域只挂在 systemd 上:container 的
// Domain 为空,输出三段串(带域会让 autonomy.ParseScope 直接失败)。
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
	// absent 的作用域动作是 remove(autonomy 词表),podman 实际子命令是 rm --force。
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

// lookupKind 按 kind 取描述;未知 kind(含 package/policy)返回 false。
func lookupKind(kind string) (kindSpec, bool) {
	for _, spec := range kindSpecs {
		if spec.Kind == kind {
			return spec, true
		}
	}
	return kindSpec{}, false
}

// kindForAdapter 按适配器取描述(回滚面用):journal 里只记适配器名。
func kindForAdapter(adapter string) (kindSpec, bool) {
	for _, spec := range kindSpecs {
		if spec.Adapter == adapter {
			return spec, true
		}
	}
	return kindSpec{}, false
}

// verbForDesiredState 把期望状态翻成 systemctl 动词;表外一律不认。
func verbForDesiredState(desiredState string) (string, bool) {
	verb, ok := serviceKindVerbs[desiredState]
	return verb, ok
}

// desiredStateForVerb 把 systemctl 动词翻回期望状态。执行侧从"被批准的 argv"
// 反解意图时走这条路,与 verbForDesiredState 互为逆运算。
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

// serviceSetIntent 是"被批准的 argv"反解出来的执行意图:单元名 + 期望状态。
type serviceSetIntent struct {
	unit         string
	desiredState string
}

// serviceSetIntentFromArgv 从待执行的 argv 反解出 service.set 的两键。
//
// 这是"批准"与"执行"的结构性绑定点:人批准的是 argv,事务走的是两键,
// 两者若各算各的,改一处就会批准另一个动作。这里只认用户域形态
// (systemctl --user <verb> <unit>),反解不出就返回 false —— 调用方必须
// fail-closed,绝不退回请求里的 desired_state。
func serviceSetIntentFromArgv(argv []string) (serviceSetIntent, bool) {
	name, desiredState, ok := serviceKindSpec.Intent(argv)
	if !ok {
		return serviceSetIntent{}, false
	}
	return serviceSetIntent{unit: name, desiredState: desiredState}, true
}

// normalizeTimerName 是 task 名称门:必须显式以 .timer 结尾,原样回显。
//
// core 的 normalizeTimerName 会隐式补 .timer;插件这里不能跟着补 —— 观测、提议、
// 执行必须吃同一个字符串,隐式补后缀就会变成"观测 A、实际改 B"。
func normalizeTimerName(name string) (string, error) {
	if name == "" || !unitNamePattern.MatchString(name) {
		return "", fmt.Errorf("timer 名非法: %q(仅允许字母数字与 _ . @ -)", name)
	}
	if !strings.HasSuffix(name, ".timer") {
		return "", fmt.Errorf("task 只接受 .timer 名称: %q(不做隐式补后缀)", name)
	}
	return name, nil
}

// normalizeContainerName 是容器名门,正则与 core 的 podmanNamePattern 逐字一致。
func normalizeContainerName(name string) (string, error) {
	if name == "" || !containerNamePattern.MatchString(name) {
		return "", fmt.Errorf("容器名非法: %q(仅允许字母数字与 _ . @ -)", name)
	}
	return name, nil
}
