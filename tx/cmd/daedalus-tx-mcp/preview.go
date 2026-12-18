// preview.go —— tx_preview 的判定面:入参校验、作用域寻址、属性快照与 argv 组装。
//
// 本文件只做只读观测(按 kind 取:service-observe / task-observe /
// container-observe)与纯判定(autonomy.Classify),不执行任何变更命令 —— 同一输入
// 永远得到同一档位,审计里的 tier 才可复现。
//
// known=true 只解除「属性未知闸门」,实际档位由 autonomy 配置决定(镜像不带
// agent-autonomy.toml ⇒ 出厂预设);观测取不到 ⇒ known=false ⇒ 恒最严档。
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
	// 域只取这两个字面值:Classify 只认字面 "user",其余(含空串、大小写变体)
	// 一律按最严处理,所以构造 Attributes 时必须显式赋值。
	domainUser = "user"
	// system 仅供契约钉桩:第三档提案文本与测试用它证明"system 域无条件人亲手",
	// MCP 面不寻址 system 域。
	domainSystem = "system"
)

// unitNamePattern 与 core 的 service.set 名称门逐字一致:字母数字下划线点 @ 连字符。
// 首字符排除 '-' —— 前导中划线会被 systemctl 当选项解析(argv 注入面在源头即不存在)。
var unitNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.@][A-Za-z0-9_.@-]*$`)

type previewIn struct {
	Kind         string `json:"kind"`
	Name         string `json:"name"`
	DesiredState string `json:"desired_state"`
}

// previewAttributes 是判定时实际喂给 Classify 的属性快照,原样回给客户端,
// 让"为什么是这个档位"可以离线复核。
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

// structuredError 是拒绝面的机器可读形态:客户端按 error 分支,不靠字符串匹配。
type structuredError struct {
	Error  string `json:"error"`
	Detail string `json:"detail,omitempty"`
}

// observation 是档位判定用得上的三个属性;known=false 表示查不到,按最严处理。
type observation struct {
	enabled bool
	running bool
	known   bool
}

// preparePreview 校验入参并返回归一后的目标名。kind、动词集、名称门都按 kind
// 描述表取:表外 kind 与表外期望状态一律结构化拒绝,名称一律原样回显(不补后缀)。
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

// verbList 把某 kind 的期望状态词表列成可读清单(拒绝详情用)。
func verbList(spec kindSpec) []string {
	states := make([]string, 0, len(spec.Verbs))
	for desiredState := range spec.Verbs {
		states = append(states, desiredState)
	}
	sort.Strings(states)
	return states
}

// buildPreview 是纯判定:作用域与属性都由调用方给出。kind 决定作用域形状、
// argv 形态与适配器;属性域恒为 user(域闸门靠它过),Known 由调用方给的观测决定。
//
// domain 只对 service 有意义:system 域只出现在第三档提案里给人看,去掉 --user
// 才是可直接执行的形态。task 恒 user 域,container 的作用域不带域(三段串)。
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
		// 防御直调者:权威入参校验在 tools.go 的入参面,这里只保证判定函数自身
		// 不会拿空动词组装出看起来可执行的 argv。
		return previewView{}, &structuredError{
			Error:  "unsupported_desired_state",
			Detail: fmt.Sprintf("kind=%s 的期望状态词表为 %v,收到 %q", kind, verbList(spec), desiredState),
		}
	}

	scope := spec.scope(verb, name)
	attrs := autonomy.Attributes{
		Domain:  domainUser,
		Enabled: obs.enabled,
		Running: obs.running,
		Known:   obs.known,
	}
	if spec.Kind == kindService {
		// service 是唯一可选域的 kind:system 域只出现在第三档提案里。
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
			// reason==deny 当前等价于"命中危险名单":Classify 只在名单命中处给出
			// deny。这个反推依赖 SDK 的 reason 唯一性,不再成立时须改成显式命中判定。
			HighRisk: decision.Reason == autonomy.ReasonDeny,
			Enabled:  obs.enabled,
			Running:  obs.running,
			Known:    obs.known,
		},
	}, nil
}

// systemctlArgv 组装将执行的 argv。user 域恒带 --user(与 service.set 适配器同域);
// system 域的命令只出现在第三档提案里给人看,去掉 --user 才是可直接执行的形态。
func systemctlArgv(domain, verb, unit string) []string {
	if domain == domainUser {
		return []string{"systemctl", "--user", verb, unit}
	}
	return []string{"systemctl", verb, unit}
}

// normalizeUnitName 是单元名门:只接受 .service 结尾的名字,原样回显。
//
// 不做任何隐式改写:把 foo.timer 补成 foo.timer.service 会造成"观测 A、实际改 B";
// 裸名补 .service 同样是一次改写,而观测命令(service-observe)只认 .service 字面量。
// 三者(观测、propose、systemctl)必须吃同一个字符串,所以补后缀这件事交给调用方。
func normalizeUnitName(name string) (string, error) {
	if name == "" || !unitNamePattern.MatchString(name) {
		return "", fmt.Errorf("单元名非法: %q(仅允许字母数字与 _ . @ -)", name)
	}
	if !strings.HasSuffix(name, ".service") {
		return "", fmt.Errorf("v1 只接受 .service 单元名: %q(不做隐式补后缀)", name)
	}
	return name, nil
}

// observeUnit 调 daedalus-tx service-observe(只读,零副作用)。进程起不来、非零
// 退出、JSON 坏或字段不全都折成 known=false —— 半份观测会被当成完整观测用,
// 缺一个键就可能把"没查到"读成"未启用"。
func observeUnit(unit string) observation {
	stdout, stderrText, rc, err := runTx("service-observe", "--unit", unit)
	if err != nil || rc != 0 {
		reportObserveFailure(unit, "%s: service-observe %s 失败(按查不到处理): rc=%d err=%v stderr=%s\n",
			serverName, unit, rc, err, strings.TrimSpace(stderrText))
		return observation{}
	}
	// 指针字段用来区分"没有这个键"与"值为 false":缺键即半份观测。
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

// observeForKind 按 kind 取只读观测。service 走 service-observe,task 走
// task-observe,container 走 container-observe。观测不到一律 known=false ——
// 「查不到」必须走到档位闸门(最严档),不能乐观假设。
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

// observeTask 调 daedalus-tx task-observe。timer 没有 running 维度 ⇒ running 恒 false;
// autonomy 的降档条件(canDowngrade)只对 action=start 生效,task 的动作是
// enable/disable,不受影响。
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

// observeContainer 调 daedalus-tx container-observe。容器语境下 Attributes.Enabled
// 的对应物是「容器已就位(= exists)」:容器存在才能被 start,已存在且未运行正是
// canDowngrade 认的「已在目标态前一步」。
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

// observeFailureSeen 记住已经告警过的单元:tx_preview 是高频只读调用,同一个
// 查不到的单元每次都刷一行会把 stderr 变成噪声,真实故障反而被淹掉。
// 只记首次,不因后续成功而清除 —— 同一单元反复查不到仍是同一件事。
var (
	observeFailureMu   sync.Mutex
	observeFailureSeen = map[string]bool{}
)

// reportObserveFailure 每个单元只打印第一次失败,其余静默。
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
