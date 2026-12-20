// tools.go — registration of the seven tools. Tool names match manifest.tools verbatim (the
// 76 script cross-checks manifest ↔ binary tools/list at build time; drift fails the build).
//
// tx_preview / tx_apply are classification and execution, tx_status / tx_list / tx_pending /
// tx_grants are read-only, tx_rollback is "reclassify then execute" — all seven are fixed up
// front so the contract clients see does not drift with implementation progress.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
	"github.com/Daedalusys/daedalus-sdk/version"
)

func newServer(cfg *autonomy.Config) *mcp.Server {
	// Grant usage is folded once at process startup: decisions then use memory counts, not
	// re-reading the append-only log each time. Fold failure only logs to stderr — tier 2 will
	// fail closed on consumption and read-only tools are unaffected.
	if err := grantUsage.load(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: 条子用量折叠失败(第二档将 fail-closed): %v\n", serverName, err)
	}
	server := mcp.NewServer(&mcp.Implementation{Name: serverName, Version: version.Version}, nil)

	// go-sdk's DestructiveHint/OpenWorldHint are *bool without an exported address helper;
	// take addresses of locals, matching the family's observed shape.
	notDestructive := false
	destructive := true
	closedWorld := false
	readOnlyAnnotations := &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: &notDestructive,
		IdempotentHint:  true,
		OpenWorldHint:   &closedWorld,
	}
	// Write-surface tools are honestly marked destructive: even as a placeholder in this phase, annotations set client expectations up front.
	writeAnnotations := &mcp.ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: &destructive,
		IdempotentHint:  false,
		OpenWorldHint:   &closedWorld,
	}

	mcp.AddTool(server, &mcp.Tool{
		Name: "tx_preview",
		Description: "只读预览一次受控变更:判定档位(auto/confirm/human)、命中的规则来源、" +
			"所需作用域、将执行的 argv 与机器自动查的属性快照。零副作用(只读观测,不建事务、不落盘)。\n\n" +
			"支持三种 kind:service(systemd 单元)、task(systemd user 域 timer)、container(rootless podman 容器)。\n" +
			"task 与 container 各有自己的只读观测(task-observe / container-observe):查不到 ⇒ 属性未知 ⇒ 落 human 档;\n" +
			"task.absent 与 container.present 不在 MCP 面(复合路径/空动词没有可如实描述的 argv)。\n\n" +
			"参数:\n    kind: 对象类型,service|task|container。\n" +
			"    name: service 必须以 .service 结尾;task 必须以 .timer 结尾;container 是容器名(都不做隐式补后缀)。\n" +
			"    desired_state: service=started/stopped/restarted/enabled/disabled;" +
			"task=enabled/disabled;container=started/stopped/absent。\n\n" +
			"返回:\n    {kind,name,desired_state,adapter,scope,tier,reason,required_scope[],argv[],attributes{domain,high_risk,enabled,running,known}}。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				// Do not use enum to block kind/action at the schema layer: the design requires
				// rejections to return unified structured reasons (unsupported_kind /
				// unsupported_desired_state), rather than client-specific schema validation messages.
				"kind":          {Type: "string", Description: "对象类型:service|task|container。"},
				"name":          {Type: "string", Description: "目标名:service 以 .service 结尾;task 以 .timer 结尾;container 用容器名字符集(不做隐式补后缀)。"},
				"desired_state": {Type: "string", Description: "期望状态:service=started/stopped/restarted/enabled/disabled;task=enabled/disabled;container=started/stopped/absent。"},
			},
			Required: []string{"kind", "name", "desired_state"},
		},
		Annotations: readOnlyAnnotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, in previewIn) (*mcp.CallToolResult, any, error) {
		unit, serr := preparePreview(in)
		if serr != nil {
			return errorResult(serr), nil, nil
		}
		// v1 addresses only the systemd user domain: the service.set adapter argv always carries
		// --user, and service-observe also reads only the user domain; the system domain cannot be
		// observed and naturally lands in tier 3.
		//
		// Read-only observation is selected per kind: service → service-observe, task → task-observe,
		// container → container-observe; not found ⇒ known=false ⇒ unknown-attribute gate ⇒ strictest tier.
		obs := observeForKind(in.Kind, unit)
		view, serr := buildPreview(in.Kind, in.DesiredState, unit, domainUser, cfg, obs)
		if serr != nil {
			return errorResult(serr), nil, nil
		}
		return jsonResult(view), nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name: "tx_apply",
		Description: "按档位执行一次受控变更:auto 直接走事务(daedalus-tx begin/propose/apply);" +
			"confirm 只认匹配作用域的有效条子(先记账再执行);human 只出一份待办," +
			"人批准同一份 argv 后再调用才执行。\n\n" +
			"幂等:期望状态已在位 ⇒ outcome=noop,不建事务。\n" +
			"注意:同一台机器只应运行一个 daedalus-tx-mcp 实例 —— 条子单次性靠进程内\n" +
			"计数与互斥锁兜住,多实例并发会各记各的账。\n" +
			"条子的 max_uses 是速率限制,不是安全边界 —— 能写用量账本的用户可以少记。\n" +
			"真正的边界是作用域 + 条子 TTL + 签发者上限。\n" +
			"人批准同样有新鲜度:approved_at + 批准窗口(默认 1 小时)之内才有效,\n" +
			"过期返回 approval_stale,必须重新申请、重新批准。\n" +
			"批准还是一次性的:用掉之后这份批准就作废(执行失败也一样,失败要人重新批),\n" +
			"再用会返回 approval_consumed。批准记录里带着请求者,只对申请这条待办的那位执行者\n" +
			"生效;别人拿着它不是批给你的(approval_for_other_user)。\n\n" +
			"支持三种 kind:service(systemd 单元)、task(systemd user 域 timer)、container(rootless podman 容器)。\n" +
			"task 与 container 各有自己的只读观测(task-observe / container-observe):查不到 ⇒ 属性未知 ⇒ 落 human 档(每次需人批准)。\n" +
			"task/container 事务的回滚一律整笔拒绝(按 kind 判定,与档位无关):MCP 的 tx_rollback 不回滚它们," +
			"须由人执行 `daedalus-tx rollback <tx-id>`。\n" +
			"task.absent 与 container.present 不在 MCP 面。\n\n" +
			"参数:\n    kind: 对象类型,service|task|container。\n" +
			"    name: service 必须以 .service 结尾;task 必须以 .timer 结尾;container 是容器名(都不做隐式补后缀)。\n" +
			"    desired_state: service=started/stopped/restarted/enabled/disabled;" +
			"task=enabled/disabled;container=started/stopped/absent。\n" +
			"    grant_id: 可选,第二档所需的条子 id(条子文件在 /run/daedalus/grants)。\n" +
			"    actor: 可选,客户端自报身份,只作审计线索,不参与判定。\n\n" +
			"返回(成功):{tx_id,tier,outcome:\"applied|noop\",grant_id?,pending_id?,approved_by?}。\n" +
			"返回(拒绝):{error,tier,required_scope?,pending_id?,argv?,argv_sha256?,available_grants?,reason,detail?} —— " +
			"error 是机器可读码:grant_required/grant_for_other_user/grant_expired/grant_exhausted/" +
			"grant_scope_mismatch/grant_revoked/grant_unauthorized/grant_invalid/grant_usage_failed/" +
			"human_approval_required/approval_untrusted/approval_mismatch/approval_stale/" +
			"approval_for_other_user/approval_consumed/pending_write_failed/tx_failed。\n" +
			"available_grants 是「你手上其实能用哪些条子」:grant_required 与 grant_for_other_user\n" +
			"会回带它,不必再猜该传哪个 id。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"kind":          {Type: "string", Description: "对象类型:service|task|container。"},
				"name":          {Type: "string", Description: "目标名:service 以 .service 结尾;task 以 .timer 结尾;container 用容器名字符集(不做隐式补后缀)。"},
				"desired_state": {Type: "string", Description: "期望状态:service=started/stopped/restarted/enabled/disabled;task=enabled/disabled;container=started/stopped/absent。"},
				"grant_id":      {Type: "string", Description: "授权条子 id(第二档)。"},
				"actor":         {Type: "string", Description: "客户端自报身份,仅作审计线索。"},
			},
			Required: []string{"kind", "name", "desired_state"},
		},
		Annotations: writeAnnotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, in applyIn) (*mcp.CallToolResult, any, error) {
		view, rej := txApply(cfg, in)
		if rej != nil {
			return rejectionResult(rej), nil, nil
		}
		return jsonResult(view), nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name: "tx_status",
		Description: "按 tx_id 读一条事务 journal 的核心字段(只读):state 是 proposed/applying/applied/" +
			"rolled_back/failed 之一,steps 是逐步的适配器执行记录。\n\n" +
			"参数:\n    tx_id: 16 位小写十六进制事务 ID。\n\n" +
			"返回:{tx_id,state,steps[]}。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"tx_id": {Type: "string", Description: "16 位小写十六进制事务 ID。"},
			},
			Required: []string{"tx_id"},
		},
		Annotations: readOnlyAnnotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, in statusIn) (*mcp.CallToolResult, any, error) {
		view, serr := txStatus(in)
		if serr != nil {
			return errorResult(serr), nil, nil
		}
		return jsonResult(view), nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name: "tx_list",
		Description: "列出最近的事务(只读):直接枚举事务 journal,按时间倒序;limit 省略或为 0 表示全部。\n\n" +
			"参数:\n    limit: 可选,最多返回条数(正整数)。\n\n" +
			"返回:{items:[{tx_id,state,created_at}]}。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"limit": {Type: "integer", Description: "最多返回条数;省略或 0 表示全部。"},
			},
		},
		Annotations: readOnlyAnnotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, in listIn) (*mcp.CallToolResult, any, error) {
		view, serr := txList(in)
		if serr != nil {
			return errorResult(serr), nil, nil
		}
		return jsonResult(view), nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name: "tx_pending",
		Description: "列出等人批准的动作(只读,绝不写待办目录):只列当前执行者自己发起的待办 ——\n" +
			"别人的待办落在各自的 0700 目录里,这里看不到也不该看到。每条含将执行的 argv 与 argv_sha256," +
			"人把指纹抄给 daedalus-tx approve --expect-sha256 才算批准了同一份命令。\n\n" +
			"返回:{items:[{id,kind,name,desired_state,scope,argv[],argv_sha256,reason,created_at,expires_at}]}。",
		InputSchema: &jsonschema.Schema{Type: "object"},
		Annotations: readOnlyAnnotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		view, serr := txPending()
		if serr != nil {
			return errorResult(serr), nil, nil
		}
		return jsonResult(view), nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name: "tx_grants",
		Description: "列出「当前执行者手上能用的授权条子」(只读):只含绑定到本进程身份(euid)的条子," +
			"别人的条子不会出现。过期的条子照列并标 expired(隐藏它们会让人误以为根本没签过)。\n\n" +
			"used/remaining 取自执行者自己的用量账本,与消费时判上限的计数同源。\n" +
			"坏文件不挡清单,单独进 invalid[]。\n\n" +
			"返回:{executor:{uid,name},grants:[{id,scope[],expires_at,max_uses,used,remaining,expired}]," +
			"invalid:[{file,error}]}。",
		InputSchema: &jsonschema.Schema{Type: "object"},
		Annotations: readOnlyAnnotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		view, serr := txGrants()
		if serr != nil {
			return errorResult(serr), nil, nil
		}
		return jsonResult(view), nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name: "tx_rollback",
		Description: "按 tx_id 回滚(写面)。回滚同样走档位判定,不是免票通道:从 journal 的每一步" +
			"重建目标作用域并重新认定属性,任一步落在第三档就整笔拒绝,且不调用 rollback。" +
			"未知适配器或参数无法重建目标时同样 fail-closed。\n" +
			"含 task/container 步的事务一律整笔拒绝(按 kind 判定,与档位无关):MCP 不回滚它们," +
			"须由人执行 `daedalus-tx rollback <tx-id>`。\n\n" +
			"参数:\n    tx_id: 16 位小写十六进制事务 ID。\n\n" +
			"返回(成功):{tx_id,outcome:\"rolled_back\",tier}。\n" +
			"返回(拒绝):{error,tx_id,outcome:\"denied\",tier?,reason,detail?} —— error 是机器可读码:" +
			"invalid_tx_id/tx_failed/nothing_to_rollback/unsupported_rollback_target/rollback_denied。",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"tx_id": {Type: "string", Description: "16 位小写十六进制事务 ID。"},
			},
			Required: []string{"tx_id"},
		},
		Annotations: writeAnnotations,
	}, func(_ context.Context, _ *mcp.CallToolRequest, in rollbackIn) (*mcp.CallToolResult, any, error) {
		view, rej := txRollback(cfg, in)
		if rej != nil {
			return rollbackResult(rej), nil, nil
		}
		return jsonResult(view), nil, nil
	})

	return server
}

// rollbackResult renders a rollback rejection as an isError result: not executing is a
// failure, and clients must not read "rejected" as "rollback completed".
func rollbackResult(rej *rollbackRejection) *mcp.CallToolResult {
	res := jsonResult(rej)
	res.IsError = true
	return res
}

// rejectionResult renders a structured rejection as an isError result: not executing is a
// failure, and clients must not read "a pending was emitted / rejected" as success.
func rejectionResult(rej *applyRejection) *mcp.CallToolResult {
	res := jsonResult(rej)
	res.IsError = true
	return res
}
