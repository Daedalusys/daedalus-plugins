// rollback.go — tx_rollback: reclassify by the target scopes in the journal, then decide
// whether to roll back.
//
// Rollback is not a free pass: a rejected change's rollback may likewise hit high-risk
// objects or unobservable attributes. Scope and attribute snapshots are rebuilt from each
// journal step and Classify is re-run; if any step lands in tier 3 the whole rollback is
// rejected and the rollback subcommand is never called — failure happens before side effects.
//
// Difference from tx_apply: apply needs only one target; rollback's target set comes from
// existing steps, so its verdict takes "the strictest step". Unknown adapter / missing args /
// invalid name all fail closed, never guessing a target or treating "cannot determine" as
// "automatically allowed".
package main

import (
	"encoding/json"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

const (
	// toolRollback is this tool's name in the audit chain (verbatim match with manifest.tools).
	toolRollback = "tx_rollback"
	// codeRollbackDenied: target reclassified as tier 3.
	codeRollbackDenied = "rollback_denied"
	// codeNothingToRollback: the transaction has no step whose scope can be rebuilt.
	codeNothingToRollback = "nothing_to_rollback"
	// codeUnsupportedRollbackTarget: a step adapter/args cannot map to a controlled scope.
	codeUnsupportedRollbackTarget = "unsupported_rollback_target"
)

type rollbackIn struct {
	TxID string `json:"tx_id"`
}

// rollbackView is the response on successful execution.
type rollbackView struct {
	TxID    string `json:"tx_id"`
	Outcome string `json:"outcome"`
	Tier    string `json:"tier"`
}

// rollbackRejection is the rejection surface: outcome is always denied (the contract only
// has rolled_back|denied), error is a machine-readable code, and tier is the reclassified tier.
type rollbackRejection struct {
	Error   string `json:"error"`
	TxID    string `json:"tx_id"`
	Outcome string `json:"outcome"`
	Tier    string `json:"tier,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// rollbackStep is one journal step parsed far enough to resolve its kind; args stay raw
// until the kind gate has passed, so a malformed payload cannot mask a kind rejection.
type rollbackStep struct {
	spec kindSpec
	args json.RawMessage
}

// firstNonServiceStep returns the first step whose kind is not service: task/container
// transactions are rejected as a whole, and a mixed transaction is rejected too (rollback
// acts on all steps and cannot cherry-pick one).
func firstNonServiceStep(steps []rollbackStep) (rollbackStep, bool) {
	for _, step := range steps {
		if step.spec.Kind != kindService {
			return step, true
		}
	}
	return rollbackStep{}, false
}

// txRollback is the full "reclassify → maybe execute" flow. Auditing is written here in one
// place: rejections and successes must leave the same-shaped evidence (tx_id / tier / decision source).
func txRollback(cfg *autonomy.Config, in rollbackIn) (rollbackView, *rollbackRejection) {
	args := map[string]any{
		"tx_id":         in.TxID,
		"tier":          "",
		"scope":         []string{},
		"decision_path": []string{},
	}
	if !txIDPattern.MatchString(in.TxID) {
		return denyRollback(args, &rollbackRejection{
			Error:   codeInvalidTxID,
			TxID:    in.TxID,
			Outcome: "denied",
			Reason:  "事务 ID 形状非法",
			Detail:  "tx_id 必须是 16 位小写十六进制",
		})
	}

	doc, serr := readJournal(in.TxID)
	if serr != nil {
		args["error"] = serr.Error
		recordAudit(toolRollback, "error", args, nil)
		return rollbackView{}, &rollbackRejection{
			Error:   serr.Error,
			TxID:    in.TxID,
			Outcome: "denied",
			Reason:  "读取事务日志失败",
			Detail:  serr.Detail,
		}
	}
	// No steps means no target to classify: reject rather than treat "no targets" as "automatically allowed".
	if len(doc.Steps) == 0 {
		return denyRollback(args, &rollbackRejection{
			Error:   codeNothingToRollback,
			TxID:    in.TxID,
			Outcome: "denied",
			Reason:  "事务没有可回滚的步骤",
		})
	}

	tier := autonomy.TierAuto
	scopes := make([]string, 0, len(doc.Steps))
	reasons := make([]string, 0, len(doc.Steps))
	// The steps are parsed first and gated by kind afterwards: the gate must not depend on an
	// observation result, otherwise it would drift with the observation capability.
	steps := make([]rollbackStep, 0, len(doc.Steps))
	for _, raw := range doc.Steps {
		var step struct {
			Adapter string          `json:"adapter"`
			Args    json.RawMessage `json:"args"`
		}
		if err := json.Unmarshal(raw, &step); err != nil {
			return denyRollback(args, &rollbackRejection{
				Error:   codeUnsupportedRollbackTarget,
				TxID:    in.TxID,
				Outcome: "denied",
				Reason:  "步骤无法解析,无法重建回滚目标",
				Detail:  shortErrText(err),
			})
		}
		// Reverse-lookup the step adapter's kind: unknown adapter fails closed (never guess a target).
		spec, ok := kindForAdapter(step.Adapter)
		if !ok {
			return denyRollback(args, &rollbackRejection{
				Error:   codeUnsupportedRollbackTarget,
				TxID:    in.TxID,
				Outcome: "denied",
				Reason:  "步骤适配器不在本工具可判定的范围内",
				Detail:  "只支持 service.set/task.set/container.set,收到 " + step.Adapter,
			})
		}
		steps = append(steps, rollbackStep{spec: spec, args: step.Args})
	}
	// Kind gate: task/container transactions are never rolled back by this tool, whatever the
	// tier says. The tier is not a stable invariant for them — it moves with the observation
	// capability and the factory presets (task/container landed in tier 3 only because their
	// observation was unavailable), so the kind is the invariant. The gate runs before any
	// observation and before the rollback subcommand: the rejection happens before side effects.
	if step, ok := firstNonServiceStep(steps); ok {
		args["tier"] = string(autonomy.TierHuman)
		return denyRollback(args, &rollbackRejection{
			Error:   codeRollbackDenied,
			TxID:    in.TxID,
			Outcome: "denied",
			Tier:    string(autonomy.TierHuman),
			Reason:  "task/container 事务的回滚只由人执行",
			Detail:  "该事务含 " + step.spec.Kind + " 步(按 kind 整笔拒绝,与档位无关);请由人执行 daedalus-tx rollback " + in.TxID,
		})
	}
	for _, step := range steps {
		var stepArgs setStep
		if err := json.Unmarshal(step.args, &stepArgs); err != nil {
			return denyRollback(args, &rollbackRejection{
				Error:   codeUnsupportedRollbackTarget,
				TxID:    in.TxID,
				Outcome: "denied",
				Reason:  "步骤参数无法解析,无法重建回滚目标",
				Detail:  shortErrText(err),
			})
		}
		// Name gate chosen per kind: each kind has a different name shape (unit/timer/container name).
		name, err := step.spec.Normalize(stepArgs.Name)
		if err != nil {
			return denyRollback(args, &rollbackRejection{
				Error:   codeUnsupportedRollbackTarget,
				TxID:    in.TxID,
				Outcome: "denied",
				Reason:  "步骤目标不是可判定的 " + step.spec.Kind + " 对象",
				Detail:  shortErrText(err),
			})
		}
		// Attributes are re-observed before rollback: the tier at issuance/first execution does not count.
		// Read-only observation is selected per kind: service → service-observe, task → task-observe,
		// container → container-observe; not found ⇒ known=false ⇒ unknown-attribute gate ⇒ strictest tier.
		obs := observeForKind(step.spec.Kind, name)
		view, serr := buildPreview(step.spec.Kind, stepArgs.DesiredState, name, domainUser, cfg, obs)
		if serr != nil {
			return denyRollback(args, &rollbackRejection{
				Error:   codeUnsupportedRollbackTarget,
				TxID:    in.TxID,
				Outcome: "denied",
				Reason:  "步骤目标无法映射成受控作用域",
				Detail:  serr.Detail,
			})
		}
		scopes = append(scopes, view.Scope)
		reasons = append(reasons, view.Reason)
		tier = strictestTier(tier, autonomy.Tier(view.Tier))
	}
	args["tier"] = string(tier)
	args["scope"] = scopes
	args["decision_path"] = reasons

	// If any step lands in tier 3, reject the whole rollback: rollback acts on all steps and cannot cherry-pick.
	if tier == autonomy.TierHuman {
		return denyRollback(args, &rollbackRejection{
			Error:   codeRollbackDenied,
			TxID:    in.TxID,
			Outcome: "denied",
			Tier:    string(tier),
			Reason:  "回滚目标属第三档,回滚不是免票通道",
			Detail:  "该事务至少有一个目标当前判定为人亲手;请由人执行 daedalus-tx rollback " + in.TxID,
		})
	}

	stdout, stderrText, rc, err := runTx("rollback", in.TxID)
	if err != nil {
		args["error"] = codeTxFailed
		recordAudit(toolRollback, "error", args, err)
		return rollbackView{}, &rollbackRejection{
			Error:   codeTxFailed,
			TxID:    in.TxID,
			Outcome: "denied",
			Tier:    string(tier),
			Reason:  "回滚失败,事务可能只回滚了一部分",
			Detail:  shortErrText(err),
		}
	}
	if rc != 0 {
		cause := cliFailure("rollback", rc, stdout, stderrText)
		args["error"] = codeTxFailed
		recordAudit(toolRollback, "error", args, cause)
		return rollbackView{}, &rollbackRejection{
			Error:   codeTxFailed,
			TxID:    in.TxID,
			Outcome: "denied",
			Tier:    string(tier),
			Reason:  "回滚失败,事务可能只回滚了一部分",
			Detail:  shortErrText(cause),
		}
	}
	recordAudit(toolRollback, "success", args, nil)
	return rollbackView{TxID: in.TxID, Outcome: "rolled_back", Tier: string(tier)}, nil
}

// denyRollback records the denied audit entry and returns the rejection unchanged: audit and response state the same fact.
func denyRollback(args map[string]any, rej *rollbackRejection) (rollbackView, *rollbackRejection) {
	args["error"] = rej.Error
	recordAudit(toolRollback, "denied", args, nil)
	return rollbackView{}, rej
}

// strictestTier returns the stricter of two tiers. Tier 3 > tier 2 > tier 1; values outside
// the table are treated as strictest so a future new tier is not silently allowed.
func strictestTier(a, b autonomy.Tier) autonomy.Tier {
	if tierRank(b) > tierRank(a) {
		return b
	}
	return a
}

func tierRank(t autonomy.Tier) int {
	switch t {
	case autonomy.TierAuto:
		return 1
	case autonomy.TierConfirm:
		return 2
	default:
		return 3
	}
}
