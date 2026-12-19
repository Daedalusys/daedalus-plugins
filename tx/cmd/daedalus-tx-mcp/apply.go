// apply.go — main flow of tx_apply: classify → dispatch across three tiers → execute / emit pending → audit.
//
// Classification itself is a pure function (buildPreview in preview.go); this file only answers
// "what to do with a verdict": auto runs the transaction directly, confirm first consumes a grant
// (accounting and classification under the same in-process lock), human only emits a pending record
// and executes after a human-written approval arrives. Every rejection returns a machine-readable
// code: clients branch on the code while humans read reason and detail.
package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
	"github.com/Daedalusys/daedalus-sdk/pending"
)

const (
	// toolApply is this tool's name in the audit chain (verbatim match with manifest.tools).
	toolApply = "tx_apply"
	// pendingTTL is the pending-record lifetime: unapproved past expiry it is void and the AI must request again.
	pendingTTL = time.Hour
)

// Rejection codes. Each code maps to a distinct failure premise — collapsing them into a single
// "denied" would leave clients and operators without the "what is missing" signal.
const (
	codeGrantRequired      = "grant_required"
	codeGrantForOtherUser  = "grant_for_other_user"
	codeGrantRevoked       = "grant_revoked"
	codeGrantInvalid       = "grant_invalid"
	codeGrantUnauthorized  = "grant_unauthorized"
	codeGrantExpired       = "grant_expired"
	codeGrantScopeMismatch = "grant_scope_mismatch"
	codeGrantExhausted     = "grant_exhausted"
	codeGrantUsageFailed   = "grant_usage_failed"
	codeApprovalRequired   = "human_approval_required"
	codeApprovalUntrusted  = "approval_untrusted"
	codeApprovalMismatch   = "approval_mismatch"
	codeApprovalStale      = "approval_stale"
	// codeApprovalForOtherUser and codeApprovalConsumed are two distinct rejection premises:
	// the former means "the approval was not for your request", the latter "this approval
	// was already used". One merged code would leave clients unable to tell "who should
	// approve this" from "request a fresh approval".
	codeApprovalForOtherUser = "approval_for_other_user"
	codeApprovalConsumed     = "approval_consumed"
	codePendingWriteFailed   = "pending_write_failed"
	codeTxFailed             = "tx_failed"
)

// applyIn is the input of tx_apply. GrantID only matters on tier 2; Actor is client-asserted
// identity, used only as an audit clue and never in any decision rule.
type applyIn struct {
	Kind         string `json:"kind"`
	Name         string `json:"name"`
	DesiredState string `json:"desired_state"`
	GrantID      string `json:"grant_id"`
	Actor        string `json:"actor"`
}

// applyView is the response on success (including idempotent noop).
type applyView struct {
	TxID       string   `json:"tx_id,omitempty"`
	Tier       string   `json:"tier"`
	Outcome    string   `json:"outcome"`
	GrantID    string   `json:"grant_id,omitempty"`
	PendingID  string   `json:"pending_id,omitempty"`
	Argv       []string `json:"argv,omitempty"`
	Scope      string   `json:"scope"`
	Reason     string   `json:"reason,omitempty"`
	ApprovedBy string   `json:"approved_by,omitempty"`
}

// applyRejection is the rejection surface: error is a machine-readable code, tier/required_scope
// tell clients what to do next, and reason/detail are for humans. Tier-3 rejections also carry
// pending_id and argv.
type applyRejection struct {
	Error         string   `json:"error"`
	Tier          string   `json:"tier,omitempty"`
	RequiredScope []string `json:"required_scope,omitempty"`
	PendingID     string   `json:"pending_id,omitempty"`
	Argv          []string `json:"argv,omitempty"`
	// ArgvSHA256 is the fingerprint of the argv awaiting approval: the human copies it into
	// daedalus-tx approve --expect-sha256 so the approval binds to the exact command they reviewed.
	ArgvSHA256 string `json:"argv_sha256,omitempty"`
	// AvailableGrants returns "which grants you can actually use": the grant directory is
	// invisible to the agent, so a usable grant whose id a human had to copy is as good as absent.
	AvailableGrants []grantBrief `json:"available_grants,omitempty"`
	Reason          string       `json:"reason"`
	Detail          string       `json:"detail,omitempty"`
}

// txApply is the full classification and execution of one controlled change. Auditing is written
// here in one place: execution, idempotent noop, rejection, and failure all must leave evidence
// carrying a tier.
func txApply(cfg *autonomy.Config, in applyIn) (applyView, *applyRejection) {
	args := baseAuditArgs(in)

	unit, serr := preparePreview(previewIn{Kind: in.Kind, Name: in.Name, DesiredState: in.DesiredState})
	if serr != nil {
		rej := &applyRejection{Error: serr.Error, Reason: serr.Detail}
		args["error"] = serr.Error
		recordAudit(toolApply, "denied", args, nil)
		return applyView{}, rej
	}

	// Attributes are re-observed on every apply: a verdict from issuance time does not count.
	// Read-only observation is selected per kind: service → service-observe, task → task-observe,
	// container → container-observe; not found ⇒ known=false ⇒ unknown-attribute gate ⇒ strictest tier.
	obs := observeForKind(in.Kind, unit)
	view, serr := buildPreview(in.Kind, in.DesiredState, unit, domainUser, cfg, obs)
	if serr != nil {
		rej := &applyRejection{Error: serr.Error, Reason: serr.Detail}
		args["error"] = serr.Error
		recordAudit(toolApply, "denied", args, nil)
		return applyView{}, rej
	}
	args["tier"] = view.Tier
	args["scope"] = view.Scope
	args["decision_path"] = []string{view.Reason}

	// The two transaction keys must come from the same source as the "argv to be approved":
	// from here down, target name and desired state come from parsing argv, not from the
	// request literals — otherwise editing the verb table approves one command while executing
	// another action.
	intent, ok := intentFromArgv(in.Kind, view.Argv)
	if !ok {
		args["error"] = codeTxFailed
		recordAudit(toolApply, "denied", args, nil)
		return applyView{}, &applyRejection{
			Error:  codeTxFailed,
			Tier:   view.Tier,
			Reason: "待执行 argv 与事务两键对不上,拒绝执行",
			Detail: fmt.Sprintf("argv=%v", view.Argv),
		}
	}
	view.Name = intent.Name
	view.DesiredState = intent.DesiredState
	args["name"] = intent.Name
	args["desired_state"] = intent.DesiredState

	// Idempotency precedes tier dispatch: when nothing changes there is no action to authorize.
	if alreadyInDesiredState(view.DesiredState, obs) {
		recordAudit(toolApply, "noop", args, nil)
		return applyView{
			Tier:    view.Tier,
			Outcome: "noop",
			Scope:   view.Scope,
			Argv:    view.Argv,
			Reason:  "desired_state 已在位",
		}, nil
	}

	switch autonomy.Tier(view.Tier) {
	case autonomy.TierAuto:
		return runTransaction(view, args)
	case autonomy.TierConfirm:
		return runWithGrant(cfg, in, view, args)
	default:
		return runHuman(in, view, args)
	}
}

// runTransaction performs the change: begin → propose → apply, reporting any failed step faithfully.
//
// propose's two keys (name + desired_state) are parsed from the **approved argv**, never copied
// from the request: approval and execution must be two spellings of the same thing, or editing
// the verb table would approve a different action. If parsing fails, reject — never guess, and
// never fall back to the request's desired state.
func runTransaction(view previewView, args map[string]any) (applyView, *applyRejection) {
	intent, ok := intentFromArgv(view.Kind, view.Argv)
	if !ok {
		return deny(args, &applyRejection{
			Error:  codeTxFailed,
			Tier:   view.Tier,
			Reason: "待执行 argv 与事务两键对不上,拒绝执行",
			Detail: fmt.Sprintf("argv=%v", view.Argv),
		})
	}
	spec, ok := lookupKind(intent.Kind)
	if !ok {
		return deny(args, &applyRejection{
			Error:  codeTxFailed,
			Tier:   view.Tier,
			Reason: "事务目标 kind 不在支持范围内,拒绝执行",
			Detail: fmt.Sprintf("kind=%q", intent.Kind),
		})
	}
	txID, err := runSetTransaction(spec.Adapter, intent.Name, intent.DesiredState)
	if err != nil {
		// A successful begin leaves a journal on disk: the tx id must reach the audit record and
		// rejection body, otherwise the failed call and the orphan transaction share no clue.
		detail := shortErrText(err)
		if txID != "" {
			args["tx_id"] = txID
			detail += "(tx_id=" + txID + ")"
		}
		args["error"] = shortErrText(err)
		recordAudit(toolApply, "error", args, err)
		return applyView{}, &applyRejection{
			Error:  codeTxFailed,
			Tier:   view.Tier,
			Reason: "执行失败,事务未完成",
			Detail: detail,
		}
	}
	args["tx_id"] = txID
	recordAudit(toolApply, "success", args, nil)
	return applyView{
		TxID:    txID,
		Tier:    view.Tier,
		Outcome: "applied",
		Scope:   view.Scope,
		Argv:    view.Argv,
	}, nil
}

// runWithGrant is tier 2: a grant is necessary, and validation plus accounting happen on the consuming side.
func runWithGrant(cfg *autonomy.Config, in applyIn, view previewView, args map[string]any) (applyView, *applyRejection) {
	if in.GrantID == "" {
		rej := &applyRejection{
			Error:         codeGrantRequired,
			Tier:          view.Tier,
			RequiredScope: requiredScope(view),
			Reason:        "需要授权条子",
			Detail: fmt.Sprintf("请让有权签发的人执行 daedalus-tx grant add --for %s --scope %s,然后把条子 id 作为 grant_id 传入",
				grantForTarget(), strings.Join(requiredScope(view), " ")),
		}
		attachAvailableGrants(rej)
		return deny(args, rej)
	}
	// Audit records only the grant id: the grant's note and self-reported fields never enter the chain.
	args["grant_id"] = in.GrantID

	scope, err := autonomy.ParseScope(view.Scope)
	if err != nil {
		return deny(args, &applyRejection{
			Error:  codeTxFailed,
			Tier:   view.Tier,
			Reason: "内部作用域不可解析",
			Detail: err.Error(),
		})
	}
	if rej := consumeGrant(cfg, in.GrantID, scope, time.Now()); rej != nil {
		rej.Tier = view.Tier
		// A grant was passed but is not for you: also tell the caller which grant to use instead.
		if rej.Error == codeGrantForOtherUser {
			attachAvailableGrants(rej)
		}
		return deny(args, rej)
	}

	// Grant passed ⇒ accounting is complete; accounting precedes execution. The execution result decides outcome.
	result, rej := runTransaction(view, args)
	if rej == nil {
		result.GrantID = in.GrantID
	}
	return result, rej
}

// runHuman is tier 3: a grant is not permission; it only emits a pending record until a human approves the same argv.
func runHuman(in applyIn, view previewView, args map[string]any) (applyView, *applyRejection) {
	pendingID := pending.DeriveID(in.Kind, view.Name, view.DesiredState, view.Scope, executorUID)
	args["pending_id"] = pendingID

	status, approval, err := loadApproval(pendingID, view.Argv, time.Now())
	switch status {
	case approvalUntrusted:
		// A directory/record swapped after review must be rejected, not treated as "no approval".
		return deny(args, &applyRejection{
			Error:  codeApprovalUntrusted,
			Tier:   view.Tier,
			Reason: "批准记录不可信,拒绝执行",
			Detail: shortErrText(err),
		})
	case approvalMismatched:
		return deny(args, &applyRejection{
			Error:  codeApprovalMismatch,
			Tier:   view.Tier,
			Reason: "批准的不是这一条 argv(参数变了就是新动作)",
			Detail: "批准记录里的 argv_sha256 与本次将执行的 argv 不一致,请重新申请待办并重新批准",
		})
	case approvalStale:
		// An expired approval is not "no approval": emitting a fresh pending record would erase
		// the fact a human already approved, and expiration must stay visible — hence a separate
		// code requiring a new request and a new approval.
		return deny(args, &applyRejection{
			Error:  codeApprovalStale,
			Tier:   view.Tier,
			Reason: "批准已过新鲜度窗口,拒绝执行",
			Detail: shortErrText(err),
		})
	case approvalForOtherUser:
		// The approval record exists but is not for this request: do not execute, and do not
		// degenerate into "emit a new pending" — that would quietly turn "someone else's request
		// was approved" into "you have not requested yet".
		return deny(args, &applyRejection{
			Error:  codeApprovalForOtherUser,
			Tier:   view.Tier,
			Reason: "这份批准不是批给你的,拒绝执行",
			Detail: shortErrText(err),
		})
	case approvalTrusted:
		args["approved_by"] = approval.ApprovedBy
		// Claiming burns it: once the mark is on disk the approval is unusable. There is
		// deliberately no "release on execution failure" compensation — releasing would turn
		// "one-shot" back into "unlimited within the window", while the human approved this
		// one action once; on failure the human must approve again.
		if err := claimApproval(pendingID); err != nil {
			if errors.Is(err, errApprovalConsumed) {
				return deny(args, &applyRejection{
					Error:  codeApprovalConsumed,
					Tier:   view.Tier,
					Reason: "这份批准已经用过了,需要人重新批准",
					Detail: shortErrText(err),
				})
			}
			// Cannot claim (consumption dir unavailable) ⇒ one-shot cannot be guaranteed, so reject execution.
			return deny(args, &applyRejection{
				Error:  codeTxFailed,
				Tier:   view.Tier,
				Reason: "无法标记这份批准为已消费,拒绝执行",
				Detail: shortErrText(err),
			})
		}
		result, rej := runTransaction(view, args)
		if rej == nil {
			result.PendingID = pendingID
			result.ApprovedBy = approval.ApprovedBy
		}
		return result, rej
	}

	// No approval record ⇒ emit a new pending record (same id overwrites, refreshing expiry).
	now := time.Now()
	if err := writePending(pending.Pending{
		ID:           pendingID,
		Kind:         in.Kind,
		Name:         view.Name,
		DesiredState: view.DesiredState,
		Argv:         view.Argv,
		Scope:        view.Scope,
		Reason:       "tier=human (" + view.Reason + ")",
		CreatedAt:    now,
		ExpiresAt:    now.Add(pendingTTL),
	}); err != nil {
		return deny(args, &applyRejection{
			Error:  codePendingWriteFailed,
			Tier:   view.Tier,
			Reason: "待办写入失败,无法申请批准",
			Detail: shortErrText(err),
		})
	}
	// Emitting a pending record is not a rejection: the audit faithfully records proposed (no error, not executed), keeping the evidence chain coherent.
	recordAudit(toolApply, "proposed", args, nil)
	return applyView{}, &applyRejection{
		Error:      codeApprovalRequired,
		Tier:       view.Tier,
		PendingID:  pendingID,
		Argv:       view.Argv,
		ArgvSHA256: pending.ArgvSHA256(view.Argv),
		Reason:     "需要人批准",
		Detail: fmt.Sprintf("待办 %s 已生成;人执行 daedalus-tx approve %s --expect-sha256 %s 后重新调用本工具",
			pendingID, pendingID, pending.ArgvSHA256(view.Argv)),
	}
}

// deny records the denied audit entry and returns the rejection unchanged: audit and response must state the same fact.
func deny(args map[string]any, rej *applyRejection) (applyView, *applyRejection) {
	args["error"] = rej.Error
	recordAudit(toolApply, "denied", args, nil)
	return applyView{}, rej
}

// attachAvailableGrants attaches "which grants you can actually use" to the rejection.
// If enumeration fails, omit it: better to lose a clue than to turn the rejection itself
// into a different error through attached information.
func attachAvailableGrants(rej *applyRejection) {
	usable, _, err := listUsableGrants()
	if err != nil || len(usable) == 0 {
		return
	}
	rej.AvailableGrants = usable
}

// grantForTarget is the --for value in issuance advice: when the account name cannot be
// resolved, fall back to a placeholder so the text stays copy-pasteable (an empty value
// would read as a broken sentence).
func grantForTarget() string {
	if executorName == "" {
		return "<你的用户名>"
	}
	return executorName
}

// alreadyInDesiredState decides "no change to make". Accepts only three combinations with no
// intermediate state: started and already running, enabled and already enabled, disabled and
// already disabled. stopped is not idempotent — stopping a failed unit clears its failed state,
// which is not a noop; restarted always has a disruption side effect and cannot be skipped.
func alreadyInDesiredState(desiredState string, obs observation) bool {
	if !obs.known {
		return false
	}
	switch desiredState {
	case "started":
		return obs.running
	case "enabled":
		return obs.enabled
	case "disabled":
		return !obs.enabled
	default:
		return false
	}
}

// requiredScope guarantees the rejection always carries a non-empty scope list: an empty array reads to clients as "nothing required".
func requiredScope(view previewView) []string {
	if len(view.RequiredScope) != 0 {
		return view.RequiredScope
	}
	return []string{view.Scope}
}

// baseAuditArgs is the stable skeleton of audit args: all keys present (values may be empty),
// rejections and successes share the same shape, so downstream consumes fixed fields without
// guessing which key a call omitted.
func baseAuditArgs(in applyIn) map[string]any {
	return map[string]any{
		"kind":          in.Kind,
		"name":          in.Name,
		"desired_state": in.DesiredState,
		"tier":          "",
		"grant_id":      "",
		"tx_id":         "",
		"decision_path": []string{},
		"actor":         in.Actor,
	}
}
