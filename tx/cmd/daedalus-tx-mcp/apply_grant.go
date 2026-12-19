// apply_grant.go — tier-2 grant consumption: read the file, determine the issuer from the
// file owner, determine executor ownership, then account for usage before allowing.
//
// The consuming side is the sole authority for validation: the conclusion at issuance time
// does not count; here everything is re-checked against "file owner + issuer allowlist +
// limits + coverage + usage + executor binding". issued_by in the JSON is only a clue.
//
// One-shot use: the SDK offers only "read counts" and "append count" primitives, with no
// atomic check-and-claim, so "fold → decide → account" is serialized by the same process
// mutex. Cross-process concurrency is unsupported: a machine should run only one
// daedalus-tx-mcp instance (multiple instances would keep separate in-memory counts).
//
// Residual semantics: **max_uses is a rate limit, not a security boundary** — a user who
// can write the usage ledger can under-record, and truncating the ledger resets it to zero.
// The real boundaries are scope + TTL + issuer limits.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
	"github.com/Daedalusys/daedalus-sdk/grant"
)

const (
	// defaultGrantsDir is the production location of the grant directory (same constant as the issuance command).
	defaultGrantsDir = "/run/daedalus/grants"
	// envGrantsDir overrides the grant directory (for test isolation); empty means unset.
	envGrantsDir = "DAEDALUS_GRANTS_DIR"
	// maxGrantFileBytes caps a grant file: the directory is group-writable by issuers, and
	// without a cap the consuming side would read whatever size the writer chooses.
	maxGrantFileBytes = 64 << 10
)

// errGrantExhausted distinguishes "uses exhausted" from "accounting failed": the former is a normal rejection, the latter a fault.
var errGrantExhausted = errors.New("条子已用尽")

// The executor identity is the process euid: that is the identity systemctl --user actually
// acts as (the MCP server is a stdio child inheriting the client uid, not a systemd unit user).
// It is a variable so tests can swap identities (a non-root test process cannot create "someone else's file").
var executorUID = uint32(os.Geteuid())

// executorName is for display only (for_user in the grant file, names in rejections and listings).
// All decisions use executorUID: account names can change or be reused, uids do not.
var executorName = lookupUserName(executorUID)

func grantsDir() string {
	if v := os.Getenv(envGrantsDir); v != "" {
		return v
	}
	return defaultGrantsDir
}

// grantPath builds the grant file path. id comes from the client: validate its shape before
// touching the filesystem and confirm the resolved path stays inside the grant directory — a
// single ".." would turn "read a grant" into "read arbitrary JSON".
func grantPath(dir, id string) (string, error) {
	if err := validateGrantID(id); err != nil {
		return "", err
	}
	path := filepath.Join(dir, id+".json")
	if filepath.Dir(path) != filepath.Clean(dir) {
		return "", fmt.Errorf("条子 id %q 非法(解析后逃出条子目录)", id)
	}
	return path, nil
}

// validateGrantID matches the SDK grant-id gate: no path separators, relative markers, or control characters.
func validateGrantID(id string) error {
	switch {
	case id == "":
		return fmt.Errorf("条子 id 为空")
	case len(id) > 128:
		return fmt.Errorf("条子 id 过长(最多 128 字节)")
	case id == "." || id == "..":
		return fmt.Errorf("条子 id 不得是相对路径记号")
	case strings.ContainsAny(id, "/\\\x00"):
		return fmt.Errorf("条子 id 不得含路径分隔符")
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("条子 id 不得含控制字符")
		}
	}
	return nil
}

// consumeGrant performs one grant consumption: read → Parse → executor binding → Authorize →
// Covers → not expired → accounting. Returning nil means "may execute and usage is recorded";
// a rejection means nothing may happen.
func consumeGrant(cfg *autonomy.Config, grantID string, scope autonomy.Scope, now time.Time) *applyRejection {
	path, err := grantPath(grantsDir(), grantID)
	if err != nil {
		return &applyRejection{Error: codeGrantInvalid, Reason: "条子 id 非法", Detail: err.Error()}
	}

	ownerUID, ownerName, data, err := readGrantFile(path)
	if errors.Is(err, os.ErrNotExist) {
		// Revocation = deleting the file: this must get a different reason than "no grant supplied".
		return &applyRejection{
			Error:  codeGrantRevoked,
			Reason: "条子不存在(可能已被撤销)",
			Detail: fmt.Sprintf("条子 %s 的文件不在条子目录里", grantID),
		}
	}
	if err != nil {
		return &applyRejection{Error: codeGrantInvalid, Reason: "条子文件不可读", Detail: shortErrText(err)}
	}

	g, err := grant.Parse(data)
	if err != nil {
		return &applyRejection{Error: codeGrantInvalid, Reason: "条子文件无法解析", Detail: shortErrText(err)}
	}
	// Filename and content id differ: the two sources of truth disagree, so do not trust either.
	if g.ID != grantID {
		return &applyRejection{
			Error:  codeGrantInvalid,
			Reason: "条子文件内容与 id 不一致",
			Detail: fmt.Sprintf("文件名 id=%q, 文件内 id=%q", grantID, g.ID),
		}
	}

	// Answer "is this related to me" before "is it valid": someone else's expired grant
	// should report "not for you" rather than leak validity details of another user's grant
	// to an unauthorized caller.
	if err := grant.BindExecutor(g, ownerUID, ownerName, executorUID, executorName); err != nil {
		return &applyRejection{Error: codeGrantForOtherUser, Reason: "条子不是给你的", Detail: err.Error()}
	}

	if err := grant.Authorize(cfg, g, ownerUID, ownerName, now); err != nil {
		return authorizeRejection(g, now, err)
	}
	if !g.Covers(scope) {
		return &applyRejection{
			Error:         codeGrantScopeMismatch,
			Reason:        "条子作用域不覆盖本次动作",
			RequiredScope: []string{scope.String()},
			Detail:        "条子签的是别的动作或别的对象;参数变了就是新动作,需要重新签发",
		}
	}
	// Authorize already checked expiry; check explicitly again so a future ordering change
	// in Authorize cannot silently let an expired grant through.
	if g.Expired(now) {
		return &applyRejection{Error: codeGrantExpired, Reason: "条子已过期", Detail: "请重新签发"}
	}

	if err := grantUsage.consume(grantID, g.MaxUses, now); err != nil {
		if errors.Is(err, errGrantExhausted) {
			return &applyRejection{
				Error:  codeGrantExhausted,
				Reason: "条子已用尽",
				Detail: fmt.Sprintf("该条子已用满 %d 次;需要新条子", g.MaxUses),
			}
		}
		// No record, no execution: executing before recording would make a grant infinitely usable.
		return &applyRejection{Error: codeGrantUsageFailed, Reason: "条子用量记账失败,拒绝执行", Detail: shortErrText(err)}
	}
	return nil
}

// authorizeRejection translates an Authorize failure into a distinguishable reason. Authorize
// exposes no sentinel errors, so re-evaluate in its own gate order (global limits → expiry → issuer).
func authorizeRejection(g *grant.Grant, now time.Time, cause error) *applyRejection {
	switch {
	case g.MaxUses > grant.GlobalMaxUses:
		return &applyRejection{Error: codeGrantInvalid, Reason: "条子次数超过全局上限", Detail: shortErrText(cause)}
	case g.ExpiresAt.Sub(now) > grant.GlobalMaxTTL:
		return &applyRejection{Error: codeGrantInvalid, Reason: "条子有效期超过全局上限", Detail: shortErrText(cause)}
	case g.Expired(now):
		return &applyRejection{Error: codeGrantExpired, Reason: "条子已过期", Detail: "请重新签发"}
	default:
		return &applyRejection{Error: codeGrantUnauthorized, Reason: "条子无效:签发者无权签这个范围/时长/次数", Detail: shortErrText(cause)}
	}
}

// readGrantFile reads a grant file and resolves the authoritative issuing identity (the file owner).
// Use Lstat + O_NOFOLLOW: the grant directory is group-writable by issuers, so one symlink could
// swap the "owner" to the link target's owner and bypass the issuer allowlist.
func readGrantFile(path string) (ownerUID uint32, ownerName string, data []byte, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, "", nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return 0, "", nil, fmt.Errorf("条子文件 %s 是符号链接,拒绝", path)
	}
	if !fi.Mode().IsRegular() {
		return 0, "", nil, fmt.Errorf("条子路径 %s 不是普通文件", path)
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, "", nil, fmt.Errorf("无法判定条子文件 %s 的属主", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, "", nil, err
	}
	defer f.Close()
	// Re-stat after opening: the file could be swapped between Lstat and Open, and the owner is
	// what issuer validation relies on. A mismatch means "swapped", so treat it as invalid.
	opened, err := f.Stat()
	if err != nil {
		return 0, "", nil, fmt.Errorf("读取条子文件 %s 的属主失败: %v", path, err)
	}
	openedStat, ok := opened.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, "", nil, fmt.Errorf("无法判定条子文件 %s 的属主", path)
	}
	if openedStat.Uid != stat.Uid {
		return 0, "", nil, fmt.Errorf("条子文件 %s 在读取前被换掉(属主 %d ≠ %d),拒绝", path, openedStat.Uid, stat.Uid)
	}
	data, err = readCappedReader(f, maxGrantFileBytes)
	if err != nil {
		return 0, "", nil, err
	}
	return stat.Uid, lookupUserName(stat.Uid), data, nil
}

// lookupUserName resolves a uid to an account name (the issuer allowlist is configured by name).
// On failure return "": Authorize treats an empty name as not in the allowlist, i.e. fail-closed.
func lookupUserName(uid uint32) string {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil || u == nil {
		return ""
	}
	return u.Username
}

// usageLedger is the in-process view of grant usage: on first consumption it folds the
// append-only log into counts, then decides from memory counts. "Decide + account" happens
// under the same lock — RecordUse's flock alone cannot stop two requests from reading the
// same old count.
//
// The ledger belongs to **the recorder** (the executor), not the issuer: with one shared
// file per node, the first creator owns it and the second user cannot open it ⇒ accounting
// fails ⇒ their tier 2 is permanently unusable.
type usageLedger struct {
	mu     sync.Mutex
	loaded bool
	path   string
	counts map[string]int
}

// grantUsage is the process-level ledger. Tests swap in an empty ledger via newUsageLedger() for isolation.
var grantUsage = newUsageLedger()

func newUsageLedger() *usageLedger {
	return &usageLedger{counts: map[string]int{}}
}

// consume performs "fold → decide → account → increment" under the lock. Accounting failure
// rejects this call and leaves the in-memory count unchanged (the next call still retries
// accounting; one failure does not permanently consume a use).
func (l *usageLedger) consume(grantID string, maxUses int, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := l.loadLocked(); err != nil {
		return err
	}
	if l.counts[grantID] >= maxUses {
		return errGrantExhausted
	}
	if err := grant.RecordUse(l.path, grantID, now); err != nil {
		return fmt.Errorf("写入用量记账失败: %w", err)
	}
	l.counts[grantID]++
	return nil
}

// load folds the append-only log into memory: called once at server startup, then decisions use
// memory counts. A fold failure does not refuse startup (tiers 1 and 3 still work on the write
// path), but makes tier 2 fail-closed: when counts are untrustworthy, better to reject than
// treat "unknown uses" as "zero uses".
func (l *usageLedger) load() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.loadLocked()
}

// snapshot returns a copy of the current executor's ledger counts (for read-only tools).
// It shares the same folded result as decisions: used/remaining shown in listings must match
// the counts actually used to check limits during consumption; reading another file would
// produce two sets of numbers.
func (l *usageLedger) snapshot() (map[string]int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.loadLocked(); err != nil {
		return nil, err
	}
	counts := make(map[string]int, len(l.counts))
	for id, n := range l.counts {
		counts[id] = n
	}
	return counts, nil
}

// loadLocked is the fold itself (caller holds the lock): set loaded only on success, leaving failures for retry.
func (l *usageLedger) loadLocked() error {
	if l.loaded {
		return nil
	}
	// Ledgers are per-executor files: read the one belonging to "the recorder", otherwise
	// displayed usage and decision counts would belong to two different people.
	path, err := grant.UsageLogPathFor(executorUID)
	if err != nil {
		return fmt.Errorf("解析用量日志路径失败: %w", err)
	}
	// A usage ledger under the user's HOME ⇒ fail-closed. That file is owned by the user
	// running the MCP server, who can truncate it and reconnect to reset max_uses to zero
	// (resettable across restarts).
	if err := rejectUsageUnderHome(path); err != nil {
		return err
	}
	counts, err := grant.UsedCounts(path)
	if err != nil {
		return fmt.Errorf("折叠用量记账失败: %w", err)
	}
	l.path = path
	l.counts = counts
	l.loaded = true
	return nil
}

// rejectUsageUnderHome decides whether the usage ledger lies under the user's HOME.
// A file under HOME is owned by the invoking user and writable — counts can be edited, so
// max_uses becomes advice rather than a cap.
//
// Residual semantics: even on a system path, a user who can write the ledger can under-record.
// So **max_uses is a rate limit, not a security boundary**; the real boundaries are
// scope + TTL + issuer limits.
func rejectUsageUnderHome(path string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		// Cannot resolve HOME means ownership cannot be decided: treat it as "possibly under
		// HOME" and reject, rather than let through a ledger that could be truncated.
		return fmt.Errorf("用量账本路径 %s 无法判定是否落在用户 HOME 下(拒绝执行): %v", path, err)
	}
	if home == "" {
		return fmt.Errorf("用量账本路径 %s 无法判定是否落在用户 HOME 下(HOME 为空,拒绝执行)", path)
	}
	if pathUnderDir(path, home) {
		return fmt.Errorf("用量账本 %s 落在用户 HOME(%s)之下:用量账本不得落在用户 HOME(可被自行截断),拒绝执行", path, home)
	}
	return nil
}

// pathUnderDir decides whether path lies under dir (including dir itself).
// Use a relative path rather than a string prefix: /home/user2 is not a subdirectory of /home/user.
func pathUnderDir(path, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
