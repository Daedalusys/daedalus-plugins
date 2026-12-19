// apply_pending.go — tier-3 landing: the AI emits a pending record, a human writes an approval,
// the AI executes.
//
// Pending records are per-user directories <root>/<uid> (0700, owned by the user): other users
// can neither read them nor block-race their paths. The 1777 root is created by
// systemd-tmpfiles; the plugin creates user subdirs and must verify ownership first
// (fail-closed, see ensureUserDir).
//
// The approvals dir is root-owned 0755 so the AI cannot approve itself; any "checked once at
// approval time" does not make it trustworthy at execution time, so the read side re-verifies
// (not a symlink, owned by root, not group/other writable).
//
// The approval binds the **concrete argv** (argv_sha256: NUL-joined elements, same algorithm
// as issuance/read, implemented in the SDK pending package) and a freshness window
// (approved_at + approvalTTL > now); the fingerprint is recomputed and compared verbatim
// before execution — different parameters are a new action.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Daedalusys/daedalus-sdk/pending"
)

const (
	// defaultPendingDir is the production pending root: tmpfs ⇒ pending records do not survive reboot.
	// Each executor uses <root>/<uid>, see pendingDirFor.
	defaultPendingDir = "/run/daedalus/pending"
	// defaultApprovalsDir is the production approvals location: only root can write.
	defaultApprovalsDir = "/run/daedalus/approvals"
	// defaultConsumedDir is the parent of consumption markers: 1777 created by systemd-tmpfiles,
	// each executor creates its own <uid> subdir inside.
	defaultConsumedDir = "/run/daedalus/consumed"
	// envPendingDir / envApprovalsDir / envConsumedDir override the dirs (for test isolation);
	// empty means unset. envPendingDir and envConsumedDir refer to the **root**, not a per-user subdir.
	envPendingDir   = "DAEDALUS_PENDING_DIR"
	envApprovalsDir = "DAEDALUS_APPROVALS_DIR"
	envConsumedDir  = "DAEDALUS_CONSUMED_DIR"
	// envApprovalTTL overrides the approval freshness window (for tests and operator tuning); empty means unset.
	envApprovalTTL = "DAEDALUS_APPROVAL_TTL"
	// maxApprovalFileBytes caps approval records: even though root writes the dir, the read side
	// should not read whatever size the file claims.
	maxApprovalFileBytes = 64 << 10
)

// approvalTTL is the freshness window of an approval record: a human approval must be used
// within the window, otherwise it expires.
//
// Same source as pendingTTL; changing one requires changing the other — trimming the two
// lifetimes separately would create a window where "the pending record lives but the approval
// is dead" (or vice versa), leaving what humans approved out of sync with what the machine allows.
//
// One-shot use is enforced by the consumption marker (claimApproval); the window only handles "approved too early".
const approvalTTL = pendingTTL

// approvalDirOwnerUID is the required owner uid of the approvals dir: production is always root (0).
// Tests replace it with the caller's uid — a non-root test process cannot create a root-owned
// directory, yet the "trusted approval ⇒ execute" path must be testable.
var approvalDirOwnerUID = uint32(0)

// approvalStatus separates outcomes of reading an approval record: absent, trusted, untrusted,
// fingerprint mismatch, stale, for another user. The last four must reject execution, but with
// different reasons given to the client.
type approvalStatus int

const (
	approvalAbsent approvalStatus = iota
	approvalTrusted
	approvalUntrusted
	approvalMismatched
	approvalStale
	approvalForOtherUser
)

// errApprovalConsumed is the sentinel for "this approval was already claimed": replay and
// "cannot claim" must be distinguishable; the former is a normal rejection, the latter a broken environment.
var errApprovalConsumed = errors.New("这份批准已经用过了")

// pendingRoot is the pending root; user subdirs are built by pendingDirFor.
func pendingRoot() string {
	if v := os.Getenv(envPendingDir); v != "" {
		return v
	}
	return defaultPendingDir
}

// pendingDirFor is the pending dir for a given executor.
// It holds that user's argv and should not be readable by other local users, so it is per-user (0700).
func pendingDirFor(uid uint32) string {
	return filepath.Join(pendingRoot(), strconv.FormatUint(uint64(uid), 10))
}

// approvalsDir is the shared approvals dir: only root can write, so it is not per-user.
func approvalsDir() string {
	if v := os.Getenv(envApprovalsDir); v != "" {
		return v
	}
	return defaultApprovalsDir
}

// consumedRoot is the parent of consumption markers; subdirs are built by consumedDirFor.
func consumedRoot() string {
	if v := os.Getenv(envConsumedDir); v != "" {
		return v
	}
	return defaultConsumedDir
}

// consumedDirFor is the consumption-marker dir for a given executor.
// Markers only stop accidental replay (the owner can truncate them), so like pending records
// they are per-user: another user's markers must not affect whether you can spend your own approval.
func consumedDirFor(uid uint32) string {
	return filepath.Join(consumedRoot(), strconv.FormatUint(uint64(uid), 10))
}

// claimApproval claims an approval: create the marker with O_EXCL, atomic by nature, so the
// second claim must fail.
//
// The marker is owned by the executor, who can truncate it ⇒ it stops accidental replay
// (loops, retries, duplicate submissions), not malicious replay. Like a grant's max_uses:
// a rate limit, not a security boundary.
func claimApproval(id string) error {
	if err := pending.ValidateID(id); err != nil {
		return fmt.Errorf("拒绝为 %q 建消费标记: %v", id, err)
	}
	dir := consumedDirFor(executorUID)
	if err := ensureUserDir(dir, executorUID); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, id), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w(待办 %s 的批准)", errApprovalConsumed, id)
		}
		return fmt.Errorf("占住批准 %s 失败: %v", id, err)
	}
	return f.Close()
}

// ensureUserDir confirms <root>/<uid> belongs to the current user and creates it as 0700 if absent.
//
// If the owner is someone else, the only option is to reject: a directory owned by another
// user lets them insert or delete files at will, so "this pending record came from you" no
// longer holds. Taking over (chown) or chmod cannot fix it — that hands directory semantics
// to an attacker, who can swap it back next time. An administrator must delete the directory
// and retry, so the error string gives a copy-pasteable command.
func ensureUserDir(path string, uid uint32) error {
	fi, err := os.Lstat(path)
	created := false
	if errors.Is(err, os.ErrNotExist) {
		// Under concurrency a late arrival hits EEXIST: that is not failure, the dir exists, so verify ownership and continue.
		if mkErr := os.Mkdir(path, 0o700); mkErr == nil {
			created = true
		} else if !errors.Is(mkErr, os.ErrExist) {
			return fmt.Errorf("创建目录 %s 失败: %v", path, mkErr)
		}
		if fi, err = os.Lstat(path); err != nil {
			return fmt.Errorf("读取目录 %s 失败: %v", path, err)
		}
	} else if err != nil {
		return fmt.Errorf("读取目录 %s 失败: %v", path, err)
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("目录 %s 是符号链接,拒绝使用;请管理员执行 sudo rm -rf %s 后重试", path, path)
	}
	if !fi.IsDir() {
		return fmt.Errorf("路径 %s 不是目录,拒绝使用;请管理员执行 sudo rm -rf %s 后重试", path, path)
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("无法判定目录 %s 的属主,拒绝使用", path)
	}
	if stat.Uid != uid {
		return fmt.Errorf("目录 %s 属主不是 uid=%d(别人随时能往里塞文件),拒绝使用;请管理员执行 sudo rm -rf %s 后重试",
			path, uid, path)
	}
	// Re-check the mode of a newly created dir: umask can strip Mkdir's mode, and a 0755
	// "private" dir exposes the pending list to all local users.
	if created {
		if perm := fi.Mode().Perm(); perm != 0o700 {
			return fmt.Errorf("新建目录 %s 的模式是 %o,期望 0700(umask 过宽);请管理员执行 sudo rm -rf %s 后重试",
				path, perm, path)
		}
	}
	return nil
}

// writePending atomically writes a pending record (temp file → fsync → rename, mode 0644).
//
// The location is the executor's own directory; the root is created by systemd-tmpfiles and
// missing it means an incomplete deployment, so this function does not create it — doing so
// would mask the deployment gap, while only the user subdir needs ownership verification.
func writePending(doc pending.Pending) error {
	dir := pendingDirFor(executorUID)
	if err := ensureUserDir(dir, executorUID); err != nil {
		return err
	}

	data, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("序列化待办失败: %v", err)
	}
	tmp, err := os.CreateTemp(dir, ".pending-*.tmp")
	if err != nil {
		return fmt.Errorf("在 %s 建临时文件失败: %v", dir, err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写待办失败: %v", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("设置待办权限失败: %v", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("flush 待办失败: %v", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭待办临时文件失败: %v", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(dir, doc.ID+".json")); err != nil {
		return fmt.Errorf("落位待办失败: %v", err)
	}
	renamed = true
	return nil
}

// loadApproval reads and validates an approval record. An untrusted dir/file, fingerprint
// mismatch, and expiration are reported separately: the first means "someone tampered here",
// the second "the human approved a different command", the last "the human approved too early".
func loadApproval(id string, argv []string, now time.Time) (approvalStatus, pending.Approval, error) {
	dir := approvalsDir()
	dirInfo, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return approvalAbsent, pending.Approval{}, nil
	}
	if err != nil {
		return approvalUntrusted, pending.Approval{}, fmt.Errorf("读取批准目录 %s 失败: %v", dir, err)
	}
	if err := checkApprovalsDirTrust(dir, dirInfo); err != nil {
		return approvalUntrusted, pending.Approval{}, err
	}

	path := filepath.Join(dir, id+".json")
	fileInfo, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return approvalAbsent, pending.Approval{}, nil
	}
	if err != nil {
		return approvalUntrusted, pending.Approval{}, fmt.Errorf("读取批准记录 %s 失败: %v", path, err)
	}
	// The record itself must not be a symlink either: its owner and content could come from outside the approvals dir.
	if fileInfo.Mode()&os.ModeSymlink != 0 {
		return approvalUntrusted, pending.Approval{}, fmt.Errorf("批准记录 %s 是符号链接,拒绝执行", path)
	}
	if !fileInfo.Mode().IsRegular() {
		return approvalUntrusted, pending.Approval{}, fmt.Errorf("批准路径 %s 不是普通文件", path)
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return approvalUntrusted, pending.Approval{}, fmt.Errorf("打开批准记录 %s 失败: %v", path, err)
	}
	defer f.Close()
	data, err := readCappedReader(f, maxApprovalFileBytes)
	if err != nil {
		return approvalUntrusted, pending.Approval{}, fmt.Errorf("读批准记录 %s 失败: %v", path, err)
	}

	// Strict parsing lives in the SDK: unknown keys, trailing content, missing fields, or a missing requested_by_uid all make the file invalid.
	doc, err := pending.ParseApproval(data)
	if err != nil {
		return approvalUntrusted, pending.Approval{}, fmt.Errorf("批准记录 %s 无法解析: %v", path, err)
	}
	// Requester check: this approval must be for the current user's request. Having the executor
	// in the id only prevents accidental collisions; this is the explicit check — without it,
	// someone else's pending record on the same id could be approved and, with a matching
	// fingerprint, executed here, turning the approval into an ownerless argv.
	// uid 0 is root itself, not "unspecified"; missing is already rejected as invalid at parse time.
	if doc.RequestedByUID == nil {
		return approvalForOtherUser, pending.Approval{}, fmt.Errorf(
			"批准记录 %s 没有记录请求者(缺失不等于 root),拒绝执行", path)
	}
	if *doc.RequestedByUID != executorUID {
		return approvalForOtherUser, pending.Approval{}, fmt.Errorf(
			"批准记录 %s 批的是 %q(uid=%d)的请求,不是你的(uid=%d),拒绝执行",
			path, doc.RequestedBy, *doc.RequestedByUID, executorUID)
	}
	if doc.ID != id {
		return approvalUntrusted, pending.Approval{}, fmt.Errorf("批准记录 %s 的内容 id=%q 与文件名不符", path, doc.ID)
	}
	if doc.ArgvSHA256 != pending.ArgvSHA256(argv) {
		return approvalMismatched, pending.Approval{}, nil
	}
	// Freshness: an approval is not a long-lived pass. What a human approved at 2am "this once"
	// must not become tomorrow's unlimited replay credential — past the window it is void;
	// request and approve again.
	ttl, err := approvalTTLValue()
	if err != nil {
		return approvalStale, pending.Approval{}, fmt.Errorf("批准新鲜度窗口不可用: %v", err)
	}
	if !doc.ApprovedAt.Add(ttl).After(now) {
		return approvalStale, pending.Approval{}, fmt.Errorf(
			"批准记录 %s 已过新鲜度窗口(批准于 %s,窗口 %s)",
			path, doc.ApprovedAt.UTC().Format(time.RFC3339), ttl)
	}
	return approvalTrusted, *doc, nil
}

// approvalTTLValue resolves the freshness window: env override wins, value must be a Go
// duration string. Parse failure or a non-positive value means unusable config — fail-closed
// so a broken env var cannot silently widen the window to "forever".
func approvalTTLValue() (time.Duration, error) {
	v := os.Getenv(envApprovalTTL)
	if v == "" {
		return approvalTTL, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s=%q 不是合法的 duration: %v", envApprovalTTL, v, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s=%q 必须是正时长", envApprovalTTL, v)
	}
	return d, nil
}

// checkApprovalsDirTrust is the read-side check on the approvals dir: it must be a real dir
// (not a symlink), owned by root, and not group/other writable. If any fails, "only root can
// write" is just a slogan.
func checkApprovalsDirTrust(path string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("批准路径 %s 是符号链接,拒绝执行", path)
	}
	if !fi.IsDir() {
		return fmt.Errorf("批准路径 %s 不是目录", path)
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("无法判定批准目录 %s 的属主,拒绝执行", path)
	}
	if stat.Uid != approvalDirOwnerUID {
		return fmt.Errorf("批准目录 %s 的属主 uid=%d,期望 %d(生产为 root),拒绝执行", path, stat.Uid, approvalDirOwnerUID)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("批准目录 %s 对其他用户可写(mode=%o),拒绝执行", path, perm)
	}
	return nil
}

// readCappedReader reads a file but rejects content over the cap: files in a writer-owned
// directory should not let the reader allocate whatever size the writer chooses.
func readCappedReader(f io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("文件超过 %d 字节上限", limit)
	}
	return data, nil
}
