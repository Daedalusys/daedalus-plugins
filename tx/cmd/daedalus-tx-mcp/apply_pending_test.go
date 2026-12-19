package main

// apply_pending_test.go — pending records are per-user directories: written into your own
// dir, fail-closed on owner mismatch.
//
// Pending holds the argv the user will execute. With all local users sharing one 1777 dir,
// others can read it and race to create the same filename (the sticky bit only blocks
// deletion/rename, not "I create it first"). Per-user dirs plus ownership verification before
// use close both holes.
//
// A non-root test process cannot create "someone else's directory" (chown needs privilege),
// so "owner mismatch" is always reproduced by mismatching the uid argument against the real
// owner: the dir is created by the current identity, while another uid is required.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/pending"
)

// samplePending builds a shape-valid pending record: the write tests only care about "where
// it was written", content is constrained by the SDK contract, and its strictness cases are
// not duplicated here.
func samplePending() pending.Pending {
	now := time.Now().UTC().Truncate(time.Second)
	return pending.Pending{
		ID:           "p-0123456789abcdef",
		Kind:         kindService,
		Name:         "demo.service",
		DesiredState: "restarted",
		Argv:         []string{"systemctl", "--user", "restart", "demo.service"},
		Scope:        "systemd:user:restart:demo.service",
		Reason:       "tier=human (deny)",
		CreatedAt:    now,
		ExpiresAt:    now.Add(time.Hour),
	}
}

// uidDirName is a given executor's subdir name under <root>, matching production: decimal uid.
func uidDirName(uid uint32) string {
	return strconv.FormatUint(uint64(uid), 10)
}

// userPendingDir only computes the path and does not create the dir: the pending dir is
// created by the write path under test, and pre-creating it would make the "absent ⇒ create
// 0700" branch untestable.
func userPendingDir(root string) string {
	return filepath.Join(root, uidDirName(executorUID))
}

// ownerOf returns the stat owner uid of path, failing the test if it cannot be determined.
func ownerOf(t *testing.T, path string) uint32 {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("无法取 %s 的属主", path)
	}
	return stat.Uid
}

// Pending must land at <root>/<executor uid>/<id>.json, the dir must be created by the write
// path as 0700, and owned by the executor — all three together make "others cannot read or
// inject".
func TestWritePendingGoesToUserDir(t *testing.T) {
	root := t.TempDir()
	t.Setenv(envPendingDir, root)
	doc := samplePending()

	if err := writePending(doc); err != nil {
		t.Fatalf("写待办失败: %v", err)
	}

	dir := userPendingDir(root)
	if got := ownerOf(t, dir); got != executorUID {
		t.Fatalf("待办目录属主 = %d, 期望 %d", got, executorUID)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Fatalf("待办目录模式 = %o, 期望 0700", perm)
	}

	path := filepath.Join(dir, doc.ID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("待办未落在 %s: %v", path, err)
	}
	// File mode matches today: readable by root and the user on the same machine.
	if fi, err := os.Lstat(path); err != nil {
		t.Fatal(err)
	} else if perm := fi.Mode().Perm(); perm != 0o644 {
		t.Fatalf("待办文件模式 = %o, 期望 0644", perm)
	}

	parsed, err := pending.ParsePending(data)
	if err != nil {
		t.Fatalf("落盘的待办不合线上契约: %v", err)
	}
	if parsed.ID != doc.ID || !parsed.CreatedAt.Equal(doc.CreatedAt) || !parsed.ExpiresAt.Equal(doc.ExpiresAt) {
		t.Fatalf("落盘的待办 = %+v, 期望 %+v", parsed, doc)
	}

	// No flat pending files may appear in the root dir: such files are readable by all local users.
	if _, err := os.Lstat(filepath.Join(root, doc.ID+".json")); !os.IsNotExist(err) {
		t.Fatalf("待办落在了根目录(stat err=%v)", err)
	}
}

// Dir exists but owner is not the required user ⇒ reject, and no taking over or chmod: in a
// dir owned by someone else they can inject files at will, so "this pending came from you"
// no longer holds.
func TestEnsureUserDirFailsClosedOnForeignOwner(t *testing.T) {
	root := t.TempDir()
	// The dir is created by the current identity; then it is required to belong to another uid — reproducing "someone else's dir".
	foreign := filepath.Join(root, uidDirName(uint32(os.Geteuid())+1))
	if err := os.Mkdir(foreign, 0o700); err != nil {
		t.Fatal(err)
	}
	beforeOwner := ownerOf(t, foreign)
	beforeInfo, err := os.Lstat(foreign)
	if err != nil {
		t.Fatal(err)
	}

	err = ensureUserDir(foreign, uint32(os.Geteuid())+1)
	if err == nil {
		t.Fatal("属主不符必须 fail-closed")
	}
	// The error string must give a copy-pasteable remedy: administrator deletes the dir and retries.
	if !strings.Contains(err.Error(), "sudo rm -rf "+foreign) {
		t.Fatalf("错误串应给出处置步骤: %v", err)
	}

	if got := ownerOf(t, foreign); got != beforeOwner {
		t.Fatalf("目录属主被改动了: %d → %d", beforeOwner, got)
	}
	afterInfo, err := os.Lstat(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if afterInfo.Mode().Perm() != beforeInfo.Mode().Perm() {
		t.Fatalf("目录模式被改动了: %o → %o", beforeInfo.Mode().Perm(), afterInfo.Mode().Perm())
	}
}

// The same premise through writePending: must fail, and must not silently write somewhere else.
func TestWritePendingFailsWhenUserDirForeign(t *testing.T) {
	root := t.TempDir()
	t.Setenv(envPendingDir, root)
	// Swap executor identity so <root>/<that uid> is "someone else's dir" (created by the current identity).
	swapExecutor(t, executorUID+1)
	dir := userPendingDir(root)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	doc := samplePending()

	err := writePending(doc)
	if err == nil {
		t.Fatal("待办目录属主不符时写待办必须失败")
	}
	if !strings.Contains(err.Error(), "sudo rm -rf "+dir) {
		t.Fatalf("错误串应给出处置步骤: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(dir, doc.ID+".json")); !os.IsNotExist(statErr) {
		t.Fatalf("待办被静默写进了别人的目录(stat err=%v)", statErr)
	}
	// Must not fall back to writing into the root dir either.
	if _, statErr := os.Lstat(filepath.Join(root, doc.ID+".json")); !os.IsNotExist(statErr) {
		t.Fatalf("待办被静默写到了根目录(stat err=%v)", statErr)
	}
}
