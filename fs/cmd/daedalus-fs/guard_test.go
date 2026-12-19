package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/pathguard"
)

// withAllowed temporarily replaces the allowlist; write validation reads the package-level AllowedDirs.
func withAllowed(t *testing.T, dirs ...string) {
	t.Helper()
	orig := append([]string(nil), pathguard.AllowedDirs...)
	pathguard.WithAllowedDirs(dirs)
	t.Cleanup(func() { pathguard.WithAllowedDirs(orig) })
}

// Even with /etc in the allowlist, writing sensitive files under /etc must
// still be denied — with denied semantics (not error, not silent success).
func TestWriteFile_DeniedBySecondTierGuard(t *testing.T) {
	withAllowed(t, "/tmp", "/etc", "/proc")

	_, outcome, err := writeFileResult(writeFileIn{
		Path:    "/etc/sudoers.d/probe-guard",
		Content: "probe",
	})
	if err == nil {
		t.Fatal("放宽白名单后写 /etc/sudoers.d/* 必须被拒")
	}
	if !strings.Contains(err.Error(), "write denied") {
		t.Fatalf("错误信息应来自二档校验(含 'write denied'), got %v", err)
	}
	if outcome != "denied" {
		t.Fatalf("被拒语义应为 denied, got %q", outcome)
	}
}

// Normal targets must not be tightened: ordinary files inside the allowlist still write successfully.
func TestWriteFile_AllowsNormalTarget(t *testing.T) {
	tmp := t.TempDir()
	withAllowed(t, tmp)
	target := filepath.Join(tmp, "ok.txt")

	if _, outcome, err := writeFileResult(writeFileIn{Path: target, Content: "hi"}); err != nil {
		t.Fatalf("白名单内普通写应成功, got outcome=%q err=%v", outcome, err)
	}
	b, rerr := os.ReadFile(target)
	if rerr != nil || string(b) != "hi" {
		t.Fatalf("文件内容应为 hi, got %q (err=%v)", b, rerr)
	}
}

// Both ends of move pass the second tier: moving a sensitive file out is also a write (read + delete).
func TestMoveFile_DeniedWhenSrcIsSensitive(t *testing.T) {
	tmp := t.TempDir()
	withAllowed(t, tmp, "/etc")
	dst := filepath.Join(tmp, "stolen")
	if _, outcome, err := moveFileResult(moveFileIn{Src: "/etc/shadow", Dst: dst}); err == nil {
		t.Fatal("把 /etc/shadow 移出必须被拒")
	} else if !strings.Contains(err.Error(), "write denied") {
		t.Fatalf("拒绝应来自二档校验(含 'write denied'), got %v", err)
	} else if outcome != "denied" {
		t.Fatalf("被拒语义应为 denied, got %q", outcome)
	}
}

// The destination end of move must pass the second tier too.
func TestMoveFile_DeniedWhenDstIsSensitive(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "a.txt")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	withAllowed(t, tmp, "/etc")
	if _, outcome, err := moveFileResult(moveFileIn{Src: src, Dst: "/etc/sudoers.d/x"}); err == nil {
		t.Fatal("把文件移到 /etc/sudoers.d 下必须被拒")
	} else if !strings.Contains(err.Error(), "write denied") {
		t.Fatalf("拒绝应来自二档校验(含 'write denied'), got %v", err)
	} else if outcome != "denied" {
		t.Fatalf("被拒语义应为 denied, got %q", outcome)
	}
}

// A normal move must still succeed (guards against tightening breaking the main path).
func TestMoveFile_AllowsNormalMove(t *testing.T) {
	tmp := t.TempDir()
	withAllowed(t, tmp)
	src := filepath.Join(tmp, "a.txt")
	dst := filepath.Join(tmp, "b.txt")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, outcome, err := moveFileResult(moveFileIn{Src: src, Dst: dst}); err != nil {
		t.Fatalf("白名单内 move 应成功, got outcome=%q err=%v", outcome, err)
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("目标应存在: %v", err)
	}
}

// The source of move must actually exist: the second tier requires a full
// realpath, so a missing source no longer reaches rename's ENOENT error and is
// instead reported as a "write must know its destination" denial. This
// contract change is intentional: it rules out guesses
// like "the source may be a dangling symlink pointing outside the allowlist".
func TestMoveFile_SrcNonexistentReportsWriteDenied(t *testing.T) {
	tmp := t.TempDir()
	withAllowed(t, tmp)
	missing := filepath.Join(tmp, "never-existed")
	_, outcome, err := moveFileResult(moveFileIn{Src: missing, Dst: filepath.Join(tmp, "dst")})
	if err == nil {
		t.Fatal("不存在的 src 必须被拒")
	}
	if !strings.Contains(err.Error(), "write denied: cannot resolve realpath") {
		t.Fatalf("报错契约应为 write denied: cannot resolve realpath, got %v", err)
	}
	if outcome != "denied" {
		t.Fatalf("被拒语义应为 denied, got %q", outcome)
	}
}
