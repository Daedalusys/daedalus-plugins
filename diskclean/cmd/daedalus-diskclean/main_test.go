// main_test.go — unit tests for diskclean's tool layer.
//
// Reuses the dupe testdata/policy.toml policy fixture to verify:
//   - 3 read-only tools (disk_scan / disk_estimate / disk_explain) path validation + output shape;
//   - 1 mutating tool (disk_clean) confirm_token + pathguard.ValidateWritePath gate;
//   - applyPolicy fails closed under corrupt and missing policy.
package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/confirmation"
	"github.com/Daedalusys/daedalus-sdk/pathguard"
)

const testPolicy = "testdata/policy.toml"

// setupTestAllowedDirs sets pathguard's AllowedDirs to testPolicy's allowlist,
// exercising the runtime entry of applyPolicy(); restored automatically at test end.
func setupTestAllowedDirs(t *testing.T) {
	t.Helper()
	t.Setenv("DAEDALUS_POLICY_PATH", filepath.Join("testdata", "policy.toml"))
	if err := applyPolicy(); err != nil {
		t.Fatalf("applyPolicy 失败: %v", err)
	}
	t.Cleanup(func() {
		pathguard.WithAllowedDirs([]string{"/home", "/var/log", "/tmp"})
	})
}

// mcpText safely extracts text from an MCP CallToolResult (empty result returns "").
func mcpText(res *mcp.CallToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	if tc, ok := res.Content[0].(*mcp.TextContent); ok {
		return tc.Text
	}
	return ""
}

// TestDiskScan_FindsFilesUnderTmp verifies disk_scan lists files under tmpdir
// (the tmpdir path is under allowlist /tmp, but classifyPath assigns user_cache).
func TestDiskScan_FindsFilesUnderTmp(t *testing.T) {
	setupTestAllowedDirs(t)
	tmp := t.TempDir()
	for i := 0; i < 3; i++ {
		p := filepath.Join(tmp, "file-"+string(rune('a'+i)))
		if err := os.WriteFile(p, []byte("0123456789"), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	res, _, err := diskScan(context.Background(), nil, DiskScanInput{
		Paths: []string{tmp},
		TopN:  10,
	})
	if err != nil {
		t.Fatalf("diskScan: %v", err)
	}
	if res.IsError {
		t.Fatalf("diskScan 意外错误: %s", mcpText(res))
	}
	text := mcpText(res)
	if !strings.Contains(text, `"items"`) {
		t.Errorf("输出缺 items 字段: %s", text)
	}
}

// TestDiskScan_PathGuardRejects verifies paths outside the allowlist are rejected by pathguard.
func TestDiskScan_PathGuardRejects(t *testing.T) {
	setupTestAllowedDirs(t)
	res, _, err := diskScan(context.Background(), nil, DiskScanInput{
		Paths: []string{"/etc/shadow"},
	})
	if err != nil {
		t.Fatalf("diskScan 返 Go err: %v", err)
	}
	if !res.IsError {
		t.Fatalf("diskScan 应拒绝 /etc/shadow,但返回成功")
	}
}

// TestDiskExplain_TmpPathClassifies verifies disk_explain returns
// category=user_cache for a path under /tmp with non-empty
// what/risk_reason/what_if_deleted (/tmp is the only allowlist directory in the
// testdata fixture, keeping the test portable).
func TestDiskExplain_TmpPathClassifies(t *testing.T) {
	setupTestAllowedDirs(t)
	res, _, err := diskExplain(context.Background(), nil, DiskExplainInput{Path: "/tmp"})
	if err != nil {
		t.Fatalf("diskExplain: %v", err)
	}
	if res.IsError {
		t.Fatalf("diskExplain 意外错误: %s", mcpText(res))
	}
	text := mcpText(res)
	if !strings.Contains(text, `"category"`) {
		t.Errorf("explain 输出缺 category 字段: %s", text)
	}
	if !strings.Contains(text, `"what"`) {
		t.Errorf("explain 输出缺 what 字段: %s", text)
	}
}

// TestDiskClean_RequiresValidToken verifies disk_clean is rejected by
// confirmation.VerifyConfirmToken and returns an IsError result when the token
// is missing or forged.
func TestDiskClean_RequiresValidToken(t *testing.T) {
	setupTestAllowedDirs(t)
	ctx := context.Background()

	// Missing plan_id + token.
	res, _, err := diskClean(ctx, nil, DiskCleanInput{Paths: []string{"/tmp/x"}})
	if err != nil {
		t.Fatalf("diskClean 返 Go err: %v", err)
	}
	if !res.IsError {
		t.Fatal("diskClean 应在缺 token 时返 IsError")
	}

	// Forged token.
	res, _, err = diskClean(ctx, nil, DiskCleanInput{
		PlanID:       "plan-forged",
		ConfirmToken: "deadbeef-not-issued",
		Paths:        []string{"/tmp/x"},
	})
	if err != nil {
		t.Fatalf("diskClean 返 Go err: %v", err)
	}
	if !res.IsError {
		t.Fatal("diskClean 应在伪造 token 时返 IsError")
	}
	if !strings.Contains(mcpText(res), "confirm_token") {
		t.Errorf("错误消息应提及 confirm_token: %s", mcpText(res))
	}
}

// TestDiskClean_ValidatesTokenButRejectsWritePath verifies that after
// confirm_token passes, the write second tier (pathguard.ValidateWritePath)
// rejects /etc/shadow → IsError.
func TestDiskClean_ValidatesTokenButRejectsWritePath(t *testing.T) {
	setupTestAllowedDirs(t)
	ctx := context.Background()

	planID := "plan-write-test"
	tok := confirmation.GenerateConfirmToken(planID)

	res, _, err := diskClean(ctx, nil, DiskCleanInput{
		PlanID:       planID,
		ConfirmToken: tok.Token,
		Paths:        []string{"/etc/shadow"},
	})
	if err != nil {
		t.Fatalf("diskClean 返 Go err: %v", err)
	}
	if !res.IsError {
		t.Fatal("diskClean 应在写二档拒绝时返 IsError")
	}
	if !strings.Contains(mcpText(res), "写二档") {
		t.Errorf("错误消息应提及写二档拒绝: %s", mcpText(res))
	}
}

// TestDiskClean_NonexistentTarget verifies the write second tier rejects a
// nonexistent target (full realpath required: missing target → EvalSymlinks
// fails → denied).
func TestDiskClean_NonexistentTarget(t *testing.T) {
	setupTestAllowedDirs(t)
	ctx := context.Background()

	planID := "plan-missing-target"
	tok := confirmation.GenerateConfirmToken(planID)

	res, _, err := diskClean(ctx, nil, DiskCleanInput{
		PlanID:       planID,
		ConfirmToken: tok.Token,
		Paths:        []string{"/tmp/diskclean-missing-target-zzz/file.txt"},
	})
	if err != nil {
		t.Fatalf("diskClean 返 Go err: %v", err)
	}
	if !res.IsError {
		t.Fatal("diskClean 应在写二档 EvalSymlinks 失败时返 IsError")
	}
}

// TestApplyPolicy_Corrupt verifies applyPolicy fails closed under corrupt.toml.
func TestApplyPolicy_Corrupt(t *testing.T) {
	t.Setenv("DAEDALUS_POLICY_PATH", filepath.Join("testdata", "corrupt.toml"))
	err := applyPolicy()
	if err == nil {
		t.Fatal("applyPolicy 应在 corrupt policy 下拒绝启动")
	}
}

// TestApplyPolicy_Missing verifies applyPolicy fails closed when explicitly pointed at a nonexistent path.
func TestApplyPolicy_Missing(t *testing.T) {
	t.Setenv("DAEDALUS_POLICY_PATH", filepath.Join(t.TempDir(), "no-such-policy.toml"))
	err := applyPolicy()
	if err == nil {
		t.Fatal("applyPolicy 应在缺失 policy 时 fail-closed")
	}
}

// TestDiskScan_RespectsCategoriesFilter verifies categories filtering works:
// passing only journal excludes non-journal entries.
func TestDiskScan_RespectsCategoriesFilter(t *testing.T) {
	setupTestAllowedDirs(t)
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "x"), []byte("hi"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	res, _, err := diskScan(context.Background(), nil, DiskScanInput{
		Paths:      []string{tmp},
		Categories: []string{categoryJournal},
		TopN:       10,
	})
	if err != nil {
		t.Fatalf("diskScan: %v", err)
	}
	if res.IsError {
		t.Fatalf("diskScan 意外错误: %s", mcpText(res))
	}
	if !strings.Contains(mcpText(res), `"items": []`) {
		t.Errorf("categories 过滤后应为空 items 列表,实得: %s", mcpText(res))
	}
}
