package main

// apply_usage_path_test.go — deciding the usage ledger location: the ledger must not live
// under the user's HOME.
//
// A file under HOME is owned by the user running the MCP server, who can truncate it to reset
// max_uses to zero (resettable across restarts). So a ledger under HOME ⇒ fail-closed
// rejection, not "account as usual".
//
// Residual semantics: even on a system path, a user who can write the ledger can under-record —
// max_uses is a rate limit, not a security boundary. The real boundaries are scope + TTL +
// issuer limits.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/grant"
)

// A usage ledger under the user's HOME ⇒ reject, code grant_usage_failed, and never execute.
func TestTxApplyRejectsUsageLedgerUnderHome(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261121-00000001", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)

	// Point HOME at a temp dir: the decision only looks at "is the ledger under HOME", independent of the real home dir.
	home := t.TempDir()
	t.Setenv("HOME", home)
	txDir := filepath.Join(home, ".local", "share", "daedalus", "tx")
	t.Setenv("DAEDALUS_TX_DIR", txDir)

	_, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
	})
	if rej == nil || rej.Error != "grant_usage_failed" {
		t.Fatalf("期望 grant_usage_failed, 收到 %+v", rej)
	}
	if !strings.Contains(rej.Detail, "HOME") {
		t.Fatalf("拒绝理由必须点明用量账本落在 HOME 之下: %q", rej.Detail)
	}
	requireNoChanges(t, readCalls(t, f.calls))
}

// A usage ledger outside HOME ⇒ grant consumed, usage recorded, and execution proceeds normally.
func TestTxApplyAcceptsUsageLedgerOutsideHome(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261121-00000002", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)

	home := t.TempDir()
	t.Setenv("HOME", home)
	txDir := t.TempDir()
	if pathUnderDir(txDir, home) {
		t.Skipf("临时目录 %s 恰在 HOME %s 之下,本用例不成立", txDir, home)
	}
	t.Setenv("DAEDALUS_TX_DIR", txDir)

	view, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: g.ID,
	})
	if rej != nil {
		t.Fatalf("HOME 之外的用量账本应放行, 收到拒绝 %+v", rej)
	}
	if view.Outcome != "applied" {
		t.Fatalf("view = %+v", view)
	}
	if _, err := os.Stat(filepath.Join(txDir, grant.UsageFileNameFor(executorUID))); err != nil {
		t.Fatalf("用量记账未落在指定目录: %v", err)
	}
}

// The path check itself: a sibling dir sharing the prefix is not under HOME (/home/user2 is not a subdirectory of /home/user).
func TestPathUnderDirBoundary(t *testing.T) {
	cases := []struct {
		path string
		dir  string
		want bool
	}{
		{path: "/home/user/.local/share/daedalus/tx/grant-usage.jsonl", dir: "/home/user", want: true},
		{path: "/home/user", dir: "/home/user", want: true},
		{path: "/home/user2/tx", dir: "/home/user", want: false},
		{path: "/var/lib/daedalus/tx/grant-usage.jsonl", dir: "/home/user", want: false},
	}
	for _, c := range cases {
		if got := pathUnderDir(c.path, c.dir); got != c.want {
			t.Fatalf("pathUnderDir(%q, %q) = %v, 期望 %v", c.path, c.dir, got, c.want)
		}
	}
}
