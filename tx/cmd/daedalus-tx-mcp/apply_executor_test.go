package main

// apply_executor_test.go — the consuming side recognizes the executor: grant binding,
// per-user ledger, and per-user pending.
//
// The grant file owner is the issuer, but "who may use it" is another question: multiple
// users' assistants on one machine share the grant directory, and without recognizing the
// executor, a grant root issued to A could be spent by B. The executor identity is pinned in
// three places here: grant binding (BindExecutor), usage ledger filename, and pending id derivation.

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
	"github.com/Daedalusys/daedalus-sdk/grant"
	"github.com/Daedalusys/daedalus-sdk/pending"
)

// swapExecutor temporarily swaps the executor uid to another identity; restored at test end.
// A non-root test process cannot create "someone else's file", so privilege cases can only be
// reproduced by swapping the executor.
func swapExecutor(t *testing.T, uid uint32) {
	t.Helper()
	old := executorUID
	executorUID = uid
	t.Cleanup(func() { executorUID = old })
}

// Grant owner is the test user, while the executor is swapped to another uid ⇒ rejected with
// code grant_for_other_user. This is the unit-level reproduction of "B's assistant using A's
// grant" on a real machine.
func TestConsumeGrantRejectsOtherExecutor(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261121-eeee0001", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)

	swapExecutor(t, executorUID+1)
	scope, err := autonomy.ParseScope("systemd:user:restart:demo.service")
	if err != nil {
		t.Fatal(err)
	}
	rej := consumeGrant(signerConfig(t), g.ID, scope, time.Now())
	if rej == nil || rej.Error != codeGrantForOtherUser {
		t.Fatalf("期望 %s, 收到 %+v", codeGrantForOtherUser, rej)
	}
}

// Same grant, executor = owner ⇒ passes: your own grant works for you and is not mis-rejected by the binding check.
func TestConsumeGrantAllowsOwnerExecutor(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261121-eeee0002", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)

	scope, err := autonomy.ParseScope("systemd:user:restart:demo.service")
	if err != nil {
		t.Fatal(err)
	}
	if rej := consumeGrant(signerConfig(t), g.ID, scope, time.Now()); rej != nil {
		t.Fatalf("自己的条子应放行, 收到 %+v", rej)
	}
}

// The ledger filename carries the executor uid: accounting must write usage-<executor>.jsonl,
// not any other file. With one shared ledger on a node, the first creator owns it and the
// second user can never open it — so ledgers must be per-user.
func TestUsageLedgerNamedByExecutor(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	oldUID := executorUID
	uid := oldUID + 77
	swapExecutor(t, uid)

	if err := grantUsage.consume("g-20261121-eeee0003", 2, time.Now()); err != nil {
		t.Fatalf("记账失败: %v", err)
	}

	want := filepath.Join(f.txDir, grant.UsageFileNameFor(uid))
	data, err := os.ReadFile(want)
	if err != nil {
		t.Fatalf("记账未落在 %s: %v", want, err)
	}
	if len(data) == 0 {
		t.Fatalf("%s 为空", want)
	}
	// The original identity's ledger must not be written: the filename must really follow the executor.
	if _, err := os.Stat(filepath.Join(f.txDir, grant.UsageFileNameFor(oldUID))); !os.IsNotExist(err) {
		t.Fatalf("记账写进了别人的账本(stat err=%v)", err)
	}
}

// Same intent + two different executors ⇒ two different pending ids: otherwise root approves
// one, and both users' assistants can use it.
func TestPendingIDDiffersPerExecutor(t *testing.T) {
	a := pending.DeriveID("service", "demo.service", "restarted", "systemd:user:restart:demo.service", 1000)
	b := pending.DeriveID("service", "demo.service", "restarted", "systemd:user:restart:demo.service", 1001)
	if a == b {
		t.Fatalf("不同执行者撞了同一个待办 id: %s", a)
	}
}

// Same intent + same executor ⇒ the same id is reproduced deterministically: losing
// determinism means the AI's second call cannot find the record a human approved.
func TestPendingIDStablePerExecutor(t *testing.T) {
	args := []string{"service", "demo.service", "restarted", "systemd:user:restart:demo.service"}
	first := pending.DeriveID(args[0], args[1], args[2], args[3], 1000)
	second := pending.DeriveID(args[0], args[1], args[2], args[3], 1000)
	if first != second {
		t.Fatalf("同一意图 + 同一执行者 id 不稳定: %s != %s", first, second)
	}
}
