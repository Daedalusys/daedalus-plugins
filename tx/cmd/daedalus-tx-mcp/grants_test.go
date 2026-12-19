package main

// grants_test.go — tx_grants and available_grants in rejections.
//
// The grant directory is invisible to the agent, so if only humans copy ids, a usable grant is
// as good as nonexistent. The read-only surface must answer "what do I have": list only those
// bound to the current executor, still list expired ones with a flag, and put bad files
// separately in invalid[] — one bad file must not block the whole list.

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func ptrUID(v uint32) *uint32 { return &v }

// List only grants bound to the current executor: when the file owner is the test user and
// the executor is swapped to another uid, that grant must disappear from the list — an
// unauthorized caller should not even know it exists.
func TestTxGrantsListsOnlyExecutorBound(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	own := makeGrant("g-20261121-ffff0001", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, own)
	foreign := makeGrant("g-20261121-ffff0002", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	foreign.ForUID = ptrUID(executorUID + 1)
	foreign.ForUser = "someone-else"
	writeGrantFile(t, f.grantsDir, foreign)

	usable, invalid, err := listUsableGrants()
	if err != nil {
		t.Fatalf("listUsableGrants: %v", err)
	}
	if len(invalid) != 0 {
		t.Fatalf("合法条子不该进 invalid: %+v", invalid)
	}
	if len(usable) != 1 || usable[0].ID != own.ID {
		t.Fatalf("清单 = %+v, 期望只含 %s", usable, own.ID)
	}

	// Swap to another executor: your own grant becomes immediately invisible (it belongs to the original executor).
	swapExecutor(t, executorUID+1)
	usable, _, err = listUsableGrants()
	if err != nil {
		t.Fatalf("listUsableGrants: %v", err)
	}
	for _, b := range usable {
		if b.ID == own.ID {
			t.Fatalf("别人属主的条子出现在了清单里: %+v", b)
		}
	}
}

// Expired grants are still listed and marked expired; bad files go to invalid[] without affecting other entries.
func TestTxGrantsReportsExpiredAndInvalid(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	valid := makeGrant("g-20261121-ffff0003", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, valid)
	expired := makeGrant("g-20261121-ffff0004", "systemd:user:restart:demo.service", 1, -30*time.Minute)
	writeGrantFile(t, f.grantsDir, expired)
	if err := os.WriteFile(filepath.Join(f.grantsDir, "g-broken.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}

	usable, invalid, err := listUsableGrants()
	if err != nil {
		t.Fatalf("listUsableGrants: %v", err)
	}
	if len(invalid) != 1 || invalid[0].File != "g-broken.json" {
		t.Fatalf("invalid = %+v, 期望只含 g-broken.json", invalid)
	}
	got := map[string]grantBrief{}
	for _, b := range usable {
		got[b.ID] = b
	}
	if b, ok := got[valid.ID]; !ok || b.Expired {
		t.Fatalf("有效条子缺失或被误标过期: %+v", got)
	}
	if b, ok := got[expired.ID]; !ok || !b.Expired {
		t.Fatalf("过期条子应照列并标 expired: %+v", got)
	}
}

// The grant_required rejection carries available_grants, from the same enumeration source as tx_grants.
func TestGrantRequiredCarriesAvailableGrants(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	g := makeGrant("g-20261121-ffff0005", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, g)

	_, rej := txApply(signerConfig(t), applyIn{Kind: "service", Name: "demo.service", DesiredState: "restarted"})
	if rej == nil || rej.Error != codeGrantRequired {
		t.Fatalf("期望 %s, 收到 %+v", codeGrantRequired, rej)
	}
	view, serr := txGrants()
	if serr != nil {
		t.Fatalf("tx_grants: %+v", serr)
	}
	if len(rej.AvailableGrants) != 1 || !reflect.DeepEqual(rej.AvailableGrants, view.Grants) {
		t.Fatalf("available_grants = %+v, 期望与 tx_grants 一致: %+v", rej.AvailableGrants, view.Grants)
	}
}

// Passing someone else's grant: the rejection also carries available_grants, telling the caller which grant to use instead.
func TestGrantForOtherUserCarriesAvailableGrants(t *testing.T) {
	f := newApplyFixture(t, obsEnabledRunning)
	own := makeGrant("g-20261121-ffff0006", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	writeGrantFile(t, f.grantsDir, own)
	foreign := makeGrant("g-20261121-ffff0007", "systemd:user:restart:demo.service", 2, 30*time.Minute)
	foreign.ForUID = ptrUID(executorUID + 1)
	foreign.ForUser = "someone-else"
	writeGrantFile(t, f.grantsDir, foreign)

	_, rej := txApply(signerConfig(t), applyIn{
		Kind: "service", Name: "demo.service", DesiredState: "restarted", GrantID: foreign.ID,
	})
	if rej == nil || rej.Error != codeGrantForOtherUser {
		t.Fatalf("期望 %s, 收到 %+v", codeGrantForOtherUser, rej)
	}
	view, serr := txGrants()
	if serr != nil {
		t.Fatalf("tx_grants: %+v", serr)
	}
	if len(rej.AvailableGrants) != 1 || !reflect.DeepEqual(rej.AvailableGrants, view.Grants) {
		t.Fatalf("available_grants = %+v, 期望与 tx_grants 一致: %+v", rej.AvailableGrants, view.Grants)
	}
}
