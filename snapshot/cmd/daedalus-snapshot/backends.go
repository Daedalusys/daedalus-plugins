package main

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/Daedalusys/daedalus-sdk/sysinfo"
)

// backendProbe describes how to probe one snapshot backend: a fixed
// absolute-path candidate list plus a version flag. The candidate list is also
// the single source of truth for manifest permissions.run (no PATH search).
type backendProbe struct {
	Name        string
	Candidates  []string
	VersionArgs []string
}

// backendProbes order is recommendation priority: earlier entries win.
// Priority is based on "can this backend provide real rollback-capable
// snapshots", not alphabetical order — btrfs subvolumes and lvm/snapper are
// real snapshots, while rsync is only a file-copy fallback.
var backendProbes = []backendProbe{
	{
		Name:        "btrfs",
		Candidates:  []string{"/usr/bin/btrfs", "/usr/sbin/btrfs", "/bin/btrfs", "/sbin/btrfs"},
		VersionArgs: []string{"--version"},
	},
	{
		Name:        "lvm",
		Candidates:  []string{"/usr/sbin/lvs", "/sbin/lvs", "/usr/bin/lvs", "/bin/lvs"},
		VersionArgs: []string{"--version"},
	},
	{
		Name:        "snapper",
		Candidates:  []string{"/usr/bin/snapper", "/usr/sbin/snapper"},
		VersionArgs: []string{"--version"},
	},
	{
		Name:        "rsync",
		Candidates:  []string{"/usr/bin/rsync", "/bin/rsync"},
		VersionArgs: []string{"--version"},
	},
}

// probeTimeout caps one version probe: probing only asks the binary to report
// its version, and a hung process must not stall the tool call.
const probeTimeout = 10 * time.Second

// backendStatus is one backend's probe conclusion and evidence.
//
// Available answers "is the backend tool present and able to report its
// version", not "can the current mountpoint be snapshotted": the latter depends
// on the mountpoint fstype and host conditions and is decided by the caller
// together with filesystem_info. Keeping these separate prevents declaring root
// is on btrfs just because the btrfs binary exists.
type backendStatus struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Evidence  string `json:"evidence"`
}

// backendsIn is the snapshot_backends input.
type backendsIn struct {
	Mountpoints []string `json:"mountpoints,omitempty"`
}

// probeBackends probes candidate backends in order and recommends the first
// available one; at least one available means a rollback path exists (this
// plugin only states capabilities and never performs rollback).
func probeBackends(ctx context.Context, exists func(string) bool, run sysinfo.ExecRunner) ([]backendStatus, string, bool) {
	statuses := make([]backendStatus, 0, len(backendProbes))
	for _, probe := range backendProbes {
		statuses = append(statuses, probeBackend(ctx, probe, exists, run))
	}
	recommended := ""
	for _, st := range statuses {
		if st.Available {
			recommended = st.Name
			break
		}
	}
	return statuses, recommended, recommended != ""
}

// probeBackend probes one backend: stat candidates in order, then run the
// version command on a hit. If no candidate matches, never exec — no binary
// means no evidence to record.
func probeBackend(ctx context.Context, probe backendProbe, exists func(string) bool, run sysinfo.ExecRunner) backendStatus {
	binary := ""
	for _, candidate := range probe.Candidates {
		if exists(candidate) {
			binary = candidate
			break
		}
	}
	if binary == "" {
		return backendStatus{
			Name:     probe.Name,
			Evidence: "未找到候选路径: " + strings.Join(probe.Candidates, " "),
		}
	}

	execCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	stdout, stderr, code, err := run(execCtx, binary, probe.VersionArgs)
	command := binary + " " + strings.Join(probe.VersionArgs, " ")

	switch {
	case err != nil:
		return backendStatus{Name: probe.Name, Evidence: command + " => exec 失败: " + err.Error()}
	case code != 0:
		return backendStatus{
			Name:     probe.Name,
			Evidence: fmt.Sprintf("%s => rc=%d: %s", command, code, firstLine(stderr)),
		}
	}

	summary := firstLine(stdout)
	if summary == "" {
		summary = firstLine(stderr)
	}
	if summary == "" {
		summary = "(无输出)"
	}
	return backendStatus{Name: probe.Name, Available: true, Evidence: command + " => " + summary}
}

// snapshotBackendsPayload builds the snapshot_backends response: mountpoints
// are validated and echoed only, not used for the available decision.
func snapshotBackendsPayload(ctx context.Context, in backendsIn) map[string]any {
	mountpoints := in.Mountpoints
	if len(mountpoints) == 0 {
		mountpoints = []string{"/"}
	}
	for _, mp := range mountpoints {
		if msg := validateMountpoint(mp); msg != "" {
			return map[string]any{"error": msg}
		}
	}

	backends, recommended, supportsRollback := probeBackends(ctx, pathExists, execCommand)
	return map[string]any{
		"mountpoints":       mountpoints,
		"backends":          backends,
		"recommended":       recommended,
		"supports_rollback": supportsRollback,
	}
}

// firstLine takes the first output line: the version is on line one,
// subsequent lines are noise.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// validateMountpoint rejects empty strings and control characters before
// querying. Each plugin is an independent module with no shared internal
// package, so this file keeps a copy matching osstate's criterion.
func validateMountpoint(mp string) string {
	if mp == "" {
		return "挂载点不能为空"
	}
	if strings.IndexFunc(mp, unicode.IsControl) >= 0 {
		return fmt.Sprintf("非法挂载点: %q", mp)
	}
	return ""
}
