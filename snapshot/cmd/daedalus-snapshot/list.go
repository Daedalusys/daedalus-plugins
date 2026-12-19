package main

import (
	"context"
	"fmt"
	"strings"
)

// snapshotEntry is one snapshot fact (ID and human-readable name).
type snapshotEntry struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// snapshotListIn is the snapshot_list input: backend omitted uses recommended.
type snapshotListIn struct {
	Backend *string `json:"backend,omitempty"`
}

// rsyncBackend is the only backend without a snapshot registry: it is just a
// file-copy fallback.
const rsyncBackend = "rsync"

// snapshotListPayload builds the snapshot_list response.
//
// The three outcomes are deliberately distinct: an unknown or unavailable
// backend returns an empty array WITHOUT error (unavailable is not an error and
// downstream must not retry); a command that actually ran and failed returns an
// empty array + error (failures must stay visible); success returns parsed
// results. snapshots is always an array, never null.
func snapshotListPayload(ctx context.Context, in snapshotListIn) map[string]any {
	backend := ""
	if in.Backend != nil {
		backend = strings.TrimSpace(*in.Backend)
	} else {
		_, recommended, _ := probeBackends(ctx, pathExists, execCommand)
		backend = recommended
	}
	if backend == "" {
		return emptySnapshotList("")
	}

	probe, ok := probeByName(backend)
	if !ok {
		return emptySnapshotList(backend)
	}
	available := firstExisting(probe.Candidates) != ""
	return snapshotPayload(ctx, probe, available, backend)
}

// snapshotPayload runs a read-only listing for one backend.
func snapshotPayload(ctx context.Context, probe backendProbe, available bool, backend string) map[string]any {
	if !available {
		return emptySnapshotList(backend)
	}
	// rsync has no snapshot registry: available but with no snapshots is not an
	// error.
	if backend == rsyncBackend {
		return emptySnapshotList(backend)
	}

	binary := firstExisting(probe.Candidates)
	if binary == "" {
		return emptySnapshotList(backend)
	}
	args, parse := listCommand(backend)
	if parse == nil {
		return emptySnapshotList(backend)
	}

	execCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	stdout, stderr, code, err := execCommand(execCtx, binary, args)
	command := binary + " " + strings.Join(args, " ")

	switch {
	case err != nil:
		return failedSnapshotList(backend, command+" => exec 失败: "+err.Error())
	case code != 0:
		return failedSnapshotList(backend, fmt.Sprintf("%s => rc=%d: %s", command, code, firstLine(stderr)))
	}
	entries := parse(stdout)
	if entries == nil {
		entries = []snapshotEntry{}
	}
	return map[string]any{"backend": backend, "snapshots": entries}
}

// listCommand returns the backend's read-only listing argv and parser. All
// three commands are read-only: btrfs subvolume list / lvs query / snapper
// list, with no create/delete/undo.
func listCommand(backend string) ([]string, func(string) []snapshotEntry) {
	switch backend {
	case "btrfs":
		// -o lists only snapshots under that subvolume; / is the default mountpoint
		// (this plugin takes no mountpoint argument).
		return []string{"subvolume", "list", "-o", "/"}, parseBtrfsList
	case "lvm":
		return []string{"--noheadings", "--separator", "|", "-o", "lv_name,lv_attr,origin,snap_percent"}, parseLvmList
	case "snapper":
		return []string{"--csvout", "list", "-c", "root"}, parseSnapperCSV
	}
	return nil, nil
}

// emptySnapshotList expresses "no listable snapshots": the array is always
// empty and no error key appears.
func emptySnapshotList(backend string) map[string]any {
	return map[string]any{"backend": backend, "snapshots": []snapshotEntry{}}
}

// failedSnapshotList expresses "the command really ran and failed": the
// failure is visible, but the snapshots type stays the same.
func failedSnapshotList(backend, message string) map[string]any {
	return map[string]any{"backend": backend, "snapshots": []snapshotEntry{}, "error": message}
}

// probeByName looks up a backend probe description by name.
func probeByName(backend string) (backendProbe, bool) {
	for _, probe := range backendProbes {
		if probe.Name == backend {
			return probe, true
		}
	}
	return backendProbe{}, false
}

// firstExisting returns the first existing candidate path in order; no PATH
// search.
func firstExisting(candidates []string) string {
	for _, c := range candidates {
		if pathExists(c) {
			return c
		}
	}
	return ""
}

// parseBtrfsList parses `btrfs subvolume list` output: "ID <id> ... path
// <name>". Only lines starting with ID are recognized; lines without a path
// field cannot provide a name and are skipped.
func parseBtrfsList(out string) []snapshotEntry {
	entries := []snapshotEntry{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ID ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		const marker = " path "
		idx := strings.Index(line, marker)
		if idx < 0 {
			continue
		}
		entries = append(entries, snapshotEntry{
			ID:   fields[1],
			Name: strings.TrimSpace(line[idx+len(marker):]),
		})
	}
	return entries
}

// parseLvmList parses `lvs --separator |` output: first column lv_name,
// second lv_attr. Only logical volumes whose attr starts with s (snapshot) or
// S (thin snapshot) qualify. LVM snapshots have no description, so name uses
// lv_name — don't invent a description-like field.
func parseLvmList(out string) []snapshotEntry {
	entries := []snapshotEntry{}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) < 2 {
			continue
		}
		name := strings.TrimSpace(cols[0])
		attr := strings.TrimSpace(cols[1])
		if name == "" || attr == "" {
			continue
		}
		if attr[0] != 's' && attr[0] != 'S' {
			continue
		}
		entries = append(entries, snapshotEntry{ID: name, Name: name})
	}
	return entries
}

// parseSnapperCSV parses `snapper --csvout list` output. The header row is
// identified by the first column name, and the description column is located by
// header name (column order differs across versions), falling back to the last
// column when not found. Rows whose first column is not numeric are not data
// rows and are skipped.
func parseSnapperCSV(out string) []snapshotEntry {
	entries := []snapshotEntry{}
	descriptionCol := -1
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cols := strings.Split(line, ",")
		for i := range cols {
			cols[i] = strings.TrimSpace(cols[i])
		}
		if len(cols) < 2 {
			continue
		}
		if strings.EqualFold(cols[0], "id") {
			descriptionCol = indexOfFold(cols, "description")
			continue
		}
		if !isDigits(cols[0]) {
			continue
		}
		name := cols[len(cols)-1]
		if descriptionCol >= 0 && descriptionCol < len(cols) {
			name = cols[descriptionCol]
		}
		entries = append(entries, snapshotEntry{ID: cols[0], Name: name})
	}
	return entries
}

func indexOfFold(cols []string, want string) int {
	for i, c := range cols {
		if strings.EqualFold(c, want) {
			return i
		}
	}
	return -1
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
