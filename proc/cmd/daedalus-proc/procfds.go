// /proc read primitives for proc_fds and proc_cgroup: fd symlink classification
// (including fdinfo pos), cgroup path parsing, and systemd unit resolution.
// Zero exec and zero writes.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// fdEntry is one file-descriptor view: kind ∈ file|socket|pipe|other;
// target is the symlink target (socket:[ino]/pipe:[ino]/path); pos is the
// read/write offset from fdinfo (omitted when unreadable).
type fdEntry struct {
	FD     int    `json:"fd"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Pos    *int64 `json:"pos,omitempty"`
}

// classifyFdLink classifies by symlink target prefix, matching lsof conventions.
func classifyFdLink(target string) string {
	switch {
	case strings.HasPrefix(target, "socket:["):
		return "socket"
	case strings.HasPrefix(target, "pipe:["):
		return "pipe"
	case strings.HasPrefix(target, "/"):
		return "file"
	default:
		return "other"
	}
}

// readFdPos extracts the pos field from fdinfo; a missing file, missing line,
// or non-integer returns nil (not an error: special fds have no offset).
func readFdPos(path string) *int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "pos:"); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return &n
			}
			return nil
		}
	}
	return nil
}

// scanProcFDs reads all entries of /proc/<pid>/fd and filters by the kinds
// allowlist (empty kinds = accept all, including other-class entries such as
// anon_inode/eventfd); an fd closed between enumeration and readlink is a race
// that counts toward unreadable and is skipped.
func scanProcFDs(root string, pid int, kinds []string) ([]fdEntry, int, error) {
	dir := filepath.Join(root, strconv.Itoa(pid), "fd")
	links, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, fmt.Errorf("proc: 读取 %s 失败: %w", dir, err)
	}
	wanted := map[string]bool{}
	for _, k := range kinds {
		wanted[k] = true
	}
	entries := make([]fdEntry, 0, len(links))
	unreadable := 0
	for _, l := range links {
		fd, err := strconv.Atoi(l.Name())
		if err != nil {
			unreadable++
			continue
		}
		target, err := os.Readlink(filepath.Join(dir, l.Name()))
		if err != nil {
			unreadable++
			continue
		}
		kind := classifyFdLink(target)
		if len(wanted) > 0 && !wanted[kind] {
			continue
		}
		entries = append(entries, fdEntry{
			FD: fd, Kind: kind, Target: target,
			Pos: readFdPos(filepath.Join(root, strconv.Itoa(pid), "fdinfo", l.Name())),
		})
	}
	return entries, unreadable, nil
}

// unitSuffixes are systemd unit type suffixes; a path segment ending in one is
// a unit name.
var unitSuffixes = []string{".service", ".socket", ".target", ".timer",
	".mount", ".slice", ".scope", ".swap", ".path"}

// unescapeCgroup mirrors cgroup v2's \xNN unescaping of control characters
// (space = \x20).
func unescapeCgroup(seg string) string {
	for {
		i := strings.Index(seg, `\x`)
		if i < 0 || i+4 > len(seg) {
			return seg
		}
		b, err := strconv.ParseUint(seg[i+2:i+4], 16, 8)
		if err != nil {
			return seg
		}
		seg = seg[:i] + string(rune(b)) + seg[i+4:]
	}
}

// parseCgroup parses /proc/<pid>/cgroup line by line
// ("hierarchy:controllers:path") and returns a controller→path map plus the
// innermost systemd unit name (the last path segment of the v2 "0::" line or
// a v1 name=systemd line, requiring a unit suffix; otherwise unit is empty).
func parseCgroup(data string) (paths map[string]string, unit string) {
	paths = map[string]string{}
	for _, line := range strings.Split(data, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || parts[2] == "" {
			continue
		}
		paths[parts[1]] = parts[2]
		systemdLine := parts[0] == "0" && parts[1] == "" || strings.Contains(parts[1], "systemd")
		if !systemdLine {
			continue
		}
		seg := parts[2]
		if k := strings.LastIndex(seg, "/"); k >= 0 {
			seg = seg[k+1:]
		}
		seg = unescapeCgroup(seg)
		for _, suf := range unitSuffixes {
			if strings.HasSuffix(seg, suf) {
				unit = seg
			}
		}
	}
	return paths, unit
}
