package main

import (
	"fmt"
	"strings"
	"unicode"
)

// mountEntry is a three-part mount fact from mountinfo.
type mountEntry struct {
	Mountpoint string `json:"mountpoint"`
	Device     string `json:"device"`
	Fstype     string `json:"fstype"`
}

// mountInfoPath is the sole source of the mount table. It deliberately does
// not read /proc/mounts: mountinfo separates mount options from filesystem info
// with " - ", so fstype/source positions are structural rather than guessed by
// field index; /proc/mounts' device column gives none, /dev/root, etc. under
// bind mounts, which has worse semantics.
const mountInfoPath = "/proc/self/mountinfo"

// mountInfoSeparator is the classic separator in a mountinfo line between
// mount options and filesystem info.
const mountInfoSeparator = "-"

// filesystemPayload builds the filesystem_info response: returns mount facts
// in requested order, and if any mountpoint misses, returns a whole-payload
// error (no partial result that downstream might misread as "this mountpoint
// does not exist").
func filesystemPayload(source []byte, requested []string) map[string]any {
	if len(requested) == 0 {
		requested = []string{"/"}
	}
	for _, mp := range requested {
		if msg := validateMountpoint(mp); msg != "" {
			return map[string]any{"error": msg}
		}
	}

	// The same mountpoint can be mounted multiple times (mountinfo appends in
	// mount order, so the last entry is the currently visible mount); overwriting
	// the index naturally implements "take the last entry".
	latest := map[string]mountEntry{}
	for _, e := range parseMountInfo(source) {
		latest[e.Mountpoint] = e
	}

	found := make([]mountEntry, 0, len(requested))
	var missing []string
	for _, mp := range requested {
		e, ok := latest[mp]
		if !ok {
			missing = append(missing, mp)
			continue
		}
		found = append(found, e)
	}
	if len(missing) > 0 {
		return map[string]any{"error": "未知挂载点: " + strings.Join(missing, " ")}
	}
	return map[string]any{"mountpoints": found}
}

// validateMountpoint rejects empty strings and control characters before
// querying; rejection happens before any path join.
func validateMountpoint(mp string) string {
	if mp == "" {
		return "挂载点不能为空"
	}
	if strings.IndexFunc(mp, unicode.IsControl) >= 0 {
		return fmt.Sprintf("非法挂载点: %q", mp)
	}
	return ""
}

// parseMountInfo parses mountinfo text. Each line has the form
//
//	id parent major:minor root mountpoint options [optional...] - fstype source superopts
//
// Malformed lines missing the " - " separator or with too few fields are
// skipped instead of erroring: one bad line should not make the whole table
// unusable.
func parseMountInfo(data []byte) []mountEntry {
	entries := []mountEntry{}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		sep := -1
		for i, f := range fields {
			if f == mountInfoSeparator {
				sep = i
				break
			}
		}
		// At least five fields are needed before the separator
		// (id/parent/maj:min/root/mountpoint) and two after (fstype/source).
		if sep < 5 || len(fields) < sep+3 {
			continue
		}
		entries = append(entries, mountEntry{
			Mountpoint: unescapeMountField(fields[4]),
			Fstype:     unescapeMountField(fields[sep+1]),
			Device:     unescapeMountField(fields[sep+2]),
		})
	}
	return entries
}

// unescapeMountField restores mountinfo's POSIX octal escapes (space \040, tab
// \011, newline \012, backslash \134, etc.); other backslash sequences are
// unrecognized and kept verbatim.
func unescapeMountField(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }
