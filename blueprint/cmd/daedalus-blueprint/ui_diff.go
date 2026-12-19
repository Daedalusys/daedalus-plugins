package main

import (
	"strconv"
	"strings"
)

// diffLine is the render form of one diff line. Old/new line numbers follow unified diff
// convention: a `+` line has no old number and a `-` line has no new number.
type diffLine struct {
	OldNo string
	NewNo string
	Sign  string // "+" / "-" / " " / "@@" / "\"
	Text  string
	Class string // add / del / ctx / hunk
}

// previewDiff turns blueprint_render's diff into a renderable line array.
//
// When the target file **does not exist**, render returns an empty diff (it has nothing to
// diff against); the UI must show that as "new file, everything added" — reusing the
// existing lineDiff("", content) rather than writing a second "new file diff" in the UI.
func previewDiff(out renderOut) (lines []diffLine, added, removed int, newFile bool) {
	raw := out.Diff
	if strings.TrimSpace(raw) == "" {
		raw = lineDiff("", out.RenderedContent)
		newFile = true
	}
	lines = parseUnifiedDiff(raw)
	added, removed = diffStats(raw)
	return lines, added, removed, newFile
}

// parseUnifiedDiff parses diff text into a line array. Both shapes are supported:
//
//   - this repo's lineDiff/unifiedDiff compact shape: `"+ "`/`"- "`/`"  "` prefixes, no @@ header;
//   - standard unified diff: single-char prefix plus `@@ -a,b +c,d @@` hunk headers.
//
// The decision rule is whether a hunk header appears (this repo's output never does). Line
// numbers follow unified diff convention: `+` lines have no old number, `-` lines have no
// new number. Marker lines like `\ No newline at end of file` must stay readable (not dropped).
func parseUnifiedDiff(text string) []diffLine {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	standard := strings.HasPrefix(text, "@@") || strings.Contains(text, "\n@@")
	oldNo, newNo := 1, 1
	lines := make([]diffLine, 0, strings.Count(text, "\n")+1)
	for _, raw := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(raw, "@@"):
			oldNo, newNo = parseHunkHeader(raw, oldNo, newNo)
			lines = append(lines, diffLine{Sign: "@@", Text: raw, Class: "hunk"})
			continue
		case strings.HasPrefix(raw, `\`):
			lines = append(lines, diffLine{Sign: `\`, Text: raw, Class: "hunk"})
			continue
		}
		sign, rest := splitDiffSign(raw, standard)
		switch sign {
		case '+':
			lines = append(lines, diffLine{NewNo: strconv.Itoa(newNo), Sign: "+", Text: rest, Class: "add"})
			newNo++
		case '-':
			lines = append(lines, diffLine{OldNo: strconv.Itoa(oldNo), Sign: "-", Text: rest, Class: "del"})
			oldNo++
		default:
			lines = append(lines, diffLine{
				OldNo: strconv.Itoa(oldNo), NewNo: strconv.Itoa(newNo),
				Sign: " ", Text: rest, Class: "ctx",
			})
			oldNo++
			newNo++
		}
	}
	return lines
}

// splitDiffSign splits the sign from the content. The compact shape has a space after the
// sign while the standard shape does not; which one applies is decided once for the whole
// text so lines cannot be ambiguous.
func splitDiffSign(raw string, standard bool) (byte, string) {
	if standard {
		if len(raw) == 0 {
			return ' ', ""
		}
		switch raw[0] {
		case '+', '-', ' ':
			return raw[0], raw[1:]
		}
		return ' ', raw
	}
	if len(raw) >= 2 {
		switch raw[0] {
		case '+', '-', ' ':
			// The compact shape is always "<sign><space><content>".
			if raw[1] == ' ' {
				return raw[0], raw[2:]
			}
			return raw[0], raw[1:]
		}
	}
	if len(raw) == 1 {
		switch raw[0] {
		case '+', '-', ' ':
			return raw[0], ""
		}
	}
	return ' ', raw
}

// parseHunkHeader parses the starting line numbers from `@@ -a,b +c,d @@`; a parse
// failure keeps the existing counters.
func parseHunkHeader(raw string, oldNo, newNo int) (int, int) {
	fields := strings.Fields(raw)
	for _, f := range fields {
		switch {
		case strings.HasPrefix(f, "-"):
			if n, ok := hunkStart(f[1:]); ok {
				oldNo = n
			}
		case strings.HasPrefix(f, "+"):
			if n, ok := hunkStart(f[1:]); ok {
				newNo = n
			}
		}
	}
	return oldNo, newNo
}

// hunkStart takes the starting line number from "a,b" / "a".
func hunkStart(spec string) (int, bool) {
	if i := strings.IndexByte(spec, ','); i >= 0 {
		spec = spec[:i]
	}
	n, err := strconv.Atoi(spec)
	if err != nil {
		return 0, false
	}
	return n, true
}

// diffStats counts added/removed lines in diff text.
func diffStats(text string) (added, removed int) {
	if strings.TrimSpace(text) == "" {
		return 0, 0
	}
	standard := strings.HasPrefix(text, "@@") || strings.Contains(text, "\n@@")
	for _, raw := range strings.Split(text, "\n") {
		if strings.HasPrefix(raw, "@@") || strings.HasPrefix(raw, `\`) {
			continue
		}
		sign, _ := splitDiffSign(raw, standard)
		switch sign {
		case '+':
			added++
		case '-':
			removed++
		}
	}
	return added, removed
}
