package main

import (
	"strconv"
	"strings"
)

// diffLine 是一行差异的渲染形态。旧/新行号按 unified diff 惯例:
// `+` 行没有旧行号,`-` 行没有新行号。
type diffLine struct {
	OldNo string
	NewNo string
	Sign  string // "+" / "-" / " " / "@@" / "\"
	Text  string
	Class string // add / del / ctx / hunk
}

// previewDiff 把 blueprint_render 的 diff 转成可渲染的行数组。
//
// render 在目标文件**不存在**时返回空 diff(它算不出差异);UI 的语义应把它
// 展示为"新建文件、全部新增"——直接复用本仓既有的 lineDiff("", content),
// 不在 UI 里另写一套"新文件 diff"。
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

// parseUnifiedDiff 把 diff 文本解析成行数组。两种形态都支持:
//
//   - 本仓 lineDiff/unifiedDiff 的紧凑形态:`"+ "`/`"- "`/`"  "` 前缀,无 @@ 头;
//   - 标准 unified diff:单字符前缀 + `@@ -a,b +c,d @@` hunk 头。
//
// 判据是文本里是否出现 hunk 头(本仓产出永不出现 @@)。行号按 unified diff
// 惯例填:+ 行无旧行号,- 行无新行号。`\ No newline at end of file` 这类标记
// 行必须保留可读(不能吞掉)。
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

// splitDiffSign 拆出符号与内容。紧凑形态的符号后跟一个分隔空格,标准形态
// 没有;两者都靠"整篇是否标准形态"一次性判定,避免逐行歧义。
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
			// 紧凑形态固定为 "<sign><space><content>"。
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

// parseHunkHeader 解析 `@@ -a,b +c,d @@` 的行号起点;解析失败保持原计数器。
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

// hunkStart 取 "a,b" / "a" 的起始行号。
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

// diffStats 统计 diff 文本里的新增/删除行数。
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
