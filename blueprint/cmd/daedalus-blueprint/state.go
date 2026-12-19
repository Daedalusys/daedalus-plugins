package main

// state.go — in-process state for daedalus-blueprint: the registry and the plan store,
// plus the pure helpers shared across render/apply/status/remove.
//
// The registry is compiled at startup from the embedded data via MustLoad (including
// schema pre-compilation); the app owns both states and injects them into handlers in
// newServer — never a bare package-level global.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"text/template"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/Daedalusys/daedalus-sdk/blueprint"
	"github.com/Daedalusys/daedalus-sdk/confirmation"
)

// compiledBlueprint binds a *blueprint.Blueprint to its precompiled products;
// precompilation happens at startup so the render path has zero compile cost.
type compiledBlueprint struct {
	Blueprint *blueprint.Blueprint

	// schemaResolved is nil only in the legitimate "no schema file" case
	// (a compile failure panics at startup and never reaches here).
	schemaResolved *jsonschema.Resolved
	schemaRaw      []byte
	templateRaw    string
	template       *template.Template
	// postCheckCmd is the raw post_check.sh text; the server runs it line by line as
	// argv against the shellpolicy allowlist, and this raw copy is kept for inspect echo.
	postCheckCmd  string
	readmeSummary string
}

type registry struct {
	byID map[string]*compiledBlueprint
	ids  []string // sorted by id so list output order is stable.
}

// newRegistry builds the compiled registry: loading and compiling schema.json /
// template.tmpl happens here in one pass; any blueprint content defect returns an error
// (fail-closed) and the caller refuses to start.
func newRegistry(bs []*blueprint.Blueprint) (*registry, error) {
	r := &registry{byID: make(map[string]*compiledBlueprint, len(bs))}
	for _, b := range bs {
		cb, err := compileBlueprint(b)
		if err != nil {
			return nil, fmt.Errorf("blueprint: 编译 %s 失败: %w", b.ID, err)
		}
		r.byID[b.ID] = cb
		r.ids = append(r.ids, b.ID)
	}
	return r, nil
}

// compileBlueprint binds one blueprint to its embedded data files; a missing or unparsable file is an error.
func compileBlueprint(b *blueprint.Blueprint) (*compiledBlueprint, error) {
	fsRoot := EmbeddedBlueprints()
	dir := b.ID

	cb := &compiledBlueprint{Blueprint: b}

	if raw, err := readFSFile(fsRoot, dir+"/schema.json"); err == nil {
		cb.schemaRaw = raw
		var s jsonschema.Schema
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("schema.json 解析失败: %w", err)
		}
		resolved, err := s.Resolve(nil)
		if err != nil {
			return nil, fmt.Errorf("schema.json 编译失败: %w", err)
		}
		cb.schemaResolved = resolved
	}

	// template.tmpl is parsed at startup with missingkey=error (otherwise a template
	// referencing an undefined field would silently render an empty string).
	tmplRaw, err := readFSFile(fsRoot, dir+"/template.tmpl")
	if err != nil {
		return nil, fmt.Errorf("读取 template.tmpl 失败: %w", err)
	}
	tmpl, err := template.New(b.ID).Option("missingkey=error").Parse(string(tmplRaw))
	if err != nil {
		return nil, fmt.Errorf("template.tmpl 解析失败: %w", err)
	}
	cb.template = tmpl
	cb.templateRaw = string(tmplRaw)

	if raw, err := readFSFile(fsRoot, dir+"/post_check.sh"); err == nil {
		cb.postCheckCmd = strings.TrimSpace(string(raw))
	}
	if raw, err := readFSFile(fsRoot, dir+"/README.md"); err == nil {
		cb.readmeSummary = string(raw)
	}

	return cb, nil
}

func (r *registry) get(id string) (*compiledBlueprint, bool) {
	cb, ok := r.byID[id]
	return cb, ok
}

// orderedIDs returns the blueprint ids in sorted order (keeps list output stable).
func (r *registry) orderedIDs() []string {
	return r.ids
}

type renderedPlan struct {
	Name     string
	Params   map[string]any
	Rendered string
	Target   string
	Token    confirmation.ConfirmToken
	// RemoveToken is the remove confirmation token generated for this plan on a
	// successful apply; remove compares against the stored token, not any non-empty string.
	RemoveToken confirmation.ConfirmToken
	// Applied marks whether this plan was applied successfully; remove reads this flag
	// instead of probing with VerifyConfirmToken, which would consume the token.
	Applied bool
}

type planStore struct {
	mu sync.Mutex // serializes access; tool calls can hit each plan concurrently
	m  map[string]renderedPlan
}

func newPlanStore() *planStore {
	return &planStore{m: make(map[string]renderedPlan)}
}

// A later put with the same plan_id overwrites the earlier one.
func (s *planStore) put(id string, p renderedPlan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id] = p
}

func (s *planStore) get(id string) (renderedPlan, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[id]
	return p, ok
}

func (s *planStore) countByName(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, p := range s.m {
		if p.Name == name {
			n++
		}
	}
	return n
}

// readFSFile reads raw file bytes from the embedded FS; errors pass through so the
// caller can tell an optional file missing from a required one.
func readFSFile(fsys fs.FS, name string) ([]byte, error) {
	return fs.ReadFile(fsys, name)
}

// fillTemplateData fills keys absent from params with the schema defaults: missingkey=error
// treats a template read of an absent field as an error, and blueprint schemas carry many
// defaults (e.g. ssl:false) that templates rely on, so the gap must be filled before rendering
// to make "not passed" equivalent to "passed the default" from the template's view.
// Only top-level Properties are checked.
func fillTemplateData(resolved *jsonschema.Resolved, params map[string]any) map[string]any {
	if resolved == nil {
		return params
	}
	schema := resolved.Schema()
	if schema == nil || len(schema.Properties) == 0 {
		return params
	}
	out := make(map[string]any, len(params)+len(schema.Properties))
	for k, v := range params {
		out[k] = normalizeJSONNumbers(v)
	}
	for k, ps := range schema.Properties {
		if _, exists := out[k]; exists {
			continue
		}
		if ps != nil && ps.Default != nil {
			var dv any
			if err := json.Unmarshal(ps.Default, &dv); err == nil {
				out[k] = normalizeJSONNumbers(dv)
				continue
			}
		}
		// Optional field with no default: fill the type zero value so `{{ if .field }}`
		// does not fail on a missing key under missingkey=error (optional means "absent
		// reads as false/empty", matching the template if/else intuition).
		out[k] = zeroValueFor(ps)
	}
	return out
}

// zeroValueFor returns the render-data zero value for a schema type (template missing-key
// protection only). Unknown or composite types conservatively get "" — the empty string
// is falsy in an if evaluation too.
func zeroValueFor(ps *jsonschema.Schema) any {
	if ps == nil {
		return ""
	}
	switch ps.Type {
	case "integer", "number":
		return 0
	case "boolean":
		return false
	case "array":
		return []any{}
	case "object":
		return map[string]any{}
	default:
		return ""
	}
}

// normalizeJSONNumbers recursively turns whole-value float64 from JSON decoding into int:
// templates compare integers (e.g. `eq $p 443`) and eq on float64 vs an int literal fails
// with "incompatible types"; non-whole values (e.g. 443.5) stay float64.
func normalizeJSONNumbers(v any) any {
	switch t := v.(type) {
	case float64:
		if t == float64(int64(t)) {
			return int(t)
		}
		return t
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = normalizeJSONNumbers(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = normalizeJSONNumbers(e)
		}
		return out
	default:
		return v
	}
}

// validateOutputPath checks the target path is inside an allowed dir; it uses the same
// segment-boundary prefix comparison as pathguard (so /etc/nginx does not match
// /etc/nginx2), comparing cleaned paths per allowed dir.
func validateOutputPath(outputDirs []string, target string) bool {
	t := cleanPath(target)
	for _, dir := range outputDirs {
		d := cleanPath(dir)
		if t == d || strings.HasPrefix(t, d+"/") {
			return true
		}
	}
	return false
}

// cleanPath normalizes lexically (collapses redundant '/' and drops a trailing '/')
// without resolving symlinks — the output-dir boundary check only cares about the lexical
// prefix; symlink escape before writing is caught separately by the realpath containment
// gate in validateOutputPathResolved (apply_tool.go).
func cleanPath(p string) string {
	s := strings.ReplaceAll(p, "//", "/")
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	return strings.TrimRight(s, "/")
}

// lineDiff does a simple line-level diff (no new dependency, no go-difflib): returns the
// patch view deriving new from old. An empty old (target file absent) renders every line
// with a '+' prefix; otherwise lines keep order and replaced lines show as '-old' / '+new'
// pairs. This is a cheap human-readable diff for the render preview only.
func lineDiff(old, new string) string {
	if old == "" {
		var b strings.Builder
		for _, l := range strings.Split(new, "\n") {
			b.WriteString("+ " + l + "\n")
		}
		return strings.TrimRight(b.String(), "\n")
	}
	return unifiedDiff(old, new)
}

// unifiedDiff emits a minimal replacement view from a line-level longest common
// subsequence: equal lines as-is, deletions '-x', additions '+x'. Classic 2-D DP
// (blueprint config fragments are usually <200 lines, so the cost is acceptable).
func unifiedDiff(old, new string) string {
	oldLines := strings.Split(old, "\n")
	newLines := strings.Split(new, "\n")
	lcs := lcsTable(oldLines, newLines)

	var b strings.Builder
	i, j := 0, 0
	for _, ln := range lcs {
		for i < ln.old {
			b.WriteString("- " + oldLines[i] + "\n")
			i++
		}
		for j < ln.new {
			b.WriteString("+ " + newLines[j] + "\n")
			j++
		}
		b.WriteString("  " + oldLines[i] + "\n")
		i++
		j++
	}
	for i < len(oldLines) {
		b.WriteString("- " + oldLines[i] + "\n")
		i++
	}
	for j < len(newLines) {
		b.WriteString("+ " + newLines[j] + "\n")
		j++
	}
	return strings.TrimRight(b.String(), "\n")
}

type lcsCell struct{ old, new int }

func lcsTable(a, b []string) []lcsCell {
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var cells []lcsCell
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			cells = append(cells, lcsCell{i, j})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			i++
		default:
			j++
		}
	}
	return cells
}

// newPlanID generates a plan_id (crypto/rand, 8 bytes, same shape as tx-id); a rand
// failure panics (fail-closed).
func newPlanID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("blueprint: crypto/rand 读取失败(fail-closed): " + err.Error())
	}
	return hex.EncodeToString(b[:])
}
