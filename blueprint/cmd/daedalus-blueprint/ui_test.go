package main

// ui_test.go — httptest round-trip tests for the `ui` subcommand (local web UI).
//
// The tests call uiServer.handler() directly without listening on a port; each request
// simulates a same-origin request from a local browser (RemoteAddr = 127.0.0.1, Host =
// listen address), and each defence's negative case breaks only that one defence to prove
// it works independently.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// uiTestAddr is the listen address used by tests; the Host allowlist and port derive from it.
const uiTestAddr = "127.0.0.1:8787"

// newTestUIServer builds a uiServer whose handler can be called directly (no real port bound).
func newTestUIServer(t *testing.T) (*uiServer, *app) {
	t.Helper()
	a := newTestApp(t)
	s, err := newUIServer(a, uiTestAddr)
	if err != nil {
		t.Fatalf("构造 uiServer 失败: %v", err)
	}
	return s, a
}

// uiRequest builds a request "from a local browser". httptest defaults RemoteAddr to
// 192.0.2.1:1234 (not loopback), which the RemoteAddr gate would reject first if not overwritten.
func uiRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.RemoteAddr = "127.0.0.1:54321"
	return r
}

// serve hands the request to the handler and returns the response recorder.
func serve(s *uiServer, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, r)
	return rec
}

// TestUIListRendersBlueprints asserts GET / returns 200 and the list page carries every
// blueprint id plus the "managed resources" column (output_path_template / reload_service
// from blueprint_inspect).
func TestUIListRendersBlueprints(t *testing.T) {
	s, a := newTestUIServer(t)

	rec := serve(s, uiRequest("GET", "http://127.0.0.1:8787/", nil))
	if rec.Code != 200 {
		t.Fatalf("code=%d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, id := range a.reg.orderedIDs() {
		if !strings.Contains(body, id) {
			t.Errorf("列表页缺蓝图 id %q", id)
		}
	}
	// "Managed resources" column: path template + reload service name.
	if !strings.Contains(body, "/etc/nginx/conf.d/{domain}.conf") {
		t.Errorf("列表页缺 output_path_template")
	}
	if !strings.Contains(body, "reload · nginx") {
		t.Errorf("列表页缺 reload_service 列")
	}
	// The design draft's fake-data marker and skeleton footer must be gone.
	if strings.Contains(body, "假数据") {
		t.Errorf("正式页面不应残留 假数据 标记")
	}
}

// TestUIListResourceColumnDegrades: one inspect failure only makes that row's resources
// column show "—" and must not 500 the page.
func TestUIListResourceColumnDegrades(t *testing.T) {
	s, _ := newTestUIServer(t)
	// Simulate "one inspect fails": only nginx-vhost fails to give detail.
	orig := s.detailOf
	s.detailOf = func(a *app, id string) (blueprintDetail, bool) {
		if id == "nginx-vhost" {
			return blueprintDetail{}, false
		}
		return orig(a, id)
	}

	rec := serve(s, uiRequest("GET", "http://127.0.0.1:8787/", nil))
	if rec.Code != 200 {
		t.Fatalf("单条 inspect 失败不应让整页失败: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "—") {
		t.Errorf("资源列缺失时该显示 —")
	}
	// The other rows are unaffected (one failure does not cripple the whole page).
	if !strings.Contains(rec.Body.String(), "/etc/redis/daedalus/{user}.acl") {
		t.Errorf("其它蓝图的资源列不应受单条失败影响")
	}
}

// TestUIGuard_RejectsForeignHost defence 1: Host not in the allowlist (anti DNS rebinding) → 403.
func TestUIGuard_RejectsForeignHost(t *testing.T) {
	s, _ := newTestUIServer(t)
	rec := serve(s, uiRequest("GET", "http://evil.example.com/", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Host=evil.example.com 应 403, 得到 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Host") {
		t.Errorf("403 应说明被拒原因(Host), 得到: %s", rec.Body.String())
	}
}

// TestUIGuard_RejectsNonLoopbackRemoteAddr defence 4: RemoteAddr not loopback → 403.
func TestUIGuard_RejectsNonLoopbackRemoteAddr(t *testing.T) {
	s, _ := newTestUIServer(t)
	r := uiRequest("GET", "http://127.0.0.1:8787/", nil)
	r.RemoteAddr = "10.1.2.3:4444"
	rec := serve(s, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非 loopback RemoteAddr 应 403, 得到 %d", rec.Code)
	}
}

// TestUIGuard_PostRequiresCustomHeader defence 2: POST /api/* without X-Daedalus-Ui → 403;
// only with the header does it pass (a cross-site form cannot set a custom header).
func TestUIGuard_PostRequiresCustomHeader(t *testing.T) {
	s, a := newTestUIServer(t)
	a.execCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil }
	payload := `{"name":"nginx-vhost","params":{"domain":"example.com"}}`

	rec := serve(s, uiRequest("POST", "http://127.0.0.1:8787/api/render", strings.NewReader(payload)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("缺少 X-Daedalus-Ui 头应 403, 得到 %d body=%s", rec.Code, rec.Body.String())
	}

	ok := uiRequest("POST", "http://127.0.0.1:8787/api/render", strings.NewReader(payload))
	ok.Header.Set("X-Daedalus-Ui", "1")
	if rec := serve(s, ok); rec.Code == http.StatusForbidden {
		t.Fatalf("带自定义头的同源 POST 不应 403: %s", rec.Body.String())
	}
}

// TestUIGuard_RejectsCrossSiteOrigin defence 3: POST with a cross-site Origin → 403.
func TestUIGuard_RejectsCrossSiteOrigin(t *testing.T) {
	s, _ := newTestUIServer(t)
	payload := `{"name":"nginx-vhost","params":{"domain":"example.com"}}`

	r := uiRequest("POST", "http://127.0.0.1:8787/api/render", strings.NewReader(payload))
	r.Header.Set("X-Daedalus-Ui", "1")
	r.Header.Set("Origin", "http://evil.example.com")
	if rec := serve(s, r); rec.Code != http.StatusForbidden {
		t.Fatalf("跨站 Origin 应 403, 得到 %d", rec.Code)
	}

	// A same-origin Origin passes.
	r2 := uiRequest("POST", "http://127.0.0.1:8787/api/render", strings.NewReader(payload))
	r2.Header.Set("X-Daedalus-Ui", "1")
	r2.Header.Set("Origin", "http://127.0.0.1:8787")
	if rec := serve(s, r2); rec.Code == http.StatusForbidden {
		t.Fatalf("同源 Origin 不应 403: %s", rec.Body.String())
	}
}

// TestParseListenListenAddr pins the --listen rules: default 127.0.0.1:8787, off disables,
// non-loopback refuses to start.
func TestParseListenListenAddr(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantOff bool
		wantErr bool
	}{
		{"", uiDefaultListen, false, false},
		{"off", "", true, false},
		{"127.0.0.1:9000", "127.0.0.1:9000", false, false},
		{"localhost:8787", "localhost:8787", false, false},
		{"0.0.0.0:8787", "", false, true},
		{"192.168.1.5:8787", "", false, true},
		{"[::]:8787", "", false, true},
		{"127.0.0.1", "", false, true},
	}
	for _, c := range cases {
		got, off, err := parseListen(c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("parseListen(%q) err=%v, wantErr=%v", c.in, err, c.wantErr)
			continue
		}
		if c.wantErr {
			continue
		}
		if off != c.wantOff || got != c.want {
			t.Errorf("parseListen(%q) = (%q,%v), want (%q,%v)", c.in, got, off, c.want, c.wantOff)
		}
	}
}

// TestUIRenderFragment asserts the POST /api/render fragment carries plan_id, the target
// path, and at least one + and one - diff line.
func TestUIRenderFragment(t *testing.T) {
	s, a := newTestUIServer(t)
	// Seed an existing target file so the diff shows both + and -; the output dir points at
	// a temp dir to avoid installing into /etc/nginx (the registry is per-test).
	dir := t.TempDir()
	target := dir + "/example.com.conf"
	if err := os.WriteFile(target, []byte("placeholder {\n    listen 8080;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a.outputDirs = []string{dir}
	cb, _ := a.reg.get("nginx-vhost")
	cb.Blueprint.OutputPathTmpl = dir + "/{domain}.conf"

	body := postJSON(t, s, "/api/render", map[string]any{
		"name": "nginx-vhost",
		// The form submits raw string values; the server normalizes types per the schema.
		"params": map[string]string{"domain": "example.com", "ssl": "on", "listen_ports": "80, 443"},
	})
	if !strings.Contains(body, "plan_id") {
		t.Errorf("片段缺 plan_id")
	}
	if !strings.Contains(body, target) {
		t.Errorf("片段缺 target_path %q", target)
	}
	if !strings.Contains(body, `class="ln add"`) {
		t.Errorf("片段缺新增行 (+): %s", body)
	}
	if !strings.Contains(body, `class="ln del"`) {
		t.Errorf("片段缺删除行 (-): %s", body)
	}
	// confirm_token may appear only in the <form>'s hidden field.
	assertTokenOnlyInHidden(t, body)
}

// TestUIRenderFragmentNewFile: when the target file does not exist yet, blueprint_render
// returns an empty diff; the UI must show it as "new file" with all lines added (the
// design's new-file view), not as an empty diff.
func TestUIRenderFragmentNewFile(t *testing.T) {
	s, a := newTestUIServer(t)
	dir := t.TempDir() // empty dir: the target file does not exist
	a.outputDirs = []string{dir}
	cb, _ := a.reg.get("nginx-vhost")
	cb.Blueprint.OutputPathTmpl = dir + "/{domain}.conf"

	body := postJSON(t, s, "/api/render", map[string]any{
		"name":   "nginx-vhost",
		"params": map[string]string{"domain": "example.com"},
	})
	if !strings.Contains(body, `class="ln add"`) {
		t.Errorf("新建文件应展示新增行: %s", body)
	}
	if strings.Contains(body, `class="ln del"`) {
		t.Errorf("新建文件不应有删除行: %s", body)
	}
	if !strings.Contains(body, "新建文件") {
		t.Errorf("差异统计应标注新建文件")
	}
	if !strings.Contains(body, "server_name example.com;") {
		t.Errorf("差异行应含渲染内容: %s", body)
	}
}

// TestUIRenderErrorKeepsValues: a render failure is HTTP 200 + a fragment with
// role="alert", and the values the user typed are kept (the form is not cleared).
func TestUIRenderErrorKeepsValues(t *testing.T) {
	s, _ := newTestUIServer(t)
	body := postJSONStatus(t, s, "/api/render", map[string]any{
		"name":   "nginx-vhost",
		"params": map[string]string{"domain": "NOT A DOMAIN"},
	}, http.StatusOK)
	if !strings.Contains(body, `role="alert"`) {
		t.Errorf("失败片段缺 role=alert: %s", body)
	}
	if !strings.Contains(body, `value="NOT A DOMAIN"`) {
		t.Errorf("失败后应保留用户填写的值: %s", body)
	}
}

// postJSON submits JSON as a same-origin POST, asserts 200 and returns the response body.
func postJSON(t *testing.T, s *uiServer, path string, payload any) string {
	t.Helper()
	return postJSONStatus(t, s, path, payload, http.StatusOK)
}

// postJSONStatus submits JSON as a same-origin POST, asserts the status code and returns the body.
func postJSONStatus(t *testing.T, s *uiServer, path string, payload any, wantStatus int) string {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("序列化请求失败: %v", err)
	}
	r := uiRequest("POST", "http://127.0.0.1:8787"+path, strings.NewReader(string(data)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Daedalus-Ui", "1")
	rec := serve(s, r)
	if rec.Code != wantStatus {
		t.Fatalf("%s code=%d, want %d; body=%s", path, rec.Code, wantStatus, rec.Body.String())
	}
	return rec.Body.String()
}

// assertTokenOnlyInHidden asserts every confirm_token value in the response appears only
// in an <input type="hidden"> value attribute: not in data-* attributes, not in inline
// <script>, not in localStorage.
func assertTokenOnlyInHidden(t *testing.T, body string) {
	t.Helper()
	if strings.Contains(body, "data-confirm") {
		t.Errorf("confirm_token 不得进入 data-* 属性")
	}
	tokens := hiddenTokenValues(body)
	if len(tokens) == 0 {
		t.Fatalf("片段里没有 hidden confirm_token 字段: %s", body)
	}
	for _, tok := range tokens {
		if tok == "" {
			t.Errorf("hidden confirm_token 为空")
			continue
		}
		n := strings.Count(body, tok)
		if n != 1 {
			t.Errorf("confirm_token 出现 %d 次(应仅在 hidden value 里一次)", n)
		}
		t.Logf("confirm_token 出现 %d 次,且不在 data-* 属性、不在内联 JS、不在 localStorage", n)
		if strings.Contains(body, "localStorage") && strings.Contains(body[strings.Index(body, "localStorage"):], tok) {
			t.Errorf("confirm_token 不得进 localStorage")
		}
		if script := inlineScripts(body); strings.Contains(script, tok) {
			t.Errorf("confirm_token 不得出现在内联 JS 里")
		}
	}
}

// hiddenTokenValues extracts the value of every hidden input named confirm_token.
func hiddenTokenValues(body string) []string {
	return hiddenInputValues(body, "confirm_token")
}

// hiddenInputValues extracts the value of every <input type="hidden"> with the given name.
func hiddenInputValues(body, name string) []string {
	var out []string
	for _, seg := range strings.Split(body, "<input")[1:] {
		tag := seg
		if i := strings.IndexByte(tag, '>'); i >= 0 {
			tag = tag[:i]
		}
		if !strings.Contains(tag, `name="`+name+`"`) || !strings.Contains(tag, `type="hidden"`) {
			continue
		}
		out = append(out, attrValue(tag, "value"))
	}
	return out
}

// hiddenInputValue returns the first hidden input value with the given name.
func hiddenInputValue(body, name string) string {
	if v := hiddenInputValues(body, name); len(v) > 0 {
		return v[0]
	}
	return ""
}

// inlineScripts concatenates the content of every <script>…</script>.
func inlineScripts(body string) string {
	var b strings.Builder
	for i := 0; ; {
		start := strings.Index(body[i:], "<script")
		if start < 0 {
			return b.String()
		}
		start += i
		start = strings.Index(body[start:], ">")
		if start < 0 {
			return b.String()
		}
		start += i + 1
		end := strings.Index(body[start:], "</script>")
		if end < 0 {
			return b.String()
		}
		b.WriteString(body[start : start+end])
		i = start + end
	}
}

// attrValue takes the attr="…" value out of a tag's text (test-only, sufficient for
// html/template's escaped output).
func attrValue(tag, attr string) string {
	key := attr + `="`
	i := strings.Index(tag, key)
	if i < 0 {
		return ""
	}
	rest := tag[i+len(key):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return rest[:j]
}
