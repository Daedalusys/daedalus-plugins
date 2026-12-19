package main

// ui.go — the `ui` subcommand: a local blueprint management UI bound to 127.0.0.1 only.
//
// Why it has to be a separate long-lived subcommand: MCP mode (`daedalus-host
// run-plugin` + wrapper exec) starts a process per tool call and exits when stdio
// closes, so it cannot host an HTTP server. The same `daedalus-blueprint` binary
// therefore gains a `ui` subcommand that calls the render/apply business functions
// (renderOnce / applyOnce) in-process — no MCP, and no second copy of the business logic.
//
// Four defences, none optional (each covered at its guard site):
//  1. Host allowlist        — against DNS rebinding;
//  2. X-Daedalus-Ui: 1      — a cross-site form cannot set a custom header; a hard gate;
//  3. Origin same-origin    — when present, Origin must match Host;
//  4. RemoteAddr loopback   — any non-local source is rejected.
//
// Token discipline: confirm_token appears only in the apply form's <input type="hidden">,
// never in data-* attributes, inline JS, localStorage, or logs. The expiry is computed
// server-side from confirmation.ConfirmTokenTTL (now+15m at render) and re-checked
// before apply.

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// uiDefaultListen is the UI's default listen address (loopback only).
const uiDefaultListen = "127.0.0.1:8787"

// uiHeader is the custom header POST /api/* must carry (a cross-site form cannot set it).
const uiHeader = "X-Daedalus-Ui"

// uiTemplatesFS embeds the four templates (layout/list/render/apply). No build step, no external assets.
//
//go:embed templates/*.html
var uiTemplatesFS embed.FS

// pageData is all data for one page render.
type pageData struct {
	Bind       string // listen address (shown in the top bar)
	Active     string // list | render | apply
	Blueprints []uiRow
	Render     renderView
	Apply      applyView
}

// uiRow is one row of the list page: summary fields come from the blueprint_list
// projection, and the resources column from blueprint_inspect's output_path_template /
// reload_service.
type uiRow struct {
	ID          string
	DisplayName string
	Category    string
	Description string
	OutputPath  string // empty when unavailable; the template shows "—"
	Reload      string
}

// uiField is one form field generated from the schema.
type uiField struct {
	Name        string // schema property name, also the form field name
	Label       string // schema title, falling back to the property name
	Type        string // string/integer/number/boolean/array
	IsBool      bool
	Required    bool
	Value       string // text value to echo back (arrays joined with ", ")
	Checked     bool   // boolean field's echo state
	Description string
}

// renderView is the render preview view.
type renderView struct {
	Blueprint string
	Display   string
	Reload    string
	Fields    []uiField
	NeedPick  bool // no blueprint chosen yet
	ErrorMsg  string
	Preview   *renderPreview
}

// renderPreview is the human-readable projection of a blueprint_render success result.
type renderPreview struct {
	PlanID          string
	TargetPath      string
	RenderedContent string
	Diff            []diffLine
	Added           int
	Removed         int
	NewFile         bool // target file absent (render returned an empty diff)
	Warnings        []string
	ConfirmToken    string // only rendered into the hidden field
	ExpiresAt       string // RFC 3339, computed server-side
}

// applyView is the apply view.
type applyView struct {
	Blueprint  string
	Display    string
	TargetPath string
	Reload     string
	PostCheck  string
	Empty      bool // no plan rendered yet
	PlanID     string
	// ConfirmToken is rendered only into the <form> hidden input; not displayed in the
	// template, not in data-*.
	ConfirmToken string
	ExpiresAt    string
	Expired      bool
	CanApply     bool
	ErrorMsg     string
	RolledBack   bool
	Result       *applyResultView
}

// applyResultView is the blueprint_apply success result.
type applyResultView struct {
	TxID        string
	AppliedAt   string
	ConfigPath  string
	PostCheckOK bool
	ReloadOK    bool
	HasRemove   bool
}

// uiServer holds all runtime state of the UI. handler() can be handed straight to
// httptest without listening on a real port.
type uiServer struct {
	app   *app
	addr  string
	hosts map[string]bool // Host allowlist (127.0.0.1:<port> / localhost:<port>)
	tmpl  *template.Template
	// detailOf is the seam for the list page to fetch output_path_template/reload_service;
	// defaults to blueprintDetailOf and tests override it to simulate one inspect failing.
	detailOf func(*app, string) (blueprintDetail, bool)
}

// newUIServer parses the templates and computes the Host allowlist. addr must be host:port.
func newUIServer(a *app, addr string) (*uiServer, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("监听地址 %q 无法解析: %w", addr, err)
	}
	tmpl, err := template.New("ui").ParseFS(uiTemplatesFS, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("解析 UI 模板失败: %w", err)
	}
	return &uiServer{
		app:  a,
		addr: addr,
		hosts: map[string]bool{
			net.JoinHostPort("127.0.0.1", port): true,
			net.JoinHostPort("localhost", port): true,
			net.JoinHostPort(host, port):        true,
		},
		tmpl:     tmpl,
		detailOf: blueprintDetailOf,
	}, nil
}

// handler assembles the routes and the four defences.
func (s *uiServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.guard(s.handleIndex))
	mux.HandleFunc("POST /api/render", s.guard(s.handleRender))
	mux.HandleFunc("POST /api/apply", s.guard(s.handleApply))
	return mux
}

// guard is the single implementation point of the four defences (shared by every route,
// with no bypass).
func (s *uiServer) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 1. Host allowlist: only the two spellings of the local listen address are
		//    accepted. DNS rebinding resolves an evil domain to 127.0.0.1 but the browser
		//    still sends that domain as Host.
		if !s.hosts[r.Host] {
			forbid(w, fmt.Sprintf("Host %q 不在白名单(只允许 127.0.0.1 / localhost 的本机监听端口)", r.Host))
			return
		}
		// 4. RemoteAddr must be loopback: SSH port forwarding and the like could bypass
		//    the Host check.
		if !isLoopbackAddr(r.RemoteAddr) {
			forbid(w, fmt.Sprintf("RemoteAddr %q 不是 loopback", r.RemoteAddr))
			return
		}
		if strings.EqualFold(r.Method, http.MethodPost) && strings.HasPrefix(r.URL.Path, "/api/") {
			// 2. Custom header: a cross-site <form> cannot set a custom header, forcing a
			//    preflight, and this service returns no CORS grant — the highest-value hard gate.
			if r.Header.Get(uiHeader) != "1" {
				forbid(w, "POST /api 请求缺少 "+uiHeader+": 1 自定义头")
				return
			}
			// 3. If present, Origin must be same-origin (like modern browsers: a same-origin
			//    fetch without Origin passes, but one with Origin must match).
			if origin := r.Header.Get("Origin"); origin != "" && !sameOrigin(origin, r.Host) {
				forbid(w, fmt.Sprintf("Origin %q 与 Host %q 不同源", origin, r.Host))
				return
			}
		}
		setSecurityHeaders(w)
		next(w, r)
	}
}

// setSecurityHeaders tightens browser behaviour: no external resources, no injection
// surface beyond inline. (Inline style/script is this page's only form, so
// unsafe-inline stays.)
func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'")
}

// forbid is the shared rejection response for the four defences (403 + readable reason,
// so the caller can see why it was refused).
func forbid(w http.ResponseWriter, reason string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, "403 forbidden: %s\n", reason)
}

// isLoopbackAddr reports whether the host part of a "host:port" address is a loopback address.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// sameOrigin reports whether Origin is same-origin with the current request (http only).
func sameOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "http" && u.Host == host
}

// parseListen parses --listen: empty → default; off → disabled; anything else must be a
// loopback host:port. A non-loopback address refuses to start (rc=2), because the Host
// allowlist only knows 127.0.0.1 / localhost — listening elsewhere would 403 every request.
func parseListen(v string) (addr string, off bool, err error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return uiDefaultListen, false, nil
	}
	if v == "off" {
		return "", true, nil
	}
	host, port, splitErr := net.SplitHostPort(v)
	if splitErr != nil {
		return "", false, fmt.Errorf("--listen 需要 host:port 形式, 得到 %q", v)
	}
	if host != "127.0.0.1" && host != "localhost" {
		return "", false, fmt.Errorf("--listen %q 不是 loopback:UI 只允许 127.0.0.1 或 localhost", v)
	}
	n, convErr := strconv.Atoi(port)
	if convErr != nil || n < 0 || n > 65535 {
		return "", false, fmt.Errorf("--listen %q 的端口不合法", v)
	}
	return net.JoinHostPort(host, port), false, nil
}

// runUI is the entry of `daedalus-blueprint ui`. Returns the process exit code.
func runUI(args []string) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", uiDefaultListen, "监听地址(只允许 127.0.0.1 / localhost);off 关闭")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	addr, off, err := parseListen(*listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s ui: %v\n", serverName, err)
		return 2
	}
	if off {
		fmt.Fprintf(os.Stderr, "%s ui: --listen off,不启动 UI\n", serverName)
		return 0
	}

	a, err := initRuntime()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s server error: %v\n", serverName, err)
		return 1
	}
	s, err := newUIServer(a, addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s ui error: %v\n", serverName, err)
		return 1
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	fmt.Fprintf(os.Stderr, "%s ui 监听 http://%s (仅本机)\n", serverName, addr)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "%s ui error: %v\n", serverName, err)
			return 1
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}
	return 0
}
