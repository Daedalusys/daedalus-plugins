package main

// ui.go —— `ui` 子命令:只监听 127.0.0.1 的本地蓝图管理界面。
//
// 为什么必须是独立常驻子命令:MCP 模式(`daedalus-host run-plugin` + wrapper
// exec)每次工具调用起一个进程、stdio 用完即退,无法承载 HTTP 服务。故同一个
// `daedalus-blueprint` 二进制新增 `ui` 子命令,进程内直接调 render/apply 的
// 业务函数(renderOnce / applyOnce),不走 MCP、不写第二套业务逻辑。
//
// 四道防护缺一不可(逐一见 guard 注释):
//  1. Host 白名单         —— 防 DNS rebinding;
//  2. X-Daedalus-Ui: 1    —— 跨站表单设不了自定义头,硬闸;
//  3. Origin 同源         —— 带 Origin 时必须与 Host 一致;
//  4. RemoteAddr loopback —— 非本机来源一律拒绝。
//
// 令牌纪律:confirm_token 只出现在应用表单的 <input type="hidden"> 里,不进
// data-* 属性、不进内联 JS、不进 localStorage、不写日志。过期时刻由服务端按
// confirmation.ConfirmTokenTTL 计算(render 时 now+15m),apply 前再核一次。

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

// uiDefaultListen 是 UI 的默认监听地址(只 loopback)。
const uiDefaultListen = "127.0.0.1:8787"

// uiHeader 是 POST /api/* 必须携带的自定义头名(跨站表单无法设置)。
const uiHeader = "X-Daedalus-Ui"

// uiTemplatesFS 内嵌四份模板(layout/list/render/apply)。无构建步骤、无外部资源。
//
//go:embed templates/*.html
var uiTemplatesFS embed.FS

// pageData 是一次页面渲染的全部数据。
type pageData struct {
	Bind       string // 监听地址(顶栏显示)
	Active     string // list | render | apply
	Blueprints []uiRow
	Render     renderView
	Apply      applyView
}

// uiRow 是列表页的一行:摘要字段来自 blueprint_list 投影,资源列来自
// blueprint_inspect 的 output_path_template / reload_service。
type uiRow struct {
	ID          string
	DisplayName string
	Category    string
	Description string
	OutputPath  string // 取不到时为空,模板显示 "—"
	Reload      string
}

// uiField 是一个按 schema 生成的表单字段。
type uiField struct {
	Name        string // schema 属性名,同时是表单 name
	Label       string // schema title,缺省用属性名
	Type        string // string/integer/number/boolean/array
	IsBool      bool
	Required    bool
	Value       string // 文本回填值(数组按 ", " 连接)
	Checked     bool   // boolean 字段的回填态
	Description string
}

// renderView 是渲染预览视图。
type renderView struct {
	Blueprint string
	Display   string
	Reload    string
	Fields    []uiField
	NeedPick  bool // 尚未选择蓝图
	ErrorMsg  string
	Preview   *renderPreview
}

// renderPreview 是 blueprint_render 成功结果的人类可读投影。
type renderPreview struct {
	PlanID          string
	TargetPath      string
	RenderedContent string
	Diff            []diffLine
	Added           int
	Removed         int
	NewFile         bool // 目标文件不存在(render 返回空 diff)
	Warnings        []string
	ConfirmToken    string // 只进 hidden 字段
	ExpiresAt       string // RFC 3339,服务端算
}

// applyView 是应用视图。
type applyView struct {
	Blueprint  string
	Display    string
	TargetPath string
	Reload     string
	PostCheck  string
	Empty      bool // 尚未渲染过计划
	PlanID     string
	// ConfirmToken 只渲染进 <form> 的 hidden 输入;模板里不显示、不进 data-*。
	ConfirmToken string
	ExpiresAt    string
	Expired      bool
	CanApply     bool
	ErrorMsg     string
	RolledBack   bool
	Result       *applyResultView
}

// applyResultView 是 blueprint_apply 成功结果。
type applyResultView struct {
	TxID        string
	AppliedAt   string
	ConfigPath  string
	PostCheckOK bool
	ReloadOK    bool
	HasRemove   bool
}

// uiServer 持有 UI 的全部运行期状态。handler() 可直接交给 httptest,
// 不需要真监听端口。
type uiServer struct {
	app   *app
	addr  string
	hosts map[string]bool // Host 白名单(127.0.0.1:<port> / localhost:<port>)
	tmpl  *template.Template
	// detailOf 是列表页取 output_path_template/reload_service 的注入缝;
	// 默认 blueprintDetailOf,测试可覆写以模拟"某条 inspect 失败"。
	detailOf func(*app, string) (blueprintDetail, bool)
}

// newUIServer 解析模板并算出 Host 白名单。addr 必须是 host:port。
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

// handler 组装路由与四道防护。
func (s *uiServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.guard(s.handleIndex))
	mux.HandleFunc("POST /api/render", s.guard(s.handleRender))
	mux.HandleFunc("POST /api/apply", s.guard(s.handleApply))
	return mux
}

// guard 是四道防护的唯一实现点(所有路由共用,不给出可绕过的旁路)。
func (s *uiServer) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 1. Host 白名单:只认本机监听地址的两种写法。DNS rebinding 会把
		//    恶意域名解析到 127.0.0.1,但浏览器仍发送该域名为 Host。
		if !s.hosts[r.Host] {
			forbid(w, fmt.Sprintf("Host %q 不在白名单(只允许 127.0.0.1 / localhost 的本机监听端口)", r.Host))
			return
		}
		// 4. RemoteAddr 必须 loopback:SSH 端口转发等场景下本可绕过 Host 检查。
		if !isLoopbackAddr(r.RemoteAddr) {
			forbid(w, fmt.Sprintf("RemoteAddr %q 不是 loopback", r.RemoteAddr))
			return
		}
		if strings.EqualFold(r.Method, http.MethodPost) && strings.HasPrefix(r.URL.Path, "/api/") {
			// 2. 自定义头:跨站 <form> 无法设置自定义请求头,强制 preflight,
			//    而本服务不返回任何 CORS 许可 —— 最高性价比的一道硬闸。
			if r.Header.Get(uiHeader) != "1" {
				forbid(w, "POST /api 请求缺少 "+uiHeader+": 1 自定义头")
				return
			}
			// 3. Origin 若存在必须同源(与现代浏览器一样,不带 Origin 的同源
			//    fetch 放行;带了就必须对得上)。
			if origin := r.Header.Get("Origin"); origin != "" && !sameOrigin(origin, r.Host) {
				forbid(w, fmt.Sprintf("Origin %q 与 Host %q 不同源", origin, r.Host))
				return
			}
		}
		setSecurityHeaders(w)
		next(w, r)
	}
}

// setSecurityHeaders 收紧浏览器行为:无外部资源、禁止内联之外的注入面。
// (内联 style/script 是本页的唯一形态,故保留 unsafe-inline。)
func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'")
}

// forbid 是四道防护统一的拒绝应答(403 + 可读原因,便于自查为什么被拒)。
func forbid(w http.ResponseWriter, reason string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, "403 forbidden: %s\n", reason)
}

// isLoopbackAddr 判定 "host:port" 形式地址的主机部分是回环地址。
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// sameOrigin 判定 Origin 是否与当前请求同源(只服务 http)。
func sameOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "http" && u.Host == host
}

// parseListen 解析 --listen:空 → 默认值;off → 关闭;其余必须是 loopback 的
// host:port。非 loopback 一律拒绝启动(rc=2),因为 Host 白名单只认 127.0.0.1 /
// localhost —— 允许监听其它地址等于让所有请求都 403。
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

// runUI 是 `daedalus-blueprint ui` 的入口。返回进程退出码。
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
