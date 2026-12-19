// Unit tests for netproc.go primitives: hex address/port decoding, table-row
// acceptance, inode→pid lookup, and listener view composition. Fixture rows
// mirror a real /proc/net/tcp capture from this host.
package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseHexAddress(t *testing.T) {
	for _, tc := range []struct {
		s, ip string
		port  int
	}{
		{"0100007F:1F90", "127.0.0.1", 8080},
		{"00000000:0016", "0.0.0.0", 22},
		{"00000000000000000000000001000000:2382", "::1", 9090},
		{"00000000000000000000000000000000:0000", "::", 0},
	} {
		ip, port, err := parseHexAddress(tc.s)
		if err != nil || ip != tc.ip || port != tc.port {
			t.Errorf("parseHexAddress(%q) = %q,%d,%v want %q,%d", tc.s, ip, port, err, tc.ip, tc.port)
		}
	}
	for _, bad := range []string{"0100007F", "0100007F:zzzz", "XYZ:0050", "0100:1F90"} {
		if _, _, err := parseHexAddress(bad); err == nil {
			t.Errorf("坏地址应报错: %q", bad)
		}
	}
}

func TestParseNetLine(t *testing.T) {
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
	if _, ok := parseNetLine(header, "tcp"); ok {
		t.Error("表头行不应命中")
	}
	e, ok := parseNetLine("   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 555 1 0 100 0 0 10 0", "tcp")
	if !ok || e.State != "LISTEN" || e.Port != 8080 || e.Inode != 555 || e.LocalIP != "127.0.0.1" {
		t.Errorf("LISTEN 行 = %+v ok=%v", e, ok)
	}
	if _, ok := parseNetLine("   2: 0100007F:1F90 0200007F:C000 01 00000000:00000000 00:00000000 00000000     0        0 556 1 0 100 0 0 10 0", "tcp"); ok {
		t.Error("ESTABLISHED 行必须排除")
	}
	if _, ok := parseNetLine("   1: 0100007F:0035 0101007F:4000 07 00000000:00000000 00:00000000 00000000     0        0 1000 1 0 100 0 0 10 0", "udp"); ok {
		t.Error("已连接 udp 行必须排除")
	}
	if _, ok := parseNetLine("   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 999 1 0 100 0 0 10 0", "udp"); !ok {
		t.Error("未连接绑定 udp 行必须收录")
	}
	for _, bad := range []string{"", "x: y", "0: nocolon 00000000:0000 0A a b c d e 1 f", "0: 0100007F:1F90 00000000:0000 zz a b c d e 1 f"} {
		if _, ok := parseNetLine(bad, "tcp"); ok {
			t.Errorf("坏行应跳过: %q", bad)
		}
	}
}

func TestSocketInode(t *testing.T) {
	if ino, ok := socketInode("socket:[555]"); !ok || ino != 555 {
		t.Errorf("socketInode = %d,%v", ino, ok)
	}
	for _, target := range []string{"pipe:[555]", "socket:[", "socket:[x]", "socket:[0]", "/dev/null"} {
		if _, ok := socketInode(target); ok {
			t.Errorf("非 socket inode 链接误判: %q", target)
		}
	}
}

func TestResolveListen(t *testing.T) {
	root := makeProcFixture(t)
	res, err := resolveListen(root, "tcp", 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Scanned != 3 || res.Unowned != 1 || len(res.Entries) != 3 {
		t.Fatalf("tcp 视图 = %+v", res)
	}
	first := res.Entries[0]
	if first.Port != 8080 || !slices.Equal(first.PIDs, []int{40}) || len(first.Names) != 1 || first.Names[0] != "nginx" {
		t.Errorf("8080 归属错误: %+v", first)
	}
	ssh := res.Entries[1]
	if ssh.Port != 22 || ssh.LocalIP != "0.0.0.0" || len(ssh.PIDs) != 0 {
		t.Errorf("22 应 unowned: %+v", ssh)
	}
	v6 := res.Entries[2]
	if v6.Port != 9090 || v6.LocalIP != "::1" || !slices.Equal(v6.PIDs, []int{41}) {
		t.Errorf("tcp6 行错误: %+v", v6)
	}
	if res, err = resolveListen(root, "tcp", 8080); err != nil || len(res.Entries) != 1 || res.Scanned != 1 {
		t.Errorf("port 过滤 = %+v err=%v", res, err)
	}
	if res, err = resolveListen(root, "tcp", 4444); err != nil || len(res.Entries) != 0 || res.Scanned != 0 {
		t.Errorf("无命中端口应为空: %+v err=%v", res, err)
	}
	udp, err := resolveListen(root, "udp", 0)
	if err != nil || udp.Scanned != 1 || udp.Entries[0].Port != 53 || !slices.Equal(udp.Entries[0].PIDs, []int{40}) {
		t.Errorf("udp 视图 = %+v err=%v", udp, err)
	}
	if _, err := resolveListen(filepath.Join(root, "missing"), "udp", 0); err == nil ||
		!strings.Contains(err.Error(), "均不可读") {
		t.Errorf("四类表缺失应报错,得 %v", err)
	}
}

func TestPortTokenMatch(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"--port", "18080"}, true},
		{[]string{"--port=18080"}, true},
		{[]string{"127.0.0.1:18080"}, true},
		{[]string{":18080"}, true},
		{[]string{"1180801"}, false},
		{[]string{"--port=1180801"}, false},
		{[]string{"/var/log/18080.log"}, false},
		{[]string{"18080x"}, false},
		{[]string{"--port=8080", "9090"}, false},
	} {
		if got := portTokenMatch(tc.args, 18080); got != tc.want {
			t.Errorf("portTokenMatch(%q) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

// makeListenHintFixture builds a minimal /proc tree: the 18080 listening
// socket has no fd owner (inode 4242 appears in no fd link), and two visible
// cmdlines exist — pid 60 contains the bare substring 1180801, pid 61 contains
// --port=18080.
func makeListenHintFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeProcFile(t, filepath.Join(root, "60", "cmdline"), "/usr/bin/decoy\x001180801\x00")
	writeProcFile(t, filepath.Join(root, "60", "cgroup"), "0::/system.slice/decoy.service\n")
	writeProcFile(t, filepath.Join(root, "61", "cmdline"),
		"python3\x00-m\x00http.server\x00--port=18080\x00")
	writeProcFile(t, filepath.Join(root, "61", "cgroup"), "0::/system.slice/probe.service\n")
	writeProcFile(t, filepath.Join(root, "net", "tcp"),
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 00000000:46A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0\n")
	return root
}

func TestListenSocket_CmdlineHint_MatchesTokenOnly(t *testing.T) {
	root := makeListenHintFixture(t)
	res, err := resolveListen(root, "tcp", 18080)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("监听条目数 = %d, want 1: %+v", len(res.Entries), res)
	}
	e := res.Entries[0]
	if e.Port != 18080 || len(e.PIDs) != 0 {
		t.Fatalf("18080 应无 fd 归属: %+v", e)
	}
	if e.Attribution != "cmdline_hint" {
		t.Errorf("attribution = %q, want cmdline_hint", e.Attribution)
	}
	for _, h := range e.Hints {
		if h.PID == 60 {
			t.Errorf("cmdline 含裸子串 1180801 的 pid 60 不得成为线索: %+v", h)
		}
	}
	if len(e.Hints) != 1 || e.Hints[0].PID != 61 {
		t.Fatalf("hints = %+v, want 仅 pid 61", e.Hints)
	}
	if h := e.Hints[0]; h.Match != "cmdline" || h.CgroupUnit != "probe.service" ||
		!strings.Contains(h.Cmdline, "--port=18080") {
		t.Errorf("hint 内容 = %+v", h)
	}
}

func TestListenSocket_UnresolvedWhenNoHint(t *testing.T) {
	root := makeListenHintFixture(t)
	// Keep only the decoy process containing 1180801; the socket still has no
	// fd owner, so no token matches.
	if err := os.RemoveAll(filepath.Join(root, "61")); err != nil {
		t.Fatal(err)
	}
	res, err := resolveListen(root, "tcp", 18080)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("监听条目数 = %d, want 1: %+v", len(res.Entries), res)
	}
	e := res.Entries[0]
	if e.Attribution != "unresolved" {
		t.Errorf("attribution = %q, want unresolved", e.Attribution)
	}
	if len(e.Hints) != 0 {
		t.Errorf("无命中时 hints 应为空: %+v", e.Hints)
	}
}
