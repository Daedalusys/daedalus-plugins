// Parses /proc/net listener tables and maps socket inodes back to pids.
// tcp/tcp6 take LISTEN (0A) entries; udp/udp6 take unconnected binds with an
// all-zero remote. Ownership is mapped by scanning every /proc/<pid>/fd for
// socket:[ino] links. When fds are unreadable (non-root reading another
// process), degrade to cmdline port-token hints instead of treating
// "unreadable" as "unowned". Zero exec (no ss/netstat) and zero writes.
package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// socketEntry is one parsed row from /proc/net/{tcp,tcp6,udp,udp6}.
type socketEntry struct {
	Proto   string `json:"proto"`
	LocalIP string `json:"local_address"`
	Port    int    `json:"local_port"`
	State   string `json:"state"`
	Inode   uint64 `json:"inode"`
}

// listenResult is the proc_listen view payload; Unowned counts entries whose
// owning process could not be found.
type listenResult struct {
	Entries []listenEntry `json:"listeners"`
	Scanned int           `json:"scanned_sockets"`
	Unowned int           `json:"unowned_sockets"`
}

// listenEntry is one listener; see the attribution* constants for the three
// attribution states.
type listenEntry struct {
	socketEntry
	PIDs        []int             `json:"pids"`
	Names       []string          `json:"names"`
	Attribution string            `json:"attribution"`
	Hints       []attributionHint `json:"hints,omitempty"`
}

// Port attribution has three states: fd_match is confirmed via /proc/<pid>/fd;
// cmdline_hint is a port-token hit in a visible process's cmdline when fds are
// unreadable; unresolved means neither piece of evidence exists.
const (
	attributionFDMatch     = "fd_match"
	attributionCmdlineHint = "cmdline_hint"
	attributionUnresolved  = "unresolved"
)

// attributionHint is clue-level evidence: attribution comes not from
// /proc/<pid>/fd (insufficient permissions) but from a visible process's
// cmdline port token plus its cgroup unit.
type attributionHint struct {
	PID        int    `json:"pid"`
	Cmdline    string `json:"cmdline"`
	CgroupUnit string `json:"cgroup_unit,omitempty"`
	Match      string `json:"match"`
}

// portTokenMatch decides whether cmdline names the port as an independent
// token: argv equals the port number or appears as "--port=<port>" / ":<port>".
// Never do raw substring matching — otherwise 1180801 would identify an
// unrelated process as the owner of 18080.
func portTokenMatch(args []string, port int) bool {
	want := strconv.Itoa(port)
	suffix := ":" + want
	for _, a := range args {
		if a == want || a == "--port="+want || strings.HasSuffix(a, suffix) {
			return true
		}
	}
	return false
}

// hintCandidate is a cmdline snapshot of a visible process; its cgroup unit is
// resolved only on a hit.
type hintCandidate struct {
	pid  int
	argv []string
}

// cmdlineCandidates enumerates readable process cmdlines under /proc as the
// clue source when fd lookup fails. Processes whose cmdline is unreadable
// (other users under hidepid, kernel threads) are skipped.
func cmdlineCandidates(root string) []hintCandidate {
	pids, err := listPIDs(root)
	if err != nil {
		return nil
	}
	var out []hintCandidate
	for _, pid := range pids {
		argv, err := readCmdline(filepath.Join(root, strconv.Itoa(pid), "cmdline"))
		if err != nil || len(argv) == 0 {
			continue
		}
		out = append(out, hintCandidate{pid: pid, argv: argv})
	}
	return out
}

// cmdlineHints finds candidates with a matching port token; on a hit it also
// resolves the process's cgroup unit so the hint lands on a systemd unit.
func cmdlineHints(root string, cands []hintCandidate, port int) []attributionHint {
	var out []attributionHint
	for _, c := range cands {
		if !portTokenMatch(c.argv, port) {
			continue
		}
		h := attributionHint{PID: c.pid, Cmdline: strings.Join(c.argv, " "), Match: "cmdline"}
		if data, err := os.ReadFile(filepath.Join(root, strconv.Itoa(c.pid), "cgroup")); err == nil {
			_, h.CgroupUnit = parseCgroup(string(data))
		}
		out = append(out, h)
	}
	return out
}

// netFiles pairs each /proc/net table file with its protocol label.
var netFiles = []struct {
	name, proto string
}{
	{"net/tcp", "tcp"}, {"net/tcp6", "tcp"},
	{"net/udp", "udp"}, {"net/udp6", "udp"},
}

// parseNetLine parses a data row (first column like "12:"; field order:
// local rem st ... inode[9]).
func parseNetLine(line, proto string) (socketEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 10 || !strings.HasSuffix(fields[0], ":") {
		return socketEntry{}, false
	}
	st, err := strconv.ParseUint(fields[3], 16, 8)
	if err != nil {
		return socketEntry{}, false
	}
	e := socketEntry{Proto: proto}
	if e.LocalIP, e.Port, err = parseHexAddress(fields[1]); err != nil {
		return socketEntry{}, false
	}
	rem, remPort, err := parseHexAddress(fields[2])
	if err != nil {
		return socketEntry{}, false
	}
	switch proto {
	case "tcp":
		if st != 0x0A {
			return socketEntry{}, false
		}
		e.State = "LISTEN"
	case "udp":
		// UDP has no LISTEN state: all-zero remote address and port is an
		// unconnected bind (a listening service).
		if (rem != "0.0.0.0" && rem != "::") || remPort != 0 {
			return socketEntry{}, false
		}
		e.State = "UNCONN"
	}
	if inode, err := strconv.ParseUint(fields[9], 10, 64); err == nil {
		e.Inode = inode
	}
	return e, true
}

// parseHexAddress parses "0100007F:1F90": the IP is little-endian by 32-bit
// words (x86/arm64 kernel printing order), and the port is uppercase hex.
func parseHexAddress(s string) (string, int, error) {
	ipPart, portPart, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, fmt.Errorf("缺 ':' 分隔: %q", s)
	}
	port, err := strconv.ParseUint(portPart, 16, 16)
	if err != nil {
		return "", 0, fmt.Errorf("端口十六进制非法: %q", portPart)
	}
	raw, err := hex.DecodeString(ipPart)
	if err != nil {
		return "", 0, fmt.Errorf("IP 十六进制非法: %q", ipPart)
	}
	if n := len(raw); n != 4 && n != 16 {
		return "", 0, fmt.Errorf("IP 字节数异常: %d", n)
	}
	// Reverse each 4-byte group (little-endian); v4 then reads as dotted decimal.
	buf := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		for j := 0; j < 4; j++ {
			buf[i+j] = raw[i+3-j]
		}
	}
	return net.IP(buf).String(), int(port), nil
}

// scanListenSockets reads the four tables and filters by proto/port; missing
// table files are skipped (e.g. minimal containers without IPv6), and an error
// is returned only when none of the four is readable.
func scanListenSockets(root, proto string, port int) ([]socketEntry, error) {
	var out []socketEntry
	seen := 0
	for _, nf := range netFiles {
		if !strings.HasPrefix(nf.proto, proto) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, nf.name))
		if err != nil {
			continue
		}
		seen++
		for _, line := range strings.Split(string(data), "\n") {
			e, ok := parseNetLine(line, proto)
			if !ok || (port > 0 && e.Port != port) {
				continue
			}
			out = append(out, e)
		}
	}
	if seen == 0 {
		return nil, fmt.Errorf("proc: %s 下 net/%ss、net/%ss6 表均不可读", root, proto, proto)
	}
	return out, nil
}

// socketOwnerMap scans all /proc/<pid>/fd links to build an inode → pids map;
// directories without permission are silently skipped so lookup degrades to
// unowned.
func socketOwnerMap(root string) map[uint64][]int {
	m := map[uint64][]int{}
	pids, err := listPIDs(root)
	if err != nil {
		return m
	}
	for _, pid := range pids {
		dir := filepath.Join(root, strconv.Itoa(pid), "fd")
		links, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, l := range links {
			target, err := os.Readlink(filepath.Join(dir, l.Name()))
			if err != nil {
				continue
			}
			ino, ok := socketInode(target)
			if !ok {
				continue
			}
			if !slicesContains(m[ino], pid) {
				m[ino] = append(m[ino], pid)
			}
		}
	}
	return m
}

func socketInode(target string) (uint64, bool) {
	rest, ok := strings.CutPrefix(target, "socket:[")
	if !ok {
		return 0, false
	}
	rest, ok = strings.CutSuffix(rest, "]")
	if !ok {
		return 0, false
	}
	ino, err := strconv.ParseUint(rest, 10, 64)
	return ino, err == nil && ino > 0
}

func slicesContains(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// resolveListen combines table scanning with inode lookup to produce a
// listener view with process ownership; when fd lookup finds nothing, it falls
// back to clue-level attribution from visible cmdline port tokens.
func resolveListen(root, proto string, port int) (*listenResult, error) {
	socks, err := scanListenSockets(root, proto, port)
	if err != nil {
		return nil, err
	}
	owners := socketOwnerMap(root)
	names := map[int]string{}
	res := &listenResult{Entries: []listenEntry{}, Scanned: len(socks)}
	var cands []hintCandidate
	candsReady := false
	for _, e := range socks {
		pids := owners[e.Inode]
		entry := listenEntry{socketEntry: e, PIDs: pids}
		if len(pids) == 0 {
			res.Unowned++
			entry.PIDs = []int{}
			entry.Attribution = attributionUnresolved
			if e.Port > 0 {
				if !candsReady {
					cands = cmdlineCandidates(root)
					candsReady = true
				}
				entry.Hints = cmdlineHints(root, cands, e.Port)
				if len(entry.Hints) > 0 {
					entry.Attribution = attributionCmdlineHint
				}
			}
		} else {
			entry.Attribution = attributionFDMatch
			entry.Names = make([]string, 0, len(pids))
			for _, pid := range pids {
				if _, ok := names[pid]; !ok {
					if st, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "stat")); err == nil {
						if sf, err := parseStat(string(st)); err == nil {
							names[pid] = sf.comm
						}
					}
				}
				entry.Names = append(entry.Names, names[pid])
			}
		}
		res.Entries = append(res.Entries, entry)
	}
	return res, nil
}
