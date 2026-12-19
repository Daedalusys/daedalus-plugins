// Read-only /proc primitives: root resolution, pid enumeration,
// stat/status/cmdline parsing, two-sample CPU snapshots, and process-tree
// building. All access goes through os.ReadDir/ReadFile/Readlink with zero
// exec and zero writes; pid arguments are validated as positive integers before
// strconv.Itoa path joins, so input never becomes path components (dynamic
// paths are code-generated integer directory names).
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// EnvProcRoot overrides the /proc root (for test fixtures and container
// mounts); a missing or unreadable target errors explicitly and never falls
// back silently.
const EnvProcRoot = "DAEDALUS_PROC_ROOT"

const (
	defaultProcRoot = "/proc"
	// userHZ is USER_HZ: 100 on mainstream Linux architectures (x86_64/aarch64),
	// and stat's utime/stime are in jiffies of this granularity.
	userHZ = 100
	// cpuSampleInterval is the proc_list two-sample window;
	// CPU% = Δjiffies/USER_HZ/Δt.
	cpuSampleInterval = 100 * time.Millisecond
)

// ErrNoUsableProcRoot means both default and env candidates are unreadable;
// report it explicitly.
var ErrNoUsableProcRoot = errors.New("proc: /proc 根目录不可读")

// resolveProcRoot resolution chain: env override (must exist and be
// readable) → /proc → explicit error.
func resolveProcRoot() (string, error) {
	if v := os.Getenv(EnvProcRoot); v != "" {
		if !usableProcRoot(v) {
			return "", fmt.Errorf("%w: %s=%q 不存在或不可读", ErrNoUsableProcRoot, EnvProcRoot, v)
		}
		return v, nil
	}
	if !usableProcRoot(defaultProcRoot) {
		return "", fmt.Errorf("%w: %s", ErrNoUsableProcRoot, defaultProcRoot)
	}
	return defaultProcRoot, nil
}

// usableProcRoot requires "openable and listable": plain files also open
// successfully, so directory semantics must be checked with Readdirnames; an
// empty directory (EOF) counts as usable.
func usableProcRoot(dir string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = f.Readdirnames(1)
	return err == nil || errors.Is(err, io.EOF)
}

// listPIDs enumerates numeric subdirectory names under root in ascending
// order. If ReadDir fails, it errors; a pid that vanishes between enumeration
// and reading (process-exit race) is skipped by callers.
func listPIDs(root string) ([]int, error) {
	dirs, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("proc: 读取 %s 失败: %w", root, err)
	}
	var pids []int
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		if n, err := strconv.Atoi(d.Name()); err == nil && n > 0 {
			pids = append(pids, n)
		}
	}
	sort.Ints(pids)
	return pids, nil
}

// statFields is the subset of /proc/<pid>/stat fields this view consumes. comm
// may contain spaces and parentheses, so split at the last ')' and index
// subsequent whitespace-separated fields from state onward.
type statFields struct {
	comm  string
	state string
	ppid  int
	utime uint64
	stime uint64
}

func parseStat(data string) (statFields, error) {
	open := strings.IndexByte(data, '(')
	closing := strings.LastIndexByte(data, ')')
	if open < 0 || closing <= open {
		return statFields{}, errors.New("proc: stat 缺少 comm 括号段")
	}
	f := statFields{comm: data[open+1 : closing]}
	rest := strings.Fields(data[closing+1:])
	// rest[0]=state(field 3) rest[1]=ppid(4) rest[11]=utime(14) rest[12]=stime(15)
	if len(rest) < 13 {
		return statFields{}, fmt.Errorf("proc: stat 字段不足: %d", len(rest))
	}
	f.state = rest[0]
	ppid, err := strconv.Atoi(rest[1])
	if err != nil {
		return statFields{}, fmt.Errorf("proc: stat ppid 非整数: %q", rest[1])
	}
	f.ppid = ppid
	if f.utime, err = strconv.ParseUint(rest[11], 10, 64); err != nil {
		return statFields{}, fmt.Errorf("proc: stat utime 非整数: %q", rest[11])
	}
	if f.stime, err = strconv.ParseUint(rest[12], 10, 64); err != nil {
		return statFields{}, fmt.Errorf("proc: stat stime 非整数: %q", rest[12])
	}
	return f, nil
}

// parseStatusRSS extracts VmRSS from /proc/<pid>/status (kB → bytes); kernel
// threads without that line take the zero branch, which is not an error.
func parseStatusRSS(data string) int64 {
	for _, line := range strings.Split(data, "\n") {
		if v, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			fields := strings.Fields(v)
			if len(fields) >= 1 {
				if kb, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
					return kb * 1024
				}
			}
			return 0
		}
	}
	return 0
}

// readCmdline reads the NUL-separated command line and restores the argv array;
// kernel threads have an empty file and return nil.
func readCmdline(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var argv []string
	for _, piece := range strings.Split(string(data), "\x00") {
		if piece != "" {
			argv = append(argv, piece)
		}
	}
	return argv, nil
}

// procInfo is a compact process row: pid/name/ppid/state/cmdline/cpu/mem
// (cumulative jiffies are included and CPU% is the average over the
// two-sample window).
type procInfo struct {
	PID            int      `json:"pid"`
	Name           string   `json:"name"`
	PPID           int      `json:"ppid"`
	State          string   `json:"state"`
	Cmdline        []string `json:"cmdline"`
	CPUPercent     float64  `json:"cpu_percent"`
	MemoryRSSBytes int64    `json:"memory_rss_bytes"`
	CPUJiffies     uint64   `json:"cpu_time_jiffies"`
}

// procSnapshot reads one pid's stat/status/cmdline; failures (race
// disappearance, insufficient permission) return err and callers count them as
// skipped.
func procSnapshot(root string, pid int) (procInfo, statFields, error) {
	base := filepath.Join(root, strconv.Itoa(pid))
	st, err := os.ReadFile(filepath.Join(base, "stat"))
	if err != nil {
		return procInfo{}, statFields{}, err
	}
	sf, err := parseStat(string(st))
	if err != nil {
		return procInfo{}, statFields{}, err
	}
	info := procInfo{PID: pid, Name: sf.comm, PPID: sf.ppid, State: sf.state,
		CPUJiffies: sf.utime + sf.stime}
	if rss, err := os.ReadFile(filepath.Join(base, "status")); err == nil {
		info.MemoryRSSBytes = parseStatusRSS(string(rss))
	}
	if argv, err := readCmdline(filepath.Join(base, "cmdline")); err == nil {
		info.Cmdline = argv
	}
	return info, sf, nil
}

// scanProcList produces process snapshots with two samples: the first pass
// reads stat for all pids, then after a fixed interval the second pass re-reads
// only stat to compute Δjiffies; a single process read failure is silently
// skipped and counted (races are normal).
func scanProcList(root, filter string) ([]procInfo, int, error) {
	pids, err := listPIDs(root)
	if err != nil {
		return nil, 0, err
	}
	type firstPass struct {
		info procInfo
		sf   statFields
	}
	pass1 := make([]firstPass, 0, len(pids))
	skipped := 0
	for _, pid := range pids {
		info, sf, err := procSnapshot(root, pid)
		if err != nil {
			skipped++
			continue
		}
		pass1 = append(pass1, firstPass{info: info, sf: sf})
	}
	time.Sleep(cpuSampleInterval)
	out := make([]procInfo, 0, len(pass1))
	for _, fp := range pass1 {
		st, err := os.ReadFile(filepath.Join(root, strconv.Itoa(fp.info.PID), "stat"))
		if err == nil {
			if sf2, err2 := parseStat(string(st)); err2 == nil {
				delta := int64(sf2.utime+sf2.stime) - int64(fp.sf.utime+fp.sf.stime)
				if delta > 0 {
					fp.info.CPUPercent = float64(delta) / float64(userHZ) /
						cpuSampleInterval.Seconds() * 100
				}
			}
		}
		if filter == "" || procMatches(fp.info, filter) {
			out = append(out, fp.info)
		}
	}
	return out, skipped, nil
}

func procMatches(info procInfo, filter string) bool {
	if strings.Contains(info.Name, filter) {
		return true
	}
	return strings.Contains(strings.Join(info.Cmdline, " "), filter)
}

// treeNode is a nested proc_tree node; Children are sorted by ascending pid.
type treeNode struct {
	PID      int        `json:"pid"`
	Name     string     `json:"name"`
	Children []treeNode `json:"children"`
}

// buildProcTree builds the process tree rooted at rootPID. The visited set
// prevents infinite descent from ppid cycles (abnormal ppid subtrees are pruned
// without error).
func buildProcTree(root string, rootPID int) (*treeNode, int, error) {
	pids, err := listPIDs(root)
	if err != nil {
		return nil, 0, err
	}
	children := map[int][]int{}
	names := map[int]string{}
	for _, pid := range pids {
		base := filepath.Join(root, strconv.Itoa(pid))
		st, err := os.ReadFile(filepath.Join(base, "stat"))
		if err != nil {
			continue
		}
		sf, err := parseStat(string(st))
		if err != nil {
			continue
		}
		children[sf.ppid] = append(children[sf.ppid], pid)
		names[pid] = sf.comm
	}
	for k := range children {
		sort.Ints(children[k])
	}
	if _, ok := names[rootPID]; !ok {
		return nil, 0, fmt.Errorf("proc: 根进程 %d 不存在", rootPID)
	}
	visited := map[int]bool{}
	var walk func(int) treeNode
	walk = func(pid int) treeNode {
		visited[pid] = true
		node := treeNode{PID: pid, Name: names[pid], Children: []treeNode{}}
		for _, c := range children[pid] {
			if visited[c] {
				continue
			}
			node.Children = append(node.Children, walk(c))
		}
		return node
	}
	tree := walk(rootPID)
	return &tree, len(names), nil
}
