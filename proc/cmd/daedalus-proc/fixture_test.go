// Shared /proc fixture: a fake /proc tree matching real kernel file formats
// field for field. Topology: 1 (systemd) → {2 kthreadd kernel thread,
// 40 nginx → 41 "worker with space"}; table files cover tcp
// LISTEN/ESTABLISHED, tcp6, and udp UNCONN/connected rows.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// statLine builds /proc/<pid>/stat: comm may contain spaces/parentheses;
// fields after state follow the real kernel order, with utime/stime at
// rest[11]/rest[12] (global fields 14/15).
func statLine(pid int, comm, state string, ppid int, utime, stime uint64) string {
	fields := make([]string, 0, 22)
	fields = append(fields, fmt.Sprintf("%d", pid), fmt.Sprintf("(%s)", comm),
		state, fmt.Sprintf("%d", ppid))
	// pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt (fields 5-13)
	fields = append(fields, "0", "0", "0", "0", "-1", "4194304", "133", "0", "0")
	fields = append(fields, fmt.Sprint(utime), fmt.Sprint(stime))
	fields = append(fields, "0", "0", "20", "0", "1", "0")
	return strings.Join(fields, " ") + " 0\n"
}

func writeProcFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// makeProcFixture creates a fake /proc root and returns its path.
func makeProcFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	pidDir := func(pid int) string { return filepath.Join(root, fmt.Sprint(pid)) }

	writeProcFile(t, filepath.Join(pidDir(1), "stat"), statLine(1, "systemd", "S", 0, 500, 100))
	writeProcFile(t, filepath.Join(pidDir(1), "status"), "Name:\tsystemd\nState:\tS (sleeping)\nVmRSS:\t1234 kB\n")
	writeProcFile(t, filepath.Join(pidDir(1), "cmdline"), "/usr/lib/systemd/systemd\x00--switched-root\x00\x00")
	writeProcFile(t, filepath.Join(pidDir(1), "cgroup"), "0::/init.scope\n")

	// Kernel thread: empty cmdline and no VmRSS line in status.
	writeProcFile(t, filepath.Join(pidDir(2), "stat"), statLine(2, "kthreadd", "S", 1, 0, 0))
	writeProcFile(t, filepath.Join(pidDir(2), "status"), "Name:\tkthreadd\nState:\tS (sleeping)\n")
	writeProcFile(t, filepath.Join(pidDir(2), "cmdline"), "")
	writeProcFile(t, filepath.Join(pidDir(2), "cgroup"), "0::/\n")

	writeProcFile(t, filepath.Join(pidDir(40), "stat"), statLine(40, "nginx", "R", 1, 77, 5))
	writeProcFile(t, filepath.Join(pidDir(40), "status"), "Name:\tnginx\nVmRSS:\t987 kB\n")
	writeProcFile(t, filepath.Join(pidDir(40), "cmdline"), "/usr/sbin/nginx\x00-g\x00daemon off;\x00")
	writeProcFile(t, filepath.Join(pidDir(40), "cgroup"), "0::/system.slice/nginx.service\n")

	// comm with spaces: exercises parsing split on the last ')'.
	writeProcFile(t, filepath.Join(pidDir(41), "stat"), statLine(41, "worker with space", "S", 40, 10, 2))
	writeProcFile(t, filepath.Join(pidDir(41), "cmdline"), "worker\x00--spawn\x00")
	writeProcFile(t, filepath.Join(pidDir(41), "cgroup"), "10:name=systemd:/user.slice/dbus\\x2d:1.100.scope\n")

	// fd layout: pid 40 holds two sockets (8080/53), a regular file, a pipe,
	// and anon_inode; pid 41 holds a tcp6 socket; 777 is unowned (simulates
	// another user's process outside the permission boundary).
	fdBase := func(pid int) string { return filepath.Join(pidDir(pid), "fd") }
	link := func(pid, fd int, target string) {
		t.Helper()
		p := filepath.Join(fdBase(pid), fmt.Sprint(fd))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatalf("symlink %s: %v", p, err)
		}
	}
	link(40, 3, "socket:[555]")
	link(40, 4, "/var/log/nginx.log")
	link(40, 5, "pipe:[111]")
	link(40, 6, "socket:[999]")
	link(40, 7, "anon_inode:[eventfd]")
	link(41, 8, "socket:[888]")
	writeProcFile(t, filepath.Join(pidDir(40), "fdinfo", "3"), "pos:\t42\nflags:\t02000002\n")
	writeProcFile(t, filepath.Join(pidDir(40), "fdinfo", "4"), "pos:\t1024\nmtimes:\t100\n")

	writeProcFile(t, filepath.Join(root, "net", "tcp"),
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 555 1 0000000000000000 100 0 0 10 0\n"+
			"   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 777 1 0000000000000000 100 0 0 10 0\n"+
			"   2: 0100007F:1F90 0200007F:C000 01 00000000:00000000 00:00000000 00000000     0        0 556 1 0000000000000000 100 0 0 10 0\n")
	writeProcFile(t, filepath.Join(root, "net", "tcp6"),
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 00000000000000000000000001000000:2382 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 888 1 0000000000000000 100 0 0 10 0\n")
	writeProcFile(t, filepath.Join(root, "net", "udp"),
		"   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 999 1 0000000000000000 100 0 0 10 0\n"+
			"   1: 0100007F:0035 0101007F:4000 07 00000000:00000000 00:00000000 00000000     0        0 1000 1 0000000000000000 100 0 0 10 0\n")
	// net/udp6 is intentionally missing: verifies tolerance for missing tables.
	return root
}
