package main

// startup_test.go — process-level evidence of startup fail-closed: when the tier table is
// unreadable main() must refuse startup with exit code 2, not silently start on factory
// defaults (which would disguise a config incident as "more conservative defaults").

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"testing"
)

const helperEnv = "GO_WANT_TX_STARTUP_HELPER"

// TestStartupHelperProcess is not a real test: it is invoked as a subprocess by the test above and runs main() directly.
func TestStartupHelperProcess(t *testing.T) {
	if os.Getenv(helperEnv) != "1" {
		t.Skip("仅作为子进程辅助入口")
	}
	main()
}

// runHelperProcess runs main() once in a subprocess and returns the exit code; env is appended after the parent environment.
func runHelperProcess(t *testing.T, env []string, stderr *bytes.Buffer) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestStartupHelperProcess")
	cmd.Env = append(os.Environ(), append([]string{helperEnv + "=1"}, env...)...)
	cmd.Stderr = stderr
	err := cmd.Run()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("子进程启动失败: %v", err)
	}
	return exitErr.ExitCode()
}
