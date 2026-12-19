package main

import "strings"

// distroInfo is the three fields we care about from os-release.
type distroInfo struct {
	ID         string `json:"id"`
	VersionID  string `json:"version_id"`
	PrettyName string `json:"pretty_name"`
}

// packageManager is the detected package manager and its absolute binary path.
type packageManager struct {
	Name   string `json:"name"`
	Binary string `json:"binary"`
}

// packageManagerCandidates is the package manager candidate table, in priority
// order: a host may have several package managers at once (dnf and yum
// coexisting during migration is common), and a fixed order keeps results
// stable.
//
// These paths are only stat existence probes and never open file contents, so
// they do not go into manifest permissions.read — read only declares paths whose
// contents are read.
var packageManagerCandidates = []struct {
	Name  string
	Paths []string
}{
	{Name: "apt", Paths: []string{"/usr/bin/apt-get", "/bin/apt-get"}},
	{Name: "dnf", Paths: []string{"/usr/bin/dnf", "/usr/sbin/dnf", "/bin/dnf", "/sbin/dnf"}},
	{Name: "yum", Paths: []string{"/usr/bin/yum", "/usr/sbin/yum", "/bin/yum", "/sbin/yum"}},
	{Name: "zypper", Paths: []string{"/usr/bin/zypper", "/usr/sbin/zypper"}},
	{Name: "apk", Paths: []string{"/usr/sbin/apk", "/usr/bin/apk", "/sbin/apk", "/bin/apk"}},
}

// initSystemdPath is systemd's runtime marker directory: its existence means
// systemd is running.
const initSystemdPath = "/run/systemd/system"

// detectPackageManager returns the first package manager hit in candidate
// order; when none match it returns unknown — with insufficient evidence,
// writing unknown is more useful than guessing.
func detectPackageManager(exists func(string) bool) packageManager {
	for _, cand := range packageManagerCandidates {
		for _, p := range cand.Paths {
			if exists(p) {
				return packageManager{Name: cand.Name, Binary: p}
			}
		}
	}
	return packageManager{Name: "unknown"}
}

// detectInit recognizes only systemd as init: anything other than
// /run/systemd/system is unknown.
func detectInit(exists func(string) bool) string {
	if exists(initSystemdPath) {
		return "systemd"
	}
	return "unknown"
}

// osStatePayload builds the os_state response. When distro is unreadable (the
// SDK returns a map with an error key), the whole payload degrades to an error
// key instead of an MCP error — matching sysinfo's error-key convention.
func osStatePayload(osr map[string]any) map[string]any {
	if errVal, ok := osr["error"]; ok {
		return map[string]any{"error": errVal}
	}
	return map[string]any{
		"distro": distroInfo{
			ID:         osReleaseField(osr, "ID"),
			VersionID:  osReleaseField(osr, "VERSION_ID"),
			PrettyName: osReleaseField(osr, "PRETTY_NAME"),
		},
		"package_manager": detectPackageManager(pathExists),
		"init":            detectInit(pathExists),
	}
}

// osReleaseField gets one os-release field; missing or wrong-typed values
// return an empty string.
func osReleaseField(osr map[string]any, key string) string {
	v, ok := osr[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}
