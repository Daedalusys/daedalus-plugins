// service.list implementation: filter-pattern validation, direct
// systemctl list-units execution, and parsing of the UNIT/LOAD/ACTIVE/SUB
// columns. Tool registration stays in main.go's newServer; splitting this file
// from main.go keeps both well under the 250 pure LOC ceiling.
//
// Security boundary matches service.query: the filter pattern passes the
// whitelist character class and traversal check (fail-closed rejection before
// argv construction), then runs through os/exec with direct argv, never sh -c.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
)

// serviceListIn maps service.list(filter: str = "*"). Filter uses *string to
// distinguish "not supplied by the client" (nil → default "*") from
// "explicitly empty string" (→ rejected).
type serviceListIn struct {
	Filter *string `json:"filter"`
}

// listFilterAll is the wildcard default filter: when filter equals it, no
// filter argument is appended (systemctl lists everything by default).
const listFilterAll = "*"

// handleServiceList is the audit entry point for service.list: filter
// validation rejection maps to denied, systemctl failure to error, and the
// rest to success. args record filter only when explicitly supplied.
func handleServiceList(ctx context.Context, _ *mcp.CallToolRequest, in serviceListIn) (*mcp.CallToolResult, any, error) {
	res, outcome, cause := serviceListResult(ctx, in)
	args := map[string]any{}
	if in.Filter != nil {
		args["filter"] = *in.Filter
	}
	recordAudit("service.list", outcome, args, cause)
	return res, nil, nil
}

func serviceListResult(ctx context.Context, in serviceListIn) (*mcp.CallToolResult, string, error) {
	const toolName = "service.list"

	filter := listFilterAll
	if in.Filter != nil {
		filter = *in.Filter
	}
	if err := validateListFilter(filter); err != nil {
		return raisedError(toolName, err), "denied", err
	}
	states, err := runSystemctlList(ctx, filter)
	if err != nil {
		return raisedError(toolName, err), "error", err
	}
	// Each successful service.list call writes one entry (not per unit):
	// Name = effective filter (default "*"), payload = the same []ServiceState
	// JSON returned in the response. Best effort: write failures only go to
	// stderr and never change the tool result.
	recordServiceState(filter, states)
	return jsonResult(states), "success", nil
}

// validateListFilter validates the list filter pattern. Allowed: the literal
// "*" (meaning no filter) or a pattern matching the unit-name whitelist
// character class without ".." traversal — glob metacharacters, path
// separators, whitespace, non-ASCII, and NUL bytes are naturally rejected by
// the character class, so invalid patterns never reach argv and cannot trigger
// shell glob expansion or systemctl-side semantic escapes. filter is a pattern,
// not a unit name, so no suffix completion is applied.
func validateListFilter(filter string) error {
	if filter == "" {
		return errors.New("filter 不能为空")
	}
	if filter == listFilterAll {
		return nil
	}
	if !unitNamePattern.MatchString(filter) {
		return fmt.Errorf("非法过滤模式: %q", filter)
	}
	if strings.Contains(filter, "..") {
		return fmt.Errorf("非法过滤模式(路径遍历): %q", filter)
	}
	return nil
}

// runSystemctlList runs `systemctl list-units ... [filter]` with direct argv
// (never sh -c); when filter is "*", the filter argument is omitted. Results
// are explicitly sorted by unit name so deterministic output does not depend on
// systemctl's own ordering.
func runSystemctlList(ctx context.Context, filter string) ([]objectmodel.ServiceState, error) {
	execCtx, cancel := context.WithTimeout(ctx, systemctlTimeout)
	defer cancel()

	args := []string{"list-units", "--type=service", "--all", "--no-pager", "--no-legend"}
	if filter != listFilterAll {
		args = append(args, filter)
	}

	cmd := exec.CommandContext(execCtx, systemctlBinary, args...)
	// Nil stdin (→ /dev/null): the server's stdin is the JSON-RPC frame stream,
	// and a child inheriting the pipe would swallow unread protocol data.
	cmd.Stdin = nil
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("systemctl list-units 失败: %w(%s)", err, strings.TrimSpace(stderr.String()))
	}
	states := parseListUnits(stdout.String())
	slices.SortFunc(states, func(a, b objectmodel.ServiceState) int {
		return strings.Compare(a.Name, b.Name)
	})
	return states, nil
}

// parseListUnits parses list-units output lines: the UNIT column may carry a
// systemd status glyph prefix (●/*/×, etc.), so instead of fixed column
// indices it locates the first field matching the unit-name character class and
// ending in .service, naturally skipping glyphs and alignment spaces; lines
// without a unit name are silently skipped. Properties keys match the
// service.query whitelist, and DesiredState is always empty (observation has no
// desired state).
func parseListUnits(out string) []objectmodel.ServiceState {
	states := []objectmodel.ServiceState{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		idx := slices.IndexFunc(fields, func(f string) bool {
			return strings.HasSuffix(f, ".service") && unitNamePattern.MatchString(f)
		})
		if idx < 0 || idx+3 >= len(fields) {
			continue
		}
		states = append(states, objectmodel.ServiceState{
			Kind:         string(objectmodel.KindService),
			Name:         fields[idx],
			DesiredState: "",
			Properties: map[string]string{
				"LoadState":   fields[idx+1],
				"ActiveState": fields[idx+2],
				"SubState":    fields[idx+3],
			},
		})
	}
	return states
}
