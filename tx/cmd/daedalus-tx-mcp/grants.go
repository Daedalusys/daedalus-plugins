// grants.go — read-only surface: tx_grants lists "grants the current executor can use".
//
// Only grants bound to the executor are listed: listing someone else's grant would hand an
// unauthorized caller their directory. Bad files go separately into invalid[]; one bad file
// must not block the whole list. Expired grants are still listed and marked expired — hiding
// them would make the agent think "there are no grants", when the real action is "ask a
// human to reissue".
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/grant"
)

// toolGrants matches manifest.tools verbatim and is the tool field in the audit chain.
const toolGrants = "tx_grants"

// grantBrief is the summary of one grant usable by the current executor. tx_grants and a
// rejection's available_grants share it: building the shape in two places would drift.
type grantBrief struct {
	ID        string   `json:"id"`
	Scope     []string `json:"scope"`
	ExpiresAt string   `json:"expires_at"`
	MaxUses   int      `json:"max_uses"`
	Used      int      `json:"used"`
	Remaining int      `json:"remaining"`
	Expired   bool     `json:"expired"`
}

// grantInvalidEntry is evidence that "this grant file is bad": a bad file does not block the list, but must not be silently swallowed.
type grantInvalidEntry struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// executorView lets the agent know which identity is asking: the listed entries hold only for that identity.
type executorView struct {
	UID  uint32 `json:"uid"`
	Name string `json:"name"`
}

type grantsView struct {
	Executor executorView        `json:"executor"`
	Grants   []grantBrief        `json:"grants"`
	Invalid  []grantInvalidEntry `json:"invalid"`
}

// listUsableGrants is the single enumeration source for tx_grants and rejections. usable
// contains only grants bound to the current executor; invalid collects files that fail parsing
// or have a mismatched id. If the dir or ledger is unreadable, return an error: used/remaining
// would be untrustworthy, better not to report them.
func listUsableGrants() (usable []grantBrief, invalid []grantInvalidEntry, err error) {
	usable = []grantBrief{}
	invalid = []grantInvalidEntry{}

	dir := grantsDir()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		// A fresh machine has never issued a grant: empty list, not an error.
		return usable, invalid, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("读条子目录 %s 失败: %v", dir, err)
	}

	// Usage comes from the executor's own ledger and shares the same folded result as decisions:
	// reading another file would make remaining in the list disagree with the count actually used.
	counts, err := grantUsage.snapshot()
	if err != nil {
		return nil, nil, err
	}

	now := time.Now()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		ownerUID, ownerName, data, readErr := readGrantFile(filepath.Join(dir, name))
		if errors.Is(readErr, os.ErrNotExist) {
			// Revoked between enumeration and read (revocation = deleting the file): not a bad file.
			continue
		}
		if readErr != nil {
			invalid = append(invalid, grantInvalidEntry{File: name, Error: shortErrText(readErr)})
			continue
		}
		g, parseErr := grant.Parse(data)
		if parseErr != nil {
			invalid = append(invalid, grantInvalidEntry{File: name, Error: shortErrText(parseErr)})
			continue
		}
		if g.ID != id {
			invalid = append(invalid, grantInvalidEntry{
				File:  name,
				Error: fmt.Sprintf("文件内 id=%q 与文件名不符", g.ID),
			})
			continue
		}
		// Anything failing binding is omitted — do not even tell an unauthorized caller it exists.
		if bindErr := grant.BindExecutor(g, ownerUID, ownerName, executorUID, executorName); bindErr != nil {
			continue
		}
		used := counts[g.ID]
		remaining := g.MaxUses - used
		if remaining < 0 {
			remaining = 0
		}
		usable = append(usable, grantBrief{
			ID:        g.ID,
			Scope:     g.Scope,
			ExpiresAt: g.ExpiresAt.UTC().Format(time.RFC3339),
			MaxUses:   g.MaxUses,
			Used:      used,
			Remaining: remaining,
			Expired:   g.Expired(now),
		})
	}
	// Sort by id: directory enumeration order is not a contract, and list-order drift would
	// make two client snapshots look like "the grants changed".
	sort.Slice(usable, func(i, j int) bool { return usable[i].ID < usable[j].ID })
	sort.Slice(invalid, func(i, j int) bool { return invalid[i].File < invalid[j].File })
	return usable, invalid, nil
}

// txGrants is the handler for tx_grants: zero writes (reads only the grant dir and its own ledger), writes a single audit record.
func txGrants() (grantsView, *structuredError) {
	usable, invalid, err := listUsableGrants()
	if err != nil {
		recordAudit(toolGrants, "error", map[string]any{"error": codeGrantUsageFailed}, nil)
		return grantsView{}, &structuredError{Error: codeGrantUsageFailed, Detail: shortErrText(err)}
	}
	recordAudit(toolGrants, "success", map[string]any{"count": len(usable)}, nil)
	return grantsView{
		Executor: executorView{UID: executorUID, Name: executorName},
		Grants:   usable,
		Invalid:  invalid,
	}, nil
}
