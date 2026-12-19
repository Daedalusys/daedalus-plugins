// read.go — read-only surface: tx_status / tx_list / tx_pending.
//
// All three observe existing facts only: tx_status reads one journal through the core CLI
// status subcommand, tx_list enumerates the journal directory directly, tx_pending enumerates
// the pending directory directly. The only write is the audit chain (evidence for each call);
// the pending directory is never written — the AI can read pending records it emitted, but
// "approval" can only be done by a human via root-side commands.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Daedalusys/daedalus-sdk/dirs"
	"github.com/Daedalusys/daedalus-sdk/pending"
)

const (
	// Tool names match manifest.tools verbatim and are the tool field in the audit chain.
	toolStatus  = "tx_status"
	toolList    = "tx_list"
	toolPending = "tx_pending"

	// codeInvalidTxID: tx-id failed the shape gate, rejected before touching the CLI/filesystem.
	codeInvalidTxID = "invalid_tx_id"
	// codePendingUnreadable: pending dir/files unreadable or malformed is an anomaly signal.
	codePendingUnreadable = "pending_unreadable"
	// codeInvalidLimit: negative limit has no meaning, do not guess intent.
	codeInvalidLimit = "invalid_limit"

	// maxJournalFileBytes caps one journal: the read side does not read whatever size the writer claims.
	maxJournalFileBytes = 1 << 20
	// maxPendingFileBytes is on the same order as the approval-record read cap.
	maxPendingFileBytes = 64 << 10
)

// txStatusSet is the full set of core transaction states. A journal status outside it is
// treated as corrupt: showing a state the client does not recognize would only mislead upstream.
var txStatusSet = map[string]bool{
	"proposed":    true,
	"applying":    true,
	"applied":     true,
	"rolled_back": true,
	"failed":      true,
}

type statusIn struct {
	TxID string `json:"tx_id"`
}

// statusView is the tx_status response: only forwards the three core keys instead of throwing the whole journal at the client.
type statusView struct {
	TxID  string            `json:"tx_id"`
	State string            `json:"state"`
	Steps []json.RawMessage `json:"steps"`
}

type listIn struct {
	// Limit 0 means no truncation; negative has no meaning and is rejected.
	Limit int `json:"limit"`
}

type listItem struct {
	TxID      string    `json:"tx_id"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
}

type listView struct {
	Items []listItem `json:"items"`
}

type pendingItem struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	DesiredState string   `json:"desired_state"`
	Scope        string   `json:"scope"`
	Argv         []string `json:"argv"`
	// ArgvSHA256 is the fingerprint computed on the read side: pending files lack this key;
	// the value humans copy into approve's --expect-sha256 is what is shown here.
	ArgvSHA256 string `json:"argv_sha256"`
	Reason     string `json:"reason"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
}

type pendingView struct {
	Items []pendingItem `json:"items"`
}

// journalDoc is the core field set from core CLI status output (a superset of Transaction).
type journalDoc struct {
	ID        string            `json:"id"`
	Status    string            `json:"status"`
	CreatedAt time.Time         `json:"created_at"`
	Steps     []json.RawMessage `json:"steps"`
}

// readJournal reads one journal through the core CLI. CLI stdout is also re-checked against
// the content id: a malformed document treated as the target transaction would make
// subsequent rollback act on something else.
func readJournal(txID string) (journalDoc, *structuredError) {
	stdout, stderrText, rc, err := runTx("status", txID)
	if err != nil {
		return journalDoc{}, &structuredError{Error: codeTxFailed, Detail: shortErrText(err)}
	}
	if rc != 0 {
		return journalDoc{}, &structuredError{
			Error:  codeTxFailed,
			Detail: shortErrText(cliFailure("status", rc, stdout, stderrText)),
		}
	}
	var doc journalDoc
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		return journalDoc{}, &structuredError{Error: codeTxFailed, Detail: "daedalus-tx status 输出不是 JSON: " + shortErrText(err)}
	}
	if doc.ID != txID {
		return journalDoc{}, &structuredError{
			Error:  codeTxFailed,
			Detail: fmt.Sprintf("journal 内容 id=%q 与请求 id=%q 不一致", doc.ID, txID),
		}
	}
	if !txStatusSet[doc.Status] {
		return journalDoc{}, &structuredError{
			Error:  codeTxFailed,
			Detail: fmt.Sprintf("journal 状态 %q 不在状态全集内", doc.Status),
		}
	}
	if doc.Steps == nil {
		doc.Steps = []json.RawMessage{}
	}
	return doc, nil
}

// txStatus reads one transaction and returns only core fields. All failures are stopped before touching the CLI where possible.
func txStatus(in statusIn) (statusView, *structuredError) {
	args := map[string]any{"tx_id": in.TxID}
	if !txIDPattern.MatchString(in.TxID) {
		args["error"] = codeInvalidTxID
		recordAudit(toolStatus, "denied", args, nil)
		return statusView{}, &structuredError{
			Error:  codeInvalidTxID,
			Detail: fmt.Sprintf("tx_id 必须是 16 位小写十六进制: %q", in.TxID),
		}
	}
	doc, serr := readJournal(in.TxID)
	if serr != nil {
		args["error"] = serr.Error
		recordAudit(toolStatus, "error", args, nil)
		return statusView{}, serr
	}
	args["state"] = doc.Status
	recordAudit(toolStatus, "success", args, nil)
	return statusView{TxID: doc.ID, State: doc.Status, Steps: doc.Steps}, nil
}

// txList enumerates the journal directory directly: filenames must be valid tx-ids and the
// content id must match the filename; a malformed entry fails the whole batch — silently
// skipping one would hide a transaction from the client.
func txList(in listIn) (listView, *structuredError) {
	args := map[string]any{"limit": in.Limit}
	if in.Limit < 0 {
		args["error"] = codeInvalidLimit
		recordAudit(toolList, "denied", args, nil)
		return listView{}, &structuredError{Error: codeInvalidLimit, Detail: "limit 不能为负数"}
	}
	root, err := dirs.TxRoot()
	if err != nil {
		args["error"] = codeTxFailed
		recordAudit(toolList, "error", args, nil)
		return listView{}, &structuredError{Error: codeTxFailed, Detail: shortErrText(err)}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		args["error"] = codeTxFailed
		recordAudit(toolList, "error", args, nil)
		return listView{}, &structuredError{Error: codeTxFailed, Detail: shortErrText(err)}
	}

	items := make([]listItem, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") || entry.IsDir() {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if !txIDPattern.MatchString(id) {
			// Stray files are not journals and do not participate in enumeration or count as errors (same discipline as core's List).
			continue
		}
		item, err := loadJournalItem(filepath.Join(root, name), id)
		if err != nil {
			args["error"] = codeTxFailed
			recordAudit(toolList, "error", args, nil)
			return listView{}, &structuredError{Error: codeTxFailed, Detail: shortErrText(err)}
		}
		items = append(items, item)
	}

	// Most recent N: time descending; ties by id descending to guarantee a reproducible total order.
	sort.Slice(items, func(i, j int) bool {
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.After(items[j].CreatedAt)
		}
		return items[i].TxID > items[j].TxID
	})
	if in.Limit > 0 && len(items) > in.Limit {
		items = items[:in.Limit]
	}
	args["count"] = len(items)
	recordAudit(toolList, "success", args, nil)
	return listView{Items: items}, nil
}

// loadJournalItem reads display fields of one journal. The read side independently re-checks
// filename/content id consistency, not trusting core's validation as a local guarantee.
func loadJournalItem(path, id string) (listItem, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return listItem{}, fmt.Errorf("读取 journal %s 失败: %v", path, err)
	}
	// Symlinks could turn "read a journal" into "read any file", and the dir is writable by writers, so reject.
	if fi.Mode()&os.ModeSymlink != 0 {
		return listItem{}, fmt.Errorf("journal %s 是符号链接,拒绝", path)
	}
	if !fi.Mode().IsRegular() {
		return listItem{}, fmt.Errorf("journal %s 不是普通文件", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return listItem{}, fmt.Errorf("打开 journal %s 失败: %v", path, err)
	}
	defer f.Close()
	data, err := readCappedReader(f, maxJournalFileBytes)
	if err != nil {
		return listItem{}, fmt.Errorf("读 journal %s 失败: %v", path, err)
	}
	var doc struct {
		ID        string    `json:"id"`
		Status    string    `json:"status"`
		CreatedAt time.Time `json:"created_at"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return listItem{}, fmt.Errorf("journal %s 无法解析: %v", path, err)
	}
	if doc.ID != id {
		return listItem{}, fmt.Errorf("journal %s 内容 id=%q 与文件名不一致", path, doc.ID)
	}
	if !txStatusSet[doc.Status] {
		return listItem{}, fmt.Errorf("journal %s 状态 %q 不在状态全集内", path, doc.Status)
	}
	if doc.CreatedAt.IsZero() {
		return listItem{}, fmt.Errorf("journal %s 缺 created_at", path)
	}
	return listItem{TxID: doc.ID, State: doc.Status, CreatedAt: doc.CreatedAt}, nil
}

// txPending lists only *.json in the executor's own pending dir: pending records are per-user
// (0700), so another user's pending records are neither readable nor should be read here.
// Fields are passed through per wire contract (argv is the fingerprint source; a pending
// record with empty argv cannot be verified by a human, so treat it as corrupt). Zero writes throughout.
func txPending() (pendingView, *structuredError) {
	dir := pendingDirFor(executorUID)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		// A fresh machine has never produced a pending record: empty list, not an error.
		recordAudit(toolPending, "success", map[string]any{"count": 0}, nil)
		return pendingView{Items: []pendingItem{}}, nil
	}
	if err != nil {
		recordAudit(toolPending, "error", map[string]any{"error": codePendingUnreadable}, nil)
		return pendingView{}, &structuredError{Error: codePendingUnreadable, Detail: shortErrText(err)}
	}

	type entryWithTime struct {
		item    pendingItem
		created time.Time
	}
	entriesWithTimes := make([]entryWithTime, 0, len(entries))
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		item, createdAt, err := loadPendingItem(path, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			recordAudit(toolPending, "error", map[string]any{"error": codePendingUnreadable}, nil)
			return pendingView{}, &structuredError{Error: codePendingUnreadable, Detail: shortErrText(err)}
		}
		entriesWithTimes = append(entriesWithTimes, entryWithTime{item: item, created: createdAt})
	}

	// Most recent pending first; ties by id ascending to guarantee a reproducible total order.
	sort.Slice(entriesWithTimes, func(i, j int) bool {
		if !entriesWithTimes[i].created.Equal(entriesWithTimes[j].created) {
			return entriesWithTimes[i].created.After(entriesWithTimes[j].created)
		}
		return entriesWithTimes[i].item.ID < entriesWithTimes[j].item.ID
	})
	items := make([]pendingItem, 0, len(entriesWithTimes))
	for _, e := range entriesWithTimes {
		items = append(items, e.item)
	}
	recordAudit(toolPending, "success", map[string]any{"count": len(items)}, nil)
	return pendingView{Items: items}, nil
}

// loadPendingItem reads one pending record and re-checks its shape. Filename is the id: when
// content and filename disagree there is no way to tell which record a human approved, so
// treat it as corrupt (fail-closed). Parse with the SDK's strict version: the pending dir is
// writable by its owner, and lenient parsing opens the door to forgery.
func loadPendingItem(path, id string) (pendingItem, time.Time, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return pendingItem{}, time.Time{}, fmt.Errorf("读取待办 %s 失败: %v", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return pendingItem{}, time.Time{}, fmt.Errorf("待办 %s 是符号链接,拒绝", path)
	}
	if !fi.Mode().IsRegular() {
		return pendingItem{}, time.Time{}, fmt.Errorf("待办 %s 不是普通文件", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return pendingItem{}, time.Time{}, fmt.Errorf("打开待办 %s 失败: %v", path, err)
	}
	defer f.Close()
	data, err := readCappedReader(f, maxPendingFileBytes)
	if err != nil {
		return pendingItem{}, time.Time{}, fmt.Errorf("读待办 %s 失败: %v", path, err)
	}
	doc, err := pending.ParsePending(data)
	if err != nil {
		return pendingItem{}, time.Time{}, fmt.Errorf("待办 %s 无法解析: %v", path, err)
	}
	if doc.ID != id {
		return pendingItem{}, time.Time{}, fmt.Errorf("待办 %s 内容 id=%q 与文件名不一致", path, doc.ID)
	}
	return pendingItem{
		ID:           doc.ID,
		Kind:         doc.Kind,
		Name:         doc.Name,
		DesiredState: doc.DesiredState,
		Scope:        doc.Scope,
		Argv:         doc.Argv,
		ArgvSHA256:   pending.ArgvSHA256(doc.Argv),
		Reason:       doc.Reason,
		CreatedAt:    doc.CreatedAt.UTC().Format(time.RFC3339),
		ExpiresAt:    doc.ExpiresAt.UTC().Format(time.RFC3339),
	}, doc.CreatedAt, nil
}
