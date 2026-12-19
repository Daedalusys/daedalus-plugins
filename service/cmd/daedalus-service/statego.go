// State-memory writer: after each successful service.query / service.list,
// append an observation entry with Kind="service" to internal/state; split from
// main.go / list.go to stay under the 250 pure LOC ceiling.
//
// Three rules: 1) write only on the success path (state records "what was
// observed", not "what was attempted"); 2) best-effort: write failures only go
// to stderr, never change the return value, panic, or emit an audit event;
// 3) no path literals: placement belongs to state.Log → internal/dirs, so no
// path constants appear in this file.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
	"github.com/Daedalusys/daedalus-sdk/state"
)

// stateLog is the test injection seam: production always points at state.Log,
// and tests can override it with an error-returning stub to verify best-effort
// semantics.
var stateLog = state.Log

// recordServiceState appends one service observation: payload is the same JSON
// serialized in the tool response (objectmodel.ServiceState or []ServiceState,
// with full Properties; it must not degrade into a 3-field Resource
// declaration). Any failure collapses to one stderr line and never affects the
// caller's tool result.
func recordServiceState(name string, payload any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// Same rule as jsonResult: no HTML escaping, so < > & in payloads are
	// written verbatim.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		fmt.Fprintf(os.Stderr, "%s: 状态写入失败: %v\n", serverName, err)
		return
	}
	entry := state.StateEntry{
		Kind:       string(objectmodel.KindService),
		Name:       name,
		ObservedAt: time.Now().UTC(),
		// The trailing newline appended by Encode is not part of the JSON value;
		// strip it before handing over RawMessage.
		Payload: json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))),
	}
	if err := stateLog(entry); err != nil {
		fmt.Fprintf(os.Stderr, "%s: 状态写入失败: %v\n", serverName, err)
	}
}
