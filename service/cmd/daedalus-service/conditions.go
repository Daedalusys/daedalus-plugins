// Condition derivation: lift the raw systemctl properties read by
// service.query into object-model Conditions.
//
// Properties are the raw evidence; Conditions are a derived semantic layer on
// top and do not replace them. Derivation is purely local computation: no
// extra subprocesses and no new whitelist keys.
package main

import (
	"github.com/Daedalusys/daedalus-sdk/objectmodel"
)

// conditionReady is the only derived condition type for service resources:
// whether the unit is active. LoadState does not derive a condition — existence
// is expressed by the response's exists field; when not-found, SubState=dead
// and Ready=False is still an honest observation.
const conditionReady = "Ready"

// deriveConditions derives the condition list from observed properties. Reason
// carries the raw SubState so consumers do not have to re-parse Properties.
//
// LastTransitionTime stays zero: a single read-only observation has no source
// of truth for "when did the state change", and inventing an observation
// timestamp would fake a transition time and make two queries for the same
// unit return different bytes (read-only queries must be replay-comparable).
// The proper carrier for observation time is state.jsonl's observed_at; the
// execution-side source for a real transition time is a transaction apply.
func deriveConditions(props map[string]string) []objectmodel.Condition {
	status := objectmodel.ConditionFalse
	if props["ActiveState"] == "active" {
		status = objectmodel.ConditionTrue
	}
	return []objectmodel.Condition{{
		Type:   conditionReady,
		Status: status,
		Reason: props["SubState"],
	}}
}
