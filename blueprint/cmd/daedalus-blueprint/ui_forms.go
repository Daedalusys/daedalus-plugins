package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

// buildFields generates the form fields from the schema's Properties. Sorted by property
// name so the same schema renders in the same order every time (Go map iteration is unordered).
func buildFields(cb *compiledBlueprint, values map[string]string) []uiField {
	if cb.schemaResolved == nil {
		return nil
	}
	schema := cb.schemaResolved.Schema()
	if schema == nil || len(schema.Properties) == 0 {
		return nil
	}
	required := make(map[string]bool, len(schema.Required))
	for _, name := range schema.Required {
		required[name] = true
	}
	names := make([]string, 0, len(schema.Properties))
	for name := range schema.Properties {
		names = append(names, name)
	}
	sort.Strings(names)

	fields := make([]uiField, 0, len(names))
	for _, name := range names {
		ps := schema.Properties[name]
		if ps == nil {
			continue
		}
		f := uiField{
			Name:        name,
			Label:       ps.Title,
			Type:        ps.Type,
			IsBool:      ps.Type == "boolean",
			Required:    required[name],
			Description: ps.Description,
		}
		if f.Label == "" {
			f.Label = name
		}
		checked, text := schemaDefaultText(ps)
		f.Checked, f.Value = checked, text
		if v, ok := values[name]; ok {
			if f.IsBool {
				f.Checked = isTruthy(v)
			} else {
				f.Value = v
			}
		}
		fields = append(fields, f)
	}
	return fields
}

// schemaDefaultText turns a schema default into the form's echoable (bool state, text).
func schemaDefaultText(ps *jsonschema.Schema) (bool, string) {
	if ps.Default == nil {
		return false, ""
	}
	var v any
	if err := json.Unmarshal(ps.Default, &v); err != nil {
		return false, ""
	}
	switch t := v.(type) {
	case bool:
		return t, ""
	case string:
		return false, t
	case float64:
		if t == float64(int64(t)) {
			return false, strconv.FormatInt(int64(t), 10)
		}
		return false, strconv.FormatFloat(t, 'g', -1, 64)
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			parts = append(parts, fmt.Sprintf("%v", e))
		}
		return false, strings.Join(parts, ", ")
	default:
		return false, ""
	}
}

// isTruthy reports whether a checkbox value means "checked".
func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "1", "yes":
		return true
	}
	return false
}

// coerceParams normalizes raw form values (all strings) into JSON values per the schema.
// The form cannot express number/boolean/array types, so this layer is the only
// "form → blueprint_render params" conversion point; no second copy in the template or JS.
func coerceParams(cb *compiledBlueprint, raw map[string]string) (map[string]any, error) {
	params := make(map[string]any, len(raw))
	if cb == nil || cb.schemaResolved == nil {
		for k, v := range raw {
			params[k] = v
		}
		return params, nil
	}
	schema := cb.schemaResolved.Schema()
	if schema == nil {
		return params, nil
	}
	required := make(map[string]bool, len(schema.Required))
	for _, name := range schema.Required {
		required[name] = true
	}
	for name, ps := range schema.Properties {
		if ps == nil {
			continue
		}
		rawVal, ok := raw[name]
		if !ok {
			continue // absence is left to the schema default / fillTemplateData
		}
		v, set, err := coerceField(name, ps, rawVal, required[name])
		if err != nil {
			return nil, err
		}
		if set {
			params[name] = v
		}
	}
	return params, nil
}

// coerceField normalizes one field by its schema type. set=false means "blank is absent"
// (an empty optional string), letting it fall back to the schema default / template zero value.
func coerceField(name string, ps *jsonschema.Schema, raw string, required bool) (any, bool, error) {
	switch ps.Type {
	case "boolean":
		return isTruthy(raw), true, nil
	case "integer", "number":
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, false, nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, false, fmt.Errorf("字段 %q 需要整数, 得到 %q", name, raw)
		}
		return int(n), true, nil
	case "array":
		itemType := ""
		if ps.Items != nil {
			itemType = ps.Items.Type
		}
		parts := splitCSV(raw)
		if len(parts) == 0 {
			return nil, false, nil
		}
		arr := make([]any, 0, len(parts))
		for _, p := range parts {
			switch itemType {
			case "integer", "number":
				n, err := strconv.ParseInt(p, 10, 64)
				if err != nil {
					return nil, false, fmt.Errorf("字段 %q 需要整数列表, 得到 %q", name, p)
				}
				arr = append(arr, int(n))
			case "boolean":
				arr = append(arr, isTruthy(p))
			default:
				arr = append(arr, p)
			}
		}
		return arr, true, nil
	default:
		if raw == "" && !required {
			return nil, false, nil
		}
		return raw, true, nil
	}
}

// splitCSV splits comma-separated input into entries (trim whitespace, drop empties).
func splitCSV(raw string) []string {
	raw = strings.ReplaceAll(raw, "，", ",")
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
