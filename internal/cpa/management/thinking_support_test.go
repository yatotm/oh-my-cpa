package management

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestThinkingSupportJSONUsesCPAKebabCaseAndPreservesExtras(t *testing.T) {
	t.Parallel()

	rawInput := `{"min":1024,"max":32768,"zero-allowed":true,"dynamic-allowed":true,"disable-type":"between_tools","levels":["low","high"]}`
	var decoded ThinkingSupport
	if err := json.Unmarshal([]byte(rawInput), &decoded); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if decoded.Min != 1024 || decoded.Max != 32768 || !decoded.ZeroAllowed || !decoded.DynamicAllowed || !reflect.DeepEqual(decoded.Levels, []string{"low", "high"}) {
		t.Fatalf("decoded = %+v", decoded)
	}
	if !decoded.HasUnmodelledFields() {
		t.Fatal("HasUnmodelledFields() = false, want true for disable-type")
	}

	encoded, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatalf("Unmarshal(encoded) error = %v", err)
	}
	if wire["zero-allowed"] != true || wire["dynamic-allowed"] != true || wire["disable-type"] != "between_tools" {
		t.Fatalf("wire = %#v, want kebab-case flags and preserved disable-type", wire)
	}
	for _, forbidden := range []string{"zero_allowed", "dynamic_allowed"} {
		if _, exists := wire[forbidden]; exists {
			t.Fatalf("wire unexpectedly contains snake_case key %q: %#v", forbidden, wire)
		}
	}
}

func TestModelAliasWithUnmodelledFieldsPreservesThinkingExtras(t *testing.T) {
	t.Parallel()

	var stored ModelAlias
	if err := json.Unmarshal([]byte(`{"name":"claude-sonnet-5-5","thinking":{"disable-type":"between_tools","zero-allowed":true},"custom-model-key":"keep"}`), &stored); err != nil {
		t.Fatalf("Unmarshal(stored) error = %v", err)
	}

	cloned := stored.clone()
	delete(cloned.Thinking.extra, "disable-type")
	if !stored.Thinking.HasUnmodelledFields() {
		t.Fatal("ModelAlias.clone shared mutable thinking extras")
	}

	edited := ModelAlias{
		Name:     "claude-sonnet-5-5",
		Thinking: &ThinkingSupport{ZeroAllowed: true},
	}.WithUnmodelledFieldsOf(stored)

	encoded, err := json.Marshal(edited)
	if err != nil {
		t.Fatalf("Marshal(edited) error = %v", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatalf("Unmarshal(wire) error = %v", err)
	}
	if wire["custom-model-key"] != "keep" {
		t.Fatalf("custom-model-key = %#v, want keep", wire["custom-model-key"])
	}
	thinking, ok := wire["thinking"].(map[string]any)
	if !ok || thinking["zero-allowed"] != true || thinking["disable-type"] != "between_tools" {
		t.Fatalf("thinking = %#v, want zero-allowed=true and disable-type=between_tools", wire["thinking"])
	}

	cleared := ModelAlias{Name: "claude-sonnet-5-5"}.WithUnmodelledFieldsOf(stored)
	clearedJSON, err := json.Marshal(cleared)
	if err != nil {
		t.Fatalf("Marshal(cleared) error = %v", err)
	}
	var clearedWire map[string]any
	if err := json.Unmarshal(clearedJSON, &clearedWire); err != nil {
		t.Fatalf("Unmarshal(clearedWire) error = %v", err)
	}
	clearedThinking, ok := clearedWire["thinking"].(map[string]any)
	if !ok || clearedThinking["disable-type"] != "between_tools" {
		t.Fatalf("cleared thinking = %#v, want disable-type preserved", clearedWire["thinking"])
	}
	if _, hasZero := clearedThinking["zero-allowed"]; hasZero {
		t.Fatalf("cleared thinking still has zero-allowed: %#v", clearedThinking)
	}
}
