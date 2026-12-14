package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func storedModel(t *testing.T, provider map[string]any, name string) map[string]any {
	t.Helper()
	for _, raw := range anyList(provider["models"]) {
		if model := raw.(map[string]any); model["name"] == name {
			return model
		}
	}
	t.Fatalf("model %s is not stored: %#v", name, provider["models"])
	return nil
}

func TestProviderModelOptionsRoundTrip(t *testing.T) {
	t.Parallel()
	fixture := newProviderTestFixture(t)
	fixture.state.mu.Lock()
	fixture.state.oaiProviders = []map[string]any{{
		"name": "relay", "base-url": "https://relay.test/v1",
		"api-key-entries": []any{map[string]any{"api-key": "sk-relay-1", "auth-index": "r-1"}},
		"models": []any{map[string]any{
			"name": "gpt-x", "alias": "x", "display-name": "GPT X", "max-context-length": float64(128000),
			"input-modalities": []any{"text", "image"}, "use-max-completion-tokens": true,
			"thinking":     map[string]any{"min": float64(1024), "max": float64(32768), "zero-allowed": true, "disable-type": "between_tools", "levels": []any{"low", "high"}},
			"future-field": "kept",
		}},
	}}
	fixture.state.mu.Unlock()

	listed := listedProvider(t, fixture, "openai-compat-0").ModelEntries[0]
	if listed.Options == nil || listed.Options.DisplayName != "GPT X" || listed.Options.MaxContextLength != 128000 ||
		fmt.Sprint(listed.Options.InputModalities) != "[text image]" || !listed.Options.UseMaxCompletionTokens ||
		listed.Options.ThinkingMin != 1024 || listed.Options.ThinkingMax != 32768 || !listed.Options.ThinkingZeroAllowed {
		t.Fatalf("listed options = %+v", listed.Options)
	}

	body := `{"family":"openai-compatibility","name":"relay","base_url":"https://relay.test/v1","keys":[{"api_key":""}],
		"model_entries":[{"name":"gpt-x","alias":"x","thinking":{"levels":["low"]},"options":{
			"display_name":" GPT X2 ","force_mapping":true,"is_compat":true,
			"input_modalities":[" Text ","text","AUDIO"],"thinking_max":8192,"thinking_zero_allowed":true,"thinking_dynamic_allowed":true}}]}`
	if resp, payload := doJSON(t, fixture.client, http.MethodPut, fixture.baseURL+providersEndpoint+"/openai-compat-0", body); resp.StatusCode != http.StatusOK {
		t.Fatalf("update = %d %s", resp.StatusCode, payload)
	}

	fixture.state.mu.Lock()
	model := storedModel(t, fixture.state.oaiProviders[0], "gpt-x")
	fixture.state.mu.Unlock()
	if model["display-name"] != "GPT X2" || model["force-mapping"] != true || model["is-compat"] != true {
		t.Fatalf("stored model = %#v, want the stated settings under CPA's wire names", model)
	}
	if fmt.Sprint(model["input-modalities"]) != "[text audio]" {
		t.Fatalf("input-modalities = %#v, want them lowercased and deduplicated", model["input-modalities"])
	}
	// Options state the whole entry: a setting left out of them is cleared.
	for _, field := range []string{"max-context-length", "use-max-completion-tokens"} {
		if _, isStored := model[field]; isStored {
			t.Fatalf("%s = %#v, want it cleared by options that omit it", field, model[field])
		}
	}
	thinking := model["thinking"].(map[string]any)
	if _, hasMin := thinking["min"]; hasMin || thinking["max"] != float64(8192) || thinking["zero-allowed"] != true || thinking["dynamic-allowed"] != true || thinking["disable-type"] != "between_tools" || fmt.Sprint(thinking["levels"]) != "[low]" {
		t.Fatalf("thinking = %#v, want CPA kebab-case wire names beside levels and unmodelled fields", thinking)
	}
	for _, legacyKey := range []string{"zero_allowed", "dynamic_allowed"} {
		if _, exists := thinking[legacyKey]; exists {
			t.Fatalf("thinking unexpectedly emitted snake_case key %q: %#v", legacyKey, thinking)
		}
	}
	if model["future-field"] != "kept" {
		t.Fatalf("future-field = %#v, want a setting the console does not model kept", model["future-field"])
	}
}

func TestProviderModelThinkingZeroAllowedClaudeRoundTrip(t *testing.T) {
	t.Parallel()
	fixture := newProviderTestFixture(t)
	fixture.state.mu.Lock()
	*fixture.state.providerList("claude") = []map[string]any{{
		"api-key": "sk-ant-1", "auth-index": "cl-1", "base-url": "https://anthropic.test",
		"models": []any{
			map[string]any{"name": "qwen3.8-max", "alias": "qwen3.8-max"},
			map[string]any{"name": "claude-sonnet-5-5", "alias": "claude-sonnet-5-5", "thinking": map[string]any{"disable-type": "between_tools"}},
		},
	}}
	fixture.state.mu.Unlock()

	enableBody := `{"family":"claude","name":"claude-1","base_url":"https://anthropic.test","keys":[{"api_key":""}],
		"model_entries":[
			{"name":"qwen3.8-max","alias":"qwen3.8-max","options":{"thinking_zero_allowed":true}},
			{"name":"claude-sonnet-5-5","alias":"claude-sonnet-5-5","options":{"thinking_zero_allowed":true}}
		]}`
	if resp, payload := doJSON(t, fixture.client, http.MethodPut, fixture.baseURL+providersEndpoint+"/claude-0?connection=true", enableBody); resp.StatusCode != http.StatusOK {
		t.Fatalf("enable zero-allowed = %d %s", resp.StatusCode, payload)
	}

	fixture.state.mu.Lock()
	claudeProvider := (*fixture.state.providerList("claude"))[0]
	qwen := storedModel(t, claudeProvider, "qwen3.8-max")
	sonnet := storedModel(t, claudeProvider, "claude-sonnet-5-5")
	fixture.state.mu.Unlock()

	qwenThinking, ok := qwen["thinking"].(map[string]any)
	if !ok || qwenThinking["zero-allowed"] != true {
		t.Fatalf("qwen thinking = %#v, want zero-allowed=true", qwen["thinking"])
	}
	if _, hasSnake := qwenThinking["zero_allowed"]; hasSnake {
		t.Fatalf("qwen thinking unexpectedly has zero_allowed: %#v", qwenThinking)
	}
	sonnetThinking, ok := sonnet["thinking"].(map[string]any)
	if !ok || sonnetThinking["zero-allowed"] != true || sonnetThinking["disable-type"] != "between_tools" {
		t.Fatalf("sonnet thinking = %#v, want zero-allowed=true and disable-type preserved", sonnet["thinking"])
	}

	listed := listedProvider(t, fixture, "claude-0")
	if len(listed.ModelEntries) != 2 || listed.ModelEntries[0].Options == nil || !listed.ModelEntries[0].Options.ThinkingZeroAllowed {
		t.Fatalf("listed claude models = %+v, want ThinkingZeroAllowed=true", listed.ModelEntries)
	}

	clearBody := `{"family":"claude","name":"claude-1","base_url":"https://anthropic.test","keys":[{"api_key":""}],
		"model_entries":[
			{"name":"qwen3.8-max","alias":"qwen3.8-max","options":{}},
			{"name":"claude-sonnet-5-5","alias":"claude-sonnet-5-5","options":{}}
		]}`
	if resp, payload := doJSON(t, fixture.client, http.MethodPut, fixture.baseURL+providersEndpoint+"/claude-0?connection=true", clearBody); resp.StatusCode != http.StatusOK {
		t.Fatalf("clear zero-allowed = %d %s", resp.StatusCode, payload)
	}

	fixture.state.mu.Lock()
	claudeProvider = (*fixture.state.providerList("claude"))[0]
	qwen = storedModel(t, claudeProvider, "qwen3.8-max")
	sonnet = storedModel(t, claudeProvider, "claude-sonnet-5-5")
	fixture.state.mu.Unlock()

	if _, exists := qwen["thinking"]; exists {
		t.Fatalf("qwen thinking = %#v, want omitted after clearing", qwen["thinking"])
	}
	sonnetThinking, ok = sonnet["thinking"].(map[string]any)
	if !ok || sonnetThinking["disable-type"] != "between_tools" {
		t.Fatalf("sonnet thinking = %#v, want disable-type preserved after clearing zero-allowed", sonnet["thinking"])
	}
	if _, hasZero := sonnetThinking["zero-allowed"]; hasZero {
		t.Fatalf("sonnet thinking still has zero-allowed: %#v", sonnetThinking)
	}
}

// The agent's provider operations and older clients send rows without options.
func TestProviderModelRowWithoutOptionsKeepsStoredOptions(t *testing.T) {
	t.Parallel()
	fixture := newProviderTestFixture(t)
	fixture.state.mu.Lock()
	fixture.state.codexProviders = []map[string]any{{
		"api-key": "sk-codex-1", "auth-index": "cx-1", "base-url": "https://codex.test/v1",
		"models": []any{map[string]any{
			"name": "gpt-5", "alias": "five", "display-name": "Five", "support-configuration-update": true,
			"thinking": map[string]any{"max": float64(4096), "levels": []any{"low"}},
		}},
	}}
	fixture.state.mu.Unlock()

	body := `{"family":"codex","name":"Codex","base_url":"https://codex.test/v1","keys":[{"api_key":""}],
		"model_entries":[{"name":"gpt-5","alias":"five-renamed"}]}`
	if resp, payload := doJSON(t, fixture.client, http.MethodPut, fixture.baseURL+providersEndpoint+"/codex-0", body); resp.StatusCode != http.StatusOK {
		t.Fatalf("update = %d %s", resp.StatusCode, payload)
	}

	fixture.state.mu.Lock()
	model := storedModel(t, fixture.state.codexProviders[0], "gpt-5")
	fixture.state.mu.Unlock()
	if model["alias"] != "five-renamed" || model["display-name"] != "Five" || model["support-configuration-update"] != true {
		t.Fatalf("stored model = %#v, want the alias changed and the options kept", model)
	}
	thinking := model["thinking"].(map[string]any)
	if _, hasLevels := thinking["levels"]; hasLevels || thinking["max"] != float64(4096) {
		t.Fatalf("thinking = %#v, want the row's empty levels applied and the bound kept", thinking)
	}
}

func TestProviderModelOptionsRefuseWhatCPAWouldReject(t *testing.T) {
	t.Parallel()
	fixture := newProviderTestFixture(t)
	fixture.state.mu.Lock()
	fixture.state.codexProviders = []map[string]any{{"api-key": "sk-codex-1", "auth-index": "cx-1", "base-url": "https://codex.test/v1"}}
	*fixture.state.providerList("vertex") = []map[string]any{{"api-key": "sk-vertex-1", "auth-index": "vx-1"}}
	fixture.state.mu.Unlock()

	cases := []struct {
		id, family, options, reason string
	}{
		{"codex-0", "codex", `{"use_max_completion_tokens":true}`, "no use_max_completion_tokens"},
		{"codex-0", "codex", `{"input_modalities":["text"]}`, "no modalities"},
		{"vertex-0", "vertex", `{"is_compat":true}`, "no is_compat"},
		{"vertex-0", "vertex", `{"support_configuration_update":true}`, "no support_configuration_update"},
		{"vertex-0", "vertex", `{"max_context_length":-1}`, "must not be negative"},
		{"codex-0", "codex", `{"max_context_length":-1}`, "must not be negative"},
		{"codex-0", "codex", `{"thinking_min":9000,"thinking_max":100}`, "must not exceed"},
		{"codex-0", "codex", `{"thinking_min":-1}`, "must not be negative"},
	}
	for _, testCase := range cases {
		body := fmt.Sprintf(`{"family":%q,"name":"p","base_url":"https://codex.test/v1","keys":[{"api_key":""}],
			"model_entries":[{"name":"m","options":%s}]}`, testCase.family, testCase.options)
		resp, payload := doJSON(t, fixture.client, http.MethodPut, fixture.baseURL+providersEndpoint+"/"+testCase.id, body)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(payload), testCase.reason) {
			t.Errorf("%s %s = %d %s, want 400 naming %q", testCase.family, testCase.options, resp.StatusCode, payload, testCase.reason)
		}
	}

	fixture.state.mu.Lock()
	defer fixture.state.mu.Unlock()
	if models := fixture.state.codexProviders[0]["models"]; len(anyList(models)) != 0 {
		t.Fatalf("models = %#v, want a refused save to write nothing", models)
	}
}

func TestProviderModelOptionsVertexMaxContextLengthRoundTrip(t *testing.T) {
	t.Parallel()
	fixture := newProviderTestFixture(t)
	fixture.state.mu.Lock()
	*fixture.state.providerList("vertex") = []map[string]any{{"api-key": "sk-vertex-1", "auth-index": "vx-1"}}
	fixture.state.mu.Unlock()

	body := `{"family":"vertex","name":"Vertex","keys":[{"api_key":""}],
		"model_entries":[{"name":"gemini-2.5-pro","alias":"vertex-pro","options":{"openapi":true,"max_context_length":400000}}]}`
	if resp, payload := doJSON(t, fixture.client, http.MethodPut, fixture.baseURL+providersEndpoint+"/vertex-0", body); resp.StatusCode != http.StatusOK {
		t.Fatalf("update = %d %s", resp.StatusCode, payload)
	}

	listed := listedProvider(t, fixture, "vertex-0").ModelEntries[0]
	if listed.Options == nil || listed.Options.MaxContextLength != 400000 || listed.Options.OpenAPI == nil || !*listed.Options.OpenAPI {
		t.Fatalf("listed options = %+v, want max_context_length=400000 and openapi=true", listed.Options)
	}
	fixture.state.mu.Lock()
	model := storedModel(t, (*fixture.state.providerList("vertex"))[0], "gemini-2.5-pro")
	fixture.state.mu.Unlock()
	if model["max-context-length"] != float64(400000) || model["openapi"] != true {
		t.Fatalf("stored model = %#v, want max-context-length=400000 and openapi=true", model)
	}

	// Zero/omitted clears max-context-length so CPA uses its catalog default.
	clearBody := `{"family":"vertex","name":"Vertex","keys":[{"api_key":""}],
		"model_entries":[{"name":"gemini-2.5-pro","alias":"vertex-pro","options":{"max_context_length":0}}]}`
	if resp, payload := doJSON(t, fixture.client, http.MethodPut, fixture.baseURL+providersEndpoint+"/vertex-0", clearBody); resp.StatusCode != http.StatusOK {
		t.Fatalf("clear update = %d %s", resp.StatusCode, payload)
	}
	fixture.state.mu.Lock()
	cleared := storedModel(t, (*fixture.state.providerList("vertex"))[0], "gemini-2.5-pro")
	fixture.state.mu.Unlock()
	if _, has := cleared["max-context-length"]; has {
		t.Fatalf("cleared model = %#v, want max-context-length omitted when 0", cleared)
	}
}
