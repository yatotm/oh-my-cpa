package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oh-my-cpa/oh-my-cpa/internal/auth"
	"github.com/oh-my-cpa/oh-my-cpa/internal/config"
	"github.com/oh-my-cpa/oh-my-cpa/internal/crypto"
	"github.com/oh-my-cpa/oh-my-cpa/internal/domain"
	"github.com/oh-my-cpa/oh-my-cpa/internal/repository"
)

func TestClientKeyPoliciesHTTPAndSyncToPlugin(t *testing.T) {
	t.Parallel()

	const (
		keyA      = "sk-client-alpha-secret-value-0001"
		keyB      = "sk-client-beta-secret-value-0002"
		upSecret1 = "sk-upstream-super-secret-key-1111"
		upSecret2 = "sk-upstream-super-secret-key-2222"
		proxyPass = "super-secret-proxy-pass-9999"
	)

	var (
		mu              sync.Mutex
		syncedPayload   []aclPluginSnapshotPayload
		syncedRaw       []string
		pluginInstalled = true
	)

	cpaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/v8/management/config/config-version" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`8`))
		case r.URL.Path == "/v8/management/config" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access": map[string]any{"api-keys": []string{keyA, keyB}},
				"api-keys": map[string]any{
					"openai-compatibility": []map[string]any{
						{
							"name":     "ruilong-qwen",
							"base-url": "https://user:" + proxyPass + "@dashscope.example.test/compatible-mode/v1",
							"keys": []map[string]any{
								{"api-key": upSecret1, "auth-index": "idx-up-1", "proxy-url": "http://u:" + proxyPass + "@127.0.0.1:7890", "weight": 2},
								{"api-key": upSecret2, "auth-index": "idx-up-2"},
							},
							"models": []map[string]any{
								{"name": "qwen3.8-flash"},
								{"name": "qwen4-35b-a3b", "alias": "qwen4-fast"},
							},
						},
					},
				},
			})
		case r.URL.Path == "/v0/management/api-keys" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"api-keys": []string{keyA, keyB}})
		case r.URL.Path == "/v0/management/openai-compatibility" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"openai-compatibility": []map[string]any{
					{
						"name":     "ruilong-qwen",
						"base-url": "https://user:" + proxyPass + "@dashscope.example.test/compatible-mode/v1",
						"api-key-entries": []map[string]any{
							{"api-key": upSecret1, "auth-index": "idx-up-1", "proxy-url": "http://u:" + proxyPass + "@127.0.0.1:7890", "weight": 2},
							{"api-key": upSecret2, "auth-index": "idx-up-2"},
						},
						"models": []map[string]any{
							{"name": "qwen3.8-flash"},
							{"name": "qwen4-35b-a3b", "alias": "qwen4-fast"},
						},
					},
				},
			})
		case strings.HasPrefix(r.URL.Path, "/v8/management/credentials") || r.URL.Path == "/v0/management/auth-files":
			if r.URL.Path == "/v0/management/auth-files/models" || strings.HasSuffix(r.URL.Path, "/models") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"models": []map[string]any{
						{"id": "gpt-6.2-astra"},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []map[string]any{
					{
						"id":         "codex-aeon-1.json",
						"name":       "codex-aeon-1.json",
						"auth_index": "idx-aeon-1",
						"type":       "codex-aeon",
						"provider":   "codex-aeon",
						"email":      "aeon1@example.test",
						"account":    "secret-oauth-account-token",
						"status":     "active",
					},
				},
			})
		case r.URL.Path == aclStatusRoute && r.Method == http.MethodGet:
			if !pluginInstalled {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"plugin_id":"acl-native","version":"0.1.0"}`))
		case r.URL.Path == aclPoliciesRoute && r.Method == http.MethodPut:
			if !pluginInstalled {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var payload aclPluginSnapshotPayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, _ := json.Marshal(payload)
			syncedRaw = append(syncedRaw, string(raw))
			syncedPayload = append(syncedPayload, payload)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.URL.Path == tongyiClientKeyAliasesRoute && r.Method == http.MethodPut:
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(cpaServer.Close)

	cipher, err := crypto.New("01234567890123456789012345678901")
	if err != nil {
		t.Fatal(err)
	}
	db, err := repository.Open(context.Background(),
		fmt.Sprintf("file:mem_acl_policy_%d?mode=memory&cache=shared", time.Now().UnixNano()),
		repository.WithCipher(cipher))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	repo := repository.New(db)
	ciphertext, nonce, err := cipher.Encrypt([]byte("cpa-management-key"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := repo.UpsertInstance(context.Background(), domain.CPAInstance{
		ID:                      "default",
		Name:                    "Default",
		BaseURL:                 cpaServer.URL,
		ManagementKeyCiphertext: ciphertext,
		ManagementKeyNonce:      nonce,
		CreatedAt:               now,
		UpdatedAt:               now,
	}); err != nil {
		t.Fatal(err)
	}

	authMgr, err := auth.New("test-admin-password", "/omc", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{BasePath: "/omc", Version: "test", RequestTimeout: 5 * time.Second}
	handler := NewHandler(cfg, repo, cipher, nil, authMgr)
	srv := httptest.NewServer(handler.Router())
	t.Cleanup(srv.Close)

	client := signedInClient(t, srv.URL+"/omc/api/auth/login", "test-admin-password")

	fpA, err := repo.UsageClientKeyFingerprint(keyA)
	if err != nil {
		t.Fatal(err)
	}
	fpB, err := repo.UsageClientKeyFingerprint(keyB)
	if err != nil {
		t.Fatal(err)
	}

	// 1. PUT policy for keyA pinning single upstream API key idx-up-2 + exclusive lock on idx-up-2.
	putBody := fmt.Sprintf(`{
		"key_fingerprint": %q,
		"allow_models": ["qwen4-*"],
		"deny_models": ["qwen4-secret"],
		"allow_auth_indexes": ["idx-up-2"],
		"exclusive_auth_indexes": ["idx-up-2"],
		"version": 0
	}`, fpA)
	resp, raw := doJSON(t, client, http.MethodPut, srv.URL+"/omc/api/v1/management/client-key-policies", putBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT policy status=%d body=%s", resp.StatusCode, raw)
	}
	var putResp ClientKeyPolicyPutResponseDTO
	if err := json.Unmarshal(raw, &putResp); err != nil {
		t.Fatalf("decode put policy response: %v", err)
	}
	if putResp.Policy.Version != 1 || !reflect.DeepEqual(putResp.Policy.AllowAuthIndexes, []string{"idx-up-2"}) {
		t.Fatalf("unexpected put policy response: %+v", putResp)
	}

	// Verify immediate sync pushed compiled caller_scope hashes and NO plaintext keys.
	mu.Lock()
	if len(syncedPayload) == 0 {
		mu.Unlock()
		t.Fatalf("expected immediate sync to acl-native plugin")
	}
	lastSync := syncedPayload[len(syncedPayload)-1]
	lastRaw := syncedRaw[len(syncedRaw)-1]
	mu.Unlock()

	if strings.Contains(lastRaw, keyA) || strings.Contains(lastRaw, keyB) {
		t.Fatalf("raw client key leaked into acl sync payload: %s", lastRaw)
	}
	scopeA := cpaCallerScope(keyA)
	polA, ok := lastSync.KeyPolicies[scopeA]
	if !ok || !reflect.DeepEqual(polA.AllowAuthIndexes, []string{"idx-up-2"}) || !reflect.DeepEqual(polA.AllowModels, []string{"qwen4-*"}) {
		t.Fatalf("unexpected synced policy for scopeA: %+v", lastSync)
	}
	if !reflect.DeepEqual(lastSync.ExclusiveAuthIndexes["idx-up-2"], []string{scopeA}) {
		t.Fatalf("unexpected synced exclusive_auth_indexes: %+v", lastSync.ExclusiveAuthIndexes)
	}

	// 2. Stale version returns 409 conflict.
	resp, _ = doJSON(t, client, http.MethodPut, srv.URL+"/omc/api/v1/management/client-key-policies", putBody)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 conflict on stale version, got %d", resp.StatusCode)
	}

	// 3. Direct exclusive lock endpoint with inactive fingerprint stays fail-closed in sync snapshot.
	exclBody := fmt.Sprintf(`{"target_kind":"provider","target_id":"codex-aeon","allowed_key_fingerprints":["fp-offline-key"],"version":0}`)
	resp, raw = doJSON(t, client, http.MethodPut, srv.URL+"/omc/api/v1/management/acl-exclusive", exclBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT acl-exclusive status=%d body=%s", resp.StatusCode, raw)
	}
	mu.Lock()
	lastSync = syncedPayload[len(syncedPayload)-1]
	mu.Unlock()
	if !reflect.DeepEqual(lastSync.ExclusiveProviders["codex-aeon"], []string{aclUnmatchedScopeMarker}) {
		t.Fatalf("expected fail-closed marker for offline exclusive fingerprint, got %+v", lastSync.ExclusiveProviders)
	}

	// 4. GET /v1/management/client-key-policies returns policies, exclusives, and plugin_available=true.
	resp, raw = doJSON(t, client, http.MethodGet, srv.URL+"/omc/api/v1/management/client-key-policies", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET policies status=%d body=%s", resp.StatusCode, raw)
	}
	var listResp ClientKeyPoliciesResponseDTO
	if err := json.Unmarshal(raw, &listResp); err != nil {
		t.Fatalf("decode list policies: %v", err)
	}
	if !listResp.PluginAvailable || len(listResp.Policies) != 1 || len(listResp.ExclusiveTargets) != 2 {
		t.Fatalf("unexpected list policies response: %+v", listResp)
	}

	// 5. GET /v1/management/acl-targets returns OAuth + individual API keys with ZERO secrets leaked.
	resp, raw = doJSON(t, client, http.MethodGet, srv.URL+"/omc/api/v1/management/acl-targets", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET acl-targets status=%d body=%s", resp.StatusCode, raw)
	}
	rawStr := string(raw)
	for _, secret := range []string{keyA, keyB, upSecret1, upSecret2, proxyPass, "secret-oauth-account-token"} {
		if strings.Contains(rawStr, secret) {
			t.Fatalf("secret %q leaked in acl-targets response: %s", secret, rawStr)
		}
	}
	var targetsResp ACLTargetsResponseDTO
	if err := json.Unmarshal(raw, &targetsResp); err != nil {
		t.Fatalf("decode acl-targets: %v", err)
	}
	if !targetsResp.PluginAvailable || len(targetsResp.Channels) != 2 {
		t.Fatalf("expected 2 channels (1 oauth + 1 api_key) and plugin_available=true, got %+v", targetsResp)
	}
	if targetsResp.Channels[0].Category != "oauth" || len(targetsResp.Channels[0].Credentials) != 1 || targetsResp.Channels[0].Credentials[0].AuthIndex != "idx-aeon-1" {
		t.Fatalf("unexpected oauth channel: %+v", targetsResp.Channels[0])
	}
	if targetsResp.Channels[1].Category != "api_key" || len(targetsResp.Channels[1].Credentials) != 2 {
		t.Fatalf("unexpected api_key channel: %+v", targetsResp.Channels[1])
	}
	if targetsResp.Channels[1].Credentials[0].AuthIndex != "idx-up-1" || targetsResp.Channels[1].Credentials[1].AuthIndex != "idx-up-2" {
		t.Fatalf("unexpected individual api key auth_indexes: %+v", targetsResp.Channels[1].Credentials)
	}
	// Effective models include alias "qwen4-fast" and oauth model "gpt-6.2-astra".
	modelIDs := make(map[string]bool)
	for _, m := range targetsResp.Models {
		modelIDs[m.ID] = true
	}
	if !modelIDs["qwen4-fast"] || !modelIDs["qwen3.8-flash"] || !modelIDs["gpt-6.2-astra"] {
		t.Fatalf("missing expected effective models: %+v", targetsResp.Models)
	}

	// 6. DELETE policy removes both policy and key's exclusive locks, syncing clean snapshot.
	resp, raw = doJSON(t, client, http.MethodDelete, srv.URL+"/omc/api/v1/management/client-key-policies/"+fpA, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE policy status=%d body=%s", resp.StatusCode, raw)
	}
	mu.Lock()
	lastSync = syncedPayload[len(syncedPayload)-1]
	pluginInstalled = false
	mu.Unlock()
	if len(lastSync.KeyPolicies) != 0 || len(lastSync.ExclusiveAuthIndexes) != 0 {
		t.Fatalf("expected policy and auth_index exclusive cleared after DELETE, got %+v", lastSync)
	}

	// 7. When acl-native plugin returns 404, sync succeeds gracefully and plugin_available is false.
	if err := handler.SyncClientKeyPoliciesToPlugin(context.Background()); err != nil {
		t.Fatalf("expected 404 sync ignored gracefully, got %v", err)
	}
	_ = fpB
	resp, raw = doJSON(t, client, http.MethodGet, srv.URL+"/omc/api/v1/management/client-key-policies", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET policies after plugin disabled status=%d body=%s", resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, &listResp); err != nil {
		t.Fatalf("decode list policies: %v", err)
	}
	if listResp.PluginAvailable {
		t.Fatalf("expected plugin_available=false when plugin returns 404")
	}
}
