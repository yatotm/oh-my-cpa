package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oh-my-cpa/oh-my-cpa/internal/config"
	"github.com/oh-my-cpa/oh-my-cpa/internal/crypto"
	"github.com/oh-my-cpa/oh-my-cpa/internal/domain"
	"github.com/oh-my-cpa/oh-my-cpa/internal/repository"
)

func TestFilterOutboundProviderHeadersAndTongyiNativeHost(t *testing.T) {
	filtered := filterOutboundProviderHeaders(map[string]string{
		"X-CPA-Tongyi-Native":     "true",
		"x-cpa-makers-native":     "true",
		"X-CPA-Allowed-Key-Names": "公司dify,AI底座",
		"X-Title":                 "keep-me",
	})
	if len(filtered) != 1 || filtered["X-Title"] != "keep-me" {
		t.Fatalf("unexpected filtered headers: %+v", filtered)
	}

	for _, host := range []string{
		"dashscope.aliyuncs.com",
		"dashscope-intl.aliyuncs.com",
		"workspace.cn-beijing.maas.aliyuncs.com",
		"maas.qianwenaiapi.com",
		"cn-beijing.maas.qianwenaiapi.com",
		"token-plan.maas.qianwenaiapi.com",
		"maas.qwencloudapi.com",
		"token-plan.maas.qwencloudapi.com",
	} {
		if !isTongyiNativeHost(host) {
			t.Fatalf("expected isTongyiNativeHost(%q) = true", host)
		}
	}
	for _, host := range []string{
		"",
		"coding.dashscope.aliyuncs.com",
		"coding.maas.qianwenaiapi.com",
		"coding-intl.maas.qwencloudapi.com",
		"maas.qianwenaiapi.com.evil.test",
		"evil-maas.qianwenaiapi.com",
		"qianwenaiapi.com",
	} {
		if isTongyiNativeHost(host) {
			t.Fatalf("expected isTongyiNativeHost(%q) = false", host)
		}
	}
}

func TestFetchEndpointModelsStripsInternalCPAHeaders(t *testing.T) {
	var seen http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"qwen4-max"}]}`))
	}))
	defer upstream.Close()

	models, err := fetchEndpointModels(
		context.Background(),
		upstream.URL+"/compatible-mode/v1",
		"sk-upstream",
		"",
		openAICompatibilityFamily,
		map[string]string{
			"X-CPA-Tongyi-Native":     "true",
			"X-CPA-Allowed-Key-Names": "公司dify,AI底座",
			"X-Title":                 "demo",
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 1 || models[0] != "qwen4-max" {
		t.Fatalf("unexpected models: %v", models)
	}
	if seen.Get("X-CPA-Tongyi-Native") != "" || seen.Get("X-CPA-Allowed-Key-Names") != "" {
		t.Fatalf("internal headers leaked on model pull: %+v", seen)
	}
	if seen.Get("X-Title") != "demo" {
		t.Fatalf("expected X-Title preserved: %+v", seen)
	}
}

func TestSyncClientKeyAliasesToPlugin(t *testing.T) {
	var mu sync.Mutex
	clientKeys := []string{"sk-dify-1", "sk-dify-2", "sk-unnamed", "sk-ruilong"}
	var syncedPayloads []map[string][]string
	var rawBodies []string
	return404 := false

	cpaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/v8/management/config/config-version" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`8`))
		case r.URL.Path == "/v8/management/config" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"access": map[string]any{"api-keys": clientKeys}})
		case r.URL.Path == "/v0/management/api-keys" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"api-keys": clientKeys})
		case r.URL.Path == tongyiClientKeyAliasesRoute && r.Method == http.MethodPut:
			if return404 {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not found"}`))
				return
			}
			var body struct {
				Aliases map[string][]string `json:"aliases"`
			}
			dec := json.NewDecoder(r.Body)
			if err := dec.Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, _ := json.Marshal(body)
			rawBodies = append(rawBodies, string(raw))
			syncedPayloads = append(syncedPayloads, body.Aliases)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cpaServer.Close()

	cipher, err := crypto.New("01234567890123456789012345678901")
	if err != nil {
		t.Fatal(err)
	}
	db, err := repository.Open(context.Background(),
		fmt.Sprintf("file:mem_alias_sync_%d?mode=memory&cache=shared", time.Now().UnixNano()),
		repository.WithCipher(cipher))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	repo := repository.New(db)

	ciphertext, nonce, err := cipher.Encrypt([]byte("cpa-management-key"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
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

	// Name two keys as "公司dify", one as "瑞隆", one historical deleted key, and leave "sk-unnamed" unnamed.
	for rawKey, alias := range map[string]string{
		"sk-dify-1":      "公司dify",
		"sk-dify-2":      "公司dify",
		"sk-ruilong":     "瑞隆",
		"sk-deleted-old": "已删除密钥",
	} {
		fp, err := repo.UsageClientKeyFingerprint(rawKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.SetClientKeyAlias(context.Background(), "default", fp, alias, 0); err != nil {
			t.Fatal(err)
		}
	}

	handler := NewHandler(config.Config{RequestTimeout: 5 * time.Second}, repo, cipher, nil, nil)
	if err := handler.SyncClientKeyAliasesToPlugin(context.Background()); err != nil {
		t.Fatalf("SyncClientKeyAliasesToPlugin failed: %v", err)
	}

	mu.Lock()
	if len(syncedPayloads) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 sync payload, got %d", len(syncedPayloads))
	}
	got := syncedPayloads[0]
	rawBody := rawBodies[0]
	mu.Unlock()

	if len(got) != 2 {
		t.Fatalf("expected 2 active aliases (excluding unnamed and deleted), got %+v", got)
	}
	if len(got["公司dify"]) != 2 || len(got["瑞隆"]) != 1 {
		t.Fatalf("unexpected alias scope counts: %+v", got)
	}
	if got["瑞隆"][0] != cpaCallerScope("sk-ruilong") {
		t.Fatalf("unexpected caller scope for 瑞隆: got=%s want=%s", got["瑞隆"][0], cpaCallerScope("sk-ruilong"))
	}
	// Raw secrets must never appear in synced payloads.
	for _, secret := range []string{"sk-dify-1", "sk-dify-2", "sk-unnamed", "sk-ruilong", "sk-deleted-old"} {
		if strings.Contains(rawBody, secret) {
			t.Fatalf("raw key %q leaked into synced payload: %s", secret, rawBody)
		}
	}

	// 404 from CPA (plugin absent) must be treated as a clean no-op.
	mu.Lock()
	return404 = true
	mu.Unlock()
	if err := handler.SyncClientKeyAliasesToPlugin(context.Background()); err != nil {
		t.Fatalf("expected 404 to be non-fatal no-op, got %v", err)
	}
}
