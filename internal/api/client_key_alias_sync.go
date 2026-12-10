package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/management"
	"github.com/oh-my-cpa/oh-my-cpa/internal/statecoord"
)

const (
	tongyiClientKeyAliasesRoute = "/v0/management/tongyi/client-key-aliases"
	clientKeyAliasSyncInterval  = 30 * time.Second
	clientKeyAliasSyncTimeout   = 3 * time.Second
)

type clientKeyAliasSyncState struct {
	mu     sync.Mutex
	runMu  sync.Mutex
	wakeCh chan struct{}
}

func isInternalCPAProviderHeader(key string) bool {
	return strings.EqualFold(key, "X-CPA-Tongyi-Native") ||
		strings.EqualFold(key, "X-CPA-Makers-Native") ||
		strings.EqualFold(key, "X-CPA-Allowed-Key-Names")
}

func filterOutboundProviderHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	filtered := make(map[string]string, len(headers))
	for k, v := range headers {
		if isInternalCPAProviderHeader(k) {
			continue
		}
		filtered[k] = v
	}
	return filtered
}

func isTongyiNativeHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || strings.HasPrefix(host, "coding.") || strings.HasPrefix(host, "coding-intl.") {
		return false
	}
	return host == "dashscope.aliyuncs.com" ||
		host == "dashscope-intl.aliyuncs.com" ||
		strings.HasSuffix(host, ".dashscope.aliyuncs.com") ||
		strings.HasSuffix(host, ".maas.aliyuncs.com") ||
		host == "maas.qianwenaiapi.com" ||
		strings.HasSuffix(host, ".maas.qianwenaiapi.com") ||
		host == "maas.qwencloudapi.com" ||
		strings.HasSuffix(host, ".maas.qwencloudapi.com")
}

// cpaCallerScope derives CPA's canonical irreversible caller_scope for a gateway client key.
func cpaCallerScope(apiKey string) string {
	trimmed := strings.TrimSpace(apiKey)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("cli-proxy-api:caller-scope:v1\x00" + trimmed))
	return hex.EncodeToString(sum[:])
}

func (h *Handler) clientKeyAliasWakeSignal() chan struct{} {
	h.clientKeyAliasSync.mu.Lock()
	defer h.clientKeyAliasSync.mu.Unlock()
	if h.clientKeyAliasSync.wakeCh == nil {
		h.clientKeyAliasSync.wakeCh = make(chan struct{}, 1)
	}
	return h.clientKeyAliasSync.wakeCh
}

// WakeClientKeyAliasSync requests an immediate background reconciliation of client key aliases.
func (h *Handler) WakeClientKeyAliasSync() {
	if h == nil {
		return
	}
	ch := h.clientKeyAliasWakeSignal()
	select {
	case ch <- struct{}{}:
	default:
	}
}

// RunClientKeyAliasSync pushes named client key caller_scope mappings to the Tongyi plugin on startup,
// on wake signals after key/alias mutations, and periodically as reconciliation fallback.
func (h *Handler) RunClientKeyAliasSync(ctx context.Context) error {
	ticker := time.NewTicker(clientKeyAliasSyncInterval)
	defer ticker.Stop()
	wake := h.clientKeyAliasWakeSignal()
	for {
		if err := h.SyncClientKeyAliasesToPlugin(ctx); err != nil && ctx.Err() == nil && h.logger != nil {
			h.logger.Warn("client key alias sync to plugin failed", "error", err)
		}
		if err := h.SyncClientKeyPoliciesToPlugin(ctx); err != nil && ctx.Err() == nil && h.logger != nil {
			h.logger.Warn("client key policy sync to plugin failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		case <-wake:
		}
	}
}

func (h *Handler) syncClientKeyAliasesAfterMutation(ctx context.Context) {
	if h == nil || h.repo == nil || h.cfg.IsDemoMode {
		return
	}
	syncCtx, cancel := context.WithTimeout(ctx, clientKeyAliasSyncTimeout)
	defer cancel()
	if err := h.SyncClientKeyAliasesToPlugin(syncCtx); err != nil {
		if h.logger != nil {
			h.logger.Warn("immediate client key alias sync failed; scheduling retry", "error", err)
		}
		h.WakeClientKeyAliasSync()
	}
	if err := h.SyncClientKeyPoliciesToPlugin(syncCtx); err != nil {
		if h.logger != nil {
			h.logger.Warn("immediate client key policy sync failed; scheduling retry", "error", err)
		}
		h.WakeClientKeyAliasSync()
	}
}

// SyncClientKeyAliasesToPlugin projects active named client API keys into irreversible
// CPA caller_scope hashes and pushes them to the Tongyi plugin management route.
func (h *Handler) SyncClientKeyAliasesToPlugin(ctx context.Context) error {
	if h == nil || h.repo == nil || h.cfg.IsDemoMode {
		return nil
	}
	h.clientKeyAliasSync.runMu.Lock()
	defer h.clientKeyAliasSync.runMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	client, err := h.capabilityClient(ctx)
	if err != nil {
		return nil
	}
	aliasScopes, err := h.buildClientKeyAliasScopes(ctx, client)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"aliases": aliasScopes})
	if err != nil {
		return fmt.Errorf("encode client key aliases: %w", err)
	}
	resp, err := client.PluginRoute(ctx, http.MethodPut, tongyiClientKeyAliasesRoute, "", http.Header{
		"Content-Type": {"application/json"},
	}, body)
	if err != nil {
		return err
	}
	// 404 means the Tongyi plugin management endpoint is not installed or enabled on CPA.
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("plugin alias sync returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (h *Handler) buildClientKeyAliasScopes(ctx context.Context, client *management.Client) (map[string][]string, error) {
	var keys []string
	var err error
	if h.stateCoord != nil {
		if env, coordErr := statecoord.ProjectTyped(ctx, h.stateCoord, func(state projectedConfigState, _ uint64) ([]string, error) {
			return slices.Clone(state.ClientKeys), nil
		}); coordErr == nil {
			keys = env.Data
		} else {
			keys, err = client.ClientAPIKeys(ctx)
		}
	} else {
		keys, err = client.ClientAPIKeys(ctx)
	}
	if err != nil {
		return nil, err
	}
	aliases, err := h.repo.ListClientKeyAliases(ctx, defaultInstanceID())
	if err != nil {
		return nil, err
	}
	grouped := make(map[string]map[string]struct{})
	for _, key := range keys {
		trimmed := strings.TrimSpace(key)
		if trimmed == "" {
			continue
		}
		usageFP, fpErr := h.repo.UsageClientKeyFingerprint(trimmed)
		if fpErr != nil || usageFP == "" {
			continue
		}
		entry, ok := aliases[usageFP]
		if !ok {
			continue
		}
		alias := strings.TrimSpace(entry.Alias)
		if alias == "" {
			continue
		}
		scope := cpaCallerScope(trimmed)
		if scope == "" {
			continue
		}
		if grouped[alias] == nil {
			grouped[alias] = make(map[string]struct{})
		}
		grouped[alias][scope] = struct{}{}
	}
	result := make(map[string][]string, len(grouped))
	for alias, scopes := range grouped {
		list := make([]string, 0, len(scopes))
		for scope := range scopes {
			list = append(list, scope)
		}
		sort.Strings(list)
		result[alias] = list
	}
	return result, nil
}
