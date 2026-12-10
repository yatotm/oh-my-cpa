package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/management"
	"github.com/oh-my-cpa/oh-my-cpa/internal/repository"
	"github.com/oh-my-cpa/oh-my-cpa/internal/statecoord"
)

const (
	aclPoliciesRoute        = "/v0/management/acl/policies"
	aclStatusRoute          = "/v0/management/acl/status"
	aclStatusProbeTimeout   = 1500 * time.Millisecond
	aclUnmatchedScopeMarker = "__omc_unmatched_exclusive_key__"
)

type aclPluginKeyPolicyPayload struct {
	AllowModels      []string `json:"allow_models,omitempty"`
	DenyModels       []string `json:"deny_models,omitempty"`
	AllowAuthIndexes []string `json:"allow_auth_indexes,omitempty"`
	DenyAuthIndexes  []string `json:"deny_auth_indexes,omitempty"`
	AllowProviders   []string `json:"allow_providers,omitempty"`
	DenyProviders    []string `json:"deny_providers,omitempty"`
}

type aclPluginSnapshotPayload struct {
	Version              int                                  `json:"version"`
	KeyPolicies          map[string]aclPluginKeyPolicyPayload `json:"key_policies"`
	ExclusiveAuthIndexes map[string][]string                  `json:"exclusive_auth_indexes"`
	ExclusiveProviders   map[string][]string                  `json:"exclusive_providers"`
}

func (h *Handler) syncClientKeyPoliciesAfterMutation(ctx context.Context) {
	if h == nil || h.repo == nil || h.cfg.IsDemoMode {
		return
	}
	syncCtx, cancel := context.WithTimeout(ctx, clientKeyAliasSyncTimeout)
	defer cancel()
	if err := h.SyncClientKeyPoliciesToPlugin(syncCtx); err != nil {
		if h.logger != nil {
			h.logger.Warn("immediate client key policy sync failed; scheduling retry", "error", err)
		}
		h.WakeClientKeyAliasSync()
	}
}

// isACLPluginAvailable probes CPA's acl-native plugin status endpoint with a short timeout.
// Returning false never fails management reads; it only surfaces plugin availability in the UI.
func (h *Handler) isACLPluginAvailable(ctx context.Context) bool {
	if h == nil || h.cfg.IsDemoMode {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, aclStatusProbeTimeout)
	defer cancel()
	client, err := h.capabilityClient(probeCtx)
	if err != nil {
		return false
	}
	resp, err := client.PluginRoute(probeCtx, http.MethodGet, aclStatusRoute, "", nil, nil)
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	return true
}

// SyncClientKeyPoliciesToPlugin compiles stored client key ACL policies and exclusive
// credential/provider locks into irreversible CPA caller_scope hashes and pushes them
// to the acl-native CPA plugin.
func (h *Handler) SyncClientKeyPoliciesToPlugin(ctx context.Context) error {
	if h == nil || h.repo == nil || h.cfg.IsDemoMode {
		return nil
	}
	h.clientKeyPolicySyncMu.Lock()
	defer h.clientKeyPolicySyncMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	client, err := h.capabilityClient(ctx)
	if err != nil {
		return nil
	}
	snapshot, err := h.buildACLPluginSnapshot(ctx, client)
	if err != nil {
		return err
	}
	body, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("encode acl policy snapshot: %w", err)
	}
	resp, err := client.PluginRoute(ctx, http.MethodPut, aclPoliciesRoute, "", http.Header{
		"Content-Type": {"application/json"},
	}, body)
	if err != nil {
		return err
	}
	// 404 means the acl-native plugin is not installed or enabled on CPA yet.
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("acl policy sync returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (h *Handler) readActiveClientKeys(ctx context.Context, client *management.Client) ([]string, error) {
	if h.stateCoord != nil {
		if env, coordErr := statecoord.ProjectTyped(ctx, h.stateCoord, func(state projectedConfigState, _ uint64) ([]string, error) {
			return slices.Clone(state.ClientKeys), nil
		}); coordErr == nil {
			return env.Data, nil
		}
	}
	return client.ClientAPIKeys(ctx)
}

func (h *Handler) buildACLPluginSnapshot(ctx context.Context, client *management.Client) (aclPluginSnapshotPayload, error) {
	snapshot := aclPluginSnapshotPayload{
		Version:              1,
		KeyPolicies:          map[string]aclPluginKeyPolicyPayload{},
		ExclusiveAuthIndexes: map[string][]string{},
		ExclusiveProviders:   map[string][]string{},
	}
	keys, err := h.readActiveClientKeys(ctx, client)
	if err != nil {
		return snapshot, err
	}
	policies, err := h.repo.ListClientKeyPolicies(ctx, defaultInstanceID())
	if err != nil {
		return snapshot, err
	}
	exclusives, err := h.repo.ListACLExclusiveTargets(ctx, defaultInstanceID())
	if err != nil {
		return snapshot, err
	}

	scopesByFP := make(map[string][]string, len(keys))
	for _, rawKey := range keys {
		trimmed := strings.TrimSpace(rawKey)
		if trimmed == "" {
			continue
		}
		usageFP, fpErr := h.repo.UsageClientKeyFingerprint(trimmed)
		if fpErr != nil || usageFP == "" {
			continue
		}
		scope := cpaCallerScope(trimmed)
		if scope == "" {
			continue
		}
		scopesByFP[usageFP] = append(scopesByFP[usageFP], scope)
	}
	for fp, list := range scopesByFP {
		sort.Strings(list)
		scopesByFP[fp] = slices.Compact(list)
	}

	for fp, policy := range policies {
		scopes := scopesByFP[fp]
		if len(scopes) == 0 {
			continue
		}
		payload := aclPluginKeyPolicyPayload{
			AllowModels:      policy.AllowModels,
			DenyModels:       policy.DenyModels,
			AllowAuthIndexes: policy.AllowAuthIndexes,
			DenyAuthIndexes:  policy.DenyAuthIndexes,
			AllowProviders:   policy.AllowProviders,
			DenyProviders:    policy.DenyProviders,
		}
		for _, scope := range scopes {
			snapshot.KeyPolicies[scope] = payload
		}
	}

	for _, target := range exclusives {
		if len(target.AllowedKeyFingerprints) == 0 {
			continue
		}
		scopeSet := make(map[string]struct{}, len(target.AllowedKeyFingerprints))
		for _, fp := range target.AllowedKeyFingerprints {
			for _, scope := range scopesByFP[fp] {
				scopeSet[scope] = struct{}{}
			}
		}
		scopes := make([]string, 0, max(1, len(scopeSet)))
		for scope := range scopeSet {
			scopes = append(scopes, scope)
		}
		sort.Strings(scopes)
		if len(scopes) == 0 {
			// Keep exclusive targets fail-closed if every listed fingerprint is inactive.
			scopes = []string{aclUnmatchedScopeMarker}
		}
		switch target.TargetKind {
		case repository.ACLExclusiveKindAuthIndex:
			snapshot.ExclusiveAuthIndexes[target.TargetID] = scopes
		case repository.ACLExclusiveKindProvider:
			snapshot.ExclusiveProviders[target.TargetID] = scopes
		}
	}
	return snapshot, nil
}
