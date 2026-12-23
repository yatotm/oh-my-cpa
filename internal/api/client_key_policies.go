package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"
	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/management"
	"github.com/oh-my-cpa/oh-my-cpa/internal/repository"
	"github.com/oh-my-cpa/oh-my-cpa/internal/security"
)

const clientKeyPolicyBodyLimit = 256 * 1024

// ClientKeyPolicyDTO projects a persisted fine-grained ACL policy for one client API key.
type ClientKeyPolicyDTO struct {
	KeyFingerprint   string   `json:"key_fingerprint"`
	AllowModels      []string `json:"allow_models"`
	DenyModels       []string `json:"deny_models"`
	AllowAuthIndexes []string `json:"allow_auth_indexes"`
	DenyAuthIndexes  []string `json:"deny_auth_indexes"`
	AllowProviders   []string `json:"allow_providers"`
	DenyProviders    []string `json:"deny_providers"`
	Version          int64    `json:"version"`
	CreatedAtMS      int64    `json:"created_at_ms"`
	UpdatedAtMS      int64    `json:"updated_at_ms"`
}

// ACLExclusiveTargetDTO projects an exclusive lock reserving one credential or provider
// to the listed gateway client key fingerprints.
type ACLExclusiveTargetDTO struct {
	TargetKind             string   `json:"target_kind"`
	TargetID               string   `json:"target_id"`
	AllowedKeyFingerprints []string `json:"allowed_key_fingerprints"`
	Version                int64    `json:"version"`
	CreatedAtMS            int64    `json:"created_at_ms"`
	UpdatedAtMS            int64    `json:"updated_at_ms"`
}

// ClientKeyPoliciesResponseDTO returns all client key ACL policies and exclusive target locks.
type ClientKeyPoliciesResponseDTO struct {
	Policies         map[string]ClientKeyPolicyDTO `json:"policies"`
	ExclusiveTargets []ACLExclusiveTargetDTO       `json:"exclusive_targets"`
	PluginAvailable  bool                          `json:"plugin_available"`
}

type clientKeyPolicyPutRequest struct {
	KeyFingerprint       string    `json:"key_fingerprint"`
	AllowModels          []string  `json:"allow_models"`
	DenyModels           []string  `json:"deny_models"`
	AllowAuthIndexes     []string  `json:"allow_auth_indexes"`
	DenyAuthIndexes      []string  `json:"deny_auth_indexes"`
	AllowProviders       []string  `json:"allow_providers"`
	DenyProviders        []string  `json:"deny_providers"`
	ExclusiveAuthIndexes *[]string `json:"exclusive_auth_indexes,omitempty"`
	Version              int64     `json:"version"`
}

// ClientKeyPolicyPutResponseDTO returns the persisted policy and updated exclusive locks.
type ClientKeyPolicyPutResponseDTO struct {
	Status           string                  `json:"status"`
	Policy           ClientKeyPolicyDTO      `json:"policy"`
	ExclusiveTargets []ACLExclusiveTargetDTO `json:"exclusive_targets"`
}

// ClientKeyPolicyConflictResponseDTO describes an optimistic version conflict on a policy write.
type ClientKeyPolicyConflictResponseDTO struct {
	Error  string             `json:"error"`
	Code   string             `json:"code"`
	Policy ClientKeyPolicyDTO `json:"policy"`
	Detail string             `json:"detail"`
}

type aclExclusivePutRequest struct {
	TargetKind             string   `json:"target_kind"`
	TargetID               string   `json:"target_id"`
	AllowedKeyFingerprints []string `json:"allowed_key_fingerprints"`
	Version                int64    `json:"version"`
}

// ACLExclusivePutResponseDTO returns the persisted exclusive target lock.
type ACLExclusivePutResponseDTO struct {
	Status string                `json:"status"`
	Target ACLExclusiveTargetDTO `json:"target"`
}

// ACLTargetCredentialDTO represents one individual upstream credential (OAuth account or single API key).
// All labels are masked or display metadata; raw secrets never appear in this DTO.
type ACLTargetCredentialDTO struct {
	AuthIndex       string   `json:"auth_index"`
	Label           string   `json:"label"`
	SubLabel        string   `json:"sub_label,omitempty"`
	Provider        string   `json:"provider"`
	Disabled        bool     `json:"disabled"`
	Status          string   `json:"status,omitempty"`
	Weight          *int     `json:"weight,omitempty"`
	ProxyConfigured bool     `json:"proxy_configured,omitempty"`
	Models          []string `json:"models"`
}

// ACLTargetChannelDTO groups individual credentials under one OAuth provider or API-key channel.
type ACLTargetChannelDTO struct {
	ID           string                   `json:"id"`
	Category     string                   `json:"category"`
	Protocol     string                   `json:"protocol"`
	Family       string                   `json:"family"`
	Name         string                   `json:"name"`
	EndpointHost string                   `json:"endpoint_host,omitempty"`
	Disabled     bool                     `json:"disabled"`
	Models       []string                 `json:"models"`
	Credentials  []ACLTargetCredentialDTO `json:"credentials"`
}

// ACLTargetModelDTO describes one routable model ID and the channels that serve it.
type ACLTargetModelDTO struct {
	ID       string   `json:"id"`
	Channels []string `json:"channels"`
}

// ACLTargetsResponseDTO projects the secret-free upstream credential tree and model catalog for ACL editing.
type ACLTargetsResponseDTO struct {
	Channels        []ACLTargetChannelDTO `json:"channels"`
	Models          []ACLTargetModelDTO   `json:"models"`
	PluginAvailable bool                  `json:"plugin_available"`
}

func projectClientKeyPolicyDTO(p repository.ClientKeyPolicy) ClientKeyPolicyDTO {
	return ClientKeyPolicyDTO{
		KeyFingerprint:   p.KeyFingerprint,
		AllowModels:      nonNilStrings(p.AllowModels),
		DenyModels:       nonNilStrings(p.DenyModels),
		AllowAuthIndexes: nonNilStrings(p.AllowAuthIndexes),
		DenyAuthIndexes:  nonNilStrings(p.DenyAuthIndexes),
		AllowProviders:   nonNilStrings(p.AllowProviders),
		DenyProviders:    nonNilStrings(p.DenyProviders),
		Version:          p.Version,
		CreatedAtMS:      p.CreatedAtMS,
		UpdatedAtMS:      p.UpdatedAtMS,
	}
}

func projectClientKeyPoliciesDTO(policies map[string]repository.ClientKeyPolicy) map[string]ClientKeyPolicyDTO {
	out := make(map[string]ClientKeyPolicyDTO, len(policies))
	for k, v := range policies {
		out[k] = projectClientKeyPolicyDTO(v)
	}
	return out
}

func projectACLExclusiveTargetDTO(t repository.ACLExclusiveTarget) ACLExclusiveTargetDTO {
	return ACLExclusiveTargetDTO{
		TargetKind:             t.TargetKind,
		TargetID:               t.TargetID,
		AllowedKeyFingerprints: nonNilStrings(t.AllowedKeyFingerprints),
		Version:                t.Version,
		CreatedAtMS:            t.CreatedAtMS,
		UpdatedAtMS:            t.UpdatedAtMS,
	}
}

func projectACLExclusiveTargetsDTO(items []repository.ACLExclusiveTarget) []ACLExclusiveTargetDTO {
	out := make([]ACLExclusiveTargetDTO, 0, len(items))
	for _, item := range items {
		out = append(out, projectACLExclusiveTargetDTO(item))
	}
	return out
}

// @Summary List client key ACL policies
// @Description Return all persisted fine-grained client API key access policies and exclusive credential locks.
// @Tags ClientKeys
// @Produce json
// @Security CookieAuth
// @Success 200 {object} ClientKeyPoliciesResponseDTO
// @Failure 401 {object} ErrorResponseDTO
// @Failure 500 {object} ErrorResponseDTO
// @Failure 503 {object} ErrorResponseDTO
// @Router /v1/management/client-key-policies [get]
func (h *Handler) listClientKeyPolicies(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if h.repo == nil {
		writeError(writer, http.StatusServiceUnavailable, "database is unavailable")
		return
	}
	policies, err := h.repo.ListClientKeyPolicies(request.Context(), defaultInstanceID())
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "failed to read client key policies")
		return
	}
	exclusives, err := h.repo.ListACLExclusiveTargets(request.Context(), defaultInstanceID())
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "failed to read acl exclusive targets")
		return
	}
	writeJSON(writer, http.StatusOK, ClientKeyPoliciesResponseDTO{
		Policies:         projectClientKeyPoliciesDTO(policies),
		ExclusiveTargets: projectACLExclusiveTargetsDTO(exclusives),
		PluginAvailable:  h.isACLPluginAvailable(request.Context()),
	})
}

// @Summary Set or clear a client key ACL policy
// @Description Persist or clear fine-grained model and upstream credential access rules for a client key fingerprint, optionally updating its exclusive credential locks atomically.
// @Tags ClientKeys
// @Accept json
// @Produce json
// @Security CookieAuth
// @Param body body clientKeyPolicyPutRequest true "Client key ACL policy payload"
// @Success 200 {object} ClientKeyPolicyPutResponseDTO
// @Failure 400 {object} ErrorResponseDTO
// @Failure 401 {object} ErrorResponseDTO
// @Failure 409 {object} ClientKeyPolicyConflictResponseDTO
// @Failure 413 {object} ErrorResponseDTO
// @Failure 500 {object} ErrorResponseDTO
// @Failure 503 {object} ErrorResponseDTO
// @Router /v1/management/client-key-policies [put]
func (h *Handler) putClientKeyPolicy(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if h.repo == nil {
		writeError(writer, http.StatusServiceUnavailable, "database is unavailable")
		return
	}
	var req clientKeyPolicyPutRequest
	if err := decodeManagementJSON(writer, request, clientKeyPolicyBodyLimit, &req); err != nil {
		return
	}
	fingerprint := strings.TrimSpace(req.KeyFingerprint)
	if fingerprint == "" {
		writeError(writer, http.StatusBadRequest, "key_fingerprint is required")
		return
	}
	input := repository.ClientKeyPolicyInput{
		AllowModels:      req.AllowModels,
		DenyModels:       req.DenyModels,
		AllowAuthIndexes: req.AllowAuthIndexes,
		DenyAuthIndexes:  req.DenyAuthIndexes,
		AllowProviders:   req.AllowProviders,
		DenyProviders:    req.DenyProviders,
	}
	normalized, err := repository.NormalizeClientKeyPolicy(input)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}

	target := "client_key_policy:" + fingerprint
	action := "client_key.policy_set"
	if normalized.IsEmpty() && (req.ExclusiveAuthIndexes == nil || len(*req.ExclusiveAuthIndexes) == 0) {
		action = "client_key.policy_clear"
	}
	if auditErr := h.recordAudit(request, action, "client_key", target, "attempt", nil); auditErr != nil {
		writeError(writer, http.StatusInternalServerError, "audit log failure; policy change aborted")
		return
	}

	stored, err := h.repo.SetClientKeyPolicy(
		request.Context(),
		defaultInstanceID(),
		fingerprint,
		normalized,
		req.Version,
		req.ExclusiveAuthIndexes,
	)
	if err != nil {
		_ = h.recordAudit(request, action, "client_key", target, "failure", map[string]any{"error": err.Error()})
		switch {
		case errors.Is(err, repository.ErrClientKeyPolicyVersionConflict):
			writeJSON(writer, http.StatusConflict, ClientKeyPolicyConflictResponseDTO{
				Error:  "the policy was changed by another session; reload and try again",
				Code:   "policy_version_conflict",
				Policy: projectClientKeyPolicyDTO(stored),
				Detail: err.Error(),
			})
		case errors.Is(err, repository.ErrClientKeyPolicyInvalid):
			writeError(writer, http.StatusBadRequest, err.Error())
		default:
			writeError(writer, http.StatusInternalServerError, "failed to store the access policy")
		}
		return
	}

	exclusives, _ := h.repo.ListACLExclusiveTargets(request.Context(), defaultInstanceID())
	_ = h.recordAudit(request, action, "client_key", target, "success", map[string]any{
		"allow_models":       len(stored.AllowModels),
		"deny_models":        len(stored.DenyModels),
		"allow_auth_indexes": len(stored.AllowAuthIndexes),
		"deny_auth_indexes":  len(stored.DenyAuthIndexes),
		"allow_providers":    len(stored.AllowProviders),
		"deny_providers":     len(stored.DenyProviders),
	})
	h.syncClientKeyPoliciesAfterMutation(request.Context())

	writeJSON(writer, http.StatusOK, ClientKeyPolicyPutResponseDTO{
		Status:           "ok",
		Policy:           projectClientKeyPolicyDTO(stored),
		ExclusiveTargets: projectACLExclusiveTargetsDTO(exclusives),
	})
}

// @Summary Delete a client key ACL policy
// @Description Clear the fine-grained access policy for a client key fingerprint and remove it from any exclusive credential locks.
// @Tags ClientKeys
// @Produce json
// @Security CookieAuth
// @Param fingerprint path string true "Usage key fingerprint"
// @Success 200 {object} StatusOKResponseDTO
// @Failure 400 {object} ErrorResponseDTO
// @Failure 401 {object} ErrorResponseDTO
// @Failure 500 {object} ErrorResponseDTO
// @Failure 503 {object} ErrorResponseDTO
// @Router /v1/management/client-key-policies/{fingerprint} [delete]
func (h *Handler) deleteClientKeyPolicy(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if h.repo == nil {
		writeError(writer, http.StatusServiceUnavailable, "database is unavailable")
		return
	}
	fingerprint := strings.TrimSpace(chi.URLParam(request, "fingerprint"))
	if fingerprint == "" {
		writeError(writer, http.StatusBadRequest, "key fingerprint is required")
		return
	}

	target := "client_key_policy:" + fingerprint
	if auditErr := h.recordAudit(request, "client_key.policy_clear", "client_key", target, "attempt", nil); auditErr != nil {
		writeError(writer, http.StatusInternalServerError, "audit log failure; policy deletion aborted")
		return
	}
	if err := h.repo.DeleteClientKeyPolicy(request.Context(), defaultInstanceID(), fingerprint); err != nil {
		_ = h.recordAudit(request, "client_key.policy_clear", "client_key", target, "failure", map[string]any{"error": err.Error()})
		if errors.Is(err, repository.ErrClientKeyPolicyInvalid) {
			writeError(writer, http.StatusBadRequest, err.Error())
			return
		}
		writeError(writer, http.StatusInternalServerError, "failed to clear the access policy")
		return
	}
	_ = h.recordAudit(request, "client_key.policy_clear", "client_key", target, "success", nil)
	h.syncClientKeyPoliciesAfterMutation(request.Context())
	writeJSON(writer, http.StatusOK, StatusOKResponseDTO{Status: "ok"})
}

// @Summary Set or clear an exclusive ACL lock
// @Description Reserve a specific upstream credential (auth_index) or provider exclusively for the listed client key fingerprints, or clear the lock when the list is empty.
// @Tags ClientKeys
// @Accept json
// @Produce json
// @Security CookieAuth
// @Param body body aclExclusivePutRequest true "Exclusive target lock payload"
// @Success 200 {object} ACLExclusivePutResponseDTO
// @Failure 400 {object} ErrorResponseDTO
// @Failure 401 {object} ErrorResponseDTO
// @Failure 409 {object} ErrorResponseDTO
// @Failure 413 {object} ErrorResponseDTO
// @Failure 500 {object} ErrorResponseDTO
// @Failure 503 {object} ErrorResponseDTO
// @Router /v1/management/acl-exclusive [put]
func (h *Handler) putACLExclusiveTarget(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if h.repo == nil {
		writeError(writer, http.StatusServiceUnavailable, "database is unavailable")
		return
	}
	var req aclExclusivePutRequest
	if err := decodeManagementJSON(writer, request, clientKeyPolicyBodyLimit, &req); err != nil {
		return
	}
	target := fmt.Sprintf("acl_exclusive:%s:%s", strings.TrimSpace(req.TargetKind), strings.TrimSpace(req.TargetID))
	if auditErr := h.recordAudit(request, "client_key.acl_exclusive_set", "client_key", target, "attempt", nil); auditErr != nil {
		writeError(writer, http.StatusInternalServerError, "audit log failure; exclusive lock change aborted")
		return
	}
	stored, err := h.repo.SetACLExclusiveTarget(
		request.Context(),
		defaultInstanceID(),
		req.TargetKind,
		req.TargetID,
		req.AllowedKeyFingerprints,
		req.Version,
	)
	if err != nil {
		_ = h.recordAudit(request, "client_key.acl_exclusive_set", "client_key", target, "failure", map[string]any{"error": err.Error()})
		switch {
		case errors.Is(err, repository.ErrClientKeyPolicyVersionConflict):
			writeJSON(writer, http.StatusConflict, map[string]any{
				"error": "the exclusive lock was changed by another session; reload and try again",
				"code":  "policy_version_conflict",
			})
		case errors.Is(err, repository.ErrClientKeyPolicyInvalid):
			writeError(writer, http.StatusBadRequest, err.Error())
		default:
			writeError(writer, http.StatusInternalServerError, "failed to store exclusive lock")
		}
		return
	}
	_ = h.recordAudit(request, "client_key.acl_exclusive_set", "client_key", target, "success", map[string]any{
		"allowed_keys": len(stored.AllowedKeyFingerprints),
	})
	h.syncClientKeyPoliciesAfterMutation(request.Context())
	writeJSON(writer, http.StatusOK, ACLExclusivePutResponseDTO{
		Status: "ok",
		Target: projectACLExclusiveTargetDTO(stored),
	})
}

// @Summary List upstream credentials and models available for ACL targeting
// @Description Return a secret-free tree of OAuth accounts, API-key channels (down to individual masked API keys), and routable models for client key access policy configuration.
// @Tags ClientKeys
// @Produce json
// @Security CookieAuth
// @Success 200 {object} ACLTargetsResponseDTO
// @Failure 401 {object} ErrorResponseDTO
// @Failure 502 {object} ErrorResponseDTO
// @Router /v1/management/acl-targets [get]
func (h *Handler) listACLTargets(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	client, ok := h.managementClientOrError(writer, request)
	if !ok {
		return
	}
	ctx := request.Context()

	var (
		providers       []ProviderItemDTO
		authFiles       []management.AuthFile
		displayNames    map[string]repository.CredentialDisplayName
		pluginAvailable bool
		wg              sync.WaitGroup
	)

	wg.Go(func() {
		rawItems, _ := h.readProviderItemsWithVersion(ctx, client)
		// Group by CPA v8 config connection using internal runtimeKeys, then project strictly masked labels below.
		providers = h.groupProviderConnections(rawItems, false)
	})
	wg.Go(func() {
		if files, err := h.readCachedAuthFiles(ctx, client); err == nil {
			authFiles = files
		} else if h.stateCoord != nil {
			if env, coordErr := h.stateCoord.Read(ctx); coordErr == nil && !env.Data.AuthFilesUnavailable {
				authFiles = env.Data.AuthFiles
			}
		}
	})
	wg.Go(func() {
		if h.repo != nil {
			if names, err := h.repo.ListCredentialDisplayNames(ctx, defaultInstanceID()); err == nil {
				displayNames = names
			}
		}
	})
	wg.Go(func() {
		pluginAvailable = h.isACLPluginAvailable(ctx)
	})
	wg.Wait()

	channels := make([]ACLTargetChannelDTO, 0, len(providers)+len(authFiles))
	modelChannels := make(map[string]map[string]struct{})
	seenAPIKeyIndexes := make(map[string]struct{})

	addModel := func(modelID, channelName string) {
		modelID = strings.TrimSpace(modelID)
		if modelID == "" {
			return
		}
		if modelChannels[modelID] == nil {
			modelChannels[modelID] = make(map[string]struct{})
		}
		if channelName != "" {
			modelChannels[modelID][channelName] = struct{}{}
		}
	}

	// 1. Project API-key channels (each grouped connection -> individual masked API keys with exact auth_index).
	for _, provider := range providers {
		effectiveModels := effectiveProviderModelIDs(provider)
		creds := make([]ACLTargetCredentialDTO, 0, len(provider.runtimeKeys))
		cpaProvider := cpaProviderNameForItem(provider)
		for idx, rk := range provider.runtimeKeys {
			authIndex := strings.TrimSpace(rk.authIndex)
			if authIndex == "" {
				continue
			}
			seenAPIKeyIndexes[authIndex] = struct{}{}
			masked := security.MaskSecret(strings.TrimSpace(rk.apiKey))
			if masked == "" {
				masked = fmt.Sprintf("Key #%d", idx+1)
			}
			subLabel := fmt.Sprintf("Key #%d", idx+1)
			if rk.weight != nil && *rk.weight > 0 {
				subLabel = fmt.Sprintf("Key #%d · w=%d", idx+1, *rk.weight)
			}
			creds = append(creds, ACLTargetCredentialDTO{
				AuthIndex:       authIndex,
				Label:           masked,
				SubLabel:        subLabel,
				Provider:        cpaProvider,
				Disabled:        provider.Disabled,
				Weight:          rk.weight,
				ProxyConfigured: strings.TrimSpace(rk.proxyURL) != "",
				Models:          effectiveModels,
			})
		}
		if len(creds) == 0 {
			continue
		}
		for _, m := range effectiveModels {
			addModel(m, provider.Name)
		}
		channels = append(channels, ACLTargetChannelDTO{
			ID:           "provider:" + provider.ID,
			Category:     "api_key",
			Protocol:     firstNonEmpty(provider.Protocol, provider.Family),
			Family:       provider.Family,
			Name:         provider.Name,
			EndpointHost: safeEndpointHost(provider.BaseURL),
			Disabled:     provider.Disabled,
			Models:       effectiveModels,
			Credentials:  creds,
		})
	}

	// 2. Project OAuth / file-backed credentials (grouped by provider type -> individual OAuth accounts).
	oauthFiles := make([]management.AuthFile, 0, len(authFiles))
	for _, af := range authFiles {
		authIndex := strings.TrimSpace(af.AuthIndex)
		if authIndex == "" {
			continue
		}
		if _, isAPIKey := seenAPIKeyIndexes[authIndex]; isAPIKey {
			continue
		}
		oauthFiles = append(oauthFiles, af)
	}

	// Fetch live models per OAuth credential concurrently with bounded parallelism.
	modelsByAuthName := fetchOAuthFileModelsBounded(ctx, client, oauthFiles, 6)

	oauthByProvider := make(map[string]*ACLTargetChannelDTO)
	for _, af := range oauthFiles {
		provKey := strings.ToLower(strings.TrimSpace(firstNonEmpty(af.Provider, af.Type, "oauth")))
		groupKey := "oauth:" + provKey
		ch := oauthByProvider[groupKey]
		if ch == nil {
			ch = &ACLTargetChannelDTO{
				ID:          groupKey,
				Category:    "oauth",
				Protocol:    "OAuth",
				Family:      provKey,
				Name:        formatOAuthChannelName(provKey),
				Models:      []string{},
				Credentials: []ACLTargetCredentialDTO{},
			}
			oauthByProvider[groupKey] = ch
		}

		label := ""
		if displayNames != nil {
			if dn, ok := displayNames[af.Name]; ok && strings.TrimSpace(dn.DisplayName) != "" {
				label = strings.TrimSpace(dn.DisplayName)
			}
		}
		if label == "" {
			label = firstNonEmpty(strings.TrimSpace(af.Email), strings.TrimSpace(af.Label), strings.TrimSpace(af.Name), af.AuthIndex)
		}
		subLabel := ""
		if email := strings.TrimSpace(af.Email); email != "" && email != label {
			subLabel = email
		} else if name := strings.TrimSpace(af.Name); name != "" && name != label {
			subLabel = name
		}

		credModels := modelsByAuthName[af.Name]
		if credModels == nil {
			credModels = []string{}
		}
		for _, m := range credModels {
			addModel(m, ch.Name)
		}
		ch.Credentials = append(ch.Credentials, ACLTargetCredentialDTO{
			AuthIndex: strings.TrimSpace(af.AuthIndex),
			Label:     label,
			SubLabel:  subLabel,
			Provider:  provKey,
			Disabled:  af.Disabled,
			Status:    strings.TrimSpace(af.Status),
			Models:    credModels,
		})
	}

	oauthChannels := make([]ACLTargetChannelDTO, 0, len(oauthByProvider))
	for _, ch := range oauthByProvider {
		modelSet := make(map[string]struct{})
		allDisabled := len(ch.Credentials) > 0
		for _, c := range ch.Credentials {
			if !c.Disabled {
				allDisabled = false
			}
			for _, m := range c.Models {
				modelSet[m] = struct{}{}
			}
		}
		ch.Disabled = allDisabled
		ch.Models = sortedKeys(modelSet)
		sort.Slice(ch.Credentials, func(i, j int) bool {
			return strings.ToLower(ch.Credentials[i].Label) < strings.ToLower(ch.Credentials[j].Label)
		})
		oauthChannels = append(oauthChannels, *ch)
	}
	sort.Slice(oauthChannels, func(i, j int) bool {
		return strings.ToLower(oauthChannels[i].Name) < strings.ToLower(oauthChannels[j].Name)
	})

	// Order OAuth channels first, then API-key channels grouped by protocol/name.
	sort.SliceStable(channels, func(i, j int) bool {
		if channels[i].Protocol != channels[j].Protocol {
			return strings.ToLower(channels[i].Protocol) < strings.ToLower(channels[j].Protocol)
		}
		return strings.ToLower(channels[i].Name) < strings.ToLower(channels[j].Name)
	})
	allChannels := append(oauthChannels, channels...)

	models := make([]ACLTargetModelDTO, 0, len(modelChannels))
	for modelID, chSet := range modelChannels {
		models = append(models, ACLTargetModelDTO{
			ID:       modelID,
			Channels: sortedKeys(chSet),
		})
	}
	sort.Slice(models, func(i, j int) bool {
		return strings.ToLower(models[i].ID) < strings.ToLower(models[j].ID)
	})

	writeJSON(writer, http.StatusOK, ACLTargetsResponseDTO{
		Channels:        allChannels,
		Models:          models,
		PluginAvailable: pluginAvailable,
	})
}

func fetchOAuthFileModelsBounded(ctx context.Context, client *management.Client, files []management.AuthFile, maxConcurrency int) map[string][]string {
	result := make(map[string][]string, len(files))
	if client == nil || len(files) == 0 {
		return result
	}
	if maxConcurrency <= 0 {
		maxConcurrency = 4
	}
	sem := make(chan struct{}, maxConcurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, af := range files {
		if strings.TrimSpace(af.Name) == "" {
			continue
		}
		af := af
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			rawModels, err := client.AuthFileModelsForFile(ctx, af)
			if err != nil {
				return
			}
			set := make(map[string]struct{}, len(rawModels))
			for _, m := range rawModels {
				if id := strings.TrimSpace(m.ID); id != "" {
					set[id] = struct{}{}
				}
			}
			mu.Lock()
			result[af.Name] = sortedKeys(set)
			mu.Unlock()
		})
	}
	wg.Wait()
	return result
}

func effectiveProviderModelIDs(provider ProviderItemDTO) []string {
	prefix := strings.TrimSpace(provider.Prefix)
	set := make(map[string]struct{})
	add := func(raw string) {
		name := strings.TrimSpace(raw)
		if name == "" {
			return
		}
		if prefix != "" && !strings.HasPrefix(name, prefix+"/") {
			name = prefix + "/" + name
		}
		set[name] = struct{}{}
	}
	if len(provider.ModelEntries) > 0 {
		for _, m := range provider.ModelEntries {
			if strings.TrimSpace(m.Alias) != "" {
				add(m.Alias)
			} else {
				add(m.Name)
			}
		}
	} else {
		for _, m := range provider.Models {
			add(m)
		}
	}
	return sortedKeys(set)
}

func cpaProviderNameForItem(item ProviderItemDTO) string {
	if item.Family == openAICompatibilityFamily {
		if strings.TrimSpace(item.UpstreamName) != "" {
			return strings.ToLower(strings.TrimSpace(item.UpstreamName))
		}
		return strings.ToLower(strings.TrimSpace(item.Name))
	}
	return strings.ToLower(strings.TrimSpace(item.Family))
}

func safeEndpointHost(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return ""
	}
	return parsed.Host
}

func formatOAuthChannelName(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "codex":
		return "Codex (OAuth)"
	case "codex-aeon":
		return "Codex Aeon (OAuth)"
	case "claude":
		return "Claude (OAuth)"
	case "gemini", "gemini-cli":
		return "Gemini (OAuth)"
	case "antigravity":
		return "Antigravity (OAuth)"
	case "grok", "xai":
		return "Grok (OAuth)"
	case "copilot", "github-copilot":
		return "GitHub Copilot (OAuth)"
	case "kimi":
		return "Kimi (OAuth)"
	case "qwen":
		return "Qwen (OAuth)"
	default:
		if provider == "" {
			return "OAuth"
		}
		return strings.ToUpper(provider[:1]) + provider[1:] + " (OAuth)"
	}
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i]) < strings.ToLower(out[j])
	})
	return out
}
