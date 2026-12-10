package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/oh-my-cpa/oh-my-cpa/internal/security"
)

const (
	// ACLExclusiveKindAuthIndex locks one upstream credential (OAuth account or individual API key).
	ACLExclusiveKindAuthIndex = "auth_index"
	// ACLExclusiveKindProvider locks an entire upstream provider key.
	ACLExclusiveKindProvider = "provider"

	maxACLListEntries = 512
	maxACLEntryLength = 256
)

var (
	// ErrClientKeyPolicyVersionConflict marks a policy write prepared against a stale version.
	ErrClientKeyPolicyVersionConflict = errors.New("client key policy version conflict")
	// ErrClientKeyPolicyInvalid marks an invalid ACL policy input or identity.
	ErrClientKeyPolicyInvalid = errors.New("client key policy is not valid")
)

// ClientKeyPolicyInput holds the mutable rule lists for one gateway client key.
type ClientKeyPolicyInput struct {
	AllowModels      []string `json:"allow_models"`
	DenyModels       []string `json:"deny_models"`
	AllowAuthIndexes []string `json:"allow_auth_indexes"`
	DenyAuthIndexes  []string `json:"deny_auth_indexes"`
	AllowProviders   []string `json:"allow_providers"`
	DenyProviders    []string `json:"deny_providers"`
}

// ClientKeyPolicy is the persisted fine-grained ACL record for one gateway client key.
type ClientKeyPolicy struct {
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

// ACLExclusiveTarget reserves an individual auth_index or provider exclusively for
// the listed gateway client key fingerprints.
type ACLExclusiveTarget struct {
	TargetKind             string   `json:"target_kind"`
	TargetID               string   `json:"target_id"`
	AllowedKeyFingerprints []string `json:"allowed_key_fingerprints"`
	Version                int64    `json:"version"`
	CreatedAtMS            int64    `json:"created_at_ms"`
	UpdatedAtMS            int64    `json:"updated_at_ms"`
}

// IsEmpty reports whether the policy enforces no restrictions at all.
func (p ClientKeyPolicyInput) IsEmpty() bool {
	return len(p.AllowModels) == 0 &&
		len(p.DenyModels) == 0 &&
		len(p.AllowAuthIndexes) == 0 &&
		len(p.DenyAuthIndexes) == 0 &&
		len(p.AllowProviders) == 0 &&
		len(p.DenyProviders) == 0
}

// NormalizeClientKeyPolicy trims, validates, deduplicates, and sorts every list in a policy.
func NormalizeClientKeyPolicy(input ClientKeyPolicyInput) (ClientKeyPolicyInput, error) {
	allowModels, err := normalizeACLList(input.AllowModels, true, "allow_models")
	if err != nil {
		return ClientKeyPolicyInput{}, err
	}
	denyModels, err := normalizeACLList(input.DenyModels, true, "deny_models")
	if err != nil {
		return ClientKeyPolicyInput{}, err
	}
	allowAuths, err := normalizeACLList(input.AllowAuthIndexes, false, "allow_auth_indexes")
	if err != nil {
		return ClientKeyPolicyInput{}, err
	}
	denyAuths, err := normalizeACLList(input.DenyAuthIndexes, false, "deny_auth_indexes")
	if err != nil {
		return ClientKeyPolicyInput{}, err
	}
	allowProviders, err := normalizeACLList(input.AllowProviders, true, "allow_providers")
	if err != nil {
		return ClientKeyPolicyInput{}, err
	}
	denyProviders, err := normalizeACLList(input.DenyProviders, true, "deny_providers")
	if err != nil {
		return ClientKeyPolicyInput{}, err
	}
	return ClientKeyPolicyInput{
		AllowModels:      allowModels,
		DenyModels:       denyModels,
		AllowAuthIndexes: allowAuths,
		DenyAuthIndexes:  denyAuths,
		AllowProviders:   allowProviders,
		DenyProviders:    denyProviders,
	}, nil
}

func normalizeACLList(values []string, caseInsensitive bool, field string) ([]string, error) {
	if len(values) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if err := validateACLToken(trimmed, field); err != nil {
			return nil, err
		}
		key := trimmed
		if caseInsensitive {
			key = strings.ToLower(trimmed)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
		if len(out) > maxACLListEntries {
			return nil, fmt.Errorf("%w: %s exceeds %d entries", ErrClientKeyPolicyInvalid, field, maxACLListEntries)
		}
	}
	sort.Strings(out)
	return out, nil
}

func validateACLToken(token, field string) error {
	if utf8.RuneCountInString(token) > maxACLEntryLength {
		return fmt.Errorf("%w: %s entry exceeds %d characters", ErrClientKeyPolicyInvalid, field, maxACLEntryLength)
	}
	for _, r := range token {
		if r == utf8.RuneError {
			return fmt.Errorf("%w: %s entry is not valid UTF-8", ErrClientKeyPolicyInvalid, field)
		}
		if unicode.IsControl(r) || bidiControlRunes[r] {
			return fmt.Errorf("%w: %s entry contains a control character", ErrClientKeyPolicyInvalid, field)
		}
	}
	return nil
}

func requirePolicyIdentity(instanceID, keyFingerprint string) (string, string, error) {
	instanceID = strings.TrimSpace(instanceID)
	keyFingerprint = strings.TrimSpace(keyFingerprint)
	if instanceID == "" {
		return "", "", fmt.Errorf("%w: instance id is required", ErrClientKeyPolicyInvalid)
	}
	if keyFingerprint == "" {
		return "", "", fmt.Errorf("%w: key fingerprint is required", ErrClientKeyPolicyInvalid)
	}
	if keyFingerprint == security.RedactedValue {
		return "", "", fmt.Errorf("%w: key fingerprint is unavailable", ErrClientKeyPolicyInvalid)
	}
	if err := validateACLToken(keyFingerprint, "key_fingerprint"); err != nil {
		return "", "", err
	}
	return instanceID, keyFingerprint, nil
}

func normalizeExclusiveTargetIdentity(instanceID, targetKind, targetID string) (string, string, string, error) {
	instanceID = strings.TrimSpace(instanceID)
	targetKind = strings.ToLower(strings.TrimSpace(targetKind))
	targetID = strings.TrimSpace(targetID)
	if instanceID == "" {
		return "", "", "", fmt.Errorf("%w: instance id is required", ErrClientKeyPolicyInvalid)
	}
	if targetKind != ACLExclusiveKindAuthIndex && targetKind != ACLExclusiveKindProvider {
		return "", "", "", fmt.Errorf("%w: target_kind must be auth_index or provider", ErrClientKeyPolicyInvalid)
	}
	if targetID == "" {
		return "", "", "", fmt.Errorf("%w: target_id is required", ErrClientKeyPolicyInvalid)
	}
	if err := validateACLToken(targetID, "target_id"); err != nil {
		return "", "", "", err
	}
	if targetKind == ACLExclusiveKindProvider {
		targetID = strings.ToLower(targetID)
	}
	return instanceID, targetKind, targetID, nil
}

func normalizeFingerprints(fingerprints []string) ([]string, error) {
	if len(fingerprints) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(fingerprints))
	out := make([]string, 0, len(fingerprints))
	for _, raw := range fingerprints {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if trimmed == security.RedactedValue {
			return nil, fmt.Errorf("%w: redacted key fingerprint cannot be stored", ErrClientKeyPolicyInvalid)
		}
		if err := validateACLToken(trimmed, "allowed_key_fingerprints"); err != nil {
			return nil, err
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
		if len(out) > maxACLListEntries {
			return nil, fmt.Errorf("%w: allowed_key_fingerprints exceeds %d entries", ErrClientKeyPolicyInvalid, maxACLListEntries)
		}
	}
	sort.Strings(out)
	return out, nil
}

func decodeStringSliceJSON(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func encodeStringSliceJSON(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ListClientKeyPolicies returns every stored client key ACL policy for an instance, keyed by fingerprint.
func (r *Repository) ListClientKeyPolicies(ctx context.Context, instanceID string) (map[string]ClientKeyPolicy, error) {
	result := map[string]ClientKeyPolicy{}
	if r == nil || r.SQL() == nil {
		return result, errors.New("repository is not initialized")
	}
	instanceID = strings.TrimSpace(instanceID)
	if instanceID == "" {
		return result, nil
	}
	rows, err := r.SQL().QueryContext(ctx, `
		SELECT key_fingerprint, allow_models_json, deny_models_json,
		       allow_auth_indexes_json, deny_auth_indexes_json,
		       allow_providers_json, deny_providers_json,
		       version, created_at_ms, updated_at_ms
		FROM client_key_policies
		WHERE instance_id = ?`, instanceID)
	if err != nil {
		return nil, fmt.Errorf("list client key policies: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var p ClientKeyPolicy
		var allowM, denyM, allowA, denyA, allowP, denyP string
		if errScan := rows.Scan(
			&p.KeyFingerprint, &allowM, &denyM,
			&allowA, &denyA, &allowP, &denyP,
			&p.Version, &p.CreatedAtMS, &p.UpdatedAtMS,
		); errScan != nil {
			return nil, fmt.Errorf("scan client key policy: %w", errScan)
		}
		p.AllowModels = decodeStringSliceJSON(allowM)
		p.DenyModels = decodeStringSliceJSON(denyM)
		p.AllowAuthIndexes = decodeStringSliceJSON(allowA)
		p.DenyAuthIndexes = decodeStringSliceJSON(denyA)
		p.AllowProviders = decodeStringSliceJSON(allowP)
		p.DenyProviders = decodeStringSliceJSON(denyP)
		result[p.KeyFingerprint] = p
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate client key policies: %w", err)
	}
	return result, nil
}

// ListACLExclusiveTargets returns every exclusive auth_index/provider lock for an instance.
func (r *Repository) ListACLExclusiveTargets(ctx context.Context, instanceID string) ([]ACLExclusiveTarget, error) {
	result := []ACLExclusiveTarget{}
	if r == nil || r.SQL() == nil {
		return result, errors.New("repository is not initialized")
	}
	instanceID = strings.TrimSpace(instanceID)
	if instanceID == "" {
		return result, nil
	}
	rows, err := r.SQL().QueryContext(ctx, `
		SELECT target_kind, target_id, allowed_key_fingerprints_json, version, created_at_ms, updated_at_ms
		FROM acl_exclusive_targets
		WHERE instance_id = ?
		ORDER BY target_kind ASC, target_id ASC`, instanceID)
	if err != nil {
		return nil, fmt.Errorf("list acl exclusive targets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var item ACLExclusiveTarget
		var rawFPs string
		if errScan := rows.Scan(&item.TargetKind, &item.TargetID, &rawFPs, &item.Version, &item.CreatedAtMS, &item.UpdatedAtMS); errScan != nil {
			return nil, fmt.Errorf("scan acl exclusive target: %w", errScan)
		}
		item.AllowedKeyFingerprints = decodeStringSliceJSON(rawFPs)
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate acl exclusive targets: %w", err)
	}
	return result, nil
}

// SetClientKeyPolicy persists or clears one client key's ACL policy with optimistic locking.
// When exclusiveAuthIndexes is non-nil, the transaction also reconciles this key's membership
// in acl_exclusive_targets for target_kind='auth_index' atomically.
func (r *Repository) SetClientKeyPolicy(
	ctx context.Context,
	instanceID, keyFingerprint string,
	input ClientKeyPolicyInput,
	expectedVersion int64,
	exclusiveAuthIndexes *[]string,
) (ClientKeyPolicy, error) {
	var stored ClientKeyPolicy
	instanceID, keyFingerprint, err := requirePolicyIdentity(instanceID, keyFingerprint)
	if err != nil {
		return stored, err
	}
	if r == nil || r.SQL() == nil {
		return stored, errors.New("repository is not initialized")
	}
	normalized, err := NormalizeClientKeyPolicy(input)
	if err != nil {
		return stored, err
	}
	var desiredExclusives map[string]struct{}
	if exclusiveAuthIndexes != nil {
		cleanExcl, errExcl := normalizeACLList(*exclusiveAuthIndexes, false, "exclusive_auth_indexes")
		if errExcl != nil {
			return stored, errExcl
		}
		desiredExclusives = make(map[string]struct{}, len(cleanExcl))
		for _, id := range cleanExcl {
			desiredExclusives[id] = struct{}{}
		}
	}

	tx, err := r.SQL().BeginTx(ctx, nil)
	if err != nil {
		return stored, fmt.Errorf("begin client key policy write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var currentVersion int64
	err = tx.QueryRowContext(ctx, `
		SELECT version FROM client_key_policies
		WHERE instance_id = ? AND key_fingerprint = ?`, instanceID, keyFingerprint).Scan(&currentVersion)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		currentVersion = 0
	case err != nil:
		return stored, fmt.Errorf("read client key policy version: %w", err)
	}
	if currentVersion != expectedVersion {
		return stored, fmt.Errorf("%w: stored version %d, expected %d",
			ErrClientKeyPolicyVersionConflict, currentVersion, expectedVersion)
	}

	nowMS := time.Now().UnixMilli()
	if normalized.IsEmpty() {
		if _, errDel := tx.ExecContext(ctx, `
			DELETE FROM client_key_policies
			WHERE instance_id = ? AND key_fingerprint = ?`, instanceID, keyFingerprint); errDel != nil {
			return stored, fmt.Errorf("clear client key policy: %w", errDel)
		}
	} else {
		allowM, _ := encodeStringSliceJSON(normalized.AllowModels)
		denyM, _ := encodeStringSliceJSON(normalized.DenyModels)
		allowA, _ := encodeStringSliceJSON(normalized.AllowAuthIndexes)
		denyA, _ := encodeStringSliceJSON(normalized.DenyAuthIndexes)
		allowP, _ := encodeStringSliceJSON(normalized.AllowProviders)
		denyP, _ := encodeStringSliceJSON(normalized.DenyProviders)

		nextVersion := currentVersion + 1
		if _, errUpsert := tx.ExecContext(ctx, `
			INSERT INTO client_key_policies (
				instance_id, key_fingerprint,
				allow_models_json, deny_models_json,
				allow_auth_indexes_json, deny_auth_indexes_json,
				allow_providers_json, deny_providers_json,
				version, created_at_ms, updated_at_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, key_fingerprint) DO UPDATE SET
				allow_models_json = excluded.allow_models_json,
				deny_models_json = excluded.deny_models_json,
				allow_auth_indexes_json = excluded.allow_auth_indexes_json,
				deny_auth_indexes_json = excluded.deny_auth_indexes_json,
				allow_providers_json = excluded.allow_providers_json,
				deny_providers_json = excluded.deny_providers_json,
				version = excluded.version,
				updated_at_ms = excluded.updated_at_ms`,
			instanceID, keyFingerprint,
			allowM, denyM, allowA, denyA, allowP, denyP,
			nextVersion, nowMS, nowMS,
		); errUpsert != nil {
			return stored, fmt.Errorf("write client key policy: %w", errUpsert)
		}
		stored = ClientKeyPolicy{
			KeyFingerprint:   keyFingerprint,
			AllowModels:      normalized.AllowModels,
			DenyModels:       normalized.DenyModels,
			AllowAuthIndexes: normalized.AllowAuthIndexes,
			DenyAuthIndexes:  normalized.DenyAuthIndexes,
			AllowProviders:   normalized.AllowProviders,
			DenyProviders:    normalized.DenyProviders,
			Version:          nextVersion,
			UpdatedAtMS:      nowMS,
		}
		if errScan := tx.QueryRowContext(ctx, `
			SELECT created_at_ms FROM client_key_policies
			WHERE instance_id = ? AND key_fingerprint = ?`, instanceID, keyFingerprint).Scan(&stored.CreatedAtMS); errScan != nil {
			return stored, fmt.Errorf("read client key policy created time: %w", errScan)
		}
	}

	if desiredExclusives != nil {
		if errReconcile := reconcileKeyExclusiveAuthIndexesTx(ctx, tx, instanceID, keyFingerprint, desiredExclusives, nowMS); errReconcile != nil {
			return stored, errReconcile
		}
	}

	if errCommit := tx.Commit(); errCommit != nil {
		return stored, fmt.Errorf("commit client key policy write: %w", errCommit)
	}
	return stored, nil
}

func reconcileKeyExclusiveAuthIndexesTx(
	ctx context.Context,
	tx *sql.Tx,
	instanceID, keyFingerprint string,
	desired map[string]struct{},
	nowMS int64,
) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT target_id, allowed_key_fingerprints_json, version
		FROM acl_exclusive_targets
		WHERE instance_id = ? AND target_kind = ?`, instanceID, ACLExclusiveKindAuthIndex)
	if err != nil {
		return fmt.Errorf("read exclusive auth indexes: %w", err)
	}
	type existingRow struct {
		targetID string
		fps      []string
		version  int64
	}
	existing := make(map[string]existingRow)
	for rows.Next() {
		var r existingRow
		var raw string
		if errScan := rows.Scan(&r.targetID, &raw, &r.version); errScan != nil {
			rows.Close()
			return fmt.Errorf("scan exclusive auth index: %w", errScan)
		}
		r.fps = decodeStringSliceJSON(raw)
		existing[r.targetID] = r
	}
	errRows := rows.Err()
	rows.Close()
	if errRows != nil {
		return fmt.Errorf("iterate exclusive auth indexes: %w", errRows)
	}

	// Remove keyFingerprint from any existing exclusive target not in desired.
	for targetID, row := range existing {
		if _, want := desired[targetID]; want {
			continue
		}
		next := removeString(row.fps, keyFingerprint)
		if len(next) == len(row.fps) {
			continue
		}
		if len(next) == 0 {
			if _, errDel := tx.ExecContext(ctx, `
				DELETE FROM acl_exclusive_targets
				WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
				instanceID, ACLExclusiveKindAuthIndex, targetID); errDel != nil {
				return fmt.Errorf("delete emptied exclusive target: %w", errDel)
			}
			continue
		}
		encoded, _ := encodeStringSliceJSON(next)
		if _, errUpd := tx.ExecContext(ctx, `
			UPDATE acl_exclusive_targets
			SET allowed_key_fingerprints_json = ?, version = version + 1, updated_at_ms = ?
			WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
			encoded, nowMS, instanceID, ACLExclusiveKindAuthIndex, targetID); errUpd != nil {
			return fmt.Errorf("update exclusive target removal: %w", errUpd)
		}
	}

	// Add keyFingerprint to every desired exclusive target.
	for targetID := range desired {
		row, exists := existing[targetID]
		if exists {
			if containsString(row.fps, keyFingerprint) {
				continue
			}
			next := append(append([]string(nil), row.fps...), keyFingerprint)
			sort.Strings(next)
			encoded, _ := encodeStringSliceJSON(next)
			if _, errUpd := tx.ExecContext(ctx, `
				UPDATE acl_exclusive_targets
				SET allowed_key_fingerprints_json = ?, version = version + 1, updated_at_ms = ?
				WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
				encoded, nowMS, instanceID, ACLExclusiveKindAuthIndex, targetID); errUpd != nil {
				return fmt.Errorf("update exclusive target addition: %w", errUpd)
			}
			continue
		}
		encoded, _ := encodeStringSliceJSON([]string{keyFingerprint})
		if _, errIns := tx.ExecContext(ctx, `
			INSERT INTO acl_exclusive_targets (
				instance_id, target_kind, target_id, allowed_key_fingerprints_json,
				version, created_at_ms, updated_at_ms
			) VALUES (?, ?, ?, ?, 1, ?, ?)`,
			instanceID, ACLExclusiveKindAuthIndex, targetID, encoded, nowMS, nowMS); errIns != nil {
			return fmt.Errorf("insert exclusive target: %w", errIns)
		}
	}
	return nil
}

// SetACLExclusiveTarget creates, updates, or clears an exclusive target lock with optimistic locking.
func (r *Repository) SetACLExclusiveTarget(
	ctx context.Context,
	instanceID, targetKind, targetID string,
	allowedFingerprints []string,
	expectedVersion int64,
) (ACLExclusiveTarget, error) {
	var stored ACLExclusiveTarget
	instanceID, targetKind, targetID, err := normalizeExclusiveTargetIdentity(instanceID, targetKind, targetID)
	if err != nil {
		return stored, err
	}
	if r == nil || r.SQL() == nil {
		return stored, errors.New("repository is not initialized")
	}
	normalizedFPs, err := normalizeFingerprints(allowedFingerprints)
	if err != nil {
		return stored, err
	}

	tx, err := r.SQL().BeginTx(ctx, nil)
	if err != nil {
		return stored, fmt.Errorf("begin acl exclusive write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var currentVersion int64
	err = tx.QueryRowContext(ctx, `
		SELECT version FROM acl_exclusive_targets
		WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
		instanceID, targetKind, targetID).Scan(&currentVersion)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		currentVersion = 0
	case err != nil:
		return stored, fmt.Errorf("read acl exclusive version: %w", err)
	}
	if expectedVersion >= 0 && currentVersion != expectedVersion {
		return stored, fmt.Errorf("%w: stored version %d, expected %d",
			ErrClientKeyPolicyVersionConflict, currentVersion, expectedVersion)
	}

	nowMS := time.Now().UnixMilli()
	if len(normalizedFPs) == 0 {
		if _, errDel := tx.ExecContext(ctx, `
			DELETE FROM acl_exclusive_targets
			WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
			instanceID, targetKind, targetID); errDel != nil {
			return stored, fmt.Errorf("clear acl exclusive target: %w", errDel)
		}
		if errCommit := tx.Commit(); errCommit != nil {
			return stored, fmt.Errorf("commit acl exclusive clear: %w", errCommit)
		}
		return ACLExclusiveTarget{}, nil
	}

	encoded, _ := encodeStringSliceJSON(normalizedFPs)
	nextVersion := currentVersion + 1
	if _, errUpsert := tx.ExecContext(ctx, `
		INSERT INTO acl_exclusive_targets (
			instance_id, target_kind, target_id, allowed_key_fingerprints_json,
			version, created_at_ms, updated_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(instance_id, target_kind, target_id) DO UPDATE SET
			allowed_key_fingerprints_json = excluded.allowed_key_fingerprints_json,
			version = excluded.version,
			updated_at_ms = excluded.updated_at_ms`,
		instanceID, targetKind, targetID, encoded, nextVersion, nowMS, nowMS,
	); errUpsert != nil {
		return stored, fmt.Errorf("write acl exclusive target: %w", errUpsert)
	}
	stored = ACLExclusiveTarget{
		TargetKind:             targetKind,
		TargetID:               targetID,
		AllowedKeyFingerprints: normalizedFPs,
		Version:                nextVersion,
		UpdatedAtMS:            nowMS,
	}
	if errScan := tx.QueryRowContext(ctx, `
		SELECT created_at_ms FROM acl_exclusive_targets
		WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
		instanceID, targetKind, targetID).Scan(&stored.CreatedAtMS); errScan != nil {
		return stored, fmt.Errorf("read acl exclusive created time: %w", errScan)
	}
	if errCommit := tx.Commit(); errCommit != nil {
		return stored, fmt.Errorf("commit acl exclusive write: %w", errCommit)
	}
	return stored, nil
}

// DeleteClientKeyPolicy removes a client key's ACL policy and strips its fingerprint
// from every exclusive target lock.
func (r *Repository) DeleteClientKeyPolicy(ctx context.Context, instanceID, keyFingerprint string) error {
	instanceID, keyFingerprint, err := requirePolicyIdentity(instanceID, keyFingerprint)
	if err != nil {
		return err
	}
	if r == nil || r.SQL() == nil {
		return errors.New("repository is not initialized")
	}
	tx, err := r.SQL().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete client key policy: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, errDel := tx.ExecContext(ctx, `
		DELETE FROM client_key_policies
		WHERE instance_id = ? AND key_fingerprint = ?`, instanceID, keyFingerprint); errDel != nil {
		return fmt.Errorf("delete client key policy: %w", errDel)
	}

	nowMS := time.Now().UnixMilli()
	if errStrip := stripFingerprintFromExclusivesTx(ctx, tx, instanceID, keyFingerprint, nowMS); errStrip != nil {
		return errStrip
	}
	return tx.Commit()
}

func stripFingerprintFromExclusivesTx(ctx context.Context, tx *sql.Tx, instanceID, keyFingerprint string, nowMS int64) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT target_kind, target_id, allowed_key_fingerprints_json
		FROM acl_exclusive_targets
		WHERE instance_id = ?`, instanceID)
	if err != nil {
		return fmt.Errorf("read exclusive targets for delete: %w", err)
	}
	type item struct {
		kind, id string
		fps      []string
	}
	var items []item
	for rows.Next() {
		var it item
		var raw string
		if errScan := rows.Scan(&it.kind, &it.id, &raw); errScan != nil {
			rows.Close()
			return fmt.Errorf("scan exclusive target for delete: %w", errScan)
		}
		it.fps = decodeStringSliceJSON(raw)
		items = append(items, it)
	}
	errRows := rows.Err()
	rows.Close()
	if errRows != nil {
		return errRows
	}
	for _, it := range items {
		next := removeString(it.fps, keyFingerprint)
		if len(next) == len(it.fps) {
			continue
		}
		if len(next) == 0 {
			if _, errDel := tx.ExecContext(ctx, `
				DELETE FROM acl_exclusive_targets
				WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
				instanceID, it.kind, it.id); errDel != nil {
				return fmt.Errorf("delete empty exclusive target: %w", errDel)
			}
			continue
		}
		encoded, _ := encodeStringSliceJSON(next)
		if _, errUpd := tx.ExecContext(ctx, `
			UPDATE acl_exclusive_targets
			SET allowed_key_fingerprints_json = ?, version = version + 1, updated_at_ms = ?
			WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
			encoded, nowMS, instanceID, it.kind, it.id); errUpd != nil {
			return fmt.Errorf("update exclusive target after key delete: %w", errUpd)
		}
	}
	return nil
}

// MigrateClientKeyPolicyFingerprint moves a key's ACL policy and exclusive lock
// references from oldFP to newFP when a gateway client key secret is rotated in place.
func (r *Repository) MigrateClientKeyPolicyFingerprint(ctx context.Context, instanceID, oldFP, newFP string) error {
	instanceID = strings.TrimSpace(instanceID)
	oldFP = strings.TrimSpace(oldFP)
	newFP = strings.TrimSpace(newFP)
	if r == nil || r.SQL() == nil || instanceID == "" || oldFP == "" || newFP == "" || oldFP == newFP {
		return nil
	}
	if oldFP == security.RedactedValue || newFP == security.RedactedValue {
		return nil
	}
	tx, err := r.SQL().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migrate client key policy fingerprint: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	nowMS := time.Now().UnixMilli()
	var existsNew int
	_ = tx.QueryRowContext(ctx, `
		SELECT COUNT(1) FROM client_key_policies
		WHERE instance_id = ? AND key_fingerprint = ?`, instanceID, newFP).Scan(&existsNew)
	if existsNew == 0 {
		if _, errUpd := tx.ExecContext(ctx, `
			UPDATE client_key_policies
			SET key_fingerprint = ?, version = version + 1, updated_at_ms = ?
			WHERE instance_id = ? AND key_fingerprint = ?`,
			newFP, nowMS, instanceID, oldFP); errUpd != nil {
			return fmt.Errorf("migrate client key policy row: %w", errUpd)
		}
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT target_kind, target_id, allowed_key_fingerprints_json
		FROM acl_exclusive_targets
		WHERE instance_id = ?`, instanceID)
	if err != nil {
		return fmt.Errorf("read exclusive targets for migration: %w", err)
	}
	type item struct {
		kind, id string
		fps      []string
	}
	var items []item
	for rows.Next() {
		var it item
		var raw string
		if errScan := rows.Scan(&it.kind, &it.id, &raw); errScan != nil {
			rows.Close()
			return errScan
		}
		it.fps = decodeStringSliceJSON(raw)
		items = append(items, it)
	}
	errRows := rows.Err()
	rows.Close()
	if errRows != nil {
		return errRows
	}
	for _, it := range items {
		if !containsString(it.fps, oldFP) {
			continue
		}
		next := replaceString(it.fps, oldFP, newFP)
		encoded, _ := encodeStringSliceJSON(next)
		if _, errUpd := tx.ExecContext(ctx, `
			UPDATE acl_exclusive_targets
			SET allowed_key_fingerprints_json = ?, version = version + 1, updated_at_ms = ?
			WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
			encoded, nowMS, instanceID, it.kind, it.id); errUpd != nil {
			return fmt.Errorf("migrate exclusive target fingerprint: %w", errUpd)
		}
	}
	return tx.Commit()
}

// RemapACLAuthIndex replaces oldAuthIndex with newAuthIndex across client_key_policies
// and acl_exclusive_targets when an upstream API key is rotated.
func (r *Repository) RemapACLAuthIndex(ctx context.Context, instanceID, oldAuthIndex, newAuthIndex string) error {
	instanceID = strings.TrimSpace(instanceID)
	oldAuthIndex = strings.TrimSpace(oldAuthIndex)
	newAuthIndex = strings.TrimSpace(newAuthIndex)
	if r == nil || r.SQL() == nil || instanceID == "" || oldAuthIndex == "" || newAuthIndex == "" || oldAuthIndex == newAuthIndex {
		return nil
	}
	tx, err := r.SQL().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin remap acl auth_index: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	nowMS := time.Now().UnixMilli()
	rows, err := tx.QueryContext(ctx, `
		SELECT key_fingerprint, allow_auth_indexes_json, deny_auth_indexes_json
		FROM client_key_policies
		WHERE instance_id = ?`, instanceID)
	if err != nil {
		return fmt.Errorf("read client key policies for remap: %w", err)
	}
	type polRow struct {
		fp          string
		allow, deny []string
	}
	var polRows []polRow
	for rows.Next() {
		var row polRow
		var rawAllow, rawDeny string
		if errScan := rows.Scan(&row.fp, &rawAllow, &rawDeny); errScan != nil {
			rows.Close()
			return errScan
		}
		row.allow = decodeStringSliceJSON(rawAllow)
		row.deny = decodeStringSliceJSON(rawDeny)
		polRows = append(polRows, row)
	}
	errRows := rows.Err()
	rows.Close()
	if errRows != nil {
		return errRows
	}
	for _, row := range polRows {
		changed := false
		if containsString(row.allow, oldAuthIndex) {
			row.allow = replaceString(row.allow, oldAuthIndex, newAuthIndex)
			changed = true
		}
		if containsString(row.deny, oldAuthIndex) {
			row.deny = replaceString(row.deny, oldAuthIndex, newAuthIndex)
			changed = true
		}
		if !changed {
			continue
		}
		encAllow, _ := encodeStringSliceJSON(row.allow)
		encDeny, _ := encodeStringSliceJSON(row.deny)
		if _, errUpd := tx.ExecContext(ctx, `
			UPDATE client_key_policies
			SET allow_auth_indexes_json = ?, deny_auth_indexes_json = ?,
			    version = version + 1, updated_at_ms = ?
			WHERE instance_id = ? AND key_fingerprint = ?`,
			encAllow, encDeny, nowMS, instanceID, row.fp); errUpd != nil {
			return fmt.Errorf("remap client key policy auth_index: %w", errUpd)
		}
	}

	var oldExclRaw string
	errOld := tx.QueryRowContext(ctx, `
		SELECT allowed_key_fingerprints_json FROM acl_exclusive_targets
		WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
		instanceID, ACLExclusiveKindAuthIndex, oldAuthIndex).Scan(&oldExclRaw)
	if errOld == nil {
		oldFPs := decodeStringSliceJSON(oldExclRaw)
		var newExclRaw string
		errNew := tx.QueryRowContext(ctx, `
			SELECT allowed_key_fingerprints_json FROM acl_exclusive_targets
			WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
			instanceID, ACLExclusiveKindAuthIndex, newAuthIndex).Scan(&newExclRaw)
		if errNew == nil {
			merged := mergeSortedUnique(oldFPs, decodeStringSliceJSON(newExclRaw))
			enc, _ := encodeStringSliceJSON(merged)
			if _, errUpd := tx.ExecContext(ctx, `
				UPDATE acl_exclusive_targets
				SET allowed_key_fingerprints_json = ?, version = version + 1, updated_at_ms = ?
				WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
				enc, nowMS, instanceID, ACLExclusiveKindAuthIndex, newAuthIndex); errUpd != nil {
				return fmt.Errorf("merge remapped exclusive target: %w", errUpd)
			}
			if _, errDel := tx.ExecContext(ctx, `
				DELETE FROM acl_exclusive_targets
				WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
				instanceID, ACLExclusiveKindAuthIndex, oldAuthIndex); errDel != nil {
				return fmt.Errorf("delete old remapped exclusive target: %w", errDel)
			}
		} else if errors.Is(errNew, sql.ErrNoRows) {
			if _, errUpd := tx.ExecContext(ctx, `
				UPDATE acl_exclusive_targets
				SET target_id = ?, version = version + 1, updated_at_ms = ?
				WHERE instance_id = ? AND target_kind = ? AND target_id = ?`,
				newAuthIndex, nowMS, instanceID, ACLExclusiveKindAuthIndex, oldAuthIndex); errUpd != nil {
				return fmt.Errorf("remap exclusive target auth_index: %w", errUpd)
			}
		} else {
			return fmt.Errorf("read destination exclusive target: %w", errNew)
		}
	} else if !errors.Is(errOld, sql.ErrNoRows) {
		return fmt.Errorf("read source exclusive target: %w", errOld)
	}

	return tx.Commit()
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func removeString(list []string, target string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

func replaceString(list []string, oldVal, newVal string) []string {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, s := range list {
		if s == oldVal {
			s = newVal
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func mergeSortedUnique(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range append(append([]string(nil), a...), b...) {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
