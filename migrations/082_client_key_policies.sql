-- Client key fine-grained access control policies and exclusive upstream locks.
--
-- Policies are keyed by the same usage fingerprint as client_key_aliases so
-- reordering CPA's api-keys list never detaches rules from a key. Exclusive
-- targets reserve an individual upstream credential (auth_index) or provider
-- exclusively for the listed client key fingerprints.

CREATE TABLE IF NOT EXISTS client_key_policies (
    instance_id TEXT NOT NULL REFERENCES cpa_instances(id) ON DELETE CASCADE,
    key_fingerprint TEXT NOT NULL,
    allow_models_json TEXT NOT NULL DEFAULT '[]',
    deny_models_json TEXT NOT NULL DEFAULT '[]',
    allow_auth_indexes_json TEXT NOT NULL DEFAULT '[]',
    deny_auth_indexes_json TEXT NOT NULL DEFAULT '[]',
    allow_providers_json TEXT NOT NULL DEFAULT '[]',
    deny_providers_json TEXT NOT NULL DEFAULT '[]',
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (instance_id, key_fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_client_key_policies_instance
    ON client_key_policies(instance_id, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS acl_exclusive_targets (
    instance_id TEXT NOT NULL REFERENCES cpa_instances(id) ON DELETE CASCADE,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('auth_index', 'provider')),
    target_id TEXT NOT NULL,
    allowed_key_fingerprints_json TEXT NOT NULL DEFAULT '[]',
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (instance_id, target_kind, target_id)
);

CREATE INDEX IF NOT EXISTS idx_acl_exclusive_targets_instance
    ON acl_exclusive_targets(instance_id, target_kind, target_id);
