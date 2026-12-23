-- Store the optional operator-configured API-key account-id propagated by CPA v8.1.34+.
ALTER TABLE usage_events ADD COLUMN account_id TEXT NOT NULL DEFAULT '';

DROP INDEX IF EXISTS idx_usage_events_facets_cover;
CREATE INDEX idx_usage_events_facets_cover
    ON usage_events(
        instance_id,
        timestamp_ms,
        model,
        provider,
        api_group_key,
        auth_index,
        account_id,
        source,
        executor_type,
        model_alias,
        auth_type,
        reasoning_effort,
        service_tier,
        response_service_tier,
        effective_service_tier,
        api_key_mask
    );
