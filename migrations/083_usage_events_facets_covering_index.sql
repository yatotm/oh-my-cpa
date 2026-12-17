-- Covering index for usage facet range scans so /api/v1/usage/facets reads
-- all facet dimensions sequentially without random main-table lookups.
CREATE INDEX IF NOT EXISTS idx_usage_events_facets_cover
    ON usage_events(
        instance_id,
        timestamp_ms,
        model,
        provider,
        api_group_key,
        auth_index,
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
