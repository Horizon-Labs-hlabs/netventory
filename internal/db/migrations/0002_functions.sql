-- Helper functions used by list views.

-- Worst current health over all live source records of an asset.
CREATE FUNCTION asset_health(aid uuid) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT (ARRAY['off','ok','unknown','warn','crit'])[max(CASE s.status_state
        WHEN 'off' THEN 1 WHEN 'ok' THEN 2 WHEN 'unknown' THEN 3 WHEN 'warn' THEN 4 WHEN 'crit' THEN 5 END)]
    FROM source_records s WHERE s.asset_id = aid AND NOT s.gone AND s.status_state IS NOT NULL
$$;

CREATE FUNCTION asset_primary_ip(aid uuid) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT host(address) FROM ip_addresses WHERE asset_id = aid
    ORDER BY is_primary DESC, (source_record_id IS NULL) DESC, family(address), address LIMIT 1
$$;

CREATE FUNCTION asset_sources(aid uuid) RETURNS text[] LANGUAGE sql STABLE AS $$
    SELECT coalesce(array_agg(DISTINCT c.kind ORDER BY c.kind), '{}')
    FROM source_records s JOIN connectors c ON c.id = s.connector_id
    WHERE s.asset_id = aid AND NOT s.gone
$$;
