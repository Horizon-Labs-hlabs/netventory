-- Vulnerability scanner agents (netventory-vulnscan): agents announce what
-- they can collect, the scanner gets its own source kind, and run jobs can
-- carry parameters (e.g. scan only newly discovered assets).

-- Agents registered before this release are netventory-agents.
ALTER TABLE agents ADD COLUMN capabilities text[] NOT NULL DEFAULT '{netscan,snmp}'
    CHECK (capabilities <@ ARRAY['netscan','snmp','vulnscan']::text[]);

ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
    CHECK (kind IN ('proxmox','vcenter','checkmk','wazuh','rancher','pihole','agent_netscan','agent_snmp','agent_vulnscan'));

-- {"asset_ids": [...]} narrows a run job to these assets.
ALTER TABLE agent_jobs ADD COLUMN params jsonb;

-- Findings of the scanner name the template that matched.
ALTER TABLE vulnerabilities ADD COLUMN template_id text NOT NULL DEFAULT '';

-- Scanner records only carry findings of an existing asset: they are not an
-- inventory source of that asset (the "manual" filter must still match it).
CREATE OR REPLACE FUNCTION asset_sources(aid uuid) RETURNS text[] LANGUAGE sql STABLE AS $$
    SELECT coalesce(array_agg(DISTINCT c.kind ORDER BY c.kind), '{}')
    FROM source_records s JOIN connectors c ON c.id = s.connector_id
    WHERE s.asset_id = aid AND NOT s.gone AND c.kind <> 'agent_vulnscan'
$$;
