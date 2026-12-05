-- HTTP sources (Proxmox, vCenter, Checkmk, Wazuh, Rancher, Pi-hole) can be
-- fetched by a netventory-agent instead of the server: such a source keeps
-- its kind and gets an agent_id. Agents announce the capability "http".

ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_capabilities_check;
ALTER TABLE agents ADD CONSTRAINT agents_capabilities_check
    CHECK (capabilities <@ ARRAY['netscan','snmp','http','vulnscan']::text[]);

-- agent_* kinds always belong to an agent; HTTP kinds may.
ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_agent_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_agent_check
    CHECK (kind NOT LIKE 'agent\_%' OR agent_id IS NOT NULL);

-- The capability an agent needs to run a source of this kind.
CREATE OR REPLACE FUNCTION agent_capability(kind text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN kind LIKE 'agent\_%' THEN substr(kind, 7) ELSE 'http' END
$$;
