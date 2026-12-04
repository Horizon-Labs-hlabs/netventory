-- Agents: remote collectors (netventory-agent) that run inside networks the
-- server cannot reach. They authenticate with a long-lived token (only its
-- SHA-256 hash is stored), poll for configuration and jobs and push results.

CREATE TABLE agents (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    name          text NOT NULL UNIQUE,
    token_hash    bytea NOT NULL UNIQUE,
    prefix        text NOT NULL,
    enabled       boolean NOT NULL DEFAULT true,
    poll_interval int NOT NULL DEFAULT 30 CHECK (poll_interval BETWEEN 10 AND 600),
    hostname      text NOT NULL DEFAULT '',
    version       text NOT NULL DEFAULT '',
    arch          text NOT NULL DEFAULT '',
    os            text NOT NULL DEFAULT '',
    ips           jsonb NOT NULL DEFAULT '[]'::jsonb,
    remote_ip     text NOT NULL DEFAULT '',
    registered_at timestamptz,
    last_seen_at  timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

-- No cascade: deleting an agent must not silently drop its sources and their
-- records (the API answers 409 in_use while sources still use the agent).
ALTER TABLE connectors ADD COLUMN agent_id uuid REFERENCES agents(id);
CREATE INDEX connectors_agent_idx ON connectors(agent_id) WHERE agent_id IS NOT NULL;

ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
    CHECK (kind IN ('proxmox','vcenter','checkmk','wazuh','rancher','pihole','agent_netscan','agent_snmp'));
-- Agent-backed sources always belong to an agent, pull sources never do.
ALTER TABLE connectors ADD CONSTRAINT connectors_agent_check
    CHECK ((kind LIKE 'agent\_%') = (agent_id IS NOT NULL));

CREATE TABLE agent_jobs (
    id           uuid PRIMARY KEY DEFAULT uuidv7(),
    agent_id     uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    connector_id uuid NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    type         text NOT NULL CHECK (type IN ('run','test')),
    state        text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','running','done','failed')),
    result       jsonb,
    error        text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    picked_at    timestamptz,
    finished_at  timestamptz
);
CREATE INDEX agent_jobs_pending_idx ON agent_jobs(agent_id, created_at) WHERE state IN ('pending','running');
