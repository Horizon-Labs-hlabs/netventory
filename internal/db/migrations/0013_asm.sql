-- Attack surface management: targets marked by an admin are scanned by a
-- netventory-vulnscan agent for open ports, software, headers, certificates
-- and vulnerabilities. Changes become events, critical ones alerts.

-- "asm" is set for scanners that announce the feature (netventory-vulnscan
-- 0.2.0 or later); older scanners never get an agent_asm source.
ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_capabilities_check;
ALTER TABLE agents ADD CONSTRAINT agents_capabilities_check
    CHECK (capabilities <@ ARRAY['netscan','snmp','http','vulnscan','asm']::text[]);

-- What the scanner reports as its local boundary (NV_SCAN_ALLOW). Display
-- only: the boundary is enforced by the scanner. NULL = not reported.
ALTER TABLE agents ADD COLUMN scan_allow cidr[];

ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
    CHECK (kind IN ('proxmox','vcenter','checkmk','wazuh','rancher','pihole','hetzner','agent_netscan','agent_snmp','agent_vulnscan','agent_asm'));

-- Scanner sources only carry findings: their records never describe an asset.
CREATE FUNCTION is_scanner_kind(kind text) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT kind IN ('agent_vulnscan', 'agent_asm')
$$;

CREATE OR REPLACE FUNCTION asset_sources(aid uuid) RETURNS text[] LANGUAGE sql STABLE AS $$
    SELECT coalesce(array_agg(DISTINCT c.kind ORDER BY c.kind), '{}')
    FROM source_records s JOIN connectors c ON c.id = s.connector_id
    WHERE s.asset_id = aid AND NOT s.gone AND NOT is_scanner_kind(c.kind)
$$;

-- What an admin marked as attack surface. Addresses and names are stored by
-- value, because address and DNS rows are rebuilt by every sync; subnets are
-- referenced and follow their current CIDR.
CREATE TABLE asm_targets (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    kind       text NOT NULL CHECK (kind IN ('ip','dns','wildcard','prefix')),
    value      text NOT NULL DEFAULT '' CHECK (length(value) <= 255),  -- empty for prefix
    prefix_id  uuid REFERENCES prefixes(id) ON DELETE RESTRICT,
    excluded   boolean NOT NULL DEFAULT false,  -- never scan these, even inside a marked range
    note       text NOT NULL DEFAULT '',
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'prefix') = (prefix_id IS NOT NULL)),
    CHECK ((kind = 'prefix') = (value = '')),
    UNIQUE NULLS NOT DISTINCT (kind, value, prefix_id)
);
CREATE INDEX asm_targets_prefix_idx ON asm_targets(prefix_id) WHERE prefix_id IS NOT NULL;

-- One scanned address or name per source. Its findings hang on the source
-- record like those of every other scanner.
CREATE TABLE asm_hosts (
    source_record_id uuid PRIMARY KEY REFERENCES source_records(id) ON DELETE CASCADE,
    kind             text NOT NULL CHECK (kind IN ('ip','dns')),
    value            text NOT NULL,               -- address or name
    resolved         text[] NOT NULL DEFAULT '{}', -- addresses of a name at the last scan
    state            text NOT NULL CHECK (state IN ('ok','unreachable','outside','excluded','unresolved','error')),
    detail           text NOT NULL DEFAULT '',
    baseline_at      timestamptz,                 -- first complete scan: nothing before it is a change
    scanned_at       timestamptz,                 -- last complete port scan
    vuln_scanned_at  timestamptz,                 -- last complete vulnerability scan
    updated_at       timestamptz NOT NULL DEFAULT now()
);

-- Marked subnets that the scanner walks address by address.
CREATE TABLE asm_nets (
    connector_id uuid NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    cidr         cidr NOT NULL,
    state        text NOT NULL CHECK (state IN ('ok','partial','outside')),
    baseline_at  timestamptz,
    scanned_at   timestamptz,
    PRIMARY KEY (connector_id, cidr)
);

CREATE TABLE asm_services (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    source_record_id uuid NOT NULL REFERENCES asm_hosts(source_record_id) ON DELETE CASCADE,
    port             int NOT NULL CHECK (port BETWEEN 1 AND 65535),
    name             text NOT NULL DEFAULT '',     -- http, https, ssh, …; empty: unknown
    tls              boolean NOT NULL DEFAULT false,
    title            text NOT NULL DEFAULT '',
    http_status      int,
    redirect         text NOT NULL DEFAULT '',
    missed           int NOT NULL DEFAULT 0,       -- scans in a row without an answer
    closed_at        timestamptz,
    first_seen_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source_record_id, port)
);
CREATE INDEX asm_services_port_idx ON asm_services(port) WHERE closed_at IS NULL;

CREATE TABLE asm_facts (
    id            bigserial PRIMARY KEY,
    service_id    uuid NOT NULL REFERENCES asm_services(id) ON DELETE CASCADE,
    kind          text NOT NULL CHECK (kind IN ('software','header','cookie','banner','tls','cert')),
    name          text NOT NULL,
    value         text NOT NULL DEFAULT '',
    missed        int NOT NULL DEFAULT 0,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    changed_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (service_id, kind, name)
);
CREATE INDEX asm_facts_kind_idx ON asm_facts(kind, lower(name));

-- History of changes. Critical ones show up as alerts until they are handled
-- (done_at) or no longer apply (resolved_at).
CREATE TABLE asm_events (
    id               bigserial PRIMARY KEY,
    at               timestamptz NOT NULL DEFAULT now(),
    source_record_id uuid NOT NULL REFERENCES asm_hosts(source_record_id) ON DELETE CASCADE,
    code             text NOT NULL,
    severity         text NOT NULL CHECK (severity IN ('crit','warn','info')),
    port             int,
    subject          text NOT NULL DEFAULT '',     -- e.g. the software or header name
    old_value        text NOT NULL DEFAULT '',
    new_value        text NOT NULL DEFAULT '',
    resolved_at      timestamptz,
    done_at          timestamptz,
    done_by          text NOT NULL DEFAULT '',
    done_note        text NOT NULL DEFAULT ''
);
CREATE INDEX asm_events_at_idx ON asm_events(at DESC);
CREATE INDEX asm_events_record_idx ON asm_events(source_record_id, at DESC);
CREATE INDEX asm_events_open_idx ON asm_events(code) WHERE resolved_at IS NULL AND done_at IS NULL;

-- Ports whose service should not be reachable from everywhere: remote
-- administration, databases, management interfaces of infrastructure.
CREATE FUNCTION asm_risky_port(port int) RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE port
        WHEN 21 THEN 'FTP' WHEN 22 THEN 'SSH' WHEN 23 THEN 'Telnet' WHEN 111 THEN 'RPC' WHEN 135 THEN 'MS-RPC'
        WHEN 137 THEN 'NetBIOS' WHEN 139 THEN 'NetBIOS' WHEN 389 THEN 'LDAP' WHEN 445 THEN 'SMB' WHEN 512 THEN 'rexec'
        WHEN 513 THEN 'rlogin' WHEN 514 THEN 'rsh' WHEN 623 THEN 'IPMI' WHEN 873 THEN 'rsync' WHEN 1433 THEN 'MSSQL'
        WHEN 1521 THEN 'Oracle' WHEN 2049 THEN 'NFS' WHEN 2375 THEN 'Docker' WHEN 2376 THEN 'Docker'
        WHEN 2379 THEN 'etcd' WHEN 3306 THEN 'MySQL' WHEN 3389 THEN 'RDP' WHEN 5432 THEN 'PostgreSQL'
        WHEN 5601 THEN 'Kibana' WHEN 5900 THEN 'VNC' WHEN 5901 THEN 'VNC' WHEN 5984 THEN 'CouchDB' WHEN 5985 THEN 'WinRM'
        WHEN 5986 THEN 'WinRM' WHEN 6379 THEN 'Redis' WHEN 6443 THEN 'Kubernetes API' WHEN 8006 THEN 'Proxmox'
        WHEN 8291 THEN 'Winbox' WHEN 9200 THEN 'Elasticsearch' WHEN 10000 THEN 'Webmin' WHEN 10250 THEN 'Kubelet' WHEN 11211 THEN 'Memcached'
        WHEN 27017 THEN 'MongoDB' END
$$;

-- The inventory entry a scanned host belongs to. For names: the asset of the
-- DNS record or the application that serves it; else the owner of the address.
CREATE FUNCTION asm_asset(host text, addrs text[]) RETURNS uuid LANGUAGE sql STABLE AS $$
    SELECT id FROM (
        (SELECT a.id, 1 AS prio FROM dns_records d JOIN assets a ON a.id=d.asset_id WHERE host<>'' AND d.name=host LIMIT 1)
        UNION ALL
        (SELECT a.id, 2 FROM assets a JOIN source_records sr ON sr.asset_id=a.id AND NOT sr.gone
            WHERE host<>'' AND a.type='application' AND host = ANY(string_to_array(sr.data->'attributes'->>'hosts', ', ')) ORDER BY a.name LIMIT 1)
        UNION ALL
        (SELECT a.id, 3 FROM assets a WHERE host<>'' AND a.type='application' AND lower(substring(a.url from '^[a-zA-Z]+://([^/:?#]+)'))=host ORDER BY a.name LIMIT 1)
        UNION ALL
        (SELECT i.asset_id, 4 FROM ip_addresses i WHERE i.asset_id IS NOT NULL AND pg_catalog.host(i.address) = ANY(addrs)
            ORDER BY i.is_primary DESC, i.address, i.asset_id LIMIT 1)
        UNION ALL
        (SELECT a.id, 5 FROM assets a WHERE host<>'' AND lower(a.fqdn)=host ORDER BY a.name LIMIT 1)) x ORDER BY prio LIMIT 1
$$;
