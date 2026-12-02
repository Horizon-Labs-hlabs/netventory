-- DNS inventory: records read from Pi-hole (connector_id set) or added by
-- hand (connector_id NULL), with periodic resolve and service checks.
ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check CHECK (kind IN ('proxmox','vcenter','checkmk','wazuh','rancher','pihole'));

CREATE TABLE dns_records (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    name           text NOT NULL,                 -- lower-case FQDN without trailing dot
    type           text NOT NULL CHECK (type IN ('A','AAAA','CNAME')),
    value          text NOT NULL,                 -- address or CNAME target
    connector_id   uuid REFERENCES connectors(id) ON DELETE CASCADE,
    description    text NOT NULL DEFAULT '',
    check_port     int CHECK (check_port BETWEEN 0 AND 65535), -- NULL = auto (443, 80, 22), 0 = no service check
    created_by     text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    check_at       timestamptz,
    resolve_state  text CHECK (resolve_state IN ('ok','mismatch','nxdomain','error')),
    resolved       text[] NOT NULL DEFAULT '{}',
    resolve_error  text NOT NULL DEFAULT '',
    service_state  text CHECK (service_state IN ('up','warn','down','skipped')),
    service_port   int,
    service_detail text NOT NULL DEFAULT '',
    cert_expires   timestamptz,
    UNIQUE NULLS NOT DISTINCT (connector_id, name, type, value)
);
CREATE INDEX dns_records_name_idx ON dns_records(name);
CREATE INDEX dns_records_value_idx ON dns_records(value);
