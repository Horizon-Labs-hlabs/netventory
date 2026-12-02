-- Netventory initial schema (PostgreSQL 18+: uses uuidv7()).

CREATE TABLE settings (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- identity
CREATE TABLE oidc_providers (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    name           text NOT NULL UNIQUE,
    issuer         text NOT NULL,
    client_id      text NOT NULL,
    client_secret  bytea,                 -- AES-GCM sealed
    scopes         text[] NOT NULL DEFAULT ARRAY['openid','profile','email'],
    groups_claim   text NOT NULL DEFAULT 'groups',
    role_mapping   jsonb NOT NULL DEFAULT '{}'::jsonb,  -- {"admin":["grp"],"editor":[],"viewer":[]}
    default_role   text CHECK (default_role IN ('admin','editor','viewer')),
    enabled        boolean NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id                 uuid PRIMARY KEY DEFAULT uuidv7(),
    username           text NOT NULL,
    display_name       text NOT NULL DEFAULT '',
    email              text NOT NULL DEFAULT '',
    password_hash      text,
    role               text NOT NULL CHECK (role IN ('admin','editor','viewer')),
    oidc_provider_id   uuid REFERENCES oidc_providers(id) ON DELETE CASCADE,
    oidc_subject       text,
    totp_secret        bytea,
    totp_enabled       boolean NOT NULL DEFAULT false,
    totp_last_counter  bigint NOT NULL DEFAULT 0,
    disabled           boolean NOT NULL DEFAULT false,
    failed_logins      int NOT NULL DEFAULT 0,
    locked_until       timestamptz,
    last_login_at      timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (oidc_provider_id, oidc_subject)
);
CREATE UNIQUE INDEX users_username_uq ON users (lower(username));

CREATE TABLE sessions (
    id_hash      bytea PRIMARY KEY,
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mfa_pending  boolean NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ip           text NOT NULL DEFAULT '',
    user_agent   text NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user_idx ON sessions(user_id);

CREATE TABLE api_tokens (
    id           uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         text NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    prefix       text NOT NULL,
    scope        text NOT NULL CHECK (scope IN ('read','write')),
    expires_at   timestamptz,
    last_used_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    user_id     uuid,
    username    text NOT NULL DEFAULT '',
    ip          text NOT NULL DEFAULT '',
    action      text NOT NULL,
    entity_type text NOT NULL DEFAULT '',
    entity_id   text NOT NULL DEFAULT '',
    summary     text NOT NULL DEFAULT '',
    diff        jsonb
);
CREATE INDEX audit_entity_idx ON audit_log(entity_type, entity_id, at DESC);
CREATE INDEX audit_at_idx ON audit_log(at DESC);

-- Audit rows are append-only, even for the application role.
CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_log is append-only'; END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

-- ------------------------------------------------------------- inventory
CREATE TABLE sites (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    parent_id   uuid REFERENCES sites(id) ON DELETE RESTRICT,
    name        text NOT NULL,
    kind        text NOT NULL DEFAULT 'site' CHECK (kind IN ('region','site','building','room','rack')),
    description text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (parent_id, name)
);

CREATE TABLE vrfs (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    name        text NOT NULL UNIQUE,
    rd          text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE vlans (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    vid         int NOT NULL CHECK (vid BETWEEN 1 AND 4094),
    name        text NOT NULL,
    site_id     uuid REFERENCES sites(id) ON DELETE SET NULL,
    description text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (site_id, vid)
);

CREATE TABLE prefixes (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    cidr        cidr NOT NULL,
    vrf_id      uuid REFERENCES vrfs(id) ON DELETE RESTRICT,
    vlan_id     uuid REFERENCES vlans(id) ON DELETE SET NULL,
    site_id     uuid REFERENCES sites(id) ON DELETE SET NULL,
    purpose     text NOT NULL DEFAULT '' CHECK (purpose IN ('','mgmt','server','client','dmz','guest','storage','voice','transfer','iot','other')),
    gateway     inet,
    status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active','reserved','planned','deprecated')),
    is_pool     boolean NOT NULL DEFAULT false,
    description text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (vrf_id, cidr)
);
CREATE INDEX prefixes_cidr_gist ON prefixes USING gist (cidr inet_ops);

CREATE TABLE ip_ranges (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    prefix_id   uuid NOT NULL REFERENCES prefixes(id) ON DELETE CASCADE,
    start_ip    inet NOT NULL,
    end_ip      inet NOT NULL,
    kind        text NOT NULL DEFAULT 'dhcp' CHECK (kind IN ('dhcp','reserved')),
    description text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (start_ip <= end_ip)
);

CREATE TABLE assets (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    name          text NOT NULL,
    type          text NOT NULL DEFAULT 'other' CHECK (type IN ('server','vm','client','switch','router','firewall','access_point','storage','printer','iot','cloud_resource','hypervisor','container','phone','other')),
    status        text NOT NULL DEFAULT 'active' CHECK (status IN ('planned','active','maintenance','decommissioned')),
    hostname      text NOT NULL DEFAULT '',
    fqdn          text NOT NULL DEFAULT '',
    vendor        text NOT NULL DEFAULT '',
    model         text NOT NULL DEFAULT '',
    serial        text NOT NULL DEFAULT '',
    os            text NOT NULL DEFAULT '',
    os_version    text NOT NULL DEFAULT '',
    site_id       uuid REFERENCES sites(id) ON DELETE SET NULL,
    owner         text NOT NULL DEFAULT '',
    criticality   text NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low','medium','high','critical')),
    tags          text[] NOT NULL DEFAULT '{}',
    custom        jsonb NOT NULL DEFAULT '{}'::jsonb,
    notes         text NOT NULL DEFAULT '',
    purchase_date date,
    warranty_end  date,
    eol_date      date,
    locked_fields text[] NOT NULL DEFAULT '{}',
    last_seen_at  timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX assets_name_idx ON assets (lower(name));
CREATE INDEX assets_hostname_idx ON assets (lower(hostname));
CREATE INDEX assets_serial_idx ON assets (lower(serial));
CREATE INDEX assets_site_idx ON assets (site_id);

-- -------------------------------------------------------------- sources
CREATE TABLE connectors (
    id                 uuid PRIMARY KEY DEFAULT uuidv7(),
    name               text NOT NULL UNIQUE,
    kind               text NOT NULL CHECK (kind IN ('proxmox','vcenter','checkmk','wazuh')),
    base_url           text NOT NULL,
    config             jsonb NOT NULL DEFAULT '{}'::jsonb,
    secret             bytea,
    enabled            boolean NOT NULL DEFAULT true,
    inventory_interval int NOT NULL DEFAULT 3600 CHECK (inventory_interval >= 300),
    status_interval    int NOT NULL DEFAULT 120 CHECK (status_interval >= 60),
    last_inventory_at  timestamptz,
    last_status_at     timestamptz,
    last_error         text NOT NULL DEFAULT '',
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE connector_runs (
    id           bigserial PRIMARY KEY,
    connector_id uuid NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    kind         text NOT NULL CHECK (kind IN ('inventory','status')),
    started_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    ok           boolean,
    error        text NOT NULL DEFAULT '',
    stats        jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX connector_runs_idx ON connector_runs(connector_id, started_at DESC);

CREATE TABLE source_records (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    connector_id   uuid NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    external_id    text NOT NULL,
    data           jsonb NOT NULL,          -- normalised record (connector.Record)
    asset_id       uuid REFERENCES assets(id) ON DELETE SET NULL,
    manual_link    boolean NOT NULL DEFAULT false,  -- set by split/manual merge: reconcile never moves it
    link_reason    text NOT NULL DEFAULT '',
    gone           boolean NOT NULL DEFAULT false,
    first_seen_at  timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    status_state   text CHECK (status_state IN ('ok','warn','crit','unknown','off')),
    status_summary text NOT NULL DEFAULT '',
    status_details jsonb,
    status_at      timestamptz,
    UNIQUE (connector_id, external_id)
);
CREATE INDEX source_records_asset_idx ON source_records(asset_id);

CREATE TABLE interfaces (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    asset_id         uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    name             text NOT NULL DEFAULT '',
    mac              macaddr,
    description      text NOT NULL DEFAULT '',
    source_record_id uuid REFERENCES source_records(id) ON DELETE CASCADE,
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX interfaces_asset_idx ON interfaces(asset_id);
CREATE INDEX interfaces_mac_idx ON interfaces(mac);

CREATE TABLE ip_addresses (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    address          inet NOT NULL,           -- host address, prefix length informational
    vrf_id           uuid REFERENCES vrfs(id) ON DELETE RESTRICT,
    asset_id         uuid REFERENCES assets(id) ON DELETE CASCADE,
    interface_id     uuid REFERENCES interfaces(id) ON DELETE SET NULL,
    status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active','reserved','dhcp','deprecated')),
    dns_name         text NOT NULL DEFAULT '',
    is_primary       boolean NOT NULL DEFAULT false,
    description      text NOT NULL DEFAULT '',
    source_record_id uuid REFERENCES source_records(id) ON DELETE CASCADE,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ip_addresses_addr_gist ON ip_addresses USING gist (address inet_ops);
CREATE INDEX ip_addresses_asset_idx ON ip_addresses(asset_id);

-- Relation semantics: source depends on target (runs_on, connected_to,
-- uplink, member_of, protected_by, depends_on). Impact of a failing asset X
-- = every asset that (transitively) points at X.
CREATE TABLE relations (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    source_asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    target_asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    type            text NOT NULL CHECK (type IN ('runs_on','connected_to','depends_on','member_of','protected_by','uplink')),
    description     text NOT NULL DEFAULT '',
    origin          text NOT NULL DEFAULT 'manual',  -- 'manual' or connector id
    created_at      timestamptz NOT NULL DEFAULT now(),
    CHECK (source_asset_id <> target_asset_id),
    UNIQUE (source_asset_id, target_asset_id, type)
);
CREATE INDEX relations_target_idx ON relations(target_asset_id);

CREATE TABLE merge_candidates (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    asset_a     uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    asset_b     uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    score       int NOT NULL,
    reasons     jsonb NOT NULL DEFAULT '[]'::jsonb,
    conflict    boolean NOT NULL DEFAULT false,
    status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open','rejected','deferred')),
    decided_by  text NOT NULL DEFAULT '',
    decided_at  timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (asset_a < asset_b),
    UNIQUE (asset_a, asset_b)
);
