-- Export of the inventory to the asset registry of DFIR-IRIS 3.

-- The target (one row). The API key is sealed like connector secrets.
CREATE TABLE iris_export (
    id               boolean PRIMARY KEY DEFAULT true CHECK (id),
    base_url         text NOT NULL,
    verify_tls       boolean NOT NULL DEFAULT true,
    ca_pem           text NOT NULL DEFAULT '',
    secret           bytea,
    enabled          boolean NOT NULL DEFAULT false,
    interval_seconds int NOT NULL DEFAULT 3600 CHECK (interval_seconds >= 300),
    customer_id      bigint,
    customer_name    text NOT NULL DEFAULT '',
    config           jsonb NOT NULL DEFAULT '{}'::jsonb, -- filters, type mapping, finding limits
    last_run_at      timestamptz,
    last_error       text NOT NULL DEFAULT '',
    updated_at       timestamptz NOT NULL DEFAULT now()
);

-- Which IRIS entry belongs to which asset, and what Netventory sent last.
-- "sent" is the base of the three-way merge that keeps values analysts
-- changed in IRIS.
CREATE TABLE iris_assets (
    asset_id       uuid PRIMARY KEY,   -- no foreign key: a deleted asset is deactivated in IRIS later
    remote_id      bigint UNIQUE,      -- NULL after the target changed: linked again by name
    target_type_id bigint NOT NULL,    -- asset type that was wanted when the entry was linked
    sent           jsonb NOT NULL DEFAULT '{}'::jsonb,
    linked_at      timestamptz NOT NULL DEFAULT now(),
    sent_at        timestamptz
);

CREATE TABLE iris_findings (
    asset_id   uuid NOT NULL REFERENCES iris_assets(asset_id) ON DELETE CASCADE,
    cve        text NOT NULL,
    finding_id bigint,
    connectors uuid[] NOT NULL DEFAULT '{}', -- sources that reported the CVE
    sent       jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (asset_id, cve)
);

CREATE TABLE iris_runs (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    triggered_by text NOT NULL DEFAULT '',   -- '' = schedule
    started_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    ok           boolean,
    error        text NOT NULL DEFAULT '',
    stats        jsonb
);
