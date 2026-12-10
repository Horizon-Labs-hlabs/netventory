-- Hetzner Cloud as a source, costs per resource and cost planning.

ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
    CHECK (kind IN ('proxmox','vcenter','checkmk','wazuh','rancher','pihole','hetzner','agent_netscan','agent_snmp','agent_vulnscan'));

-- A monthly price (net) entered by hand replaces what the sources report,
-- e.g. the legacy price an older cloud server still pays.
ALTER TABLE assets ADD COLUMN cost_override numeric(12,4) CHECK (cost_override >= 0);

-- What a source record cost per calendar month: hourly billing up to the
-- monthly cap, at the list price of the time. Months before Netventory first
-- saw the record are estimated with the price of that first sighting.
CREATE TABLE cost_accruals (
    source_record_id uuid NOT NULL REFERENCES source_records(id) ON DELETE CASCADE,
    month            date NOT NULL CHECK (extract(day FROM month) = 1),
    hours            int NOT NULL CHECK (hours >= 0),
    amount_net       numeric(14,4) NOT NULL CHECK (amount_net >= 0),
    estimated        boolean NOT NULL DEFAULT false,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source_record_id, month)
);
CREATE INDEX cost_accruals_month_idx ON cost_accruals(month);

-- Cost planning: a budget per year and category, and planned cost items
-- (licences, subscriptions, hardware, contracts) that can be assigned to
-- assets with a share.
CREATE TABLE budgets (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    year       int NOT NULL CHECK (year BETWEEN 2000 AND 2100),
    category   text NOT NULL CHECK (category IN ('hardware','software','cloud','subscription','other')),
    amount     numeric(14,2) NOT NULL CHECK (amount >= 0),
    notes      text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (year, category)
);

CREATE TABLE cost_items (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    category   text NOT NULL CHECK (category IN ('hardware','software','cloud','subscription','other')),
    kind       text NOT NULL DEFAULT 'fixed' CHECK (kind IN ('fixed','variable')),
    amount     numeric(14,4) NOT NULL CHECK (amount >= 0),          -- net, per interval
    interval   text NOT NULL CHECK (interval IN ('month','quarter','year','once')),
    start_date date NOT NULL,
    end_date   date,
    vendor     text NOT NULL DEFAULT '',
    notes      text NOT NULL DEFAULT '',
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (end_date IS NULL OR end_date >= start_date)
);

CREATE TABLE cost_item_assets (
    cost_item_id uuid NOT NULL REFERENCES cost_items(id) ON DELETE CASCADE,
    asset_id     uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    share        numeric(5,2) NOT NULL DEFAULT 100 CHECK (share > 0 AND share <= 100),
    PRIMARY KEY (cost_item_id, asset_id)
);
CREATE INDEX cost_item_assets_asset_idx ON cost_item_assets(asset_id);

-- Monthly price of the live source records of an asset (list prices).
CREATE FUNCTION asset_cost_source(aid uuid) RETURNS numeric LANGUAGE sql STABLE AS $$
    SELECT sum((s.data->'cost'->>'monthly_net')::numeric)
    FROM source_records s WHERE s.asset_id = aid AND NOT s.gone AND s.data ? 'cost'
$$;

-- Monthly equivalent of a recurring cost item (one-time items: 0).
CREATE FUNCTION cost_item_monthly(amount numeric, iv text) RETURNS numeric LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE iv WHEN 'month' THEN amount WHEN 'quarter' THEN amount / 3 WHEN 'year' THEN amount / 12 ELSE 0 END
$$;

-- Monthly cost of an asset: its own price (entered or from the sources)
-- plus its share of the recurring cost items running today. NULL: unknown.
CREATE FUNCTION asset_cost_monthly(aid uuid) RETURNS numeric LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN own IS NULL AND items IS NULL THEN NULL ELSE coalesce(own, 0) + coalesce(items, 0) END
    FROM (SELECT coalesce((SELECT cost_override FROM assets WHERE id = aid), asset_cost_source(aid)) AS own,
        (SELECT sum(cost_item_monthly(i.amount, i.interval) * x.share / 100) FROM cost_item_assets x JOIN cost_items i ON i.id = x.cost_item_id
         WHERE x.asset_id = aid AND i.start_date <= current_date AND (i.end_date IS NULL OR i.end_date >= current_date)) AS items) t
$$;

-- What the source records of an asset have cost so far. A price entered by
-- hand scales the list-price accruals.
CREATE FUNCTION asset_cost_accrued(aid uuid) RETURNS numeric LANGUAGE sql STABLE AS $$
    SELECT sum(c.amount_net) * coalesce((SELECT a.cost_override / nullif(asset_cost_source(aid), 0) FROM assets a WHERE a.id = aid), 1)
    FROM cost_accruals c JOIN source_records s ON s.id = c.source_record_id WHERE s.asset_id = aid
$$;
