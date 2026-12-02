-- Per-asset IP management that survives connector syncs:
--  * asset_hidden_ips: addresses/networks a user hid on an asset (e.g. docker
--    bridge addresses of a container host). Connector syncs skip them.
--  * assets.primary_address: the address a user marked as primary; re-applied
--    after every sync, because source-owned addresses are rebuilt each run.
CREATE TABLE asset_hidden_ips (
    asset_id   uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    network    cidr NOT NULL,
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (asset_id, network)
);

ALTER TABLE assets ADD COLUMN primary_address inet;

UPDATE assets a SET primary_address = p.address
FROM (SELECT DISTINCT ON (asset_id) asset_id, address FROM ip_addresses WHERE is_primary AND asset_id IS NOT NULL ORDER BY asset_id, updated_at DESC) p
WHERE p.asset_id = a.id;
