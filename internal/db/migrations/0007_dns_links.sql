-- Manual link of a DNS record to an asset or application (overrides the
-- automatic match by address, host name or ingress host).
ALTER TABLE dns_records ADD COLUMN asset_id uuid REFERENCES assets(id) ON DELETE SET NULL;
CREATE INDEX dns_records_asset_idx ON dns_records(asset_id) WHERE asset_id IS NOT NULL;
CREATE INDEX dns_records_type_value_idx ON dns_records(type, value);
