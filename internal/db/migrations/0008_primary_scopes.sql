-- One primary address per scope: an asset can have a primary internal
-- (private/special-purpose) and a primary external (public) address.

-- ip_is_public: false for private, shared (CGNAT), loopback, link-local,
-- documentation, benchmarking, multicast and reserved ranges (IPv4 + IPv6).
CREATE FUNCTION ip_is_public(a inet) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT NOT (a <<= ANY (ARRAY[
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
        '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
        '224.0.0.0/4', '240.0.0.0/4',
        '::/128', '::1/128', '::ffff:0:0/96', '64:ff9b:1::/48', '100::/64', '2001:db8::/32', 'fc00::/7', 'fe80::/10', 'ff00::/8'
    ]::inet[]))
$$;

ALTER TABLE assets ADD COLUMN primary_public_address inet;
UPDATE assets SET primary_public_address = primary_address, primary_address = NULL
    WHERE primary_address IS NOT NULL AND ip_is_public(primary_address);

-- Generic primary (search, sorting, pickers): internal before external.
CREATE OR REPLACE FUNCTION asset_primary_ip(aid uuid) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT host(address) FROM ip_addresses WHERE asset_id = aid
    ORDER BY is_primary DESC, ip_is_public(address), (source_record_id IS NULL) DESC, family(address), address LIMIT 1
$$;

-- Primary address of one scope: the starred one, else the best candidate.
CREATE FUNCTION asset_primary_ip_scope(aid uuid, public boolean) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT host(address) FROM ip_addresses WHERE asset_id = aid AND ip_is_public(address) = public
    ORDER BY is_primary DESC, (source_record_id IS NULL) DESC, family(address), address LIMIT 1
$$;
