-- Business applications are assets of type 'application' (manual or from
-- Rancher/Kubernetes); clusters are their own asset type. Applications carry
-- an environment and a URL.
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_type_check;
ALTER TABLE assets ADD CONSTRAINT assets_type_check CHECK (type IN ('server','vm','client','switch','router','firewall','access_point','storage','printer','iot','cloud_resource','hypervisor','container','phone','cluster','application','other'));
ALTER TABLE assets ADD COLUMN environment text NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN url text NOT NULL DEFAULT '';
CREATE INDEX assets_type_idx ON assets(type);

ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check CHECK (kind IN ('proxmox','vcenter','checkmk','wazuh','rancher'));

-- Findings reported by a source for one of its records (Wazuh agent,
-- Trivy-scanned workload). The asset follows the record (merge/split safe).
CREATE TABLE vulnerabilities (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_record_id uuid NOT NULL REFERENCES source_records(id) ON DELETE CASCADE,
    cve              text NOT NULL,
    severity         text NOT NULL CHECK (severity IN ('critical','high','medium','low','unknown')),
    cvss             real,
    package          text NOT NULL DEFAULT '',
    version          text NOT NULL DEFAULT '',
    fixed_version    text NOT NULL DEFAULT '',
    title            text NOT NULL DEFAULT '',
    target           text NOT NULL DEFAULT '',  -- container image or path
    first_seen_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source_record_id, cve, package, target)
);
CREATE INDEX vulnerabilities_cve_idx ON vulnerabilities(cve);
CREATE INDEX vulnerabilities_severity_idx ON vulnerabilities(severity);

-- CVEs a user accepted as risk (globally); they stay visible but are not counted.
CREATE TABLE accepted_vulnerabilities (
    cve        text PRIMARY KEY,
    reason     text NOT NULL DEFAULT '',
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Distinct open CVEs of an asset by severity: {critical, high, medium, low}.
CREATE FUNCTION asset_vuln_counts(aid uuid) RETURNS int[] LANGUAGE sql STABLE AS $$
    SELECT ARRAY[
        count(DISTINCT v.cve) FILTER (WHERE v.severity='critical'),
        count(DISTINCT v.cve) FILTER (WHERE v.severity='high'),
        count(DISTINCT v.cve) FILTER (WHERE v.severity='medium'),
        count(DISTINCT v.cve) FILTER (WHERE v.severity='low')]::int[]
    FROM vulnerabilities v JOIN source_records sr ON sr.id=v.source_record_id
    WHERE sr.asset_id=aid AND NOT sr.gone
      AND NOT EXISTS (SELECT 1 FROM accepted_vulnerabilities x WHERE x.cve=v.cve)
$$;
