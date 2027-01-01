package irisexport

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// loadAssets reads every asset, sorted by ID (oldest first).
func (e *Exporter) loadAssets(ctx context.Context) ([]*Asset, error) {
	rows, err := e.db.Query(ctx, `WITH RECURSIVE place AS (
			SELECT id, name AS path FROM sites WHERE parent_id IS NULL
			UNION ALL SELECT s.id, p.path || ' / ' || s.name FROM sites s JOIN place p ON p.id=s.parent_id),
		names AS (
			SELECT asset_id, lower(dns_name) AS name FROM ip_addresses WHERE asset_id IS NOT NULL AND dns_name<>''
			UNION SELECT asset_id, name FROM dns_records WHERE asset_id IS NOT NULL
			UNION SELECT i.asset_id, d.name FROM dns_records d JOIN ip_addresses i ON host(i.address)=d.value
				WHERE d.type IN ('A','AAAA') AND d.asset_id IS NULL AND i.asset_id IS NOT NULL)
		SELECT a.id::text, a.name, a.type, a.status, a.hostname, a.fqdn, a.vendor, a.model, a.serial, a.os, a.os_version, a.owner, a.criticality,
			COALESCE(pl.path, ''), a.environment, a.tags,
			COALESCE((SELECT array_agg(x.ip ORDER BY x.prim DESC, x.fam, x.addr) FROM (SELECT host(i.address) AS ip, bool_or(i.is_primary) AS prim, family(i.address) AS fam, min(i.address) AS addr
				FROM ip_addresses i WHERE i.asset_id=a.id GROUP BY host(i.address), family(i.address)) x), '{}'),
			COALESCE((SELECT array_agg(n.name ORDER BY n.name) FROM names n WHERE n.asset_id=a.id AND n.name<>lower(a.fqdn)), '{}'),
			asset_vuln_counts(a.id)
		FROM assets a LEFT JOIN place pl ON pl.id=a.site_id ORDER BY a.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Asset, error) {
		var a Asset
		var v []int
		err := row.Scan(&a.ID, &a.Name, &a.Type, &a.Status, &a.Hostname, &a.FQDN, &a.Vendor, &a.Model, &a.Serial, &a.OS, &a.OSVersion, &a.Owner, &a.Criticality,
			&a.Site, &a.Environment, &a.Tags, &a.IPs, &a.DNS, &v)
		if len(v) == 4 {
			a.Critical, a.High, a.Medium, a.Lowest = v[0], v[1], v[2], v[3]
		}
		return &a, err
	})
}

func (e *Exporter) loadLinks(ctx context.Context) (map[string]*link, error) {
	rows, err := e.db.Query(ctx, `SELECT asset_id::text, COALESCE(remote_id, 0), target_type_id, sent FROM iris_assets`)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*link, error) {
		var l link
		err := row.Scan(&l.AssetID, &l.RemoteID, &l.TargetType, &l.Sent)
		return &l, err
	})
	out := make(map[string]*link, len(list))
	for _, l := range list {
		out[l.AssetID] = l
	}
	return out, err
}

// saveLink stores what was sent. Findings of a former entry are linked again.
func (e *Exporter) saveLink(ctx context.Context, assetID string, remoteID, typeID int64, sent map[string]string) error {
	js, err := json.Marshal(sent)
	if err != nil {
		return err
	}
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE iris_findings SET finding_id=NULL WHERE asset_id=$1
		AND EXISTS(SELECT 1 FROM iris_assets l WHERE l.asset_id=$1 AND l.remote_id IS DISTINCT FROM $2::bigint)`, assetID, remoteID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO iris_assets(asset_id, remote_id, target_type_id, sent, sent_at) VALUES ($1,$2,$3,$4,now())
		ON CONFLICT (asset_id) DO UPDATE SET remote_id=EXCLUDED.remote_id, target_type_id=EXCLUDED.target_type_id, sent=EXCLUDED.sent, sent_at=now()`,
		assetID, remoteID, typeID, js); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// vuln is one vulnerability of an asset, over all sources and packages.
type vuln struct {
	CVE, Severity, Title        string
	CVSS                        *float32
	Component, Installed, Fixed string
	FirstSeen                   time.Time
	Connectors                  []string
	Accepted                    *string // reason
}

func (e *Exporter) loadVulns(ctx context.Context, assetID string) ([]*vuln, error) {
	rows, err := e.db.Query(ctx, `SELECT v.cve, (ARRAY['unknown','low','medium','high','critical'])[max(array_position(ARRAY['unknown','low','medium','high','critical'], v.severity))] AS severity,
			max(v.title), max(v.cvss), COALESCE(string_agg(DISTINCT v.package, ', ') FILTER (WHERE v.package<>''), ''),
			COALESCE(CASE WHEN count(DISTINCT v.package) > 1 THEN string_agg(DISTINCT v.package || ' ' || v.version, ', ') FILTER (WHERE v.version<>'')
				ELSE string_agg(DISTINCT v.version, ', ') FILTER (WHERE v.version<>'') END, ''),
			COALESCE(CASE WHEN count(DISTINCT v.package) > 1 THEN string_agg(DISTINCT v.package || ' ' || v.fixed_version, ', ') FILTER (WHERE v.fixed_version<>'')
				ELSE string_agg(DISTINCT v.fixed_version, ', ') FILTER (WHERE v.fixed_version<>'') END, ''),
			min(v.first_seen_at), array_agg(DISTINCT sr.connector_id::text), max(x.reason)
		FROM vulnerabilities v JOIN source_records sr ON sr.id=v.source_record_id AND NOT sr.gone
		LEFT JOIN accepted_vulnerabilities x ON x.cve=v.cve
		WHERE sr.asset_id=$1 GROUP BY v.cve
		ORDER BY max(array_position(ARRAY['unknown','low','medium','high','critical'], v.severity)) DESC, max(v.cvss) DESC NULLS LAST, v.cve`, assetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*vuln, error) {
		var v vuln
		err := row.Scan(&v.CVE, &v.Severity, &v.Title, &v.CVSS, &v.Component, &v.Installed, &v.Fixed, &v.FirstSeen, &v.Connectors, &v.Accepted)
		return &v, err
	})
}

// findingRow is a row of iris_findings.
type findingRow struct {
	CVE        string
	ID         int64
	Connectors []string
	Sent       map[string]string
}

func (e *Exporter) loadFindings(ctx context.Context, assetID string) (map[string]*findingRow, error) {
	rows, err := e.db.Query(ctx, `SELECT cve, COALESCE(finding_id, 0), connectors::text[], sent FROM iris_findings WHERE asset_id=$1`, assetID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*findingRow, error) {
		var f findingRow
		err := row.Scan(&f.CVE, &f.ID, &f.Connectors, &f.Sent)
		return &f, err
	})
	out := make(map[string]*findingRow, len(list))
	for _, f := range list {
		out[f.CVE] = f
	}
	return out, err
}

func (e *Exporter) saveFinding(ctx context.Context, assetID string, f *findingRow) error {
	js, err := json.Marshal(f.Sent)
	if err != nil {
		return err
	}
	_, err = e.db.Exec(ctx, `INSERT INTO iris_findings(asset_id, cve, finding_id, connectors, sent) VALUES ($1,$2,NULLIF($3::bigint, 0),$4::text[]::uuid[],$5)
		ON CONFLICT (asset_id, cve) DO UPDATE SET finding_id=EXCLUDED.finding_id, connectors=EXCLUDED.connectors, sent=EXCLUDED.sent`,
		assetID, f.CVE, f.ID, f.Connectors, js)
	return err
}

// liveConnectors are the sources that still report the asset.
func (e *Exporter) liveConnectors(ctx context.Context, assetID string) ([]string, error) {
	rows, err := e.db.Query(ctx, `SELECT DISTINCT connector_id::text FROM source_records WHERE asset_id=$1 AND NOT gone`, assetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// identifierRe is what IRIS accepts for an entry of its catalogue.
var identifierRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`)

func validIdentifier(s string) bool {
	return identifierRe.MatchString(s) && (!strings.HasPrefix(strings.ToUpper(s), "CVE-") || cveRe.MatchString(s))
}

var cveRe = regexp.MustCompile(`^(?i)CVE-\d{4}-\d{4,}$`)
