package engine

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"

	"netventory/internal/connector"
)

const maxVulns = 500_000

// syncVulns replaces the findings of one connector: new ones are inserted,
// known ones refreshed, vanished ones deleted. Findings of records that are
// unknown or gone are dropped.
func (e *Engine) syncVulns(ctx context.Context, connectorID string, vs connector.VulnSource) (int, error) {
	list, err := vs.Vulnerabilities(ctx)
	if err != nil {
		return 0, err
	}
	if len(list) > maxVulns {
		list = list[:maxVulns]
	}
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE vin (ext text, cve text, severity text, cvss real, package text, version text, fixed text, title text, target text) ON COMMIT DROP`); err != nil {
		return 0, err
	}
	rows := make([][]any, 0, len(list))
	for _, v := range list {
		cve := strings.TrimSpace(v.CVE)
		if v.ExternalID == "" || cve == "" {
			continue
		}
		var cvss *float32
		if v.CVSS > 0 && v.CVSS <= 10 {
			c := v.CVSS
			cvss = &c
		}
		rows = append(rows, []any{v.ExternalID, truncate(cve, 64), connector.NormalizeSeverity(v.Severity), cvss,
			truncate(v.Package, 200), truncate(v.Version, 100), truncate(v.FixedVersion, 200), truncate(v.Title, 500), truncate(v.Target, 300)})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"vin"}, []string{"ext", "cve", "severity", "cvss", "package", "version", "fixed", "title", "target"}, pgx.CopyFromRows(rows)); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO vulnerabilities(source_record_id, cve, severity, cvss, package, version, fixed_version, title, target)
		SELECT DISTINCT ON (s.id, v.cve, v.package, v.target) s.id, v.cve, v.severity, v.cvss, v.package, v.version, v.fixed, v.title, v.target
		FROM vin v JOIN source_records s ON s.connector_id=$1 AND s.external_id=v.ext AND NOT s.gone
		ORDER BY s.id, v.cve, v.package, v.target, v.cvss DESC NULLS LAST
		ON CONFLICT (source_record_id, cve, package, target) DO UPDATE SET severity=EXCLUDED.severity, cvss=EXCLUDED.cvss,
			version=EXCLUDED.version, fixed_version=EXCLUDED.fixed_version, title=EXCLUDED.title, last_seen_at=now()`, connectorID)
	if err != nil {
		return 0, err
	}
	// now() is the transaction start: everything not touched above is stale.
	if _, err := tx.Exec(ctx, `DELETE FROM vulnerabilities WHERE last_seen_at < now()
		AND source_record_id IN (SELECT id FROM source_records WHERE connector_id=$1)`, connectorID); err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), tx.Commit(ctx)
}
