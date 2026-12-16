package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type issueItem struct {
	ID    string `json:"id" db:"id"`
	Label string `json:"label" db:"label"`
	Sub   string `json:"sub" db:"sub"`
	Key   string `json:"key" db:"key"`
}

var findingCodeRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,39}$`)

// findingItemsSQL lists the assets with one finding code ($1), one row per asset.
const findingItemsSQL = `SELECT id, label, sub FROM (SELECT DISTINCT ON (sr.asset_id) sr.asset_id::text AS id, a.name AS label, f->>'message' AS sub
	FROM source_records sr JOIN assets a ON a.id=sr.asset_id CROSS JOIN LATERAL jsonb_array_elements(` + findingsArray + `) f
	WHERE NOT sr.gone AND f->>'code' = $1 ORDER BY sr.asset_id) d ORDER BY label`

// issue is one group of alerts: all entries of one check.
type issue struct {
	Code      string      `json:"code"`
	Severity  string      `json:"severity"`
	Count     int         `json:"count"`
	Items     []issueItem `json:"items"`
	Link      string      `json:"link"`
	Dismissed int         `json:"dismissed"`
}

// issueKey is the SQL expression that identifies one entry of a check, so a
// dismissal survives changes of the descriptive columns. Address checks key on
// the address (several assets can share it), everything else on the row id.
func issueKey(code string) string {
	switch {
	case strings.HasPrefix(code, "ip_"):
		return "x.label"
	case code == "asm_cert" || code == "asm_cert_soon":
		return "md5(x.label || ' ' || x.sub)" // a renewed certificate is a new entry
	case strings.HasPrefix(code, "asm_") && code != "asm_not_covered" && code != "asm_stale" && !isASMEvent(code):
		return "md5(x.label)" // the host row may be rebuilt
	}
	return "coalesce(nullif(x.id,''), x.label)"
}

// alertCheck is one kind of alert: a query that lists its entries as
// (id, label, sub), worst first.
type alertCheck struct {
	code, sev, link, items string
	args                   []any
}

type alertFilter struct {
	severity, code, q string
	prefix            string // only checks whose code starts with it
	limit             int    // entries per group
}

// alertChecks lists every check that applies to this installation.
func (s *Server) alertChecks(ctx context.Context, st Settings) ([]alertCheck, error) {
	conflictCond := `EXISTS(SELECT 1 FROM ip_addresses o WHERE host(o.address)=host(i.address) AND o.vrf_id IS NOT DISTINCT FROM i.vrf_id AND o.asset_id IS DISTINCT FROM i.asset_id AND o.id<>i.id)`
	checks := []alertCheck{
		{"ip_conflict", "crit", "/ipam/addresses?issue=conflict",
			`SELECT DISTINCT ON (host(i.address)) coalesce(i.asset_id::text,'') AS id, host(i.address) AS label, coalesce(a.name,'') AS sub FROM ip_addresses i LEFT JOIN assets a ON a.id=i.asset_id WHERE ` + conflictCond + ` ORDER BY host(i.address)`, nil},
		{"health_crit", "crit", "/assets?health=crit",
			`SELECT a.id::text AS id, a.name AS label, coalesce((SELECT string_agg(status_summary, ' · ') FROM source_records WHERE asset_id=a.id AND status_state='crit'),'') AS sub FROM assets a WHERE asset_health(a.id)='crit' ORDER BY a.name`, nil},
		{"prefix_full", "warn", "/ipam",
			`SELECT id, cidr AS label, round(pct)::text || ' %' AS sub FROM (` + prefixUsageSQL + `) x WHERE pct >= $1 ORDER BY pct DESC`, []any{st.UtilizationWarn}},
		{"ip_orphan", "warn", "/ipam/addresses?issue=orphan",
			`SELECT coalesce(i.asset_id::text,'') AS id, host(i.address) AS label, coalesce(a.name,'') AS sub FROM ip_addresses i LEFT JOIN assets a ON a.id=i.asset_id WHERE NOT EXISTS(SELECT 1 FROM prefixes p WHERE i.address <<= p.cidr AND p.vrf_id IS NOT DISTINCT FROM i.vrf_id) ORDER BY i.address`, nil},
		{"health_warn", "warn", "/assets?health=warn",
			`SELECT a.id::text AS id, a.name AS label, coalesce((SELECT string_agg(status_summary, ' · ') FROM source_records WHERE asset_id=a.id AND status_state='warn'),'') AS sub FROM assets a WHERE asset_health(a.id)='warn' ORDER BY a.name`, nil},
		{"merge_open", "info", "/merge",
			`SELECT m.id::text AS id, a.name || ' ⇄ ' || b.name AS label, m.score::text || ' %' AS sub FROM merge_candidates m JOIN assets a ON a.id=m.asset_a JOIN assets b ON b.id=m.asset_b WHERE m.status='open' ORDER BY m.score DESC`, nil},
		{"warranty", "warn", "/assets?issue=warranty",
			`SELECT id::text AS id, name AS label, to_char(warranty_end,'YYYY-MM-DD') AS sub FROM assets WHERE warranty_end IS NOT NULL AND warranty_end < current_date + $1::int AND status<>'decommissioned' ORDER BY warranty_end`, []any{st.WarrantyWarnDays}},
		{"eol", "warn", "/assets?issue=eol",
			`SELECT id::text AS id, name AS label, to_char(eol_date,'YYYY-MM-DD') AS sub FROM assets WHERE eol_date IS NOT NULL AND eol_date < current_date + $1::int AND status<>'decommissioned' ORDER BY eol_date`, []any{st.WarrantyWarnDays}},
		{"stale", "warn", "/assets?issue=stale",
			`SELECT a.id::text AS id, a.name AS label, coalesce(to_char(a.last_seen_at,'YYYY-MM-DD'),'') AS sub FROM assets a WHERE a.status='active' AND EXISTS(SELECT 1 FROM source_records sr JOIN connectors c ON c.id=sr.connector_id WHERE sr.asset_id=a.id AND NOT is_scanner_kind(c.kind)) AND (a.last_seen_at IS NULL OR a.last_seen_at < now() - make_interval(days => $1)) AND ` + notDHCPOnly + ` ORDER BY a.last_seen_at NULLS FIRST`, []any{st.StaleDays}},
		{"no_owner", "info", "/assets?issue=no_owner",
			`SELECT id::text AS id, name AS label, type AS sub FROM assets WHERE owner='' AND status='active' ORDER BY name`, nil},
		{"no_site", "info", "/assets?issue=no_site",
			`SELECT id::text AS id, name AS label, type AS sub FROM assets WHERE site_id IS NULL AND status='active' AND type NOT IN ('application','cluster') ORDER BY name`, nil},
		{"dns_problem", "warn", "/dns?status=problem",
			`SELECT d.id::text AS id, d.name AS label, CASE WHEN d.resolve_state<>'ok' THEN 'DNS: ' || d.resolve_state ELSE d.service_detail END AS sub
			FROM dns_records d WHERE d.resolve_state IN ('mismatch','nxdomain','error') OR d.service_state='down' ORDER BY d.name`, nil},
		{"backup_problem", "warn", "/applications?health=warn,crit",
			`SELECT sr.asset_id::text AS id, a.name AS label, sr.status_details->'backup'->>'state' AS sub FROM source_records sr JOIN assets a ON a.id=sr.asset_id JOIN connectors c ON c.id=sr.connector_id
			WHERE c.kind='rancher' AND NOT sr.gone AND (sr.status_details->'backup'->>'alert')::boolean ORDER BY a.name`, nil},
		{"vuln_critical", "crit", "/vulnerabilities?severity=critical",
			`SELECT a.id::text AS id, a.name AS label, count(DISTINCT v.cve)::text || ' CVE' AS sub FROM assets a JOIN source_records sr ON sr.asset_id=a.id AND NOT sr.gone
			JOIN connectors c ON c.id=sr.connector_id AND c.kind<>'agent_asm' JOIN vulnerabilities v ON v.source_record_id=sr.id AND v.severity='critical'
			WHERE a.status<>'decommissioned' AND NOT EXISTS(SELECT 1 FROM accepted_vulnerabilities x WHERE x.cve=v.cve)
			GROUP BY a.id ORDER BY count(DISTINCT v.cve) DESC, a.name`, nil},
		{"connector_error", "crit", "/sources",
			`SELECT id::text AS id, name AS label, left(last_error, 120) AS sub FROM connectors WHERE enabled AND last_error<>'' ORDER BY name`, nil},
	}
	checks = append(checks, asmChecks...)
	// Coverage gaps only make sense once the respective source exists.
	for _, c := range [][2]string{{"checkmk", "no_monitoring"}, {"wazuh", "no_agent"}} {
		kind, code := c[0], c[1]
		var exists bool
		_ = s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM connectors WHERE kind=$1 AND enabled AND last_inventory_at IS NOT NULL)`, kind).Scan(&exists)
		if !exists {
			continue
		}
		cond := `a.status='active' AND a.type IN ('server','vm','hypervisor') AND NOT EXISTS(SELECT 1 FROM source_records sr JOIN connectors c ON c.id=sr.connector_id WHERE sr.asset_id=a.id AND c.kind=$1 AND NOT sr.gone)`
		checks = append(checks, alertCheck{code, "warn", "/assets?missing_source=" + kind,
			`SELECT a.id::text AS id, a.name AS label, a.type AS sub FROM assets a WHERE ` + cond + ` ORDER BY a.name`, []any{kind}})
	}
	checks = append(checks, alertCheck{"agent_disconnected", "warn", "/assets?source=wazuh&health=warn,crit,unknown",
		`SELECT coalesce(sr.asset_id::text,'') AS id, sr.data->>'name' AS label, coalesce(sr.status_details->>'last_keepalive','') AS sub FROM source_records sr JOIN connectors c ON c.id=sr.connector_id WHERE c.kind='wazuh' AND NOT sr.gone AND sr.status_details->>'agent_status' IN ('disconnected','never_connected') ORDER BY 2`, nil})
	// Findings that sources report per record (e.g. Hetzner: server without
	// firewall), one entry per code at its worst severity.
	type findingCode struct {
		Code     string `db:"code"`
		Severity string `db:"severity"`
	}
	fcodes, err := list[findingCode](ctx, s.db, `SELECT f->>'code' AS code,
		(ARRAY['info','warn','crit'])[max(CASE f->>'severity' WHEN 'crit' THEN 3 WHEN 'warn' THEN 2 ELSE 1 END)] AS severity
		FROM source_records sr CROSS JOIN LATERAL jsonb_array_elements(`+findingsArray+`) f
		WHERE NOT sr.gone AND sr.asset_id IS NOT NULL GROUP BY 1 ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	for _, f := range fcodes {
		if !findingCodeRe.MatchString(f.Code) {
			continue
		}
		checks = append(checks, alertCheck{f.Code, f.Severity, "/assets?finding=" + f.Code, findingItemsSQL, []any{f.Code}})
	}
	return checks, nil
}

// loadAlerts runs the checks and returns the groups that have entries, worst
// first, plus the number of open entries per severity (before the severity
// filter). Dismissed entries are left out.
func (s *Server) loadAlerts(ctx context.Context, st Settings, f alertFilter) ([]issue, map[string]int, error) {
	checks, err := s.alertChecks(ctx, st)
	if err != nil {
		return nil, nil, err
	}
	type kv struct {
		Key   string `db:"key"`
		Count int    `db:"count"`
	}
	rows, err := list[kv](ctx, s.db, `SELECT code AS key, count(*)::int AS count FROM dismissed_issues GROUP BY code`)
	if err != nil {
		return nil, nil, err
	}
	dismissed := map[string]int{}
	for _, r := range rows {
		dismissed[r.Key] = r.Count
	}
	type countedItem struct {
		issueItem
		Total int `db:"total"`
	}
	issues, counts := []issue{}, map[string]int{"crit": 0, "warn": 0, "info": 0}
	for _, c := range checks {
		if f.code != "" && c.code != f.code || !strings.HasPrefix(c.code, f.prefix) {
			continue
		}
		args := append([]any{}, c.args...)
		arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
		key := issueKey(c.code)
		where := `NOT EXISTS(SELECT 1 FROM dismissed_issues d WHERE d.code=` + arg(c.code) + ` AND d.item_key=` + key + `)`
		if f.q != "" {
			p := arg("%" + escapeLike(f.q) + "%")
			where += ` AND (x.label ILIKE ` + p + ` OR x.sub ILIKE ` + p + `)`
		}
		limit := f.limit
		hidden := f.severity != "" && c.sev != f.severity
		if hidden {
			limit = 1 // only the total is needed
		}
		items, err := list[countedItem](ctx, s.db, `SELECT coalesce(x.id,'') AS id, coalesce(x.label,'') AS label, coalesce(x.sub,'') AS sub, `+key+` AS key, count(*) OVER ()::int AS total
			FROM (`+c.items+`) x WHERE `+where+` LIMIT `+arg(limit), args...)
		if err != nil {
			return nil, nil, fmt.Errorf("alert check %s: %w", c.code, err)
		}
		if len(items) == 0 {
			continue
		}
		counts[c.sev] += items[0].Total
		if hidden {
			continue
		}
		is := issue{Code: c.code, Severity: c.sev, Count: items[0].Total, Link: c.link, Dismissed: dismissed[c.code]}
		for _, it := range items {
			is.Items = append(is.Items, it.issueItem)
		}
		issues = append(issues, is)
	}
	rank := map[string]int{"crit": 0, "warn": 1, "info": 2}
	slices.SortStableFunc(issues, func(a, b issue) int { return rank[a.Severity] - rank[b.Severity] })
	return issues, counts, nil
}

const maxAlertItems = 2000

// GET /api/alerts?severity=crit|warn|info&code=&q=&limit= – every open alert,
// grouped by kind. limit is the number of entries per group (default 10).
func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	f := alertFilter{severity: q.Get("severity"), code: q.Get("code"), q: strings.TrimSpace(q.Get("q")), limit: 10}
	if f.severity != "" && !slices.Contains([]string{"crit", "warn", "info"}, f.severity) {
		return errBad("invalid_value", "severity must be crit, warn or info")
	}
	if len(f.q) > 200 {
		return errBad("invalid_value", "search text is too long")
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxAlertItems {
			return errBad("invalid_value", fmt.Sprintf("limit must be between 1 and %d", maxAlertItems))
		}
		f.limit = n
	}
	issues, counts, err := s.loadAlerts(r.Context(), s.loadSettings(r), f)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"alerts": issues, "counts": counts})
	return nil
}

// Leaf IPv4 prefixes with their utilisation in percent.
const prefixUsageSQL = `SELECT p.id::text AS id, p.cidr::text AS cidr,
	(SELECT count(DISTINCT host(i.address)) FROM ip_addresses i WHERE i.address <<= p.cidr AND i.vrf_id IS NOT DISTINCT FROM p.vrf_id)::float * 100
	/ greatest(1, (2 ^ (32 - masklen(p.cidr)))::float - CASE WHEN masklen(p.cidr) < 31 THEN 2 ELSE 0 END) AS pct
	FROM prefixes p WHERE family(p.cidr)=4 AND NOT p.is_pool
	AND NOT EXISTS(SELECT 1 FROM prefixes c WHERE c.cidr << p.cidr AND c.vrf_id IS NOT DISTINCT FROM p.vrf_id)`
