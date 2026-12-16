package httpapi

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"netventory/internal/audit"
)

const sevRank = `ARRAY['unknown','low','medium','high','critical']`

// openVulns joins findings to live records and their assets.
const openVulns = `SELECT v.*, sr.asset_id, a.name AS asset_name, a.type AS asset_type, c.kind AS source, c.name AS connector_name
	FROM vulnerabilities v JOIN source_records sr ON sr.id=v.source_record_id AND NOT sr.gone
	JOIN assets a ON a.id=sr.asset_id JOIN connectors c ON c.id=sr.connector_id`

type vulnGroup struct {
	CVE       string    `json:"cve" db:"cve"`
	Severity  string    `json:"severity" db:"severity"`
	CVSS      *float32  `json:"cvss" db:"cvss"`
	Title     string    `json:"title" db:"title"`
	Assets    int       `json:"assets" db:"assets"`
	Packages  []string  `json:"packages" db:"packages"`
	Fixable   bool      `json:"fixable" db:"fixable"`
	FirstSeen time.Time `json:"first_seen" db:"first_seen"`
	Accepted  bool      `json:"accepted" db:"accepted"`
	// Source kinds that report the CVE; Confirmed: on at least one asset
	// both Wazuh and a network scanner (agent_vulnscan, agent_asm) report it.
	Sources   []string `json:"sources" db:"sources"`
	Confirmed bool     `json:"confirmed" db:"confirmed"`
}

type vulnSummary struct {
	Critical int `json:"critical" db:"critical"`
	High     int `json:"high" db:"high"`
	Medium   int `json:"medium" db:"medium"`
	Low      int `json:"low" db:"low"`
	Unknown  int `json:"unknown" db:"unknown"`
	Assets   int `json:"assets" db:"assets"`
	Fixable  int `json:"fixable" db:"fixable"`
	Accepted int `json:"accepted" db:"accepted"`
}

type vulnTopAsset struct {
	ID       string `json:"id" db:"id"`
	Name     string `json:"name" db:"name"`
	Type     string `json:"type" db:"type"`
	Critical int    `json:"critical" db:"critical"`
	High     int    `json:"high" db:"high"`
}

// GET /api/vulnerabilities?q=&severity=&class=&fixable=1&accepted=hide|only
func (s *Server) listVulns(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	ctx := r.Context()
	where, having := []string{"true"}, []string{"true"}
	args := []any{}
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		p := arg("%" + escapeLike(v) + "%")
		where = append(where, "(v.cve ILIKE "+p+" OR v.package ILIKE "+p+" OR v.title ILIKE "+p+" OR v.target ILIKE "+p+" OR v.asset_name ILIKE "+p+")")
	}
	switch q.Get("class") {
	case "application":
		where = append(where, "v.asset_type='application'")
	case "infrastructure":
		where = append(where, "v.asset_type<>'application'")
	}
	if v := q.Get("asset"); v != "" {
		where = append(where, "v.asset_id="+arg(v)+"::uuid")
	}
	if v := q.Get("severity"); v != "" {
		having = append(having, "g.severity = ANY("+arg(strings.Split(v, ","))+")")
	}
	if q.Get("fixable") == "1" {
		having = append(having, "g.fixable")
	}
	switch q.Get("accepted") {
	case "hide":
		having = append(having, "NOT g.accepted")
	case "only":
		having = append(having, "g.accepted")
	}
	grouped := `SELECT v.cve, (` + sevRank + `)[max(array_position(` + sevRank + `, v.severity))] AS severity,
		max(v.cvss) AS cvss, max(v.title) AS title, count(DISTINCT v.asset_id)::int AS assets,
		(array_remove(array_agg(DISTINCT v.package), ''))[1:6] AS packages, bool_or(v.fixed_version<>'') AS fixable,
		min(v.first_seen_at) AS first_seen, EXISTS(SELECT 1 FROM accepted_vulnerabilities x WHERE x.cve=v.cve) AS accepted,
		array_agg(DISTINCT v.source ORDER BY v.source) AS sources,
		bool_or(CASE WHEN is_scanner_kind(v.source) THEN EXISTS(SELECT 1 FROM vulnerabilities w
			JOIN source_records ws ON ws.id=w.source_record_id AND NOT ws.gone JOIN connectors wc ON wc.id=ws.connector_id
			WHERE w.cve=v.cve AND ws.asset_id=v.asset_id AND wc.kind='wazuh') ELSE false END) AS confirmed
		FROM (` + openVulns + `) v WHERE ` + strings.Join(where, " AND ") + ` GROUP BY v.cve`
	items, err := list[vulnGroup](ctx, s.db, `SELECT g.* FROM (`+grouped+`) g WHERE `+strings.Join(having, " AND ")+`
		ORDER BY array_position(`+sevRank+`, g.severity) DESC, g.cvss DESC NULLS LAST, g.assets DESC, g.cve LIMIT 2000`, args...)
	if err != nil {
		return err
	}
	sum, err := one[vulnSummary](ctx, s.db, `WITH g AS (SELECT v.cve, (`+sevRank+`)[max(array_position(`+sevRank+`, v.severity))] AS severity,
			bool_or(v.fixed_version<>'') AS fixable, EXISTS(SELECT 1 FROM accepted_vulnerabilities x WHERE x.cve=v.cve) AS accepted
			FROM (`+openVulns+`) v GROUP BY v.cve)
		SELECT count(*) FILTER (WHERE severity='critical' AND NOT accepted)::int AS critical, count(*) FILTER (WHERE severity='high' AND NOT accepted)::int AS high,
			count(*) FILTER (WHERE severity='medium' AND NOT accepted)::int AS medium, count(*) FILTER (WHERE severity='low' AND NOT accepted)::int AS low,
			count(*) FILTER (WHERE severity='unknown' AND NOT accepted)::int AS unknown, count(*) FILTER (WHERE fixable AND NOT accepted)::int AS fixable,
			count(*) FILTER (WHERE accepted)::int AS accepted,
			(SELECT count(DISTINCT v.asset_id) FROM (`+openVulns+`) v WHERE NOT EXISTS(SELECT 1 FROM accepted_vulnerabilities x WHERE x.cve=v.cve))::int AS assets
		FROM g`)
	if err != nil {
		return err
	}
	top, err := list[vulnTopAsset](ctx, s.db, `SELECT id, name, type, critical, high FROM (
			SELECT a.id::text AS id, a.name, a.type, (asset_vuln_counts(a.id))[1] AS critical, (asset_vuln_counts(a.id))[2] AS high
			FROM assets a WHERE EXISTS(SELECT 1 FROM source_records sr JOIN vulnerabilities v ON v.source_record_id=sr.id WHERE sr.asset_id=a.id)) x
		WHERE critical + high > 0 ORDER BY critical DESC, high DESC, name LIMIT 8`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"summary": sum, "items": items, "top_assets": top})
	return nil
}

type vulnFinding struct {
	AssetID       string    `json:"asset_id" db:"asset_id"`
	AssetName     string    `json:"asset_name" db:"asset_name"`
	AssetType     string    `json:"asset_type" db:"asset_type"`
	CVE           string    `json:"cve" db:"cve"`
	Severity      string    `json:"severity" db:"severity"`
	CVSS          *float32  `json:"cvss" db:"cvss"`
	Title         string    `json:"title" db:"title"`
	Package       string    `json:"package" db:"package"`
	Version       string    `json:"version" db:"version"`
	FixedVersion  string    `json:"fixed_version" db:"fixed_version"`
	Target        string    `json:"target" db:"target"`
	TemplateID    string    `json:"template_id" db:"template_id"`
	Source        string    `json:"source" db:"source"`
	ConnectorName string    `json:"connector_name" db:"connector_name"`
	FirstSeenAt   time.Time `json:"first_seen_at" db:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at" db:"last_seen_at"`
	Accepted      bool      `json:"accepted" db:"accepted"`
}

const findingSelect = `SELECT v.asset_id::text AS asset_id, v.asset_name, v.asset_type, v.cve, v.severity, v.cvss, v.title, v.package, v.version,
	v.fixed_version, v.target, v.template_id, v.source, v.connector_name, v.first_seen_at, v.last_seen_at,
	EXISTS(SELECT 1 FROM accepted_vulnerabilities x WHERE x.cve=v.cve) AS accepted FROM (` + openVulns + `) v`

var cveRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`)

type acceptance struct {
	Reason    string    `json:"reason" db:"reason"`
	CreatedBy string    `json:"created_by" db:"created_by"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
}

// GET /api/vulnerabilities/{cve} – every affected asset and package.
func (s *Server) getVuln(w http.ResponseWriter, r *http.Request) error {
	cve := r.PathValue("cve")
	if !cveRe.MatchString(cve) {
		return errNotFound()
	}
	ctx := r.Context()
	rows, err := list[vulnFinding](ctx, s.db, findingSelect+` WHERE v.cve=$1 ORDER BY array_position(`+sevRank+`, v.severity) DESC, v.asset_name, v.package`, cve)
	if err != nil {
		return err
	}
	var acc *acceptance
	if a, err := one[acceptance](ctx, s.db, `SELECT reason, created_by, created_at FROM accepted_vulnerabilities WHERE cve=$1`, cve); err == nil {
		acc = &a
	}
	writeJSON(w, 200, map[string]any{"cve": cve, "findings": orEmpty(rows), "acceptance": acc})
	return nil
}

// GET /api/assets/{id}/vulnerabilities
func (s *Server) assetVulns(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[vulnFinding](r.Context(), s.db, findingSelect+` WHERE v.asset_id=$1::uuid
		ORDER BY accepted, array_position(`+sevRank+`, v.severity) DESC, v.cvss DESC NULLS LAST, v.cve, v.package`, r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, orEmpty(rows))
	return nil
}

// POST /api/vulnerabilities/{cve}/accept {reason}
func (s *Server) acceptVuln(w http.ResponseWriter, r *http.Request) error {
	cve := r.PathValue("cve")
	if !cveRe.MatchString(cve) {
		return errBad("invalid_cve", "invalid identifier")
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > 1000 {
		return errBad("invalid_reason", "a reason (max. 1000 characters) is required")
	}
	a := actor(r)
	if _, err := s.db.Exec(r.Context(), `INSERT INTO accepted_vulnerabilities(cve, reason, created_by) VALUES ($1,$2,$3)
		ON CONFLICT (cve) DO UPDATE SET reason=EXCLUDED.reason, created_by=EXCLUDED.created_by, created_at=now()`, cve, in.Reason, a.Username); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, a, "vulnerability.accepted", "vulnerability", cve, cve, map[string]string{"reason": in.Reason})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// DELETE /api/vulnerabilities/{cve}/accept
func (s *Server) unacceptVuln(w http.ResponseWriter, r *http.Request) error {
	cve := r.PathValue("cve")
	tag, err := s.db.Exec(r.Context(), `DELETE FROM accepted_vulnerabilities WHERE cve=$1`, cve)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		audit.Log(r.Context(), s.db, actor(r), "vulnerability.unaccepted", "vulnerability", cve, cve, nil)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
