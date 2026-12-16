package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"netventory/internal/audit"
	"netventory/internal/engine"
)

// Attack surface management: admins mark addresses, names, wildcards and
// subnets as targets; agent_asm sources (netventory-vulnscan) scan them.

const maxASMRows = 2000

// ---------------------------------------------------------------- overview

type asmSource struct {
	ID          string     `json:"id" db:"id"`
	Name        string     `json:"name" db:"name"`
	Enabled     bool       `json:"enabled" db:"enabled"`
	View        string     `json:"view" db:"view"` // internal or external
	AgentID     string     `json:"agent_id" db:"agent_id"`
	AgentName   string     `json:"agent_name" db:"agent_name"`
	AgentOnline bool       `json:"agent_online" db:"agent_online"`
	Version     string     `json:"agent_version" db:"agent_version"`
	Supported   bool       `json:"supported" db:"supported"` // the scanner can run attack surface scans
	ScanAllow   []string   `json:"scan_allow" db:"scan_allow"`
	LastRunAt   *time.Time `json:"last_run_at" db:"last_run_at"`
	LastError   string     `json:"last_error" db:"last_error"`
	// A scan was requested and has not reported its end yet. The scanner
	// answers the job at once and scans for up to 6 hours afterwards.
	Queued bool `json:"queued" db:"queued"`
}

const asmSourceSelect = `SELECT c.id::text AS id, c.name, c.enabled AND a.enabled AS enabled,
	CASE WHEN c.config->'options'->>'view'='external' THEN 'external' ELSE 'internal' END AS view,
	a.id::text AS agent_id, a.name AS agent_name, a.version AS agent_version, 'asm' = ANY(a.capabilities) AS supported, coalesce(a.scan_allow::text[], '{}') AS scan_allow,
	COALESCE(a.enabled AND a.last_seen_at > now() - make_interval(secs => a.poll_interval * 3), false) AS agent_online,
	c.last_inventory_at AS last_run_at, c.last_error,
	EXISTS(SELECT 1 FROM agent_jobs j WHERE j.connector_id=c.id AND j.type='run' AND (j.state IN ('pending','running')
		OR j.state='done' AND j.finished_at > now() - interval '7 hours' AND j.finished_at > coalesce(c.last_inventory_at, '-infinity'))) AS queued
	FROM connectors c JOIN agents a ON a.id=c.agent_id WHERE c.kind='agent_asm' ORDER BY c.name`

func (s *Server) asmSources(ctx context.Context) ([]asmSource, error) {
	return list[asmSource](ctx, s.db, asmSourceSelect)
}

// asmOpenVulns lists the findings of attack surface scans that nobody accepted.
const asmOpenVulns = `SELECT v.*, h.value AS host FROM vulnerabilities v JOIN asm_hosts h ON h.source_record_id=v.source_record_id
	WHERE NOT EXISTS(SELECT 1 FROM accepted_vulnerabilities x WHERE x.cve=v.cve)`

type asmCounts struct {
	Targets  int   `json:"targets" db:"targets"`
	Hosts    int   `json:"hosts" db:"hosts"`
	Open     int   `json:"hosts_open" db:"hosts_open"`
	Services int   `json:"services" db:"services"`
	Risky    int   `json:"risky" db:"risky"`
	Software int   `json:"software" db:"software"`
	Vulns    []int `json:"vulns" db:"vulns"` // critical, high, medium, low
	Changes  int   `json:"changes" db:"changes"`
}

// GET /api/asm – key figures, sources and the number of open alerts.
func (s *Server) asmSummary(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	// Two scanners (inside and outside) may see the same host: count it once.
	c, err := one[asmCounts](ctx, s.db, `SELECT
		(SELECT count(*) FROM asm_targets WHERE NOT excluded)::int AS targets,
		(SELECT count(DISTINCT value) FROM asm_hosts)::int AS hosts,
		(SELECT count(DISTINCT h.value) FROM asm_hosts h JOIN asm_services s ON s.source_record_id=h.source_record_id AND s.closed_at IS NULL)::int AS hosts_open,
		(SELECT count(DISTINCT (h.value, s.port)) FROM asm_hosts h JOIN asm_services s ON s.source_record_id=h.source_record_id AND s.closed_at IS NULL)::int AS services,
		(SELECT count(DISTINCT (h.value, s.port)) FROM asm_hosts h JOIN asm_services s ON s.source_record_id=h.source_record_id AND s.closed_at IS NULL
			WHERE asm_risky_port(s.port) IS NOT NULL)::int AS risky,
		(SELECT count(DISTINCT name) FROM asm_facts WHERE kind='software')::int AS software,
		(SELECT count(*) FROM asm_events WHERE at > now() - interval '7 days')::int AS changes,
		(SELECT ARRAY[count(DISTINCT (cve, target)) FILTER (WHERE severity='critical'), count(DISTINCT (cve, target)) FILTER (WHERE severity='high'),
			count(DISTINCT (cve, target)) FILTER (WHERE severity='medium'), count(DISTINCT (cve, target)) FILTER (WHERE severity='low')]::int[] FROM (`+asmOpenVulns+`) v) AS vulns`)
	if err != nil {
		return err
	}
	sources, err := s.asmSources(ctx)
	if err != nil {
		return err
	}
	alerts := map[string]int{"crit": 0, "warn": 0}
	issues, _, err := s.loadAlerts(ctx, s.loadSettings(r), alertFilter{limit: 1, prefix: "asm_"})
	if err != nil {
		return err
	}
	for _, i := range issues {
		alerts[i.Severity] += i.Count
	}
	writeJSON(w, 200, map[string]any{"counts": c, "sources": sources, "alerts": alerts})
	return nil
}

// ------------------------------------------------------------------- hosts

type asmHostRow struct {
	ID            string          `json:"id" db:"id"`
	Key           string          `json:"key" db:"key"`
	Kind          string          `json:"kind" db:"kind"`
	Value         string          `json:"value" db:"value"`
	Resolved      []string        `json:"resolved" db:"resolved"`
	State         string          `json:"state" db:"state"`
	Detail        string          `json:"detail" db:"detail"`
	ScannedAt     *time.Time      `json:"scanned_at" db:"scanned_at"`
	VulnScannedAt *time.Time      `json:"vuln_scanned_at" db:"vuln_scanned_at"`
	FirstSeenAt   time.Time       `json:"first_seen_at" db:"first_seen_at"`
	SourceID      string          `json:"source_id" db:"source_id"`
	SourceName    string          `json:"source_name" db:"source_name"`
	View          string          `json:"view" db:"view"`
	AssetID       *string         `json:"asset_id" db:"asset_id"`
	AssetName     *string         `json:"asset_name" db:"asset_name"`
	AssetType     *string         `json:"asset_type" db:"asset_type"`
	Ports         json.RawMessage `json:"ports" db:"ports"` // [{port, name, tls, risk}]
	Software      []string        `json:"software" db:"software"`
	Vulns         []int           `json:"vulns" db:"vulns"`
}

const asmHostSelect = `SELECT sr.id::text AS id, sr.external_id AS key, h.kind, h.value, h.resolved, h.state, h.detail, h.scanned_at, h.vuln_scanned_at,
	sr.first_seen_at, c.id::text AS source_id, c.name AS source_name,
	CASE WHEN c.config->'options'->>'view'='external' THEN 'external' ELSE 'internal' END AS view,
	a.id::text AS asset_id, a.name AS asset_name, a.type AS asset_type,
	coalesce((SELECT jsonb_agg(jsonb_build_object('port', s.port, 'name', s.name, 'tls', s.tls, 'risk', asm_risky_port(s.port)) ORDER BY s.port)
		FROM asm_services s WHERE s.source_record_id=h.source_record_id AND s.closed_at IS NULL), '[]'::jsonb) AS ports,
	coalesce((SELECT array_agg(DISTINCT btrim(f.name || ' ' || f.value)) FROM asm_facts f JOIN asm_services s ON s.id=f.service_id
		WHERE s.source_record_id=h.source_record_id AND f.kind='software'), '{}')::text[] AS software,
	(SELECT ARRAY[count(DISTINCT (v.cve, v.target)) FILTER (WHERE v.severity='critical'), count(DISTINCT (v.cve, v.target)) FILTER (WHERE v.severity='high'),
		count(DISTINCT (v.cve, v.target)) FILTER (WHERE v.severity='medium'), count(DISTINCT (v.cve, v.target)) FILTER (WHERE v.severity='low')]::int[]
		FROM (` + asmOpenVulns + `) v WHERE v.source_record_id=h.source_record_id) AS vulns
	FROM asm_hosts h JOIN source_records sr ON sr.id=h.source_record_id JOIN connectors c ON c.id=sr.connector_id LEFT JOIN assets a ON a.id=sr.asset_id`

// GET /api/asm/hosts?q=&source=&state=open|silent|uncovered&port=&vulns=1&asset=
func (s *Server) asmHosts(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	port := 0
	if v := q.Get("port"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return errBad("invalid_value", "port must be a number between 1 and 65535")
		}
		port = n
	}
	rows, err := list[asmHostRow](r.Context(), s.db, `SELECT * FROM (`+asmHostSelect+`) x WHERE
			($1::text='' OR x.value ILIKE '%'||$1||'%' OR x.asset_name ILIKE '%'||$1||'%' OR array_to_string(x.resolved, ' ') ILIKE '%'||$1||'%'
				OR array_to_string(x.software, ' ') ILIKE '%'||$1||'%'
				OR EXISTS(SELECT 1 FROM asm_facts f JOIN asm_services s ON s.id=f.service_id WHERE s.source_record_id=x.id::uuid AND (f.name ILIKE '%'||$1||'%' OR f.value ILIKE '%'||$1||'%'))
				OR EXISTS(SELECT 1 FROM vulnerabilities v WHERE v.source_record_id=x.id::uuid AND v.cve ILIKE '%'||$1||'%'))
			AND ($2::text='' OR x.source_id=$2)
			AND ($3::text='' OR ($3='open' AND x.ports<>'[]'::jsonb) OR ($3='silent' AND x.state IN ('ok','unreachable') AND x.ports='[]'::jsonb)
				OR ($3='uncovered' AND x.state NOT IN ('ok','unreachable')))
			AND ($4::int=0 OR EXISTS(SELECT 1 FROM asm_services s WHERE s.source_record_id=x.id::uuid AND s.port=$4 AND s.closed_at IS NULL))
			AND (NOT $5::boolean OR x.vulns<>'{0,0,0,0}')
			AND ($6::text='' OR x.asset_id=$6)
		ORDER BY x.vulns[1] DESC, x.vulns[2] DESC, jsonb_array_length(x.ports) DESC, x.kind, x.value, x.source_name LIMIT $7`,
		escapeLike(strings.TrimSpace(q.Get("q"))), q.Get("source"), q.Get("state"), port, q.Get("vulns") == "1", q.Get("asset"), maxASMRows)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": rows})
	return nil
}

type asmServiceRow struct {
	ID          string          `json:"id" db:"id"`
	Port        int             `json:"port" db:"port"`
	Name        string          `json:"name" db:"name"`
	TLS         bool            `json:"tls" db:"tls"`
	Title       string          `json:"title" db:"title"`
	HTTPStatus  *int            `json:"http_status" db:"http_status"`
	Redirect    string          `json:"redirect" db:"redirect"`
	Risk        *string         `json:"risk" db:"risk"`
	ClosedAt    *time.Time      `json:"closed_at" db:"closed_at"`
	FirstSeenAt time.Time       `json:"first_seen_at" db:"first_seen_at"`
	LastSeenAt  time.Time       `json:"last_seen_at" db:"last_seen_at"`
	Facts       json.RawMessage `json:"facts" db:"facts"` // [{kind, name, value, first_seen_at, changed_at}]
}

// GET /api/asm/hosts/{id} – everything known about one scanned address or name.
func (s *Server) asmHost(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id := r.PathValue("id")
	h, err := one[asmHostRow](ctx, s.db, asmHostSelect+` WHERE sr.id=$1::uuid`, id)
	if err != nil {
		return err
	}
	services, err := list[asmServiceRow](ctx, s.db, `SELECT s.id::text AS id, s.port, s.name, s.tls, s.title, s.http_status, s.redirect, asm_risky_port(s.port) AS risk,
			s.closed_at, s.first_seen_at, s.last_seen_at,
			coalesce((SELECT jsonb_agg(jsonb_build_object('kind', f.kind, 'name', f.name, 'value', f.value, 'first_seen_at', f.first_seen_at, 'changed_at', f.changed_at)
				ORDER BY f.kind, f.name) FROM asm_facts f WHERE f.service_id=s.id), '[]'::jsonb) AS facts
		FROM asm_services s WHERE s.source_record_id=$1::uuid ORDER BY (s.closed_at IS NOT NULL), s.port`, id)
	if err != nil {
		return err
	}
	vulns, err := list[asmVulnRow](ctx, s.db, asmVulnSelect+` WHERE v.source_record_id=$1::uuid
		ORDER BY accepted, array_position(`+sevRank+`, v.severity) DESC, v.cvss DESC NULLS LAST, v.cve`, id)
	if err != nil {
		return err
	}
	events, err := list[asmEventRow](ctx, s.db, asmEventSelect+` WHERE x.source_record_id=$1::uuid ORDER BY x.id DESC LIMIT 200`, id)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"host": h, "services": services, "vulns": vulns, "events": events})
	return nil
}

// ---------------------------------------------- ports, software, findings

type asmPortRow struct {
	Port  int             `json:"port" db:"port"`
	Names []string        `json:"names" db:"names"`
	Risk  *string         `json:"risk" db:"risk"`
	Count int             `json:"count" db:"count"`
	Hosts json.RawMessage `json:"hosts" db:"hosts"` // first 50: [{id, value, asset}]
}

// GET /api/asm/services – open ports with the hosts behind them.
func (s *Server) asmServices(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[asmPortRow](r.Context(), s.db, `SELECT port, array_remove(array_agg(DISTINCT name), '') AS names, asm_risky_port(port) AS risk, count(*)::int AS count,
			coalesce(jsonb_agg(jsonb_build_object('id', id, 'value', value, 'asset', asset) ORDER BY value) FILTER (WHERE n<=50), '[]'::jsonb) AS hosts
		FROM (SELECT d.*, row_number() OVER (PARTITION BY port ORDER BY value) AS n FROM (
			SELECT DISTINCT ON (s.port, h.value) s.port, s.name, h.value, sr.id::text AS id, a.name AS asset
			FROM asm_services s JOIN asm_hosts h ON h.source_record_id=s.source_record_id JOIN source_records sr ON sr.id=h.source_record_id
			LEFT JOIN assets a ON a.id=sr.asset_id WHERE s.closed_at IS NULL ORDER BY s.port, h.value, sr.id) d) x
		GROUP BY port ORDER BY (asm_risky_port(port) IS NULL), count(*) DESC, port`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": rows})
	return nil
}

type asmFactRow struct {
	Kind      string          `json:"kind" db:"kind"`
	Name      string          `json:"name" db:"name"`
	Value     string          `json:"value" db:"value"`
	Count     int             `json:"count" db:"count"`
	ChangedAt time.Time       `json:"changed_at" db:"changed_at"`
	Hosts     json.RawMessage `json:"hosts" db:"hosts"` // first 20: [{id, value, port}]
}

var asmFactKinds = []string{"software", "header", "cookie", "banner", "tls", "cert"}

// GET /api/asm/facts?kind=software&q= – what the scans could read, grouped by
// name and value.
func (s *Server) asmFacts(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	kind := q.Get("kind")
	if !slices.Contains(asmFactKinds, kind) {
		return errBad("invalid_value", "kind must be one of "+strings.Join(asmFactKinds, ", "))
	}
	rows, err := list[asmFactRow](r.Context(), s.db, `SELECT kind, name, value, count(*)::int AS count, max(changed_at) AS changed_at,
			coalesce(jsonb_agg(jsonb_build_object('id', id, 'value', host, 'port', port) ORDER BY host, port) FILTER (WHERE n<=20), '[]'::jsonb) AS hosts
		FROM (SELECT d.*, row_number() OVER (PARTITION BY kind, name, value ORDER BY host, port) AS n FROM (
			SELECT DISTINCT ON (f.kind, f.name, f.value, h.value, s.port) f.kind, f.name, f.value, f.changed_at, h.value AS host, s.port, h.source_record_id::text AS id
			FROM asm_facts f JOIN asm_services s ON s.id=f.service_id JOIN asm_hosts h ON h.source_record_id=s.source_record_id
			WHERE f.kind=$1 AND ($2::text='' OR f.name ILIKE '%'||$2||'%' OR f.value ILIKE '%'||$2||'%' OR h.value ILIKE '%'||$2||'%')
			ORDER BY f.kind, f.name, f.value, h.value, s.port, h.source_record_id) d) x
		GROUP BY kind, name, value ORDER BY lower(name), value LIMIT $3`, kind, escapeLike(strings.TrimSpace(q.Get("q"))), maxASMRows)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": rows})
	return nil
}

type asmCertRow struct {
	HostID     string  `json:"host_id" db:"host_id"`
	Host       string  `json:"host" db:"host"`
	Port       int     `json:"port" db:"port"`
	Version    string  `json:"version" db:"version"` // best TLS version
	Legacy     string  `json:"legacy" db:"legacy"`   // outdated version it still accepts
	Subject    string  `json:"subject" db:"subject"`
	Issuer     string  `json:"issuer" db:"issuer"`
	Names      string  `json:"names" db:"names"`
	SelfSigned bool    `json:"self_signed" db:"self_signed"`
	NotAfter   *string `json:"not_after" db:"not_after"`
}

// GET /api/asm/certs – TLS services with their certificate, soonest expiry first.
func (s *Server) asmCerts(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[asmCertRow](r.Context(), s.db, `SELECT * FROM (SELECT DISTINCT ON (h.value, s.port) h.source_record_id::text AS host_id, h.value AS host, s.port,
			coalesce(f.v->>'tls.version', '') AS version, coalesce(f.v->>'tls.legacy', '') AS legacy, coalesce(f.v->>'cert.subject', '') AS subject,
			coalesce(f.v->>'cert.issuer', '') AS issuer, coalesce(f.v->>'cert.names', '') AS names, f.v ? 'cert.self_signed' AS self_signed, f.v->>'cert.not_after' AS not_after
		FROM asm_services s JOIN asm_hosts h ON h.source_record_id=s.source_record_id
		JOIN LATERAL (SELECT jsonb_object_agg(x.kind || '.' || x.name, x.value) AS v FROM asm_facts x WHERE x.service_id=s.id AND x.kind IN ('tls','cert')) f ON true
		WHERE s.closed_at IS NULL AND s.tls ORDER BY h.value, s.port, h.source_record_id) d ORDER BY not_after NULLS LAST, host, port LIMIT $1`, maxASMRows)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": rows})
	return nil
}

type asmVulnRow struct {
	HostID      string    `json:"host_id" db:"host_id"`
	Host        string    `json:"host" db:"host"`
	SourceName  string    `json:"source_name" db:"source_name"`
	AssetID     *string   `json:"asset_id" db:"asset_id"`
	AssetName   *string   `json:"asset_name" db:"asset_name"`
	AssetType   *string   `json:"asset_type" db:"asset_type"`
	CVE         string    `json:"cve" db:"cve"`
	Severity    string    `json:"severity" db:"severity"`
	CVSS        *float32  `json:"cvss" db:"cvss"`
	Title       string    `json:"title" db:"title"`
	Target      string    `json:"target" db:"target"`
	FirstSeenAt time.Time `json:"first_seen_at" db:"first_seen_at"`
	Accepted    bool      `json:"accepted" db:"accepted"`
}

const asmVulnSelect = `SELECT h.source_record_id::text AS host_id, h.value AS host, c.name AS source_name, a.id::text AS asset_id, a.name AS asset_name, a.type AS asset_type,
	v.cve, v.severity, v.cvss, v.title, v.target, v.first_seen_at, EXISTS(SELECT 1 FROM accepted_vulnerabilities x WHERE x.cve=v.cve) AS accepted
	FROM vulnerabilities v JOIN asm_hosts h ON h.source_record_id=v.source_record_id JOIN source_records sr ON sr.id=h.source_record_id
	JOIN connectors c ON c.id=sr.connector_id LEFT JOIN assets a ON a.id=sr.asset_id`

// GET /api/asm/vulnerabilities?q=&severity= – findings of attack surface scans,
// also on hosts that are not in the inventory.
func (s *Server) asmVulns(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	sev := []string{}
	if v := q.Get("severity"); v != "" {
		sev = strings.Split(v, ",")
	}
	rows, err := list[asmVulnRow](r.Context(), s.db, asmVulnSelect+` WHERE ($1::text='' OR v.cve ILIKE '%'||$1||'%' OR v.title ILIKE '%'||$1||'%'
			OR v.target ILIKE '%'||$1||'%' OR a.name ILIKE '%'||$1||'%') AND (cardinality($2::text[])=0 OR v.severity = ANY($2))
		ORDER BY accepted, array_position(`+sevRank+`, v.severity) DESC, v.cvss DESC NULLS LAST, v.cve, h.value LIMIT $3`,
		escapeLike(strings.TrimSpace(q.Get("q"))), sev, maxASMRows)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": rows})
	return nil
}

// ------------------------------------------------------------------ events

type asmEventRow struct {
	ID         int64      `json:"id" db:"id"`
	At         time.Time  `json:"at" db:"at"`
	Code       string     `json:"code" db:"code"`
	Severity   string     `json:"severity" db:"severity"`
	Port       *int       `json:"port" db:"port"`
	Subject    string     `json:"subject" db:"subject"`
	OldValue   string     `json:"old_value" db:"old_value"`
	NewValue   string     `json:"new_value" db:"new_value"`
	ResolvedAt *time.Time `json:"resolved_at" db:"resolved_at"`
	DoneAt     *time.Time `json:"done_at" db:"done_at"`
	DoneBy     string     `json:"done_by" db:"done_by"`
	DoneNote   string     `json:"done_note" db:"done_note"`
	HostID     string     `json:"host_id" db:"host_id"`
	Host       string     `json:"host" db:"host"`
	SourceName string     `json:"source_name" db:"source_name"`
	AssetID    *string    `json:"asset_id" db:"asset_id"`
	AssetName  *string    `json:"asset_name" db:"asset_name"`
}

const asmEventSelect = `SELECT x.id, x.at, x.code, x.severity, x.port, x.subject, x.old_value, x.new_value, x.resolved_at, x.done_at, x.done_by, x.done_note,
	h.source_record_id::text AS host_id, h.value AS host, c.name AS source_name, a.id::text AS asset_id, a.name AS asset_name
	FROM asm_events x JOIN asm_hosts h ON h.source_record_id=x.source_record_id JOIN source_records sr ON sr.id=h.source_record_id
	JOIN connectors c ON c.id=sr.connector_id LEFT JOIN assets a ON a.id=sr.asset_id`

// GET /api/asm/events?q=&before=<id> – history of changes, newest first.
func (s *Server) asmEvents(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	var before int64
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			return errBad("invalid_value", "before must be an event id")
		}
		before = n
	}
	rows, err := list[asmEventRow](r.Context(), s.db, asmEventSelect+` WHERE ($1::bigint=0 OR x.id<$1)
			AND ($2::text='' OR h.value ILIKE '%'||$2||'%' OR a.name ILIKE '%'||$2||'%' OR x.subject ILIKE '%'||$2||'%' OR x.old_value ILIKE '%'||$2||'%' OR x.new_value ILIKE '%'||$2||'%')
		ORDER BY x.id DESC LIMIT 200`, before, escapeLike(strings.TrimSpace(q.Get("q"))))
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": rows})
	return nil
}

// POST /api/asm/events/{id}/done {"note": ""} – the change was checked. The
// next change raises a new alert.
func (s *Server) asmEventDone(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Note string `json:"note"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	in.Note = strings.TrimSpace(in.Note)
	if len(in.Note) > 1000 {
		return errBad("invalid_value", "note: at most 1000 characters")
	}
	a := actor(r)
	return s.asmEventUpdate(w, r, "asm.event_done", `UPDATE asm_events x SET done_at=now(), done_by=$2, done_note=$3 FROM asm_hosts h
		WHERE x.id=$1::bigint AND h.source_record_id=x.source_record_id RETURNING x.code || ': ' || h.value`, a.Username, in.Note)
}

// DELETE /api/asm/events/{id}/done – opens the alert again.
func (s *Server) asmEventReopen(w http.ResponseWriter, r *http.Request) error {
	return s.asmEventUpdate(w, r, "asm.event_reopened", `UPDATE asm_events x SET done_at=NULL, done_by='', done_note='' FROM asm_hosts h
		WHERE x.id=$1::bigint AND h.source_record_id=x.source_record_id RETURNING x.code || ': ' || h.value`)
}

func (s *Server) asmEventUpdate(w http.ResponseWriter, r *http.Request, action, stmt string, args ...any) error {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return errNotFound()
	}
	var label string
	if err := s.db.QueryRow(r.Context(), stmt, append([]any{id}, args...)...).Scan(&label); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), action, "asm_event", strconv.FormatInt(id, 10), label, nil)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

// ----------------------------------------------------------------- targets

// Coverage of a target by one source.
const (
	asmCovered    = "ok"         // scanned
	asmPartial    = "partial"    // only some of its addresses or names
	asmOutside    = "outside"    // outside NV_SCAN_ALLOW of the scanner
	asmUnresolved = "unresolved" // the scanner cannot resolve the name
	asmNever      = "never"      // not scanned yet
	asmFailed     = "error"
	asmEmpty      = "empty" // nothing to scan: no name or address is known
)

type asmCoverage struct {
	SourceID  string     `json:"source_id"`
	State     string     `json:"state"`
	ScannedAt *time.Time `json:"scanned_at"`
}

type asmTargetRow struct {
	ID          string        `json:"id" db:"id"`
	Kind        string        `json:"kind" db:"kind"`
	Value       string        `json:"value" db:"value"`
	PrefixID    *string       `json:"prefix_id" db:"prefix_id"`
	Description string        `json:"description" db:"description"`
	Excluded    bool          `json:"excluded" db:"excluded"`
	Note        string        `json:"note" db:"note"`
	CreatedBy   string        `json:"created_by" db:"created_by"`
	CreatedAt   time.Time     `json:"created_at" db:"created_at"`
	Keys        int           `json:"keys" db:"-"`       // addresses and names it stands for
	EveryIP     bool          `json:"every_ip" db:"-"`   // subnet scanned address by address
	Hosts       int           `json:"hosts_open" db:"-"` // of them with open ports
	Coverage    []asmCoverage `json:"coverage" db:"-"`
}

type asmHostState struct {
	Key       string     `db:"key"`
	SourceID  string     `db:"source_id"`
	State     string     `db:"state"`
	ScannedAt *time.Time `db:"scanned_at"`
	Open      bool       `db:"open"`
}

// GET /api/asm/targets – the marked targets with their coverage per source.
func (s *Server) asmTargets(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	rows, err := list[asmTargetRow](ctx, s.db, `SELECT t.id::text AS id, t.kind, coalesce(p.cidr::text, t.value) AS value, t.prefix_id::text AS prefix_id,
			coalesce(p.description,'') AS description, t.excluded, t.note, t.created_by, t.created_at
		FROM asm_targets t LEFT JOIN prefixes p ON p.id=t.prefix_id ORDER BY t.excluded, t.kind, p.cidr, t.value`)
	if err != nil {
		return err
	}
	sc, err := engine.ResolveASM(ctx, s.db)
	if err != nil {
		return err
	}
	sources, err := s.asmSources(ctx)
	if err != nil {
		return err
	}
	states, err := list[asmHostState](ctx, s.db, `SELECT sr.external_id AS key, sr.connector_id::text AS source_id, h.state, h.scanned_at,
			EXISTS(SELECT 1 FROM asm_services s WHERE s.source_record_id=h.source_record_id AND s.closed_at IS NULL) AS open
		FROM asm_hosts h JOIN source_records sr ON sr.id=h.source_record_id
		UNION ALL SELECT 'net:' || cidr::text, connector_id::text, CASE state WHEN 'ok' THEN 'ok' ELSE state END, scanned_at, false FROM asm_nets`)
	if err != nil {
		return err
	}
	byKey := map[string]map[string]asmHostState{}
	for _, h := range states {
		if byKey[h.Key] == nil {
			byKey[h.Key] = map[string]asmHostState{}
		}
		byKey[h.Key][h.SourceID] = h
	}
	for i := range rows {
		t := &rows[i]
		t.Coverage = []asmCoverage{}
		if t.Excluded {
			continue
		}
		keys := sc.Marks[t.ID]
		t.Keys = len(keys)
		open := map[string]bool{}
		for _, k := range keys {
			if cidr, ok := strings.CutPrefix(k, "net:"); ok {
				p, err := netip.ParsePrefix(cidr)
				if err != nil {
					continue
				}
				t.EveryIP, t.Keys = true, 1<<(32-p.Bits())
				for hk, m := range byKey {
					a, err := netip.ParseAddr(strings.TrimPrefix(hk, "ip:"))
					if err == nil && p.Contains(a) && anyOpen(m) {
						open[hk] = true
					}
				}
			} else if anyOpen(byKey[k]) {
				open[k] = true
			}
		}
		t.Hosts = len(open)
		for _, src := range sources {
			if src.Enabled && src.Supported {
				t.Coverage = append(t.Coverage, coverage(src, keys, byKey))
			}
		}
	}
	suggested, err := s.asmSuggestions(ctx, sc)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": rows, "sources": sources, "truncated": sc.Truncated, "suggested": suggested})
	return nil
}

func anyOpen(m map[string]asmHostState) bool {
	for _, h := range m {
		if h.Open {
			return true
		}
	}
	return false
}

// coverage sums up how far one source covers the keys of a target. Without a
// scan result it predicts from the boundary the scanner reported.
func coverage(src asmSource, keys []string, states map[string]map[string]asmHostState) asmCoverage {
	c := asmCoverage{SourceID: src.ID, State: asmEmpty}
	n := map[string]int{}
	for _, k := range keys {
		st := predictCoverage(src.ScanAllow, k)
		if h, ok := states[k][src.ID]; ok && st != asmOutside {
			switch h.State {
			case "ok", "unreachable":
				st = asmCovered
			case "partial":
				st = asmPartial
			case "outside", "unresolved":
				st = h.State
			case "excluded":
				continue
			default:
				st = asmFailed
			}
			if strings.HasPrefix(k, "net:") && h.ScannedAt == nil && st != asmOutside {
				st = asmNever
			}
			if h.ScannedAt != nil && (c.ScannedAt == nil || h.ScannedAt.After(*c.ScannedAt)) {
				c.ScannedAt = h.ScannedAt
			}
		}
		n[st]++
	}
	for st, count := range n {
		if len(n) == 1 {
			c.State = st
		} else if count > 0 && (st == asmCovered || st == asmPartial) {
			c.State = asmPartial
		}
	}
	if len(n) > 1 && c.State == asmEmpty {
		for _, st := range []string{asmNever, asmFailed, asmUnresolved, asmOutside} {
			if n[st] > 0 {
				c.State = st
				break
			}
		}
	}
	return c
}

// predictCoverage compares a key with the boundary a scanner reported. Names
// are only known after the scanner resolved them.
func predictCoverage(allow []string, key string) string {
	kind, v, _ := strings.Cut(key, ":")
	if len(allow) == 0 || kind == "dns" {
		return asmNever
	}
	if kind == "ip" {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return asmNever
		}
		v = netip.PrefixFrom(a, a.BitLen()).String()
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return asmNever
	}
	overlap := false
	for _, s := range allow {
		al, err := netip.ParsePrefix(s)
		if err != nil {
			continue
		}
		if al.Bits() <= p.Bits() && al.Contains(p.Addr()) {
			return asmNever
		}
		overlap = overlap || al.Overlaps(p)
	}
	if overlap {
		return asmNever // partly inside: the scan tells
	}
	return asmOutside
}

type asmSuggestion struct {
	Name   string `json:"name"`
	SeenOn string `json:"seen_on"`
}

// asmSuggestions lists names from certificates of scanned hosts that match a
// marked wildcard but are not scanned. They are only suggested: a certificate
// is no proof that a name belongs to the attack surface.
func (s *Server) asmSuggestions(ctx context.Context, sc *engine.ASMScope) ([]asmSuggestion, error) {
	marks, err := engine.ASMMarks(ctx, s.db)
	if err != nil {
		return nil, err
	}
	out := []asmSuggestion{}
	type certNames struct {
		Names string `db:"names"`
		Host  string `db:"host"`
	}
	rows, err := list[certNames](ctx, s.db, `SELECT f.value AS names, min(h.value) AS host FROM asm_facts f JOIN asm_services s ON s.id=f.service_id
		JOIN asm_hosts h ON h.source_record_id=s.source_record_id WHERE f.kind='cert' AND f.name='names' GROUP BY f.value ORDER BY 2 LIMIT 5000`)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, c := range rows {
		for _, n := range strings.Split(c.Names, ", ") {
			n = engine.NormASMName(n)
			if n == "" || seen[n] || sc.Contains("dns:"+n) || len(out) >= 200 {
				continue
			}
			seen[n] = true
			match, blocked := false, false
			for _, m := range marks {
				hit := m.Kind == "dns" && m.Value == n || m.Kind == "wildcard" && engine.MatchWildcard(m.Value, n)
				match = match || hit && !m.Excluded
				blocked = blocked || hit && m.Excluded
			}
			if match && !blocked {
				out = append(out, asmSuggestion{Name: n, SeenOn: c.Host})
			}
		}
	}
	return out, nil
}

type asmTargetInput struct {
	Kind     string `json:"kind"`
	Value    string `json:"value"`
	PrefixID string `json:"prefix_id"`
	Excluded bool   `json:"excluded"`
	Note     string `json:"note"`
	// Scan starts a scan of the new target right away (default: yes).
	Scan *bool `json:"scan"`
}

// normalize validates the input and detects the kind of a free-text value.
func (in *asmTargetInput) normalize() error {
	in.Value, in.Note = strings.TrimSpace(in.Value), strings.TrimSpace(in.Note)
	if len(in.Note) > 500 {
		return errBad("invalid_value", "note: at most 500 characters")
	}
	if in.PrefixID != "" {
		if !uuidRe.MatchString(in.PrefixID) {
			return errBad("prefix_not_found", "subnet not found")
		}
		in.Kind, in.Value = "prefix", ""
		return nil
	}
	if a, err := netip.ParseAddr(in.Value); err == nil {
		if a = a.Unmap(); a.Zone() != "" || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			return errBad("asm_address", "this address cannot be scanned")
		}
		in.Kind, in.Value = "ip", a.String()
		return nil
	}
	if strings.Contains(in.Value, "/") {
		return errBad("asm_prefix", "subnets are marked by choosing them from the IPAM")
	}
	if rest, ok := strings.CutPrefix(in.Value, "*."); ok {
		n := engine.NormASMName(rest)
		if n == "" {
			return errBad("asm_name", "a wildcard looks like *.example.com")
		}
		in.Kind, in.Value = "wildcard", "*."+n
		return nil
	}
	n := engine.NormASMName(in.Value)
	if n == "" {
		return errBad("asm_name", "enter an IP address, a name like app.example.com or a wildcard like *.example.com")
	}
	in.Kind, in.Value = "dns", n
	return nil
}

type asmPreview struct {
	Kind     string                `json:"kind"`
	Value    string                `json:"value"`
	Names    []engine.ASMKnownName `json:"names"`    // wildcard: the names it stands for now
	Count    int                   `json:"count"`    // addresses or names that would be scanned
	EveryIP  bool                  `json:"every_ip"` // subnet: every address, not only known ones
	Exists   bool                  `json:"exists"`
	Coverage []asmCoverage         `json:"coverage"`
}

// GET /api/asm/targets/preview?value=*.example.com|prefix_id= – what marking
// this target would scan.
func (s *Server) asmPreviewTarget(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	in := asmTargetInput{Value: r.URL.Query().Get("value"), PrefixID: r.URL.Query().Get("prefix_id")}
	if err := in.normalize(); err != nil {
		return err
	}
	out := asmPreview{Kind: in.Kind, Value: in.Value, Names: []engine.ASMKnownName{}, Coverage: []asmCoverage{}}
	keys := []string{}
	switch in.Kind {
	case "wildcard":
		names, err := engine.ASMKnownNames(ctx, s.db)
		if err != nil {
			return err
		}
		for _, n := range names {
			if engine.MatchWildcard(in.Value, n.Name) {
				out.Names = append(out.Names, n)
				keys = append(keys, "dns:"+n.Name)
			}
		}
		out.Count = len(out.Names)
		out.Names = out.Names[:min(len(out.Names), 500)]
	case "prefix":
		var cidr string
		var known int
		if err := s.db.QueryRow(ctx, `SELECT p.cidr::text, (SELECT count(DISTINCT host(i.address)) FROM ip_addresses i WHERE i.address <<= p.cidr AND i.vrf_id IS NOT DISTINCT FROM p.vrf_id)::int
			FROM prefixes p WHERE p.id=$1::uuid`, in.PrefixID).Scan(&cidr, &known); err != nil {
			return err
		}
		out.Value, out.Count = cidr, known
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return err
		}
		if engine.ASMEveryAddress(p) {
			out.EveryIP, out.Count = true, 1<<(32-p.Bits())
		}
		keys = append(keys, "net:"+cidr)
	default:
		out.Count = 1
		keys = append(keys, in.Kind+":"+in.Value)
	}
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM asm_targets WHERE kind=$1 AND value=$2 AND prefix_id IS NOT DISTINCT FROM $3::uuid)`,
		in.Kind, in.Value, nullable(&in.PrefixID)).Scan(&out.Exists); err != nil {
		return err
	}
	sources, err := s.asmSources(ctx)
	if err != nil {
		return err
	}
	for _, src := range sources {
		if src.Enabled && src.Supported {
			out.Coverage = append(out.Coverage, coverage(src, keys, nil))
		}
	}
	writeJSON(w, 200, out)
	return nil
}

// POST /api/asm/targets – marks a target (admins only: this decides what the
// scanners touch).
func (s *Server) asmAddTarget(w http.ResponseWriter, r *http.Request) error {
	var in asmTargetInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.normalize(); err != nil {
		return err
	}
	ctx := r.Context()
	a := actor(r)
	label := in.Value
	if in.Kind == "prefix" {
		if err := s.db.QueryRow(ctx, `SELECT cidr::text FROM prefixes WHERE id=$1::uuid`, in.PrefixID).Scan(&label); err != nil {
			return err
		}
	}
	var id string
	if err := s.db.QueryRow(ctx, `INSERT INTO asm_targets(kind, value, prefix_id, excluded, note, created_by) VALUES ($1,$2,$3::uuid,$4,$5,$6) RETURNING id::text`,
		in.Kind, in.Value, nullable(&in.PrefixID), in.Excluded, in.Note, a.Username).Scan(&id); err != nil {
		return err
	}
	audit.Log(ctx, s.db, a, "asm.target_added", "asm_target", id, label, map[string]any{"kind": in.Kind, "excluded": in.Excluded, "note": in.Note})
	started := 0
	if in.Excluded {
		if err := s.engine.PruneASM(ctx); err != nil {
			return err
		}
	} else if in.Scan == nil || *in.Scan {
		sc, err := engine.ResolveASM(ctx, s.db)
		if err != nil {
			return err
		}
		if started, err = s.engine.EnqueueASM(ctx, append([]string{}, sc.Marks[id]...)); err != nil {
			return err
		}
	}
	writeJSON(w, 201, map[string]any{"id": id, "scans": started})
	return nil
}

// DELETE /api/asm/targets/{id} – also removes the results that only this
// target brought in.
func (s *Server) asmDeleteTarget(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id := r.PathValue("id")
	var label string
	if err := s.db.QueryRow(ctx, `DELETE FROM asm_targets t WHERE t.id=$1::uuid RETURNING coalesce((SELECT p.cidr::text FROM prefixes p WHERE p.id=t.prefix_id), t.value)`, id).Scan(&label); err != nil {
		return err
	}
	audit.Log(ctx, s.db, actor(r), "asm.target_removed", "asm_target", id, label, nil)
	if err := s.engine.PruneASM(ctx); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// POST /api/asm/scan {"target_id": "", "host_id": ""} – scans marked targets
// now: one target, one host or (both empty) everything.
func (s *Server) asmScan(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		TargetID string `json:"target_id"`
		HostID   string `json:"host_id"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	sc, err := engine.ResolveASM(ctx, s.db)
	if err != nil {
		return err
	}
	var keys []string
	label := "all"
	switch {
	case in.HostID != "":
		if err := s.db.QueryRow(ctx, `SELECT sr.external_id FROM source_records sr JOIN asm_hosts h ON h.source_record_id=sr.id WHERE sr.id=$1::uuid`, in.HostID).Scan(&label); err != nil {
			return err
		}
		if !sc.Contains(label) {
			return errConflict("asm_not_marked", "this host is no longer marked as attack surface")
		}
		keys = []string{label}
	case in.TargetID != "":
		marked, ok := sc.Marks[in.TargetID]
		if !ok {
			return errNotFound()
		}
		if len(marked) == 0 {
			return errConflict("asm_empty", "no address or name is known for this target yet")
		}
		keys, label = marked, fmt.Sprintf("target %s", in.TargetID)
	case len(sc.Targets) == 0:
		return errConflict("asm_empty", "no target is marked yet")
	}
	s.expireAgentJobs(ctx)
	n, err := s.engine.EnqueueASM(ctx, keys)
	if err != nil {
		return err
	}
	if n == 0 {
		return errConflict("asm_no_source", "no enabled attack surface source with a suitable scanner (netventory-vulnscan 0.2.0 or later)")
	}
	audit.Log(ctx, s.db, actor(r), "asm.scan_triggered", "asm_target", in.TargetID, label, nil)
	writeJSON(w, 202, map[string]int{"scans": n})
	return nil
}

// relinks wraps handlers that change which asset owns a name or an address, so
// the attack surface shows the new owner at once.
func (s *Server) relinks(fn handlerFunc) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if err := fn(w, r); err != nil {
			return err
		}
		if err := s.engine.RelinkASM(context.WithoutCancel(r.Context())); err != nil {
			slog.Warn("linking scanned hosts to assets failed", "err", err)
		}
		return nil
	}
}
