package httpapi

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// GET /api/search?q= – one box for IPs, CIDRs, MACs, names, serials.
// notDHCPOnly leaves out assets whose addresses are all dynamic: marked as
// DHCP or inside a DHCP range of their subnet. Such clients come and go, so
// "not seen anymore" is no warning sign for them. Assets without any address
// are kept. Expects the asset as "a".
const notDHCPOnly = `NOT (EXISTS(SELECT 1 FROM ip_addresses i WHERE i.asset_id=a.id)
	AND NOT EXISTS(SELECT 1 FROM ip_addresses i WHERE i.asset_id=a.id AND i.status <> 'dhcp'
		AND NOT EXISTS(SELECT 1 FROM ip_ranges r JOIN prefixes p ON p.id=r.prefix_id
			WHERE r.kind='dhcp' AND p.vrf_id IS NOT DISTINCT FROM i.vrf_id
				AND host(i.address)::inet BETWEEN host(r.start_ip)::inet AND host(r.end_ip)::inet)))`

func (s *Server) search(w http.ResponseWriter, r *http.Request) error {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	type hit struct {
		Kind  string  `json:"kind" db:"kind"`
		ID    string  `json:"id" db:"id"`
		Title string  `json:"title" db:"title"`
		Sub   string  `json:"sub" db:"sub"`
		Extra *string `json:"extra" db:"extra"`
	}
	out := []hit{}
	if q == "" || len(q) > 200 {
		writeJSON(w, 200, out)
		return nil
	}
	ctx := r.Context()
	if a, err := netip.ParseAddr(q); err == nil {
		a = a.Unmap()
		h, err := list[hit](ctx, s.db, `SELECT 'ip' AS kind, coalesce(i.asset_id::text, i.id::text) AS id, host(i.address) AS title,
			coalesce(a.name, i.status) AS sub, a.type AS extra FROM ip_addresses i LEFT JOIN assets a ON a.id=i.asset_id WHERE host(i.address)=$1 LIMIT 20`, a.String())
		if err != nil {
			return err
		}
		out = append(out, h...)
		h, err = list[hit](ctx, s.db, `SELECT 'dns' AS kind, id::text AS id, name AS title, type || ' ' || value AS sub, NULL AS extra
			FROM dns_records WHERE type IN ('A','AAAA') AND value=$1 ORDER BY name LIMIT 10`, a.String())
		if err != nil {
			return err
		}
		out = append(out, h...)
		h, err = list[hit](ctx, s.db, `SELECT 'prefix' AS kind, p.id::text AS id, p.cidr::text AS title, p.description AS sub, vl.vid::text AS extra
			FROM prefixes p LEFT JOIN vlans vl ON vl.id=p.vlan_id WHERE p.cidr >>= $1::inet ORDER BY masklen(p.cidr) DESC LIMIT 5`, a.String())
		if err != nil {
			return err
		}
		out = append(out, h...)
		writeJSON(w, 200, out)
		return nil
	}
	if p, err := netip.ParsePrefix(q); err == nil {
		h, err := list[hit](ctx, s.db, `SELECT 'prefix' AS kind, p.id::text AS id, p.cidr::text AS title, p.description AS sub, vl.vid::text AS extra
			FROM prefixes p LEFT JOIN vlans vl ON vl.id=p.vlan_id WHERE p.cidr <<= $1::cidr OR p.cidr >>= $1::cidr ORDER BY p.cidr LIMIT 20`, p.Masked().String())
		if err != nil {
			return err
		}
		writeJSON(w, 200, append(out, h...))
		return nil
	}
	if mac, err := net.ParseMAC(q); err == nil {
		h, err := list[hit](ctx, s.db, `SELECT 'asset' AS kind, a.id::text AS id, a.name AS title, f.name || ' · ' || f.mac::text AS sub, a.type AS extra
			FROM interfaces f JOIN assets a ON a.id=f.asset_id WHERE f.mac=$1::macaddr LIMIT 20`, mac.String())
		if err != nil {
			return err
		}
		writeJSON(w, 200, append(out, h...))
		return nil
	}
	like := "%" + escapeLike(q) + "%"
	h, err := list[hit](ctx, s.db, `SELECT 'asset' AS kind, a.id::text AS id, a.name AS title,
		concat_ws(' · ', nullif(asset_primary_ip(a.id),''), nullif(a.hostname,''), nullif(a.serial,'')) AS sub, a.type AS extra
		FROM assets a WHERE a.name ILIKE $1 OR a.hostname ILIKE $1 OR a.fqdn ILIKE $1 OR a.serial ILIKE $1 OR a.owner ILIKE $1
		ORDER BY (lower(a.name) = lower($2)) DESC, (a.name ILIKE $2 || '%') DESC, lower(a.name) LIMIT 15`, like, q)
	if err != nil {
		return err
	}
	out = append(out, h...)
	h, err = list[hit](ctx, s.db, `SELECT 'prefix' AS kind, p.id::text AS id, p.cidr::text AS title, p.description AS sub, vl.vid::text AS extra
		FROM prefixes p LEFT JOIN vlans vl ON vl.id=p.vlan_id WHERE p.description ILIKE $1 OR vl.name ILIKE $1 LIMIT 5`, like)
	if err != nil {
		return err
	}
	out = append(out, h...)
	h, err = list[hit](ctx, s.db, `SELECT 'vlan' AS kind, v.id::text AS id, v.vid::text || ' · ' || v.name AS title, v.description AS sub, NULL AS extra
		FROM vlans v WHERE v.name ILIKE $1 OR v.vid::text = $2 LIMIT 5`, like, q)
	if err != nil {
		return err
	}
	out = append(out, h...)
	h, err = list[hit](ctx, s.db, `SELECT 'site' AS kind, id::text AS id, name AS title, kind AS sub, NULL AS extra FROM sites WHERE name ILIKE $1 LIMIT 5`, like)
	if err != nil {
		return err
	}
	out = append(out, h...)
	h, err = list[hit](ctx, s.db, `SELECT 'dns' AS kind, min(id::text) AS id, name AS title, string_agg(type || ' ' || value, ', ' ORDER BY type, value) AS sub, NULL AS extra
		FROM dns_records WHERE name ILIKE $1 GROUP BY name ORDER BY (name ILIKE $2 || '%') DESC, name LIMIT 8`, like, q)
	if err != nil {
		return err
	}
	writeJSON(w, 200, append(out, h...))
	return nil
}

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
	if strings.HasPrefix(code, "ip_") {
		return "x.label"
	}
	return "coalesce(nullif(x.id,''), x.label)"
}

// GET /api/dashboard – counts plus a prioritised "needs attention" list.
func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	st := s.loadSettings(r)
	var counts struct {
		Assets     int `json:"assets"`
		Prefixes   int `json:"prefixes"`
		IPs        int `json:"ips"`
		VLANs      int `json:"vlans"`
		Sites      int `json:"sites"`
		Connectors int `json:"connectors"`
		Candidates int `json:"candidates"`
	}
	if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM assets WHERE status<>'decommissioned'), (SELECT count(*) FROM prefixes),
		(SELECT count(*) FROM ip_addresses), (SELECT count(*) FROM vlans), (SELECT count(*) FROM sites), (SELECT count(*) FROM connectors WHERE enabled),
		(SELECT count(*) FROM merge_candidates WHERE status='open')`).Scan(&counts.Assets, &counts.Prefixes, &counts.IPs, &counts.VLANs, &counts.Sites, &counts.Connectors, &counts.Candidates); err != nil {
		return err
	}
	type kv struct {
		Key   string `json:"key" db:"key"`
		Count int    `json:"count" db:"count"`
	}
	byType, err := list[kv](ctx, s.db, `SELECT type AS key, count(*)::int AS count FROM assets WHERE status<>'decommissioned' GROUP BY type ORDER BY count DESC`)
	if err != nil {
		return err
	}
	byHealth, err := list[kv](ctx, s.db, `SELECT coalesce(asset_health(id),'none') AS key, count(*)::int AS count FROM assets WHERE status<>'decommissioned' GROUP BY 1`)
	if err != nil {
		return err
	}
	issues := []issue{}
	dismissed := map[string]int{}
	if rows, err := list[kv](ctx, s.db, `SELECT code AS key, count(*)::int AS count FROM dismissed_issues GROUP BY code`); err == nil {
		for _, r := range rows {
			dismissed[r.Key] = r.Count
		}
	}
	// Each check is its items query; dismissed entries are filtered out and
	// the count is taken over what is left.
	addIssue := func(code, sev, link, itemsSQL string, args ...any) error {
		key := issueKey(code)
		codeArg := fmt.Sprintf("$%d", len(args)+1)
		visible := `SELECT x.*, ` + key + ` AS key FROM (` + itemsSQL + `) x
			WHERE NOT EXISTS(SELECT 1 FROM dismissed_issues d WHERE d.code=` + codeArg + ` AND d.item_key=` + key + `)`
		qargs := append(append([]any{}, args...), code)
		var n int
		if err := s.db.QueryRow(ctx, `SELECT count(*) FROM (`+visible+`) v`, qargs...).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		items, err := list[issueItem](ctx, s.db, visible+" LIMIT 5", qargs...)
		if err != nil {
			return err
		}
		issues = append(issues, issue{Code: code, Severity: sev, Count: n, Items: items, Link: link, Dismissed: dismissed[code]})
		return nil
	}
	conflictCond := `EXISTS(SELECT 1 FROM ip_addresses o WHERE host(o.address)=host(i.address) AND o.vrf_id IS NOT DISTINCT FROM i.vrf_id AND o.asset_id IS DISTINCT FROM i.asset_id AND o.id<>i.id)`
	checks := []struct {
		code, sev, link, items string
		args                   []any
	}{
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
			`SELECT a.id::text AS id, a.name AS label, coalesce(to_char(a.last_seen_at,'YYYY-MM-DD'),'') AS sub FROM assets a WHERE a.status='active' AND EXISTS(SELECT 1 FROM source_records sr JOIN connectors c ON c.id=sr.connector_id WHERE sr.asset_id=a.id AND c.kind <> 'agent_vulnscan') AND (a.last_seen_at IS NULL OR a.last_seen_at < now() - make_interval(days => $1)) AND ` + notDHCPOnly + ` ORDER BY a.last_seen_at NULLS FIRST`, []any{st.StaleDays}},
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
			`SELECT a.id::text AS id, a.name AS label, (asset_vuln_counts(a.id))[1]::text || ' CVE' AS sub FROM assets a WHERE a.status<>'decommissioned' AND (asset_vuln_counts(a.id))[1] > 0 ORDER BY (asset_vuln_counts(a.id))[1] DESC, a.name`, nil},
		{"connector_error", "crit", "/sources",
			`SELECT id::text AS id, name AS label, left(last_error, 120) AS sub FROM connectors WHERE enabled AND last_error<>'' ORDER BY name`, nil},
	}
	// Coverage gaps only make sense once the respective source exists.
	coverage := map[string]string{"checkmk": "no_monitoring", "wazuh": "no_agent"}
	for kind, code := range coverage {
		var exists bool
		_ = s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM connectors WHERE kind=$1 AND enabled AND last_inventory_at IS NOT NULL)`, kind).Scan(&exists)
		if !exists {
			continue
		}
		cond := `a.status='active' AND a.type IN ('server','vm','hypervisor') AND NOT EXISTS(SELECT 1 FROM source_records sr JOIN connectors c ON c.id=sr.connector_id WHERE sr.asset_id=a.id AND c.kind=$1 AND NOT sr.gone)`
		checks = append(checks, struct {
			code, sev, link, items string
			args                   []any
		}{code, "warn", "/assets?missing_source=" + kind,
			`SELECT a.id::text AS id, a.name AS label, a.type AS sub FROM assets a WHERE ` + cond + ` ORDER BY a.name`, []any{kind}})
	}
	checks = append(checks, struct {
		code, sev, link, items string
		args                   []any
	}{"agent_disconnected", "warn", "/assets?source=wazuh&health=warn,crit,unknown",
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
		return err
	}
	for _, f := range fcodes {
		if !findingCodeRe.MatchString(f.Code) {
			continue
		}
		checks = append(checks, struct {
			code, sev, link, items string
			args                   []any
		}{f.Code, f.Severity, "/assets?finding=" + f.Code, findingItemsSQL, []any{f.Code}})
	}
	for _, c := range checks {
		if err := addIssue(c.code, c.sev, c.link, c.items, c.args...); err != nil {
			return err
		}
	}
	rank := map[string]int{"crit": 0, "warn": 1, "info": 2}
	for i := 1; i < len(issues); i++ { // stable insertion sort by severity
		for j := i; j > 0 && rank[issues[j].Severity] < rank[issues[j-1].Severity]; j-- {
			issues[j], issues[j-1] = issues[j-1], issues[j]
		}
	}
	type recent struct {
		At       time.Time `json:"at" db:"at"`
		Username string    `json:"username" db:"username"`
		Action   string    `json:"action" db:"action"`
		Entity   string    `json:"entity_type" db:"entity_type"`
		EntityID string    `json:"entity_id" db:"entity_id"`
		Summary  string    `json:"summary" db:"summary"`
	}
	changes, err := list[recent](ctx, s.db, `SELECT at, username, action, entity_type, entity_id, summary FROM audit_log
		WHERE action NOT LIKE 'auth.%' ORDER BY id DESC LIMIT 8`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"counts": counts, "by_type": byType, "by_health": byHealth, "issues": issues, "recent": changes})
	return nil
}

// Leaf IPv4 prefixes with their utilisation in percent.
const prefixUsageSQL = `SELECT p.id::text AS id, p.cidr::text AS cidr,
	(SELECT count(DISTINCT host(i.address)) FROM ip_addresses i WHERE i.address <<= p.cidr AND i.vrf_id IS NOT DISTINCT FROM p.vrf_id)::float * 100
	/ greatest(1, (2 ^ (32 - masklen(p.cidr)))::float - CASE WHEN masklen(p.cidr) < 31 THEN 2 ELSE 0 END) AS pct
	FROM prefixes p WHERE family(p.cidr)=4 AND NOT p.is_pool
	AND NOT EXISTS(SELECT 1 FROM prefixes c WHERE c.cidr << p.cidr AND c.vrf_id IS NOT DISTINCT FROM p.vrf_id)`

type mapAsset struct {
	ID          string   `json:"id" db:"id"`
	Name        string   `json:"name" db:"name"`
	Type        string   `json:"type" db:"type"`
	Status      string   `json:"status" db:"status"`
	Criticality string   `json:"criticality" db:"criticality"`
	Health      *string  `json:"health" db:"health"`
	SiteID      *string  `json:"site_id" db:"site_id"`
	IP          *string  `json:"ip" db:"ip"`
	VRFID       *string  `json:"-" db:"vrf_id"`
	Sources     []string `json:"sources" db:"sources"`
	Stale       bool     `json:"stale" db:"stale"`
	VulnCrit    int      `json:"vuln_critical" db:"vuln_critical"`
	VulnHigh    int      `json:"vuln_high" db:"vuln_high"`
	PrefixID    string   `json:"prefix_id" db:"-"`
}

// loadMapAssets returns all live assets with the prefix of their primary IP.
func (s *Server) loadMapAssets(r *http.Request, prefixes []prefixRow) ([]mapAsset, error) {
	st := s.loadSettings(r)
	assets, err := list[mapAsset](r.Context(), s.db, `SELECT a.id::text, a.name, a.type, a.status, a.criticality, asset_health(a.id) AS health,
		a.site_id::text, ip.addr AS ip, ip.vrf_id, asset_sources(a.id) AS sources,
		(EXISTS(SELECT 1 FROM source_records sr JOIN connectors c ON c.id=sr.connector_id WHERE sr.asset_id=a.id AND c.kind <> 'agent_vulnscan') AND (a.last_seen_at IS NULL OR a.last_seen_at < now() - make_interval(days => $1))
			AND `+notDHCPOnly+`) AS stale,
		coalesce((SELECT sum((sr.status_details->'vulnerabilities'->>'critical')::int) FROM source_records sr WHERE sr.asset_id=a.id AND NOT sr.gone AND sr.status_details ? 'vulnerabilities'),0)::int AS vuln_critical,
		coalesce((SELECT sum((sr.status_details->'vulnerabilities'->>'high')::int) FROM source_records sr WHERE sr.asset_id=a.id AND NOT sr.gone AND sr.status_details ? 'vulnerabilities'),0)::int AS vuln_high
		FROM assets a LEFT JOIN LATERAL (SELECT host(i.address) AS addr, i.vrf_id::text AS vrf_id FROM ip_addresses i WHERE i.asset_id=a.id
			ORDER BY i.is_primary DESC, (i.source_record_id IS NULL) DESC, family(i.address), i.address LIMIT 1) ip ON true
		WHERE a.status <> 'decommissioned' ORDER BY a.name LIMIT 5000`, st.StaleDays)
	if err != nil {
		return nil, err
	}
	type pf struct {
		id  string
		p   netip.Prefix
		vrf *string
	}
	var leaves []pf
	for _, p := range prefixes {
		if x, err := netip.ParsePrefix(p.CIDR); err == nil {
			leaves = append(leaves, pf{p.ID, x, p.VRFID})
		}
	}
	for i := range assets {
		if assets[i].IP == nil {
			continue
		}
		a, err := netip.ParseAddr(*assets[i].IP)
		if err != nil {
			continue
		}
		best := -1
		for _, l := range leaves {
			if sameVRF(l.vrf, assets[i].VRFID) && l.p.Contains(a) && l.p.Bits() > best {
				best, assets[i].PrefixID = l.p.Bits(), l.id
			}
		}
	}
	return assets, nil
}

// GET /api/map – nodes, groups and edges for the topology graph.
func (s *Server) topology(w http.ResponseWriter, r *http.Request) error {
	prefixes, err := s.loadPrefixes(r)
	if err != nil {
		return err
	}
	assets, err := s.loadMapAssets(r, prefixes)
	if err != nil {
		return err
	}
	ctx := r.Context()
	type siteNode struct {
		ID       string  `json:"id" db:"id"`
		Name     string  `json:"name" db:"name"`
		ParentID *string `json:"parent_id" db:"parent_id"`
	}
	sites, err := list[siteNode](ctx, s.db, `SELECT id::text, name, parent_id::text FROM sites`)
	if err != nil {
		return err
	}
	type edge struct {
		ID     string `json:"id" db:"id"`
		Source string `json:"source" db:"source"`
		Target string `json:"target" db:"target"`
		Type   string `json:"type" db:"type"`
	}
	edges, err := list[edge](ctx, s.db, `SELECT r.id::text, r.source_asset_id::text AS source, r.target_asset_id::text AS target, r.type FROM relations r
		JOIN assets a ON a.id=r.source_asset_id JOIN assets b ON b.id=r.target_asset_id WHERE a.status<>'decommissioned' AND b.status<>'decommissioned'`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"assets": assets, "sites": sites, "prefixes": prefixes, "relations": edges})
	return nil
}

// GET /api/heatmap – one tile per (leaf) prefix plus a tile for unaddressed assets.
func (s *Server) heatmap(w http.ResponseWriter, r *http.Request) error {
	prefixes, err := s.loadPrefixes(r)
	if err != nil {
		return err
	}
	assets, err := s.loadMapAssets(r, prefixes)
	if err != nil {
		return err
	}
	type tile struct {
		PrefixID    string         `json:"prefix_id"`
		CIDR        string         `json:"cidr"`
		Description string         `json:"description"`
		SiteID      *string        `json:"site_id"`
		SiteName    *string        `json:"site_name"`
		VLAN        *int           `json:"vlan"`
		Purpose     string         `json:"purpose"`
		Utilization float64        `json:"utilization"`
		Used        int            `json:"used"`
		Assets      int            `json:"assets"`
		Health      map[string]int `json:"health"`
		VulnCrit    int            `json:"vuln_critical"`
		VulnHigh    int            `json:"vuln_high"`
		Monitored   int            `json:"monitored"`
		Agents      int            `json:"agents"`
		Stale       int            `json:"stale"`
	}
	tiles := map[string]*tile{}
	order := []string{}
	for _, p := range prefixes {
		if p.Children > 0 {
			continue
		}
		tiles[p.ID] = &tile{PrefixID: p.ID, CIDR: p.CIDR, Description: p.Description, SiteID: p.SiteID, SiteName: p.SiteName, VLAN: p.VLANVID,
			Purpose: p.Purpose, Utilization: p.Utilization, Used: p.Used, Health: map[string]int{}}
		order = append(order, p.ID)
	}
	none := &tile{PrefixID: "", Health: map[string]int{}}
	for _, a := range assets {
		t := tiles[a.PrefixID]
		if t == nil {
			t = none
		}
		t.Assets++
		h := "none"
		if a.Health != nil {
			h = *a.Health
		}
		t.Health[h]++
		t.VulnCrit += a.VulnCrit
		t.VulnHigh += a.VulnHigh
		if contains(a.Sources, "checkmk") {
			t.Monitored++
		}
		if contains(a.Sources, "wazuh") {
			t.Agents++
		}
		if a.Stale {
			t.Stale++
		}
	}
	out := []*tile{}
	for _, id := range order {
		out = append(out, tiles[id])
	}
	if none.Assets > 0 {
		out = append(out, none)
	}
	var hasCMK, hasWZ bool
	_ = s.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM connectors WHERE kind='checkmk'), EXISTS(SELECT 1 FROM connectors WHERE kind='wazuh')`).Scan(&hasCMK, &hasWZ)
	writeJSON(w, 200, map[string]any{"tiles": out, "has_checkmk": hasCMK, "has_wazuh": hasWZ})
	return nil
}

var _ = json.Marshal
