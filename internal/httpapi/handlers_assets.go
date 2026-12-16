package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"netventory/internal/audit"
	"netventory/internal/engine"
	"netventory/internal/ipam"
	"netventory/internal/reconcile"
)

type assetRow struct {
	ID           string          `json:"id" db:"id"`
	Name         string          `json:"name" db:"name"`
	Type         string          `json:"type" db:"type"`
	Status       string          `json:"status" db:"status"`
	Hostname     string          `json:"hostname" db:"hostname"`
	FQDN         string          `json:"fqdn" db:"fqdn"`
	Vendor       string          `json:"vendor" db:"vendor"`
	Model        string          `json:"model" db:"model"`
	Serial       string          `json:"serial" db:"serial"`
	OS           string          `json:"os" db:"os"`
	OSVersion    string          `json:"os_version" db:"os_version"`
	SiteID       *string         `json:"site_id" db:"site_id"`
	SiteName     *string         `json:"site_name" db:"site_name"`
	Owner        string          `json:"owner" db:"owner"`
	Criticality  string          `json:"criticality" db:"criticality"`
	Tags         []string        `json:"tags" db:"tags"`
	Custom       json.RawMessage `json:"custom" db:"custom"`
	Notes        string          `json:"notes" db:"notes"`
	PurchaseDate *string         `json:"purchase_date" db:"purchase_date"`
	WarrantyEnd  *string         `json:"warranty_end" db:"warranty_end"`
	EOLDate      *string         `json:"eol_date" db:"eol_date"`
	LockedFields []string        `json:"locked_fields" db:"locked_fields"`
	LastSeenAt   *time.Time      `json:"last_seen_at" db:"last_seen_at"`
	CreatedAt    time.Time       `json:"created_at" db:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at" db:"updated_at"`
	PrimaryIP    *string         `json:"primary_ip" db:"primary_ip"`
	PrimaryInt   *string         `json:"primary_internal_ip" db:"primary_internal_ip"`
	PrimaryExt   *string         `json:"primary_external_ip" db:"primary_external_ip"`
	Health       *string         `json:"health" db:"health"`
	Sources      []string        `json:"sources" db:"sources"`
	Environment  string          `json:"environment" db:"environment"`
	URL          string          `json:"url" db:"url"`
	Vulns        []int32         `json:"vulns" db:"vulns"`
	CostMonthly  *float64        `json:"cost_monthly" db:"cost_monthly"`
	CostOverride *float64        `json:"cost_override" db:"cost_override"`
}

const assetSelect = `SELECT a.id::text, a.name, a.type, a.status, a.hostname, a.fqdn, a.vendor, a.model, a.serial, a.os, a.os_version,
	a.site_id::text, st.name AS site_name, a.owner, a.criticality, a.tags, a.custom, a.notes,
	to_char(a.purchase_date,'YYYY-MM-DD') AS purchase_date, to_char(a.warranty_end,'YYYY-MM-DD') AS warranty_end, to_char(a.eol_date,'YYYY-MM-DD') AS eol_date,
	a.locked_fields, a.last_seen_at, a.created_at, a.updated_at,
	asset_primary_ip(a.id) AS primary_ip, asset_primary_ip_scope(a.id, false) AS primary_internal_ip,
	asset_primary_ip_scope(a.id, true) AS primary_external_ip, asset_health(a.id) AS health, asset_sources(a.id) AS sources,
	a.environment, a.url, asset_vuln_counts(a.id) AS vulns, asset_cost_monthly(a.id)::float8 AS cost_monthly, a.cost_override::float8 AS cost_override
	FROM assets a LEFT JOIN sites st ON st.id=a.site_id`

var sortColumns = map[string]string{
	"name": "lower(a.name)", "type": "a.type", "status": "a.status", "site": "st.name", "owner": "lower(a.owner)",
	"criticality": "array_position(ARRAY['low','medium','high','critical'], a.criticality)", "os": "lower(a.os)",
	"ip": "asset_primary_ip(a.id)::inet", "last_seen": "a.last_seen_at", "updated": "a.updated_at",
	"health": "array_position(ARRAY['off','ok','unknown','warn','crit'], asset_health(a.id))", "warranty": "a.warranty_end",
	"environment": "lower(a.environment)",
	"cost":        "asset_cost_monthly(a.id)",
	"vulns":       "(asset_vuln_counts(a.id))[1]*1000000 + (asset_vuln_counts(a.id))[2]*1000 + (asset_vuln_counts(a.id))[3]",
}

// GET /api/assets?q=&type=&status=&site=&tag=&health=&source=&issue=&sort=&dir=&limit=&offset=
func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	where := []string{"true"}
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args))))
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		if a, err := netip.ParseAddr(v); err == nil {
			add(`EXISTS(SELECT 1 FROM ip_addresses i WHERE i.asset_id=a.id AND host(i.address)=?)`, a.String())
		} else if p, err := netip.ParsePrefix(v); err == nil {
			add(`EXISTS(SELECT 1 FROM ip_addresses i WHERE i.asset_id=a.id AND i.address <<= ?::cidr)`, p.Masked().String())
		} else if mac, err := net.ParseMAC(v); err == nil {
			add(`EXISTS(SELECT 1 FROM interfaces f WHERE f.asset_id=a.id AND f.mac=?::macaddr)`, mac.String())
		} else {
			args = append(args, "%"+escapeLike(v)+"%")
			n := "$" + strconv.Itoa(len(args))
			where = append(where, strings.ReplaceAll(`(a.name ILIKE $N OR a.hostname ILIKE $N OR a.fqdn ILIKE $N OR a.serial ILIKE $N OR a.owner ILIKE $N OR a.os ILIKE $N OR a.environment ILIKE $N OR a.url ILIKE $N OR EXISTS(SELECT 1 FROM unnest(a.tags) t WHERE t ILIKE $N))`, "$N", n))
		}
	}
	switch q.Get("class") {
	case "application":
		where = append(where, "a.type='application'")
	case "infrastructure":
		where = append(where, "a.type<>'application'")
	}
	if v := q.Get("vulns"); v != "" {
		i := map[string]int{"critical": 1, "high": 2, "medium": 3, "low": 4}[v]
		if i == 0 {
			where = append(where, "(SELECT sum(x) FROM unnest(asset_vuln_counts(a.id)) x) > 0")
		} else {
			add(`(asset_vuln_counts(a.id))[?::int] > 0`, i)
		}
	}
	for _, f := range []struct{ param, col string }{{"type", "a.type"}, {"status", "a.status"}, {"criticality", "a.criticality"}, {"environment", "a.environment"}} {
		if v := q.Get(f.param); v != "" {
			add(f.col+` = ANY(?)`, strings.Split(v, ","))
		}
	}
	if v := q.Get("site"); v != "" {
		if v == "none" {
			where = append(where, "a.site_id IS NULL")
		} else {
			add(`a.site_id IN (WITH RECURSIVE d AS (SELECT id FROM sites WHERE id=?::uuid UNION ALL SELECT s.id FROM sites s JOIN d ON s.parent_id=d.id) SELECT id FROM d)`, v)
		}
	}
	if v := q.Get("tag"); v != "" {
		add(`? = ANY(a.tags)`, v)
	}
	if v := q.Get("health"); v != "" {
		if v == "none" {
			where = append(where, "asset_health(a.id) IS NULL")
		} else {
			add(`asset_health(a.id) = ANY(?)`, strings.Split(v, ","))
		}
	}
	if v := q.Get("source"); v != "" {
		if v == "manual" {
			where = append(where, "cardinality(asset_sources(a.id)) = 0")
		} else {
			add(`? = ANY(asset_sources(a.id))`, v)
		}
	}
	if v := q.Get("missing_source"); v != "" {
		add(`NOT (? = ANY(asset_sources(a.id))) AND a.status='active' AND a.type IN ('server','vm','hypervisor')`, v)
	}
	if v := q.Get("finding"); v != "" {
		add(`EXISTS(SELECT 1 FROM source_records sr CROSS JOIN LATERAL jsonb_array_elements(`+findingsArray+`) f WHERE sr.asset_id=a.id AND NOT sr.gone AND f->>'code' = ?)`, v)
	}
	if q.Get("costs") == "1" {
		where = append(where, "asset_cost_monthly(a.id) IS NOT NULL")
	}
	if v := q.Get("prefix"); v != "" {
		add(`EXISTS(SELECT 1 FROM ip_addresses i JOIN prefixes p ON i.address <<= p.cidr AND i.vrf_id IS NOT DISTINCT FROM p.vrf_id WHERE i.asset_id=a.id AND p.id=?::uuid)`, v)
	}
	st := s.loadSettings(r)
	switch q.Get("issue") {
	case "no_owner":
		where = append(where, "a.owner='' AND a.status='active'")
	case "no_site":
		where = append(where, "a.site_id IS NULL AND a.status='active'")
	case "warranty":
		add(`a.warranty_end IS NOT NULL AND a.warranty_end < current_date + ?::int AND a.status<>'decommissioned'`, st.WarrantyWarnDays)
	case "eol":
		add(`a.eol_date IS NOT NULL AND a.eol_date < current_date + ?::int AND a.status<>'decommissioned'`, st.WarrantyWarnDays)
	case "stale":
		add(`a.status='active' AND EXISTS(SELECT 1 FROM source_records sr JOIN connectors c ON c.id=sr.connector_id WHERE sr.asset_id=a.id AND NOT is_scanner_kind(c.kind)) AND (a.last_seen_at IS NULL OR a.last_seen_at < now() - make_interval(days => ?)) AND `+notDHCPOnly, st.StaleDays)
	case "ip_conflict":
		where = append(where, `EXISTS(SELECT 1 FROM ip_addresses i JOIN ip_addresses o ON host(o.address)=host(i.address) AND o.vrf_id IS NOT DISTINCT FROM i.vrf_id AND o.asset_id<>i.asset_id WHERE i.asset_id=a.id)`)
	}
	order := sortColumns[q.Get("sort")]
	if order == "" {
		order = "lower(a.name)"
	}
	dir := "ASC"
	if q.Get("dir") == "desc" {
		dir = "DESC"
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	cond := strings.Join(where, " AND ")
	ctx := r.Context()
	var total int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM assets a LEFT JOIN sites st ON st.id=a.site_id WHERE `+cond, args...).Scan(&total); err != nil {
		return err
	}
	args = append(args, limit, offset)
	rows, err := list[assetRow](ctx, s.db, assetSelect+` WHERE `+cond+` ORDER BY `+order+` `+dir+` NULLS LAST, a.id LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"total": total, "items": rows})
	return nil
}

// findingsArray is the findings list of a source record (sr) as a JSON array,
// empty when the record has none.
const findingsArray = `CASE WHEN jsonb_typeof(sr.status_details->'findings') = 'array' THEN sr.status_details->'findings' ELSE '[]'::jsonb END`

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

type ifaceRow struct {
	ID          string  `json:"id" db:"id"`
	Name        string  `json:"name" db:"name"`
	MAC         *string `json:"mac" db:"mac"`
	Description string  `json:"description" db:"description"`
	Source      *string `json:"source" db:"source"`
}

type relRow struct {
	ID          string  `json:"id" db:"id"`
	Direction   string  `json:"direction" db:"direction"`
	Type        string  `json:"type" db:"type"`
	OtherID     string  `json:"other_id" db:"other_id"`
	OtherName   string  `json:"other_name" db:"other_name"`
	OtherType   string  `json:"other_type" db:"other_type"`
	OtherHealth *string `json:"other_health" db:"other_health"`
	Origin      string  `json:"origin" db:"origin"`
	Description string  `json:"description" db:"description"`
}

type recordRow struct {
	ID            string          `json:"id" db:"id"`
	ConnectorID   string          `json:"connector_id" db:"connector_id"`
	ConnectorName string          `json:"connector_name" db:"connector_name"`
	Kind          string          `json:"kind" db:"kind"`
	ExternalID    string          `json:"external_id" db:"external_id"`
	AssetID       *string         `json:"asset_id" db:"asset_id"`
	Data          json.RawMessage `json:"data" db:"data"`
	LinkReason    string          `json:"link_reason" db:"link_reason"`
	ManualLink    bool            `json:"manual_link" db:"manual_link"`
	Gone          bool            `json:"gone" db:"gone"`
	FirstSeenAt   time.Time       `json:"first_seen_at" db:"first_seen_at"`
	LastSeenAt    time.Time       `json:"last_seen_at" db:"last_seen_at"`
	StatusState   *string         `json:"status_state" db:"status_state"`
	StatusSummary string          `json:"status_summary" db:"status_summary"`
	StatusDetails json.RawMessage `json:"status_details" db:"status_details"`
	StatusAt      *time.Time      `json:"status_at" db:"status_at"`
}

const recordSelect = `SELECT s.id::text, s.connector_id::text, c.name AS connector_name, c.kind, s.external_id, s.asset_id::text, s.data, s.link_reason, s.manual_link,
	s.gone, s.first_seen_at, s.last_seen_at, s.status_state, s.status_summary, s.status_details, s.status_at
	FROM source_records s JOIN connectors c ON c.id=s.connector_id`

// GET /api/assets/{id} – everything the detail page needs.
func (s *Server) getAsset(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	ctx := r.Context()
	a, err := one[assetRow](ctx, s.db, assetSelect+` WHERE a.id=$1`, id)
	if err != nil {
		return err
	}
	ifaces, err := list[ifaceRow](ctx, s.db, `SELECT f.id::text, f.name, f.mac::text AS mac, f.description, c.kind AS source FROM interfaces f
		LEFT JOIN source_records sr ON sr.id=f.source_record_id LEFT JOIN connectors c ON c.id=sr.connector_id WHERE f.asset_id=$1 ORDER BY f.name`, id)
	if err != nil {
		return err
	}
	ips, err := list[ipRow](ctx, s.db, ipSelect+` WHERE i.asset_id=$1 ORDER BY i.is_primary DESC, family(i.address), i.address`, id)
	if err != nil {
		return err
	}
	rels, err := list[relRow](ctx, s.db, `SELECT r.id::text, 'out' AS direction, r.type, o.id::text AS other_id, o.name AS other_name, o.type AS other_type, asset_health(o.id) AS other_health, r.origin, r.description
		FROM relations r JOIN assets o ON o.id=r.target_asset_id WHERE r.source_asset_id=$1
		UNION ALL SELECT r.id::text, 'in', r.type, o.id::text, o.name, o.type, asset_health(o.id), r.origin, r.description
		FROM relations r JOIN assets o ON o.id=r.source_asset_id WHERE r.target_asset_id=$1 ORDER BY 2, 3, 5`, id)
	if err != nil {
		return err
	}
	recs, err := list[recordRow](ctx, s.db, recordSelect+` WHERE s.asset_id=$1 ORDER BY c.kind, c.name`, id)
	if err != nil {
		return err
	}
	// Subnet context of each IP.
	prefixes, err := s.loadPrefixes(r)
	if err != nil {
		return err
	}
	type subnet struct {
		IP     string     `json:"ip"`
		Prefix *prefixRow `json:"prefix"`
	}
	var subnets []subnet
	for _, ip := range ips {
		addr, err := netip.ParseAddr(ip.Address)
		if err != nil {
			continue
		}
		var best *prefixRow
		for i := range prefixes {
			p := &prefixes[i]
			if !sameVRF(p.VRFID, ip.VRFID) {
				continue
			}
			pf, err := netip.ParsePrefix(p.CIDR)
			if err == nil && pf.Contains(addr) {
				if bp, _ := netip.ParsePrefix(cidrOf(best)); best == nil || pf.Bits() > bp.Bits() {
					best = p
				}
			}
		}
		subnets = append(subnets, subnet{IP: ip.Address, Prefix: best})
	}
	hidden, err := list[hiddenIPRow](ctx, s.db, `SELECT network::text, created_by, created_at FROM asset_hidden_ips WHERE asset_id=$1 ORDER BY network`, id)
	if err != nil {
		return err
	}
	var openCandidates int
	_ = s.db.QueryRow(ctx, `SELECT count(*) FROM merge_candidates WHERE status='open' AND (asset_a=$1 OR asset_b=$1)`, id).Scan(&openCandidates)
	writeJSON(w, 200, map[string]any{"asset": a, "interfaces": ifaces, "ips": ips, "relations": rels, "records": recs,
		"subnets": orEmpty(subnets), "merge_candidates": openCandidates, "hidden_ips": hidden})
	return nil
}

func cidrOf(p *prefixRow) string {
	if p == nil {
		return ""
	}
	return p.CIDR
}

func sameVRF(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

type assetInput struct {
	Name         *string            `json:"name"`
	Type         *string            `json:"type"`
	Status       *string            `json:"status"`
	Hostname     *string            `json:"hostname"`
	FQDN         *string            `json:"fqdn"`
	Vendor       *string            `json:"vendor"`
	Model        *string            `json:"model"`
	Serial       *string            `json:"serial"`
	OS           *string            `json:"os"`
	OSVersion    *string            `json:"os_version"`
	SiteID       *string            `json:"site_id"`
	Owner        *string            `json:"owner"`
	Criticality  *string            `json:"criticality"`
	Tags         *[]string          `json:"tags"`
	Custom       *map[string]string `json:"custom"`
	Notes        *string            `json:"notes"`
	PurchaseDate *string            `json:"purchase_date"`
	WarrantyEnd  *string            `json:"warranty_end"`
	EOLDate      *string            `json:"eol_date"`
	Environment  *string            `json:"environment"`
	URL          *string            `json:"url"`
}

func (in *assetInput) fields() (map[string]any, error) {
	f := map[string]any{}
	str := func(k string, v *string, max int) error {
		if v == nil {
			return nil
		}
		t := strings.TrimSpace(*v)
		if len(t) > max {
			return errBad("too_long", k+" is too long")
		}
		f[k] = t
		return nil
	}
	for _, x := range []struct {
		k string
		v *string
		n int
	}{{"name", in.Name, 200}, {"type", in.Type, 30}, {"status", in.Status, 30}, {"hostname", in.Hostname, 253}, {"fqdn", in.FQDN, 253},
		{"vendor", in.Vendor, 100}, {"model", in.Model, 100}, {"serial", in.Serial, 100}, {"os", in.OS, 100}, {"os_version", in.OSVersion, 100},
		{"owner", in.Owner, 200}, {"criticality", in.Criticality, 20}, {"notes", in.Notes, 20000},
		{"environment", in.Environment, 100}, {"url", in.URL, 500}} {
		if err := str(x.k, x.v, x.n); err != nil {
			return nil, err
		}
	}
	if u, ok := f["url"].(string); ok && u != "" {
		if p, err := url.Parse(u); err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
			return nil, errBad("invalid_url", "url must start with http:// or https://")
		}
	}
	if n, ok := f["name"]; ok && n == "" {
		return nil, errBad("invalid_name", "name is required")
	}
	if in.SiteID != nil {
		f["site_id"] = nullable(in.SiteID)
	}
	for k, v := range map[string]*string{"purchase_date": in.PurchaseDate, "warranty_end": in.WarrantyEnd, "eol_date": in.EOLDate} {
		if v == nil {
			continue
		}
		if *v == "" {
			f[k] = nil
			continue
		}
		if _, err := time.Parse("2006-01-02", *v); err != nil {
			return nil, errBad("invalid_date", k+" must be YYYY-MM-DD")
		}
		f[k] = *v
	}
	if in.Tags != nil {
		tags := []string{}
		for _, t := range *in.Tags {
			t = strings.ToLower(strings.TrimSpace(t))
			if t != "" && len(t) <= 50 && !slices.Contains(tags, t) {
				tags = append(tags, t)
			}
		}
		if len(tags) > 50 {
			return nil, errBad("too_many_tags", "max 50 tags")
		}
		f["tags"] = tags
	}
	if in.Custom != nil {
		if len(*in.Custom) > 100 {
			return nil, errBad("too_many_fields", "max 100 custom fields")
		}
		b, _ := json.Marshal(*in.Custom)
		f["custom"] = string(b)
	}
	return f, nil
}

var assetCols = []string{"name", "type", "status", "hostname", "fqdn", "vendor", "model", "serial", "os", "os_version", "site_id", "owner",
	"criticality", "tags", "custom", "notes", "purchase_date", "warranty_end", "eol_date", "environment", "url"}

func (s *Server) createAsset(w http.ResponseWriter, r *http.Request) error {
	var in assetInput
	if err := decode(r, &in); err != nil {
		return err
	}
	f, err := in.fields()
	if err != nil {
		return err
	}
	if _, ok := f["name"]; !ok {
		return errBad("invalid_name", "name is required")
	}
	cols, ph, args := []string{}, []string{}, []any{}
	for _, c := range assetCols {
		if v, ok := f[c]; ok {
			args = append(args, v)
			cols = append(cols, c)
			cast := ""
			switch c {
			case "custom":
				cast = "::jsonb"
			case "purchase_date", "warranty_end", "eol_date":
				cast = "::date"
			}
			ph = append(ph, "$"+strconv.Itoa(len(args))+cast)
		}
	}
	var id string
	if err := s.db.QueryRow(r.Context(), `INSERT INTO assets(`+strings.Join(cols, ",")+`) VALUES (`+strings.Join(ph, ",")+`) RETURNING id::text`, args...).Scan(&id); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "asset.created", "asset", id, f["name"].(string), f)
	writeJSON(w, 201, map[string]string{"id": id})
	return nil
}

func (s *Server) updateAsset(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var in assetInput
	if err := decode(r, &in); err != nil {
		return err
	}
	f, err := in.fields()
	if err != nil {
		return err
	}
	if len(f) == 0 {
		writeJSON(w, 200, map[string]string{"id": id})
		return nil
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var before map[string]any
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(a) - 'locked_fields' - 'updated_at' FROM assets a WHERE id=$1 FOR UPDATE`, id).Scan(&before); err != nil {
		return err
	}
	var hasRecords bool
	_ = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM source_records s JOIN connectors c ON c.id=s.connector_id WHERE s.asset_id=$1 AND NOT is_scanner_kind(c.kind))`, id).Scan(&hasRecords)
	sets, args := []string{}, []any{id}
	lock := []string{}
	for _, c := range assetCols {
		v, ok := f[c]
		if !ok {
			continue
		}
		args = append(args, v)
		cast := ""
		switch c {
		case "custom":
			cast = "::jsonb"
		case "purchase_date", "warranty_end", "eol_date":
			cast = "::date"
		}
		sets = append(sets, c+"=$"+strconv.Itoa(len(args))+cast)
		// Manually edited source fields are locked so syncs don't overwrite them.
		if hasRecords && slices.Contains(reconcile.ProjectedFields, c) && before[c] != v {
			lock = append(lock, c)
		}
	}
	args = append(args, lock)
	sets = append(sets, "locked_fields=ARRAY(SELECT DISTINCT unnest(locked_fields || $"+strconv.Itoa(len(args))+"::text[]))", "updated_at=now()")
	if _, err := tx.Exec(ctx, `UPDATE assets SET `+strings.Join(sets, ", ")+` WHERE id=$1`, args...); err != nil {
		return err
	}
	diff := map[string][2]any{}
	for k, v := range f {
		if b, _ := json.Marshal(before[k]); string(b) != mustJSON(v) {
			diff[k] = [2]any{before[k], v}
		}
	}
	audit.Log(ctx, tx, actor(r), "asset.updated", "asset", id, str(before["name"]), diff)
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"id": id, "locked": lock})
	return nil
}

func mustJSON(v any) string {
	if s, ok := v.(string); ok && strings.HasPrefix(s, "{") {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func str(v any) string { s, _ := v.(string); return s }

// POST /api/assets/{id}/unlock {field} – let sources manage the field again.
func (s *Server) unlockField(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Field string `json:"field"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if _, err := s.db.Exec(r.Context(), `UPDATE assets SET locked_fields=array_remove(locked_fields, $2) WHERE id=$1`, id, in.Field); err != nil {
		return err
	}
	if err := s.engine.Recompute(r.Context(), id); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "asset.field_unlocked", "asset", id, in.Field, nil)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

func (s *Server) deleteAsset(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var snap json.RawMessage
	if err := s.db.QueryRow(r.Context(), `DELETE FROM assets a WHERE id=$1 RETURNING to_jsonb(a)`, id).Scan(&snap); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "asset.deleted", "asset", id, "", snap)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// GET /api/assets/{id}/history
func (s *Server) assetHistory(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[auditRow](r.Context(), s.db, `SELECT id, at, username, '' AS ip, action, entity_type, entity_id, summary, diff
		FROM audit_log WHERE entity_type='asset' AND entity_id=$1 ORDER BY id DESC LIMIT 200`, r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

// GET /api/assets/{id}/impact – everything that (transitively) depends on this asset.
func (s *Server) assetImpact(w http.ResponseWriter, r *http.Request) error {
	type impactRow struct {
		ID     string  `json:"id" db:"id"`
		Name   string  `json:"name" db:"name"`
		Type   string  `json:"type" db:"type"`
		Health *string `json:"health" db:"health"`
		Crit   string  `json:"criticality" db:"criticality"`
		Depth  int     `json:"depth" db:"depth"`
		Via    string  `json:"via" db:"via"`
	}
	rows, err := list[impactRow](r.Context(), s.db, `WITH RECURSIVE dep(id, depth, via, path) AS (
			SELECT r.source_asset_id, 1, r.type, ARRAY[$1::uuid, r.source_asset_id] FROM relations r WHERE r.target_asset_id=$1
			UNION ALL
			SELECT r.source_asset_id, d.depth+1, r.type, d.path || r.source_asset_id FROM relations r JOIN dep d ON r.target_asset_id=d.id
			WHERE NOT r.source_asset_id = ANY(d.path) AND d.depth < 8)
		SELECT DISTINCT ON (a.id) a.id::text, a.name, a.type, asset_health(a.id) AS health, a.criticality, d.depth, d.via
		FROM dep d JOIN assets a ON a.id=d.id ORDER BY a.id, d.depth`, r.PathValue("id"))
	if err != nil {
		return err
	}
	slices.SortFunc(rows, func(a, b impactRow) int {
		if a.Depth != b.Depth {
			return a.Depth - b.Depth
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	writeJSON(w, 200, rows)
	return nil
}

// ----------------------------------------------------- interfaces & IPs

func (s *Server) createInterface(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name        string `json:"name"`
		MAC         string `json:"mac"`
		Description string `json:"description"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	var mac any
	if in.MAC != "" {
		hw, err := net.ParseMAC(in.MAC)
		if err != nil || len(hw) != 6 {
			return errBad("invalid_mac", "invalid MAC address")
		}
		mac = hw.String()
	}
	id := r.PathValue("id")
	var ifID string
	if err := s.db.QueryRow(r.Context(), `INSERT INTO interfaces(asset_id, name, mac, description) VALUES ($1,$2,$3::macaddr,$4) RETURNING id::text`,
		id, truncate(in.Name, 100), mac, in.Description).Scan(&ifID); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "asset.interface_added", "asset", id, in.Name, in)
	writeJSON(w, 201, map[string]string{"id": ifID})
	return nil
}

func (s *Server) deleteInterface(w http.ResponseWriter, r *http.Request) error {
	var assetID string
	if err := s.db.QueryRow(r.Context(), `DELETE FROM interfaces WHERE id=$1 AND source_record_id IS NULL RETURNING asset_id::text`, r.PathValue("id")).Scan(&assetID); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "asset.interface_removed", "asset", assetID, "", nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type ipInput struct {
	Address     string  `json:"address"`
	PrefixID    *string `json:"prefix_id"`
	VRFID       *string `json:"vrf_id"`
	AssetID     *string `json:"asset_id"`
	InterfaceID *string `json:"interface_id"`
	Status      string  `json:"status"`
	DNSName     string  `json:"dns_name"`
	IsPrimary   bool    `json:"is_primary"`
	Description string  `json:"description"`
	Force       bool    `json:"force"`
}

// POST /api/ips – assign an address (or the next free one of prefix_id).
func (s *Server) createIP(w http.ResponseWriter, r *http.Request) error {
	var in ipInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if v := r.PathValue("id"); v != "" {
		in.AssetID = &v
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if in.PrefixID != nil && *in.PrefixID != "" {
		// Serialise allocations per prefix.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, *in.PrefixID); err != nil {
			return err
		}
		var vrf *string
		if err := tx.QueryRow(ctx, `SELECT vrf_id::text FROM prefixes WHERE id=$1`, *in.PrefixID).Scan(&vrf); err != nil {
			return err
		}
		in.VRFID = vrf
		if in.Address == "" {
			a, err := s.findNextFree(r, tx, *in.PrefixID)
			if err != nil {
				return err
			}
			in.Address = a
		}
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(in.Address))
	if err != nil {
		return errBad("invalid_ip", "invalid IP address")
	}
	addr = addr.Unmap()
	// Refuse network/broadcast addresses of the containing prefix.
	var cidr string
	if err := tx.QueryRow(ctx, `SELECT cidr::text FROM prefixes WHERE cidr >>= $1::inet AND vrf_id IS NOT DISTINCT FROM $2 ORDER BY masklen(cidr) DESC LIMIT 1`,
		addr.String(), nullable(in.VRFID)).Scan(&cidr); err == nil {
		if pf, err := netip.ParsePrefix(cidr); err == nil && ipam.IsReserved(pf, addr) {
			return errBad("reserved_address", "network or broadcast address of "+cidr)
		}
	}
	if !in.Force {
		var other string
		err := tx.QueryRow(ctx, `SELECT coalesce(a.name, '–') FROM ip_addresses i LEFT JOIN assets a ON a.id=i.asset_id
			WHERE host(i.address)=$1 AND i.vrf_id IS NOT DISTINCT FROM $2 AND i.asset_id IS DISTINCT FROM $3 LIMIT 1`, addr.String(), nullable(in.VRFID), nullable(in.AssetID)).Scan(&other)
		if err == nil {
			return errConflict("ip_in_use", "address already used by "+other)
		}
	}
	if in.Status == "" {
		in.Status = "active"
		if in.AssetID == nil {
			in.Status = "reserved"
		}
	}
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO ip_addresses(address, vrf_id, asset_id, interface_id, status, dns_name, is_primary, description)
		VALUES ($1::inet,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`, addr.String(), nullable(in.VRFID), nullable(in.AssetID), nullable(in.InterfaceID),
		in.Status, truncate(in.DNSName, 253), in.IsPrimary, in.Description).Scan(&id); err != nil {
		return err
	}
	if in.IsPrimary && in.AssetID != nil {
		if err := setPrimary(ctx, tx, *in.AssetID, addr.String(), true); err != nil {
			return err
		}
	}
	ent, eid := "ip", id
	if in.AssetID != nil {
		ent, eid = "asset", *in.AssetID
	}
	audit.Log(ctx, tx, actor(r), "ip.assigned", ent, eid, addr.String(), in)
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 201, map[string]string{"id": id, "address": addr.String()})
	return nil
}

// setPrimary stars (on) or unstars an address of an asset. Internal and
// external addresses (ip_is_public) each have their own primary: starring
// replaces only the primary of the same scope. The choice is kept on the
// asset so connector syncs re-apply it (engine.ApplyPrimary).
func setPrimary(ctx context.Context, tx pgx.Tx, assetID, addr string, on bool) error {
	if on {
		// $2 is compared as text (host()) and as inet: cast every use, or
		// Postgres deduces one type and the other comparison fails.
		if _, err := tx.Exec(ctx, `UPDATE ip_addresses SET is_primary=(host(address)=$2::text), updated_at=now()
			WHERE asset_id=$1 AND ip_is_public(address)=ip_is_public($2::text::inet) AND is_primary IS DISTINCT FROM (host(address)=$2::text)`, assetID, addr); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE assets SET
			primary_address=CASE WHEN ip_is_public($2::inet) THEN primary_address ELSE $2::inet END,
			primary_public_address=CASE WHEN ip_is_public($2::inet) THEN $2::inet ELSE primary_public_address END,
			updated_at=now() WHERE id=$1`, assetID, addr)
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE ip_addresses SET is_primary=false, updated_at=now() WHERE asset_id=$1 AND host(address)=$2 AND is_primary`, assetID, addr); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE assets SET
		primary_address=CASE WHEN host(primary_address)=$2 THEN NULL ELSE primary_address END,
		primary_public_address=CASE WHEN host(primary_public_address)=$2 THEN NULL ELSE primary_public_address END,
		updated_at=now() WHERE id=$1`, assetID, addr)
	return err
}

func (s *Server) updateIP(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Status      *string `json:"status"`
		DNSName     *string `json:"dns_name"`
		IsPrimary   *bool   `json:"is_primary"`
		Description *string `json:"description"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	id := r.PathValue("id")
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var assetID *string
	var addr string
	if err := tx.QueryRow(ctx, `SELECT asset_id::text, host(address) FROM ip_addresses WHERE id=$1 FOR UPDATE`, id).Scan(&assetID, &addr); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE ip_addresses SET status=COALESCE($2,status), dns_name=COALESCE($3,dns_name),
		is_primary=CASE WHEN $4::boolean IS NULL OR asset_id IS NOT NULL THEN is_primary ELSE $4 END,
		description=COALESCE($5,description), updated_at=now() WHERE id=$1`, id, in.Status, in.DNSName, in.IsPrimary, in.Description); err != nil {
		return err
	}
	if in.IsPrimary != nil && assetID != nil {
		if err := setPrimary(ctx, tx, *assetID, addr, *in.IsPrimary); err != nil {
			return err
		}
	}
	ent, eid := "ip", id
	if assetID != nil {
		ent, eid = "asset", *assetID
	}
	audit.Log(ctx, tx, actor(r), "ip.updated", ent, eid, addr, in)
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

func (s *Server) deleteIP(w http.ResponseWriter, r *http.Request) error {
	var assetID *string
	var addr string
	var src *string
	if err := s.db.QueryRow(r.Context(), `SELECT asset_id::text, host(address), source_record_id::text FROM ip_addresses WHERE id=$1`, r.PathValue("id")).Scan(&assetID, &addr, &src); err != nil {
		return err
	}
	if src != nil {
		return errConflict("source_owned", "this address is managed by a data source")
	}
	if _, err := s.db.Exec(r.Context(), `DELETE FROM ip_addresses WHERE id=$1`, r.PathValue("id")); err != nil {
		return err
	}
	ent, eid := "ip", r.PathValue("id")
	if assetID != nil {
		ent, eid = "asset", *assetID
	}
	audit.Log(r.Context(), s.db, actor(r), "ip.released", ent, eid, addr, nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// GET /api/ips?q=&issue=conflict|orphan|reserved_addr
func (s *Server) listIPs(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	cond, args := "true", []any{}
	switch q.Get("issue") {
	case "conflict":
		cond = `EXISTS(SELECT 1 FROM ip_addresses o WHERE host(o.address)=host(i.address) AND o.vrf_id IS NOT DISTINCT FROM i.vrf_id AND o.asset_id IS DISTINCT FROM i.asset_id AND o.id<>i.id)`
	case "orphan":
		cond = `NOT EXISTS(SELECT 1 FROM prefixes p WHERE i.address <<= p.cidr AND p.vrf_id IS NOT DISTINCT FROM i.vrf_id)`
	case "reserved_addr":
		cond = `EXISTS(SELECT 1 FROM prefixes p WHERE i.address <<= p.cidr AND p.vrf_id IS NOT DISTINCT FROM i.vrf_id
			AND masklen(p.cidr) < (CASE WHEN family(p.cidr)=4 THEN 31 ELSE 127 END)
			AND (host(i.address)=host(network(p.cidr)) OR (family(p.cidr)=4 AND host(i.address)=host(broadcast(p.cidr)))))`
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		args = append(args, "%"+escapeLike(v)+"%")
		cond += ` AND (host(i.address) LIKE $1 OR i.dns_name ILIKE $1 OR a.name ILIKE $1)`
	}
	rows, err := list[ipRow](r.Context(), s.db, ipSelect+` WHERE `+cond+` ORDER BY i.address LIMIT 2000`, args...)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

// ------------------------------------------------------------ relations

var relationTypes = []string{"runs_on", "connected_to", "depends_on", "member_of", "protected_by", "uplink"}

func (s *Server) createRelation(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Source      string `json:"source_asset_id"`
		Target      string `json:"target_asset_id"`
		Type        string `json:"type"`
		Description string `json:"description"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !slices.Contains(relationTypes, in.Type) {
		return errBad("invalid_type", "invalid relation type")
	}
	if in.Source == in.Target {
		return errBad("self_relation", "an asset cannot depend on itself")
	}
	var id string
	if err := s.db.QueryRow(r.Context(), `INSERT INTO relations(source_asset_id, target_asset_id, type, description) VALUES ($1,$2,$3,$4) RETURNING id::text`,
		in.Source, in.Target, in.Type, in.Description).Scan(&id); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "relation.created", "asset", in.Source, in.Type, in)
	writeJSON(w, 201, map[string]string{"id": id})
	return nil
}

func (s *Server) deleteRelation(w http.ResponseWriter, r *http.Request) error {
	var src, origin string
	if err := s.db.QueryRow(r.Context(), `SELECT source_asset_id::text, origin FROM relations WHERE id=$1`, r.PathValue("id")).Scan(&src, &origin); err != nil {
		return err
	}
	if origin != "manual" {
		return errConflict("source_owned", "this relation is managed by a data source")
	}
	if _, err := s.db.Exec(r.Context(), `DELETE FROM relations WHERE id=$1`, r.PathValue("id")); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "relation.deleted", "asset", src, "", nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ------------------------------------------------------- merge & split

type candidateRow struct {
	ID       string          `json:"id" db:"id"`
	Score    int             `json:"score" db:"score"`
	Reasons  json.RawMessage `json:"reasons" db:"reasons"`
	Conflict bool            `json:"conflict" db:"conflict"`
	Status   string          `json:"status" db:"status"`
	Created  time.Time       `json:"created_at" db:"created_at"`
	AssetA   string          `json:"asset_a" db:"asset_a"`
	AssetB   string          `json:"asset_b" db:"asset_b"`
}

func (s *Server) listCandidates(w http.ResponseWriter, r *http.Request) error {
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "open"
	}
	ctx := r.Context()
	rows, err := list[candidateRow](ctx, s.db, `SELECT id::text, score, reasons, conflict, status, created_at, asset_a::text, asset_b::text
		FROM merge_candidates WHERE status=$1 ORDER BY conflict, score DESC, created_at LIMIT 500`, status)
	if err != nil {
		return err
	}
	ids := []string{}
	for _, c := range rows {
		ids = append(ids, c.AssetA, c.AssetB)
	}
	assets, err := list[assetRow](ctx, s.db, assetSelect+` WHERE a.id::text = ANY($1)`, ids)
	if err != nil {
		return err
	}
	byID := map[string]assetRow{}
	for _, a := range assets {
		byID[a.ID] = a
	}
	type full struct {
		candidateRow
		A assetRow `json:"a"`
		B assetRow `json:"b"`
	}
	out := []full{}
	for _, c := range rows {
		out = append(out, full{c, byID[c.AssetA], byID[c.AssetB]})
	}
	writeJSON(w, 200, out)
	return nil
}

// POST /api/merge-candidates/{id} {action: merge|reject|defer, keep: asset id}
func (s *Server) decideCandidate(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Action string `json:"action"`
		Keep   string `json:"keep"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	id := r.PathValue("id")
	var a, b string
	if err := s.db.QueryRow(ctx, `SELECT asset_a::text, asset_b::text FROM merge_candidates WHERE id=$1`, id).Scan(&a, &b); err != nil {
		return err
	}
	switch in.Action {
	case "merge":
		target, source := a, b
		if in.Keep == b {
			target, source = b, a
		} else if in.Keep != a && in.Keep != "" {
			return errBad("invalid_keep", "keep must be one of the two assets")
		}
		if err := s.engine.Merge(ctx, actor(r), target, source); err != nil {
			return err
		}
		writeJSON(w, 200, map[string]string{"asset_id": target})
		return nil
	case "reject", "defer":
		st := map[string]string{"reject": "rejected", "defer": "deferred"}[in.Action]
		if _, err := s.db.Exec(ctx, `UPDATE merge_candidates SET status=$2, decided_by=$3, decided_at=now() WHERE id=$1`, id, st, principal(r).Username); err != nil {
			return err
		}
		audit.Log(ctx, s.db, actor(r), "merge."+st, "asset", a, "", map[string]string{"other": b})
		writeJSON(w, 200, map[string]string{"status": st})
		return nil
	}
	return errBad("invalid_action", "action must be merge, reject or defer")
}

// POST /api/assets/merge {target, source} – manual merge of any two assets.
func (s *Server) mergeAssets(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Target string `json:"target"`
		Source string `json:"source"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := s.engine.Merge(r.Context(), actor(r), in.Target, in.Source); err != nil {
		if errors.Is(err, engine.ErrSameAsset) {
			return errBad("same_asset", err.Error())
		}
		return err
	}
	writeJSON(w, 200, map[string]string{"asset_id": in.Target})
	return nil
}

// POST /api/records/{id}/split
func (s *Server) splitRecord(w http.ResponseWriter, r *http.Request) error {
	id, err := s.engine.Split(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		if strings.Contains(err.Error(), "only one") {
			return errBad("single_record", err.Error())
		}
		if errors.Is(err, engine.ErrScannerRecord) {
			return errBad("scanner_record", err.Error())
		}
		return err
	}
	writeJSON(w, 200, map[string]string{"asset_id": id})
	return nil
}

type hiddenIPRow struct {
	Network   string    `json:"network" db:"network"`
	CreatedBy string    `json:"created_by" db:"created_by"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
}

// parseHiddenNetwork accepts an address ("172.17.0.5") or a network
// ("172.17.0.0/16") and returns it as a canonical prefix.
func parseHiddenNetwork(v string) (netip.Prefix, error) {
	v = strings.TrimSpace(v)
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, errBad("invalid_network", "expected an IP address or a network in CIDR notation")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// POST /api/assets/{id}/hidden-ips {"network": "172.17.0.5" | "172.17.0.0/16"}
// Hides addresses on this asset: data-source addresses inside the network are
// removed now and skipped by future syncs. Manually assigned addresses stay.
func (s *Server) hideIP(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Network string `json:"network"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	p, err := parseHiddenNetwork(in.Network)
	if err != nil {
		return err
	}
	ctx := r.Context()
	id := r.PathValue("id")
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var name string
	if err := tx.QueryRow(ctx, `SELECT name FROM assets WHERE id=$1 FOR UPDATE`, id).Scan(&name); err != nil {
		return err
	}
	a := actor(r)
	if _, err := tx.Exec(ctx, `INSERT INTO asset_hidden_ips(asset_id, network, created_by) VALUES ($1,$2::cidr,$3) ON CONFLICT DO NOTHING`,
		id, p.String(), a.Username); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM ip_addresses WHERE asset_id=$1 AND source_record_id IS NOT NULL AND address <<= $2::cidr`, id, p.String())
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE assets SET primary_address=CASE WHEN primary_address <<= $2::cidr THEN NULL ELSE primary_address END,
		primary_public_address=CASE WHEN primary_public_address <<= $2::cidr THEN NULL ELSE primary_public_address END WHERE id=$1`, id, p.String()); err != nil {
		return err
	}
	audit.Log(ctx, tx, a, "ip.hidden", "asset", id, name, map[string]any{"network": p.String(), "removed": tag.RowsAffected()})
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"network": p.String(), "removed": tag.RowsAffected()})
	return nil
}

// DELETE /api/assets/{id}/hidden-ips?network=172.17.0.0/16
// The addresses come back with the next inventory sync of their data source.
func (s *Server) unhideIP(w http.ResponseWriter, r *http.Request) error {
	p, err := parseHiddenNetwork(r.URL.Query().Get("network"))
	if err != nil {
		return err
	}
	ctx := r.Context()
	id := r.PathValue("id")
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var name string
	if err := tx.QueryRow(ctx, `SELECT name FROM assets WHERE id=$1`, id).Scan(&name); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM asset_hidden_ips WHERE asset_id=$1 AND network=$2::cidr`, id, p.String())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound()
	}
	audit.Log(ctx, tx, actor(r), "ip.unhidden", "asset", id, name, map[string]any{"network": p.String()})
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}
