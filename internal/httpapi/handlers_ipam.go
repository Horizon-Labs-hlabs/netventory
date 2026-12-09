package httpapi

import (
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"netventory/internal/audit"
	"netventory/internal/ipam"
)

// ------------------------------------------------------------------ sites

type siteRow struct {
	ID          string  `json:"id" db:"id"`
	ParentID    *string `json:"parent_id" db:"parent_id"`
	Name        string  `json:"name" db:"name"`
	Kind        string  `json:"kind" db:"kind"`
	Description string  `json:"description" db:"description"`
	Assets      int     `json:"assets" db:"assets"`
	Prefixes    int     `json:"prefixes" db:"prefixes"`
}

func (s *Server) listSites(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[siteRow](r.Context(), s.db, `SELECT id::text, parent_id::text, name, kind, description,
		(SELECT count(*) FROM assets a WHERE a.site_id=s.id) AS assets, (SELECT count(*) FROM prefixes p WHERE p.site_id=s.id) AS prefixes
		FROM sites s ORDER BY name`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

type siteInput struct {
	ParentID    *string `json:"parent_id"`
	Name        string  `json:"name"`
	Kind        string  `json:"kind"`
	Description string  `json:"description"`
}

func (s *Server) saveSite(w http.ResponseWriter, r *http.Request) error {
	var in siteInput
	if err := decode(r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return errBad("invalid_name", "name required (max 100)")
	}
	if in.Kind == "" {
		in.Kind = "site"
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if id == "" {
		if err := s.db.QueryRow(ctx, `INSERT INTO sites(parent_id, name, kind, description) VALUES ($1,$2,$3,$4) RETURNING id::text`,
			nullable(in.ParentID), in.Name, in.Kind, in.Description).Scan(&id); err != nil {
			return err
		}
		audit.Log(ctx, s.db, actor(r), "site.created", "site", id, in.Name, in)
		writeJSON(w, 201, map[string]string{"id": id})
		return nil
	}
	if in.ParentID != nil && *in.ParentID != "" {
		// prevent cycles
		var cyc bool
		if err := s.db.QueryRow(ctx, `WITH RECURSIVE up AS (SELECT id, parent_id FROM sites WHERE id=$2
			UNION ALL SELECT s.id, s.parent_id FROM sites s JOIN up ON s.id=up.parent_id) SELECT EXISTS(SELECT 1 FROM up WHERE id=$1)`, id, *in.ParentID).Scan(&cyc); err != nil {
			return err
		}
		if cyc {
			return errBad("cycle", "a site cannot be inside itself")
		}
	}
	tag, err := s.db.Exec(ctx, `UPDATE sites SET parent_id=$2, name=$3, kind=$4, description=$5, updated_at=now() WHERE id=$1`,
		id, nullable(in.ParentID), in.Name, in.Kind, in.Description)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound()
	}
	audit.Log(ctx, s.db, actor(r), "site.updated", "site", id, in.Name, in)
	writeJSON(w, 200, map[string]string{"id": id})
	return nil
}

func (s *Server) deleteRow(table, entity string) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		id := r.PathValue("id")
		tag, err := s.db.Exec(r.Context(), `DELETE FROM `+table+` WHERE id=$1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound()
		}
		audit.Log(r.Context(), s.db, actor(r), entity+".deleted", entity, id, "", nil)
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
}

// ------------------------------------------------------------- VRFs/VLANs

type vrfRow struct {
	ID          string `json:"id" db:"id"`
	Name        string `json:"name" db:"name"`
	RD          string `json:"rd" db:"rd"`
	Description string `json:"description" db:"description"`
	Prefixes    int    `json:"prefixes" db:"prefixes"`
}

func (s *Server) listVRFs(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[vrfRow](r.Context(), s.db, `SELECT id::text, name, rd, description, (SELECT count(*) FROM prefixes p WHERE p.vrf_id=v.id) AS prefixes FROM vrfs v ORDER BY name`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

func (s *Server) saveVRF(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name        string `json:"name"`
		RD          string `json:"rd"`
		Description string `json:"description"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Name) == "" {
		return errBad("invalid_name", "name required")
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if id == "" {
		if err := s.db.QueryRow(ctx, `INSERT INTO vrfs(name, rd, description) VALUES ($1,$2,$3) RETURNING id::text`, in.Name, in.RD, in.Description).Scan(&id); err != nil {
			return err
		}
		audit.Log(ctx, s.db, actor(r), "vrf.created", "vrf", id, in.Name, in)
		writeJSON(w, 201, map[string]string{"id": id})
		return nil
	}
	if _, err := s.db.Exec(ctx, `UPDATE vrfs SET name=$2, rd=$3, description=$4, updated_at=now() WHERE id=$1`, id, in.Name, in.RD, in.Description); err != nil {
		return err
	}
	audit.Log(ctx, s.db, actor(r), "vrf.updated", "vrf", id, in.Name, in)
	writeJSON(w, 200, map[string]string{"id": id})
	return nil
}

type vlanRow struct {
	ID          string  `json:"id" db:"id"`
	VID         int     `json:"vid" db:"vid"`
	Name        string  `json:"name" db:"name"`
	SiteID      *string `json:"site_id" db:"site_id"`
	SiteName    *string `json:"site_name" db:"site_name"`
	Description string  `json:"description" db:"description"`
	Prefixes    int     `json:"prefixes" db:"prefixes"`
}

func (s *Server) listVLANs(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[vlanRow](r.Context(), s.db, `SELECT v.id::text, v.vid, v.name, v.site_id::text, st.name AS site_name, v.description,
		(SELECT count(*) FROM prefixes p WHERE p.vlan_id=v.id) AS prefixes
		FROM vlans v LEFT JOIN sites st ON st.id=v.site_id ORDER BY v.vid, st.name NULLS FIRST`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

func (s *Server) saveVLAN(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		VID         int     `json:"vid"`
		Name        string  `json:"name"`
		SiteID      *string `json:"site_id"`
		Description string  `json:"description"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.VID < 1 || in.VID > 4094 {
		return errBad("invalid_vid", "VLAN ID must be 1–4094")
	}
	if strings.TrimSpace(in.Name) == "" {
		return errBad("invalid_name", "name required")
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if id == "" {
		if err := s.db.QueryRow(ctx, `INSERT INTO vlans(vid, name, site_id, description) VALUES ($1,$2,$3,$4) RETURNING id::text`, in.VID, in.Name, nullable(in.SiteID), in.Description).Scan(&id); err != nil {
			return err
		}
		audit.Log(ctx, s.db, actor(r), "vlan.created", "vlan", id, in.Name, in)
		writeJSON(w, 201, map[string]string{"id": id})
		return nil
	}
	if _, err := s.db.Exec(ctx, `UPDATE vlans SET vid=$2, name=$3, site_id=$4, description=$5, updated_at=now() WHERE id=$1`, id, in.VID, in.Name, nullable(in.SiteID), in.Description); err != nil {
		return err
	}
	audit.Log(ctx, s.db, actor(r), "vlan.updated", "vlan", id, in.Name, in)
	writeJSON(w, 200, map[string]string{"id": id})
	return nil
}

// --------------------------------------------------------------- prefixes

type prefixRow struct {
	ID          string    `json:"id" db:"id"`
	CIDR        string    `json:"cidr" db:"cidr"`
	VRFID       *string   `json:"vrf_id" db:"vrf_id"`
	VRFName     *string   `json:"vrf_name" db:"vrf_name"`
	VLANID      *string   `json:"vlan_id" db:"vlan_id"`
	VLANVID     *int      `json:"vlan_vid" db:"vlan_vid"`
	VLANName    *string   `json:"vlan_name" db:"vlan_name"`
	SiteID      *string   `json:"site_id" db:"site_id"`
	SiteName    *string   `json:"site_name" db:"site_name"`
	Purpose     string    `json:"purpose" db:"purpose"`
	Gateway     *string   `json:"gateway" db:"gateway"`
	Status      string    `json:"status" db:"status"`
	IsPool      bool      `json:"is_pool" db:"is_pool"`
	Description string    `json:"description" db:"description"`
	Used        int       `json:"used" db:"used"`
	UpdatedAt   time.Time `json:"updated_at" db:"updated_at"`
	// computed
	ParentID    string  `json:"parent_id" db:"-"`
	Depth       int     `json:"depth" db:"-"`
	Children    int     `json:"children" db:"-"`
	Size        string  `json:"size" db:"-"`
	Usable      string  `json:"usable" db:"-"`
	Utilization float64 `json:"utilization" db:"-"`
}

const prefixSelect = `SELECT p.id::text, p.cidr::text, p.vrf_id::text, vr.name AS vrf_name, p.vlan_id::text, vl.vid AS vlan_vid, vl.name AS vlan_name,
	p.site_id::text, st.name AS site_name, p.purpose, host(p.gateway) AS gateway, p.status, p.is_pool, p.description, p.updated_at,
	(SELECT count(DISTINCT host(i.address)) FROM ip_addresses i WHERE i.address <<= p.cidr AND i.vrf_id IS NOT DISTINCT FROM p.vrf_id)::int AS used
	FROM prefixes p LEFT JOIN vrfs vr ON vr.id=p.vrf_id LEFT JOIN vlans vl ON vl.id=p.vlan_id LEFT JOIN sites st ON st.id=p.site_id`

// annotate computes hierarchy and utilisation. Container prefixes (with
// children) report how much of their space is covered by child prefixes.
func annotate(rows []prefixRow) []prefixRow {
	byVRF := map[string]map[string]netip.Prefix{}
	idx := map[string]int{}
	for i, p := range rows {
		idx[p.ID] = i
		v := ""
		if p.VRFID != nil {
			v = *p.VRFID
		}
		if byVRF[v] == nil {
			byVRF[v] = map[string]netip.Prefix{}
		}
		if pf, err := netip.ParsePrefix(p.CIDR); err == nil {
			byVRF[v][p.ID] = pf
		}
	}
	childSpace := map[string]float64{}
	order := []string{}
	for _, items := range byVRF {
		for _, n := range ipam.Hierarchy(items) {
			i := idx[n.ID]
			rows[i].ParentID, rows[i].Depth = n.ParentID, n.Depth
			order = append(order, n.ID)
			if n.ParentID != "" {
				rows[idx[n.ParentID]].Children++
				sz, _ := ipam.Size(n.Prefix).Float64()
				childSpace[n.ParentID] += sz
			}
		}
	}
	for i := range rows {
		pf, err := netip.ParsePrefix(rows[i].CIDR)
		if err != nil {
			continue
		}
		rows[i].Size = ipam.Size(pf).String()
		rows[i].Usable = ipam.Usable(pf).String()
		if rows[i].Children > 0 {
			sz, _ := ipam.Size(pf).Float64()
			rows[i].Utilization = min(100, childSpace[rows[i].ID]*100/sz)
		} else {
			rows[i].Utilization = ipam.Utilization(pf, rows[i].Used)
		}
	}
	// stable tree order: as produced by Hierarchy (address order, parents first), IPv4 first per VRF name
	pos := map[string]int{}
	for i, id := range order {
		pos[id] = i
	}
	sort.SliceStable(rows, func(i, j int) bool {
		vi, vj := "", ""
		if rows[i].VRFName != nil {
			vi = *rows[i].VRFName
		}
		if rows[j].VRFName != nil {
			vj = *rows[j].VRFName
		}
		if vi != vj {
			return vi < vj
		}
		pi, _ := netip.ParsePrefix(rows[i].CIDR)
		pj, _ := netip.ParsePrefix(rows[j].CIDR)
		if pi.Addr().Is4() != pj.Addr().Is4() {
			return pi.Addr().Is4()
		}
		if c := pi.Addr().Compare(pj.Addr()); c != 0 {
			return c < 0
		}
		return pi.Bits() < pj.Bits()
	})
	return rows
}

func (s *Server) loadPrefixes(r *http.Request) ([]prefixRow, error) {
	rows, err := list[prefixRow](r.Context(), s.db, prefixSelect)
	if err != nil {
		return nil, err
	}
	return annotate(rows), nil
}

func (s *Server) listPrefixes(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.loadPrefixes(r)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

type ipRow struct {
	ID          string   `json:"id" db:"id"`
	Address     string   `json:"address" db:"address"`
	VRFID       *string  `json:"vrf_id" db:"vrf_id"`
	AssetID     *string  `json:"asset_id" db:"asset_id"`
	AssetName   *string  `json:"asset_name" db:"asset_name"`
	AssetType   *string  `json:"asset_type" db:"asset_type"`
	Interface   *string  `json:"interface" db:"interface"`
	MAC         *string  `json:"mac" db:"mac"`
	Status      string   `json:"status" db:"status"`
	DNSName     string   `json:"dns_name" db:"dns_name"`
	IsPrimary   bool     `json:"is_primary" db:"is_primary"`
	Description string   `json:"description" db:"description"`
	Source      *string  `json:"source" db:"source"`
	Conflict    bool     `json:"conflict" db:"conflict"`
	DNSNames    []string `json:"dns_names" db:"dns_names"`
	Public      bool     `json:"public" db:"public"`
}

const ipSelect = `SELECT i.id::text, host(i.address) AS address, i.vrf_id::text, i.asset_id::text, a.name AS asset_name, a.type AS asset_type,
	f.name AS interface, f.mac::text AS mac, i.status, i.dns_name, i.is_primary, ip_is_public(i.address) AS public, i.description, c.kind AS source,
	EXISTS(SELECT 1 FROM ip_addresses o WHERE host(o.address)=host(i.address) AND o.vrf_id IS NOT DISTINCT FROM i.vrf_id
		AND o.asset_id IS DISTINCT FROM i.asset_id AND o.id<>i.id) AS conflict,
	ARRAY(SELECT n FROM (SELECT d.name AS n FROM dns_records d WHERE d.type IN ('A','AAAA') AND d.value=host(i.address)
		UNION SELECT cn.name FROM dns_records cn JOIN dns_records d ON cn.type='CNAME' AND cn.value=d.name
			AND d.type IN ('A','AAAA') AND d.value=host(i.address)) dn ORDER BY n LIMIT 20) AS dns_names
	FROM ip_addresses i LEFT JOIN assets a ON a.id=i.asset_id LEFT JOIN interfaces f ON f.id=i.interface_id
	LEFT JOIN source_records sr ON sr.id=i.source_record_id LEFT JOIN connectors c ON c.id=sr.connector_id`

type rangeRow struct {
	ID          string `json:"id" db:"id"`
	Start       string `json:"start" db:"start"`
	End         string `json:"end" db:"end"`
	Kind        string `json:"kind" db:"kind"`
	Description string `json:"description" db:"description"`
}

func (s *Server) getPrefix(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	all, err := s.loadPrefixes(r)
	if err != nil {
		return err
	}
	var me *prefixRow
	for i := range all {
		if all[i].ID == id {
			me = &all[i]
		}
	}
	if me == nil {
		return errNotFound()
	}
	var children, parents []prefixRow
	byID := map[string]prefixRow{}
	for _, p := range all {
		byID[p.ID] = p
		if p.ParentID == id {
			children = append(children, p)
		}
	}
	for pid := me.ParentID; pid != ""; pid = byID[pid].ParentID {
		parents = append([]prefixRow{byID[pid]}, parents...)
	}
	ctx := r.Context()
	ips, err := list[ipRow](ctx, s.db, ipSelect+` WHERE i.address <<= $1::cidr AND i.vrf_id IS NOT DISTINCT FROM $2 ORDER BY i.address`, me.CIDR, me.VRFID)
	if err != nil {
		return err
	}
	ranges, err := list[rangeRow](ctx, s.db, `SELECT id::text, host(start_ip) AS start, host(end_ip) AS "end", kind, description FROM ip_ranges WHERE prefix_id=$1 ORDER BY start_ip`, id)
	if err != nil {
		return err
	}
	pf, _ := netip.ParsePrefix(me.CIDR)
	used := []netip.Addr{}
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip.Address); err == nil {
			used = append(used, a)
		}
	}
	for _, rg := range ranges { // ranges count as occupied for "free" display
		st, e1 := netip.ParseAddr(rg.Start)
		en, e2 := netip.ParseAddr(rg.End)
		if e1 == nil && e2 == nil {
			for a, n := st, 0; a.IsValid() && !en.Less(a) && n < 65536; a, n = a.Next(), n+1 {
				used = append(used, a)
			}
		}
	}
	if me.Gateway != nil {
		if g, err := netip.ParseAddr(*me.Gateway); err == nil {
			used = append(used, g)
		}
	}
	free := ipam.FreeRanges(pf, used, 50)
	writeJSON(w, 200, map[string]any{"prefix": me, "parents": orEmpty(parents), "children": orEmpty(children), "ips": ips, "ranges": ranges, "free": orEmpty(free)})
	return nil
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

type prefixInput struct {
	CIDR        string  `json:"cidr"`
	VRFID       *string `json:"vrf_id"`
	VLANID      *string `json:"vlan_id"`
	SiteID      *string `json:"site_id"`
	Purpose     string  `json:"purpose"`
	Gateway     *string `json:"gateway"`
	Status      string  `json:"status"`
	IsPool      bool    `json:"is_pool"`
	Description string  `json:"description"`
}

func (in *prefixInput) validate() error {
	p, err := netip.ParsePrefix(strings.TrimSpace(in.CIDR))
	if err != nil {
		return errBad("invalid_cidr", "invalid CIDR (e.g. 10.0.0.0/24)")
	}
	if p.Masked() != p {
		return errBad("invalid_cidr", "host bits set – did you mean "+p.Masked().String()+"?")
	}
	in.CIDR = p.String()
	if in.Gateway != nil && *in.Gateway != "" {
		g, err := netip.ParseAddr(*in.Gateway)
		if err != nil || !p.Contains(g) || ipam.IsReserved(p, g) {
			return errBad("invalid_gateway", "gateway must be a host address inside the prefix")
		}
	}
	if in.Status == "" {
		in.Status = "active"
	}
	return nil
}

func (s *Server) savePrefix(w http.ResponseWriter, r *http.Request) error {
	var in prefixInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if id == "" {
		if err := s.db.QueryRow(ctx, `INSERT INTO prefixes(cidr, vrf_id, vlan_id, site_id, purpose, gateway, status, is_pool, description)
			VALUES ($1::cidr,$2,$3,$4,$5,$6::inet,$7,$8,$9) RETURNING id::text`, in.CIDR, nullable(in.VRFID), nullable(in.VLANID), nullable(in.SiteID),
			in.Purpose, nullable(in.Gateway), in.Status, in.IsPool, in.Description).Scan(&id); err != nil {
			return err
		}
		audit.Log(ctx, s.db, actor(r), "prefix.created", "prefix", id, in.CIDR, in)
		writeJSON(w, 201, map[string]string{"id": id})
		return nil
	}
	// Agent network scans skip subnets above the per-target limit: refuse to
	// enlarge one beyond it while a scan uses it.
	if _, terr := parseTarget(in.CIDR); terr != nil {
		if names, err := s.scansUsingPrefix(ctx, id); err != nil {
			return err
		} else if len(names) > 0 {
			return errConflict("prefix_scanned", fmt.Sprintf("subnet is scanned by agent source %s and %s – remove it there first", strings.Join(names, ", "), terr))
		}
	}
	// Scan sources follow the prefix's current CIDR, and only admins may
	// decide what an agent scans: an editor must not move a scan to another
	// network by editing the subnet.
	if roleLevel(principal(r).Role) < roleAdmin {
		var moved bool
		if err := s.db.QueryRow(ctx, `SELECT cidr <> $2::cidr FROM prefixes WHERE id=$1`, id, in.CIDR).Scan(&moved); err != nil {
			return err
		}
		if moved {
			if names, err := s.scansUsingPrefix(ctx, id); err != nil {
				return err
			} else if len(names) > 0 {
				return &apiError{http.StatusForbidden, "prefix_scanned_admin", fmt.Sprintf("subnet is scanned by agent source %s – only an admin can change its network", strings.Join(names, ", "))}
			}
		}
	}
	tag, err := s.db.Exec(ctx, `UPDATE prefixes SET cidr=$2::cidr, vrf_id=$3, vlan_id=$4, site_id=$5, purpose=$6, gateway=$7::inet, status=$8, is_pool=$9, description=$10, updated_at=now() WHERE id=$1`,
		id, in.CIDR, nullable(in.VRFID), nullable(in.VLANID), nullable(in.SiteID), in.Purpose, nullable(in.Gateway), in.Status, in.IsPool, in.Description)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound()
	}
	audit.Log(ctx, s.db, actor(r), "prefix.updated", "prefix", id, in.CIDR, in)
	writeJSON(w, 200, map[string]string{"id": id})
	return nil
}

// POST /api/prefixes/{id}/next-free – returns (does not reserve) the next free address.
func (s *Server) nextFree(w http.ResponseWriter, r *http.Request) error {
	a, err := s.findNextFree(r, s.db, r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"address": a})
	return nil
}

func (s *Server) findNextFree(r *http.Request, q querier, prefixID string) (string, error) {
	ctx := r.Context()
	var cidr string
	var vrf, gw *string
	if err := q.QueryRow(ctx, `SELECT cidr::text, vrf_id::text, host(gateway) FROM prefixes WHERE id=$1`, prefixID).Scan(&cidr, &vrf, &gw); err != nil {
		return "", err
	}
	pf, _ := netip.ParsePrefix(cidr)
	used := map[netip.Addr]bool{}
	rows, err := q.Query(ctx, `SELECT host(address) FROM ip_addresses WHERE address <<= $1::cidr AND vrf_id IS NOT DISTINCT FROM $2`, cidr, vrf)
	if err != nil {
		return "", err
	}
	for rows.Next() {
		var s string
		if rows.Scan(&s) == nil {
			if a, err := netip.ParseAddr(s); err == nil {
				used[a] = true
			}
		}
	}
	rows.Close()
	if gw != nil {
		if a, err := netip.ParseAddr(*gw); err == nil {
			used[a] = true
		}
	}
	var ex []ipam.Range
	rr, err := q.Query(ctx, `SELECT host(start_ip), host(end_ip) FROM ip_ranges WHERE prefix_id=$1`, prefixID)
	if err != nil {
		return "", err
	}
	for rr.Next() {
		var a, b string
		if rr.Scan(&a, &b) == nil {
			x, e1 := netip.ParseAddr(a)
			y, e2 := netip.ParseAddr(b)
			if e1 == nil && e2 == nil {
				ex = append(ex, ipam.Range{Start: x, End: y})
			}
		}
	}
	rr.Close()
	// Child prefixes are not handed out from their parent.
	cr, err := q.Query(ctx, `SELECT cidr::text FROM prefixes WHERE cidr << $1::cidr AND vrf_id IS NOT DISTINCT FROM $2`, cidr, vrf)
	if err != nil {
		return "", err
	}
	for cr.Next() {
		var c string
		if cr.Scan(&c) == nil {
			if cp, err := netip.ParsePrefix(c); err == nil {
				ex = append(ex, ipam.Range{Start: cp.Addr(), End: ipam.Last(cp)})
			}
		}
	}
	cr.Close()
	a, ok := ipam.NextFree(pf, used, ex)
	if !ok {
		return "", errConflict("prefix_full", "no free address in this prefix")
	}
	return a.String(), nil
}

func (s *Server) saveRange(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Start       string `json:"start"`
		End         string `json:"end"`
		Kind        string `json:"kind"`
		Description string `json:"description"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	pid := r.PathValue("id")
	var cidr string
	if err := s.db.QueryRow(ctx, `SELECT cidr::text FROM prefixes WHERE id=$1`, pid).Scan(&cidr); err != nil {
		return err
	}
	pf, _ := netip.ParsePrefix(cidr)
	a, e1 := netip.ParseAddr(in.Start)
	b, e2 := netip.ParseAddr(in.End)
	if e1 != nil || e2 != nil || !pf.Contains(a) || !pf.Contains(b) || b.Less(a) {
		return errBad("invalid_range", "start and end must be inside the prefix, start <= end")
	}
	if in.Kind == "" {
		in.Kind = "dhcp"
	}
	var id string
	if err := s.db.QueryRow(ctx, `INSERT INTO ip_ranges(prefix_id, start_ip, end_ip, kind, description) VALUES ($1,$2::inet,$3::inet,$4,$5) RETURNING id::text`,
		pid, a.String(), b.String(), in.Kind, in.Description).Scan(&id); err != nil {
		return err
	}
	audit.Log(ctx, s.db, actor(r), "range.created", "prefix", pid, in.Start+"–"+in.End, in)
	writeJSON(w, 201, map[string]string{"id": id})
	return nil
}
