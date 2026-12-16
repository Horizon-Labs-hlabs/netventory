package httpapi

import (
	"net/http"
)

type graphNode struct {
	ID          string  `json:"id" db:"id"`
	Name        string  `json:"name" db:"name"`
	Type        string  `json:"type" db:"type"`
	Status      string  `json:"status" db:"status"`
	Criticality string  `json:"criticality" db:"criticality"`
	Health      *string `json:"health" db:"health"`
	IP          *string `json:"ip" db:"ip"`
	Level       int     `json:"level" db:"level"` // 0 = the asset, negative = it depends on them, positive = they depend on it
}

type graphEdge struct {
	Source string `json:"source" db:"source"`
	Target string `json:"target" db:"target"`
	Type   string `json:"type" db:"type"`
}

type graphDNS struct {
	ID           string  `json:"id" db:"id"`
	Name         string  `json:"name" db:"name"`
	Type         string  `json:"type" db:"type"`
	ResolveState *string `json:"resolve_state" db:"resolve_state"`
	ServiceState *string `json:"service_state" db:"service_state"`
}

type graphSubnet struct {
	ID          string `json:"id" db:"id"`
	CIDR        string `json:"cidr" db:"cidr"`
	Description string `json:"description" db:"description"`
	VLAN        *int   `json:"vlan_vid" db:"vlan_vid"`
}

// maxGraphNodes caps the small map; the big map shows everything.
const maxGraphNodes = 400

// GET /api/assets/{id}/graph?depth=1|2 – the surroundings of one asset for the
// small map: what it depends on, what depends on it, its DNS names and
// subnets. Both directions are followed outwards only, so the other VMs of a
// shared host do not show up.
func (s *Server) assetGraph(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	depth := 1
	switch r.URL.Query().Get("depth") {
	case "", "1":
	case "2":
		depth = 2
	default:
		return errBad("invalid_value", "depth must be 1 or 2")
	}
	ctx := r.Context()
	// An asset on both sides (circular dependency) is shown once, at its
	// shortest distance.
	nodes, err := list[graphNode](ctx, s.db, `WITH RECURSIVE
		dep(id, n) AS (SELECT $1::uuid, 0
			UNION SELECT r.target_asset_id, d.n+1 FROM relations r JOIN dep d ON r.source_asset_id=d.id WHERE d.n < $2),
		use(id, n) AS (SELECT $1::uuid, 0
			UNION SELECT r.source_asset_id, u.n+1 FROM relations r JOIN use u ON r.target_asset_id=u.id WHERE u.n < $2),
		near AS (SELECT DISTINCT ON (id) id, level FROM (SELECT id, -n AS level FROM dep UNION SELECT id, n FROM use) l ORDER BY id, abs(level), level)
		SELECT a.id::text, a.name, a.type, a.status, a.criticality, asset_health(a.id) AS health, nullif(asset_primary_ip(a.id),'') AS ip, l.level
		FROM near l JOIN assets a ON a.id=l.id WHERE l.level=0 OR a.status<>'decommissioned'
		ORDER BY abs(l.level), l.level, lower(a.name), a.id LIMIT $3`, id, depth, maxGraphNodes+1)
	if err != nil {
		return err
	}
	if len(nodes) == 0 {
		return errNotFound()
	}
	truncated := len(nodes) > maxGraphNodes
	if truncated {
		nodes = nodes[:maxGraphNodes]
	}
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}
	edges, err := list[graphEdge](ctx, s.db, `SELECT source_asset_id::text AS source, target_asset_id::text AS target, type FROM relations
		WHERE source_asset_id = ANY($1::uuid[]) AND target_asset_id = ANY($1::uuid[]) ORDER BY 1, 2, 3`, ids)
	if err != nil {
		return err
	}
	dns, err := list[graphDNS](ctx, s.db, `SELECT z.id, z.name, z.type, z.resolve_state, z.service_state FROM (`+dnsSelect+`) z
		WHERE z.asset_id=$1 OR z.app_id=$1 ORDER BY z.name, z.type LIMIT 100`, id)
	if err != nil {
		return err
	}
	subnets, err := list[graphSubnet](ctx, s.db, `SELECT DISTINCT ON (p.cidr, p.id) p.id::text, p.cidr::text AS cidr, p.description, v.vid AS vlan_vid
		FROM ip_addresses i JOIN LATERAL (SELECT pr.id, pr.cidr, pr.description, pr.vlan_id FROM prefixes pr
			WHERE pr.cidr >>= host(i.address)::inet AND pr.vrf_id IS NOT DISTINCT FROM i.vrf_id ORDER BY masklen(pr.cidr) DESC LIMIT 1) p ON true
		LEFT JOIN vlans v ON v.id=p.vlan_id WHERE i.asset_id=$1 ORDER BY p.cidr, p.id LIMIT 50`, id)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"nodes": nodes, "edges": edges, "dns": dns, "subnets": subnets, "truncated": truncated})
	return nil
}
