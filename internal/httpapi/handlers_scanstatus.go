package httpapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"netventory/internal/engine"
)

// Scan states of one system in the scope of a vulnerability scan source.
const (
	scanNever    = "never"    // in scope, not scanned yet
	scanFindings = "findings" // last scan reported open findings
	scanClean    = "clean"    // last scan reported nothing
)

const maxScanStatusItems = 1000

type scanStatusItem struct {
	AssetID   string     `json:"asset_id"`
	Name      string     `json:"name"`
	Type      string     `json:"type"`
	IPs       []string   `json:"ips"`
	ScannedAt *time.Time `json:"scanned_at"`
	// Vulns counts the open findings of this scanner: critical, high, medium, low.
	Vulns  [4]int `json:"vulns"`
	State  string `json:"state"`
	Stale  bool   `json:"stale"`
	Queued bool   `json:"queued"`
}

type scanStatusSummary struct {
	InScope  int `json:"in_scope"`
	Scanned  int `json:"scanned"`
	Findings int `json:"findings"`
	Clean    int `json:"clean"`
	Never    int `json:"never"`
	Stale    int `json:"stale"`
	Queued   int `json:"queued"`
}

// GET /api/connectors/{id}/scan-status?q=&state=findings|clean|never|stale
//
// Lists the systems in the scope of a vulnerability scan source with the
// time of their last complete scan and its open findings, so the source
// shows which systems were scanned and with what result.
func (s *Server) scanStatus(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id := r.PathValue("id")
	var kind string
	var optsRaw []byte
	var interval int
	if err := s.db.QueryRow(ctx, `SELECT kind, coalesce(config->'options', '{}'::jsonb), inventory_interval FROM connectors WHERE id=$1`, id).
		Scan(&kind, &optsRaw, &interval); err != nil {
		return err
	}
	if kind != engine.KindVulnscan {
		return errBad("not_vulnscan", "scan status is only available for vulnerability scan sources")
	}
	opts := map[string]string{}
	_ = json.Unmarshal(optsRaw, &opts)
	sc, err := engine.ResolveVulnScope(ctx, s.db, opts)
	if err != nil {
		return err
	}
	targets, err := engine.ScopeTargets(ctx, s.db, sc, nil)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(targets))
	for _, t := range targets {
		ids = append(ids, t.AssetID)
	}

	type row struct {
		ID        string     `db:"id"`
		Type      string     `db:"type"`
		ScannedAt *time.Time `db:"scanned_at"`
		Vulns     []int32    `db:"vulns"`
	}
	rows, err := list[row](ctx, s.db, `SELECT a.id::text AS id, a.type, sr.last_seen_at AS scanned_at,
			ARRAY[count(DISTINCT v.cve) FILTER (WHERE v.severity='critical'), count(DISTINCT v.cve) FILTER (WHERE v.severity='high'),
				count(DISTINCT v.cve) FILTER (WHERE v.severity='medium'), count(DISTINCT v.cve) FILTER (WHERE v.severity='low')]::int[] AS vulns
		FROM assets a
		LEFT JOIN source_records sr ON sr.connector_id=$1 AND sr.asset_id=a.id AND NOT sr.gone
		LEFT JOIN vulnerabilities v ON v.source_record_id=sr.id
			AND NOT EXISTS (SELECT 1 FROM accepted_vulnerabilities x WHERE x.cve=v.cve)
		WHERE a.id::text = ANY($2)
		GROUP BY a.id, sr.last_seen_at`, id, ids)
	if err != nil {
		return err
	}
	byID := make(map[string]row, len(rows))
	for _, x := range rows {
		byID[x.ID] = x
	}

	// Systems a pending or running scan job covers: a job without asset ids
	// is a full scan of the scope.
	queuedAll, queued := false, map[string]bool{}
	jobs, err := list[struct {
		Params []byte `db:"params"`
	}](ctx, s.db, `SELECT params FROM agent_jobs WHERE connector_id=$1 AND type='run' AND state IN ('pending','running')`, id)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		var p struct {
			AssetIDs []string `json:"asset_ids"`
		}
		if j.Params == nil || json.Unmarshal(j.Params, &p) != nil || len(p.AssetIDs) == 0 {
			queuedAll = true
			continue
		}
		for _, a := range p.AssetIDs {
			queued[strings.ToLower(a)] = true
		}
	}

	// A system counts as stale when its last complete scan is older than two
	// scan intervals: the last runs could not scan it completely.
	staleBefore := time.Now().Add(-2 * time.Duration(max(interval, 1)) * time.Second)
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	filter := r.URL.Query().Get("state")
	sum := scanStatusSummary{InScope: len(targets)}
	items := []scanStatusItem{}
	for _, t := range targets {
		x := byID[t.AssetID]
		it := scanStatusItem{AssetID: t.AssetID, Name: t.Name, Type: x.Type, IPs: t.IPs, ScannedAt: x.ScannedAt,
			Queued: queuedAll || queued[t.AssetID]}
		for i := 0; i < 4 && i < len(x.Vulns); i++ {
			it.Vulns[i] = int(x.Vulns[i])
		}
		switch {
		case x.ScannedAt == nil:
			it.State = scanNever
			sum.Never++
		case it.Vulns != [4]int{}:
			it.State = scanFindings
			sum.Findings++
		default:
			it.State = scanClean
			sum.Clean++
		}
		if x.ScannedAt != nil {
			sum.Scanned++
			if it.Stale = x.ScannedAt.Before(staleBefore); it.Stale {
				sum.Stale++
			}
		}
		if it.Queued {
			sum.Queued++
		}
		if filter != "" && filter != it.State && (filter != "stale" || !it.Stale) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(it.Name), q) && !slices.ContainsFunc(it.IPs, func(ip string) bool { return strings.Contains(ip, q) }) {
			continue
		}
		items = append(items, it)
	}
	// Worst findings first, then systems never scanned, then by name.
	weight := func(it scanStatusItem) int {
		return it.Vulns[0]*1_000_000 + it.Vulns[1]*10_000 + it.Vulns[2]*100 + it.Vulns[3]
	}
	rank := map[string]int{scanFindings: 0, scanNever: 1, scanClean: 2}
	slices.SortStableFunc(items, func(a, b scanStatusItem) int {
		if rank[a.State] != rank[b.State] {
			return rank[a.State] - rank[b.State]
		}
		if wa, wb := weight(a), weight(b); wa != wb {
			return wb - wa
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	total := len(items)
	if len(items) > maxScanStatusItems {
		items = items[:maxScanStatusItems]
	}
	writeJSON(w, 200, map[string]any{"summary": sum, "items": items, "total": total})
	return nil
}
