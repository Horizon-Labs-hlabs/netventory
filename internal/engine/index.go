package engine

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/reconcile"
)

// index maps identity keys to assets for candidate lookup.
type index struct {
	ids  map[string]reconcile.Identity // asset -> identity
	keys map[string][]string           // key -> assets
}

type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func loadIndex(ctx context.Context, q queryer) (*index, error) {
	idx := &index{ids: map[string]reconcile.Identity{}, keys: map[string][]string{}}
	rows, err := q.Query(ctx, `SELECT a.id::text, a.type, a.name, a.hostname, a.fqdn, a.serial,
		coalesce((SELECT array_agg(i.mac::text) FROM interfaces i WHERE i.asset_id=a.id AND i.mac IS NOT NULL AND i.source_record_id IS NULL), '{}'),
		coalesce((SELECT array_agg(host(ip.address)) FROM ip_addresses ip WHERE ip.asset_id=a.id AND ip.source_record_id IS NULL), '{}')
		FROM assets a`)
	if err != nil {
		return nil, err
	}
	base := map[string]reconcile.Identity{}
	for rows.Next() {
		var id, typ, name, host, fqdn, serial string
		var macs, ips []string
		if err := rows.Scan(&id, &typ, &name, &host, &fqdn, &serial, &macs, &ips); err != nil {
			rows.Close()
			return nil, err
		}
		r := connector.Record{Type: typ, Name: name, Hostname: host, FQDN: fqdn, Serial: serial, IPs: ips}
		for _, m := range macs {
			r.Interfaces = append(r.Interfaces, connector.Interface{MAC: m})
		}
		base[id] = reconcile.FromRecord(r, "")
	}
	rows.Close()
	// Scanner records (is_scanner_kind) describe no identity: they must not
	// add match keys, nor make two scanned assets look like one source's.
	rows, err = q.Query(ctx, `SELECT s.asset_id::text, s.connector_id::text, s.data FROM source_records s JOIN connectors c ON c.id=s.connector_id
		WHERE s.asset_id IS NOT NULL AND NOT s.gone AND NOT is_scanner_kind(c.kind)`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var aid, cid string
		var data []byte
		if err := rows.Scan(&aid, &cid, &data); err != nil {
			rows.Close()
			return nil, err
		}
		var r connector.Record
		if json.Unmarshal(data, &r) == nil {
			base[aid] = reconcile.Union(base[aid], reconcile.FromRecord(r, cid))
		}
	}
	rows.Close()
	for id, ident := range base {
		idx.add(id, ident)
	}
	return idx, nil
}

func (x *index) add(assetID string, ident reconcile.Identity) {
	merged := reconcile.Union(x.ids[assetID], ident)
	x.ids[assetID] = merged
	for _, k := range ident.Keys() {
		if !slices.Contains(x.keys[k], assetID) {
			x.keys[k] = append(x.keys[k], assetID)
		}
	}
}

// best returns the best matching asset for ident. Assets that already hold a
// record of the same source are skipped: one source reporting two objects is
// authoritative that they are different systems.
func (x *index) best(ident reconcile.Identity, connectorID string) (string, reconcile.Result, bool) {
	cands := map[string]bool{}
	for _, k := range ident.Keys() {
		for _, a := range x.keys[k] {
			cands[a] = true
		}
	}
	var best string
	var bestRes reconcile.Result
	autos := 0
	for _, a := range sortedKeys(cands) {
		other := x.ids[a]
		if connectorID != "" && slices.Contains(other.Sources, connectorID) {
			continue
		}
		res := reconcile.Compare(ident, other)
		if res.Decision == reconcile.Auto {
			autos++
		}
		if res.Decision > bestRes.Decision || (res.Decision == bestRes.Decision && res.Score > bestRes.Score) {
			best, bestRes = a, res
		}
	}
	if bestRes.Decision == reconcile.None {
		return "", bestRes, false
	}
	return best, bestRes, autos > 1
}

func upsertCandidate(ctx context.Context, tx pgx.Tx, a, b string, res reconcile.Result) (bool, error) {
	if a > b {
		a, b = b, a
	}
	reasons, _ := json.Marshal(res.Reasons)
	tag, err := tx.Exec(ctx, `INSERT INTO merge_candidates(asset_a, asset_b, score, reasons, conflict) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (asset_a, asset_b) DO UPDATE SET score=EXCLUDED.score, reasons=EXCLUDED.reasons, conflict=EXCLUDED.conflict
		WHERE merge_candidates.status='open'`, a, b, res.Score, reasons, res.Conflict)
	return tag.RowsAffected() > 0, err
}

// FindDuplicates suggests merges between existing assets that look alike.
func (e *Engine) FindDuplicates(ctx context.Context) (int, error) {
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	idx, err := loadIndex(ctx, tx)
	if err != nil {
		return 0, err
	}
	existing := map[[2]string]bool{}
	rows, err := tx.Query(ctx, `SELECT asset_a::text, asset_b::text FROM merge_candidates`)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var a, b string
		if rows.Scan(&a, &b) == nil {
			existing[[2]string{a, b}] = true
		}
	}
	rows.Close()
	n := 0
	checked := map[[2]string]bool{}
	for _, k := range sortedKeys(idx.keys) {
		assets := idx.keys[k]
		if len(assets) < 2 || len(assets) > 25 { // very common keys (e.g. shared NAT IP) are noise
			continue
		}
		for i := 0; i < len(assets); i++ {
			for j := i + 1; j < len(assets); j++ {
				a, b := assets[i], assets[j]
				if a > b {
					a, b = b, a
				}
				pair := [2]string{a, b}
				if checked[pair] || existing[pair] {
					continue
				}
				checked[pair] = true
				ia, ib := idx.ids[a], idx.ids[b]
				if shareSource(ia, ib) {
					continue
				}
				res := reconcile.Compare(ia, ib)
				if res.Decision >= reconcile.Suggest {
					if ok, err := upsertCandidate(ctx, tx, a, b, res); err != nil {
						return 0, err
					} else if ok {
						n++
					}
				}
			}
		}
	}
	return n, tx.Commit(ctx)
}

func shareSource(a, b reconcile.Identity) bool {
	for _, s := range a.Sources {
		if slices.Contains(b.Sources, s) {
			return true
		}
	}
	return false
}
