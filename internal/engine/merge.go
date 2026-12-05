package engine

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/audit"
)

var ErrSameAsset = errors.New("cannot merge an asset with itself")

// ErrScannerRecord is returned when a scanner record is to be split off: it
// only carries findings of its asset and cannot describe an asset itself.
var ErrScannerRecord = errors.New("findings of the vulnerability scanner cannot be split off")

// Merge moves everything of source into target and deletes source.
// Manual values of target win; empty target fields are filled from source.
func (e *Engine) Merge(ctx context.Context, a audit.Actor, targetID, sourceID string) error {
	if targetID == sourceID {
		return ErrSameAsset
	}
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var snapshot []byte
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(s) FROM assets s WHERE id=$1 FOR UPDATE`, sourceID).Scan(&snapshot); err != nil {
		return err
	}
	var targetName string
	if err := tx.QueryRow(ctx, `SELECT name FROM assets WHERE id=$1 FOR UPDATE`, targetID).Scan(&targetName); err != nil {
		return err
	}
	stmts := []string{
		`UPDATE source_records SET asset_id=$1, manual_link=true, link_reason='manual_merge' WHERE asset_id=$2`,
		`UPDATE interfaces SET asset_id=$1 WHERE asset_id=$2`,
		`UPDATE ip_addresses SET asset_id=$1 WHERE asset_id=$2`,
		`INSERT INTO asset_hidden_ips(asset_id, network, created_by, created_at)
			SELECT $1::uuid, network, created_by, created_at FROM asset_hidden_ips WHERE asset_id=$2 ON CONFLICT DO NOTHING`,
		`INSERT INTO relations(source_asset_id, target_asset_id, type, description, origin)
			SELECT $1, target_asset_id, type, description, origin FROM relations WHERE source_asset_id=$2 AND target_asset_id<>$1
			ON CONFLICT DO NOTHING`,
		`INSERT INTO relations(source_asset_id, target_asset_id, type, description, origin)
			SELECT source_asset_id, $1, type, description, origin FROM relations WHERE target_asset_id=$2 AND source_asset_id<>$1
			ON CONFLICT DO NOTHING`,
		`UPDATE assets t SET
			owner = CASE WHEN t.owner='' THEN s.owner ELSE t.owner END,
			site_id = COALESCE(t.site_id, s.site_id),
			notes = CASE WHEN s.notes='' THEN t.notes WHEN t.notes='' THEN s.notes ELSE t.notes || E'\n\n' || s.notes END,
			tags = ARRAY(SELECT DISTINCT unnest(t.tags || s.tags)),
			custom = s.custom || t.custom,
			purchase_date = COALESCE(t.purchase_date, s.purchase_date),
			warranty_end = COALESCE(t.warranty_end, s.warranty_end),
			eol_date = COALESCE(t.eol_date, s.eol_date),
			primary_address = COALESCE(t.primary_address, s.primary_address),
			primary_public_address = COALESCE(t.primary_public_address, s.primary_public_address),
			locked_fields = ARRAY(SELECT DISTINCT unnest(t.locked_fields || s.locked_fields)),
			criticality = (ARRAY['low','medium','high','critical'])[GREATEST(array_position(ARRAY['low','medium','high','critical'], t.criticality), array_position(ARRAY['low','medium','high','critical'], s.criticality))],
			updated_at = now()
			FROM assets s WHERE t.id=$1 AND s.id=$2`,
	}
	// Every statement must reference both parameters with a known type:
	// Postgres refuses to prepare a statement with an untyped parameter.
	for _, q := range stmts {
		if _, err := tx.Exec(ctx, q, targetID, sourceID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM assets WHERE id=$1`, sourceID); err != nil {
		return err
	}
	if _, err := recompute(ctx, tx, targetID, loadPriorities(ctx, tx)); err != nil {
		return err
	}
	audit.Log(ctx, tx, a, "asset.merged", "asset", targetID, targetName, map[string]any{"merged_asset": json.RawMessage(snapshot)})
	return tx.Commit(ctx)
}

// Split detaches one source record into a new asset and remembers that the
// two must not be suggested again.
func (e *Engine) Split(ctx context.Context, a audit.Actor, recordID string) (string, error) {
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var oldAsset *string
	var data []byte
	var kind string
	if err := tx.QueryRow(ctx, `SELECT s.asset_id::text, s.data, c.kind FROM source_records s JOIN connectors c ON c.id=s.connector_id WHERE s.id=$1 FOR UPDATE OF s`,
		recordID).Scan(&oldAsset, &data, &kind); err != nil {
		return "", err
	}
	if oldAsset == nil {
		return "", pgx.ErrNoRows
	}
	if kind == KindVulnscan {
		return "", ErrScannerRecord
	}
	var n int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM source_records s JOIN connectors c ON c.id=s.connector_id WHERE s.asset_id=$1 AND c.kind <> 'agent_vulnscan'`, *oldAsset).Scan(&n)
	if n < 2 {
		return "", errors.New("asset has only one source record")
	}
	var r connector.Record
	if err := json.Unmarshal(data, &r); err != nil {
		return "", err
	}
	newID, err := createAssetFromRecord(ctx, tx, r)
	if err != nil {
		return "", err
	}
	for _, q := range []string{
		`UPDATE source_records SET asset_id=$2, manual_link=true, link_reason='manual_split' WHERE id=$1`,
		`UPDATE interfaces SET asset_id=$2 WHERE source_record_id=$1`,
		`UPDATE ip_addresses SET asset_id=$2 WHERE source_record_id=$1`,
	} {
		if _, err := tx.Exec(ctx, q, recordID, newID); err != nil {
			return "", err
		}
	}
	lo, hi := *oldAsset, newID
	if lo > hi {
		lo, hi = hi, lo
	}
	if _, err := tx.Exec(ctx, `INSERT INTO merge_candidates(asset_a, asset_b, score, status, decided_by, decided_at) VALUES ($1,$2,0,'rejected',$3, now())
		ON CONFLICT (asset_a, asset_b) DO UPDATE SET status='rejected'`, lo, hi, a.Username); err != nil {
		return "", err
	}
	prio := loadPriorities(ctx, tx)
	if _, err := recompute(ctx, tx, *oldAsset, prio); err != nil {
		return "", err
	}
	if _, err := recompute(ctx, tx, newID, prio); err != nil {
		return "", err
	}
	audit.Log(ctx, tx, a, "asset.split", "asset", *oldAsset, r.Name, map[string]any{"new_asset": newID, "record": recordID})
	return newID, tx.Commit(ctx)
}
