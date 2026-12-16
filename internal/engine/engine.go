// Package engine runs data-source syncs and keeps assets consistent with
// their source records (linking, projection, merge and split).
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	// Every HTTP connector, for the server and for IsHTTPKind.
	_ "github.com/Horizon-Labs-hlabs/netventory/connector/all"
	"netventory/internal/audit"
	"netventory/internal/reconcile"
	"netventory/internal/secretbox"
)

type Engine struct {
	db      *pgxpool.Pool
	box     *secretbox.Box
	mu      sync.Mutex
	running map[string]bool
	lastDNS time.Time
}

func New(db *pgxpool.Pool, box *secretbox.Box) *Engine {
	return &Engine{db: db, box: box, running: map[string]bool{}}
}

// ConnectorConfig is the non-secret part stored in connectors.config.
type ConnectorConfig struct {
	VerifyTLS bool              `json:"verify_tls"`
	CAPEM     string            `json:"ca_pem,omitempty"`
	Options   map[string]string `json:"options,omitempty"`
}

type connRow struct {
	ID, Name, Kind, BaseURL string
	Config                  ConnectorConfig
	Secret                  []byte
	InvInterval, StInterval int
	LastInv, LastStatus     *time.Time
	AgentID                 *string
}

// IsAgentKind reports whether a source kind is collected by a netventory-agent
// (pushed results) instead of being pulled by the server.
func IsAgentKind(kind string) bool { return strings.HasPrefix(kind, "agent_") }

// IsHTTPKind reports whether a source kind is an HTTP connector. Those are
// fetched by the server, or by a netventory-agent when the source has one.
func IsHTTPKind(kind string) bool { return !IsAgentKind(kind) && connector.Registered(kind) }

// AgentCapability is the capability an agent needs to run a source kind
// (SQL: agent_capability).
func AgentCapability(kind string) string {
	if IsAgentKind(kind) {
		return strings.TrimPrefix(kind, "agent_")
	}
	return "http"
}

func (e *Engine) loadRow(ctx context.Context, id string) (*connRow, error) {
	var c connRow
	var cfg []byte
	err := e.db.QueryRow(ctx, `SELECT id::text, name, kind, base_url, config, secret, inventory_interval, status_interval, last_inventory_at, last_status_at, agent_id::text
		FROM connectors WHERE id=$1`, id).Scan(&c.ID, &c.Name, &c.Kind, &c.BaseURL, &cfg, &c.Secret, &c.InvInterval, &c.StInterval, &c.LastInv, &c.LastStatus, &c.AgentID)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(cfg, &c.Config); err != nil {
		return nil, err
	}
	return &c, nil
}

// OpenSecret decrypts the credentials of a source (only in memory).
func (e *Engine) OpenSecret(id string, sealed []byte) (map[string]string, error) {
	secret := map[string]string{}
	if sealed == nil {
		return secret, nil
	}
	plain, err := e.box.Open(sealed, "connector:"+id)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt credentials (wrong NV_ENCRYPTION_KEY?): %w", err)
	}
	if err := json.Unmarshal(plain, &secret); err != nil {
		return nil, err
	}
	return secret, nil
}

func (e *Engine) load(ctx context.Context, id string) (*connRow, connector.Connector, error) {
	c, err := e.loadRow(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if IsAgentKind(c.Kind) || c.AgentID != nil {
		return nil, nil, errors.New("this source is collected by an agent")
	}
	secret, err := e.OpenSecret(c.ID, c.Secret)
	if err != nil {
		return nil, nil, err
	}
	conn, err := connector.New(c.Kind, connector.Config{BaseURL: c.BaseURL, VerifyTLS: c.Config.VerifyTLS, CAPEM: c.Config.CAPEM, Options: c.Config.Options, Secret: secret})
	return c, conn, err
}

func (e *Engine) Test(ctx context.Context, id string) (*connector.TestResult, error) {
	_, conn, err := e.load(ctx, id)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return conn.Test(ctx)
}

func (e *Engine) acquire(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running[key] {
		return false
	}
	e.running[key] = true
	return true
}

func (e *Engine) release(key string) {
	e.mu.Lock()
	delete(e.running, key)
	e.mu.Unlock()
}

func (e *Engine) IsRunning(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running[id+":inventory"] || e.running[id+":status"]
}

// Trigger starts an inventory (followed by a status run) in the background.
func (e *Engine) Trigger(id string) bool {
	if e.IsRunning(id) {
		return false
	}
	go func() {
		ctx := context.Background()
		if err := e.RunInventory(ctx, id); err == nil {
			_ = e.RunStatus(ctx, id)
		}
	}()
	return true
}

// Start runs the scheduler until ctx is cancelled.
func (e *Engine) Start(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		e.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (e *Engine) tick(ctx context.Context) {
	rows, err := e.db.Query(ctx, `SELECT id::text,
		(last_inventory_at IS NULL OR last_inventory_at < now() - make_interval(secs => inventory_interval)),
		(last_inventory_at IS NOT NULL AND (last_status_at IS NULL OR last_status_at < now() - make_interval(secs => status_interval)))
		FROM connectors WHERE enabled AND agent_id IS NULL`)
	if err != nil {
		slog.Error("scheduler", "err", err)
		return
	}
	type due struct {
		id          string
		inv, status bool
	}
	var todo []due
	for rows.Next() {
		var d due
		if rows.Scan(&d.id, &d.inv, &d.status) == nil {
			todo = append(todo, d)
		}
	}
	rows.Close()
	if e.dnsDue() {
		go func() { _ = e.RunDNSChecks(ctx, false) }()
	}
	for _, d := range todo {
		d := d
		if d.inv {
			go func() {
				if e.RunInventory(ctx, d.id) == nil {
					_ = e.RunStatus(ctx, d.id)
				}
			}()
		} else if d.status {
			go func() { _ = e.RunStatus(ctx, d.id) }()
		}
	}
}

type runStats struct {
	Records   int    `json:"records"`
	Created   int    `json:"created"`
	Linked    int    `json:"linked"`
	Suggested int    `json:"suggested"`
	Gone      int    `json:"gone"`
	Updated   int    `json:"updated"`
	Vulns     *int   `json:"vulnerabilities,omitempty"`
	DNS       *int   `json:"dns_records,omitempty"`
	VulnError string `json:"vulnerability_error,omitempty"`
	// Addresses that assets gained in this run (new assets included):
	// they may trigger a vulnerability scan.
	fresh map[string][]string
}

func (e *Engine) startRun(ctx context.Context, id, kind string) int64 {
	var runID int64
	_ = e.db.QueryRow(ctx, `INSERT INTO connector_runs(connector_id, kind) VALUES ($1,$2) RETURNING id`, id, kind).Scan(&runID)
	return runID
}

func (e *Engine) finishRun(ctx context.Context, runID int64, id, kind string, stats any, runErr error) {
	st, _ := json.Marshal(stats)
	msg := ""
	if runErr != nil {
		msg = truncate(runErr.Error(), 1000)
	}
	_, _ = e.db.Exec(ctx, `UPDATE connector_runs SET finished_at=now(), ok=$2, error=$3, stats=$4 WHERE id=$1`, runID, runErr == nil, msg, st)
	col := "last_inventory_at"
	if kind == "status" {
		col = "last_status_at"
	}
	_, _ = e.db.Exec(ctx, `UPDATE connectors SET `+col+`=now(), last_error=$2 WHERE id=$1`, id, msg)
	_, _ = e.db.Exec(ctx, `DELETE FROM connector_runs WHERE connector_id=$1 AND id NOT IN (SELECT id FROM connector_runs WHERE connector_id=$1 ORDER BY id DESC LIMIT 200)`, id)
	if kind == "inventory" && runErr == nil {
		if err := e.RelinkASM(ctx); err != nil {
			slog.Warn("linking scanned hosts to assets failed", "err", err)
		}
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ErrRunning is returned when a run of the same source is in progress.
var ErrRunning = errors.New("already running")

// ValidType reports whether t is a known asset type.
func ValidType(t string) bool { return slices.Contains(validTypes, t) }

var validTypes = []string{"server", "vm", "client", "switch", "router", "firewall", "access_point", "storage", "printer", "iot", "cloud_resource", "hypervisor", "container", "phone", "cluster", "application", "other"}

// RunInventory fetches all records of a source and reconciles them.
func (e *Engine) RunInventory(ctx context.Context, id string) (err error) {
	if !e.acquire(id + ":inventory") {
		return ErrRunning
	}
	defer e.release(id + ":inventory")
	runID := e.startRun(ctx, id, "inventory")
	stats := &runStats{}
	defer func() { e.finishRun(ctx, runID, id, "inventory", stats, err) }()

	c, conn, err := e.load(ctx, id)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	recs, err := conn.Inventory(cctx)
	if err != nil {
		slog.Warn("inventory failed", "connector", c.Name, "err", err)
		return err
	}
	if err := e.ingestInventory(ctx, c, recs, stats); err != nil {
		return err
	}
	ds, _ := conn.(connector.DNSSource)
	vs, _ := conn.(connector.VulnSource)
	if err := e.syncExtras(ctx, cctx, c, ds, vs, stats); err != nil {
		return err
	}
	e.afterInventory(ctx, c, stats)
	return nil
}

// syncExtras stores the DNS records and vulnerabilities a source provides
// besides its inventory. ds or vs is nil when the source has none.
func (e *Engine) syncExtras(ctx, cctx context.Context, c *connRow, ds connector.DNSSource, vs connector.VulnSource, stats *runStats) error {
	if ds != nil {
		n, derr := e.syncDNS(cctx, c.ID, ds)
		if derr != nil {
			slog.Warn("dns sync failed", "connector", c.Name, "err", derr)
			return derr
		}
		stats.DNS = &n
		go func() { _ = e.RunDNSChecks(context.WithoutCancel(ctx), true) }()
	}
	if vs != nil {
		n, verr := e.syncVulns(cctx, c.ID, vs)
		switch {
		case errors.Is(verr, connector.ErrNotConfigured):
		case verr != nil:
			stats.VulnError = truncate(verr.Error(), 300)
			slog.Warn("vulnerability sync failed", "connector", c.Name, "err", verr)
		default:
			stats.Vulns = &n
		}
	}
	return nil
}

// InventoryExtras are the DNS records and vulnerabilities an agent collected
// together with the inventory of an HTTP source. nil means the source does
// not provide them (or is not set up for them): stored ones are kept.
type InventoryExtras struct {
	DNS        *[]connector.DNSRecord
	Vulns      *[]connector.Vuln
	VulnsError string
}

type dnsList []connector.DNSRecord

func (l dnsList) DNSRecords(context.Context) ([]connector.DNSRecord, error) { return l, nil }

type vulnList struct {
	list []connector.Vuln
	err  error
}

func (l vulnList) Vulnerabilities(context.Context) ([]connector.Vuln, error) { return l.list, l.err }

func (x InventoryExtras) sources() (connector.DNSSource, connector.VulnSource) {
	var ds connector.DNSSource
	var vs connector.VulnSource
	if x.DNS != nil {
		ds = dnsList(*x.DNS)
	}
	switch {
	case x.VulnsError != "":
		vs = vulnList{err: errors.New("agent: " + truncate(x.VulnsError, 280))}
	case x.Vulns != nil:
		vs = vulnList{list: *x.Vulns}
	}
	return ds, vs
}

// IngestInventory stores an inventory that an agent collected and pushed
// for one of its sources. runErr is the agent-side error, recorded as a
// failed run without touching the stored records.
func (e *Engine) IngestInventory(ctx context.Context, id string, recs []connector.Record, runErr error, extras ...InventoryExtras) (err error) {
	// The records are already received: finish storing them (and the run
	// entry) even if the agent's connection drops meanwhile.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Minute)
	defer cancel()
	if !e.acquire(id + ":inventory") {
		return ErrRunning
	}
	defer e.release(id + ":inventory")
	runID := e.startRun(ctx, id, "inventory")
	stats := &runStats{}
	defer func() { e.finishRun(context.WithoutCancel(ctx), runID, id, "inventory", stats, err) }()
	if runErr != nil {
		return runErr
	}
	c, err := e.loadRow(ctx, id)
	if err != nil {
		return err
	}
	if err := e.ingestInventory(ctx, c, recs, stats); err != nil {
		return err
	}
	for _, x := range extras {
		ds, vs := x.sources()
		if err := e.syncExtras(ctx, ctx, c, ds, vs, stats); err != nil {
			return err
		}
	}
	e.afterInventory(ctx, c, stats)
	return nil
}

func (e *Engine) afterInventory(ctx context.Context, c *connRow, stats *runStats) {
	audit.Log(ctx, e.db, audit.System, "connector.inventory", "connector", c.ID, c.Name, stats)
	if n, err := e.FindDuplicates(ctx); err == nil && n > 0 {
		stats.Suggested += n
	}
	slog.Info("inventory done", "connector", c.Name, "records", stats.Records, "created", stats.Created, "linked", stats.Linked, "suggested", stats.Suggested)
	e.triggerVulnScans(ctx, stats.fresh)
}

// ingestInventory reconciles the records of one source in one transaction.
func (e *Engine) ingestInventory(ctx context.Context, c *connRow, recs []connector.Record, stats *runStats) error {
	id := c.ID
	stats.Records = len(recs)
	ignored, err := e.ignoredNetworks(ctx)
	if err != nil {
		return err
	}
	stripIgnored(recs, ignored)
	var vrfID *string
	if v := c.Config.Options["vrf_id"]; v != "" {
		vrfID = &v
	}

	tx, err := e.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	type stored struct {
		id        string
		assetID   *string
		rec       connector.Record
		firstSeen time.Time
	}
	byExt := map[string]*stored{}
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		if r.ExternalID == "" || byExt[r.ExternalID] != nil {
			continue
		}
		if !slices.Contains(validTypes, r.Type) {
			r.Type = "other"
		}
		data, _ := json.Marshal(r)
		st := &stored{rec: r}
		if err := tx.QueryRow(ctx, `INSERT INTO source_records(connector_id, external_id, data) VALUES ($1,$2,$3)
			ON CONFLICT (connector_id, external_id) DO UPDATE SET data=EXCLUDED.data, gone=false, last_seen_at=now()
			RETURNING id::text, asset_id::text, first_seen_at`, id, r.ExternalID, data).Scan(&st.id, &st.assetID, &st.firstSeen); err != nil {
			return err
		}
		if r.Cost != nil {
			if err := storeAccruals(ctx, tx, st.id, Accruals(r.Cost, st.firstSeen, time.Now())); err != nil {
				return err
			}
		}
		byExt[r.ExternalID] = st
		ids = append(ids, st.id)
	}
	tag, err := tx.Exec(ctx, `UPDATE source_records SET gone=true, status_state=NULL, status_summary='', status_details=NULL
		WHERE connector_id=$1 AND NOT gone AND NOT (id::text = ANY($2))`, id, ids)
	if err != nil {
		return err
	}
	stats.Gone = int(tag.RowsAffected())
	// Source-owned interfaces/IPs of vanished records disappear with them.
	if _, err := tx.Exec(ctx, `DELETE FROM interfaces WHERE source_record_id IN (SELECT id FROM source_records WHERE connector_id=$1 AND gone)`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM ip_addresses WHERE source_record_id IN (SELECT id FROM source_records WHERE connector_id=$1 AND gone)`, id); err != nil {
		return err
	}

	idx, err := loadIndex(ctx, tx)
	if err != nil {
		return err
	}
	affected := map[string]bool{}
	for _, ext := range sortedKeys(byExt) {
		st := byExt[ext]
		if st.assetID != nil {
			affected[*st.assetID] = true
			continue
		}
		ident := reconcile.FromRecord(st.rec, id)
		best, res, ambiguous := idx.best(ident, id)
		switch {
		case best != "" && res.Decision == reconcile.Auto && !ambiguous:
			reason, _ := json.Marshal(res)
			if _, err := tx.Exec(ctx, `UPDATE source_records SET asset_id=$2, link_reason=$3 WHERE id=$1`, st.id, best, string(reason)); err != nil {
				return err
			}
			st.assetID = &best
			idx.add(best, ident)
			stats.Linked++
		default:
			newID, err := createAssetFromRecord(ctx, tx, st.rec)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE source_records SET asset_id=$2, link_reason='new' WHERE id=$1`, st.id, newID); err != nil {
				return err
			}
			st.assetID = &newID
			idx.add(newID, ident)
			stats.Created++
			if best != "" && res.Decision >= reconcile.Suggest {
				if ok, err := upsertCandidate(ctx, tx, newID, best, res); err != nil {
					return err
				} else if ok {
					stats.Suggested++
				}
			}
		}
		affected[*st.assetID] = true
	}

	// Interfaces and IPs owned by each record are replaced wholesale.
	assetIDs := make([]string, 0, len(byExt))
	for _, st := range byExt {
		if !slices.Contains(assetIDs, *st.assetID) {
			assetIDs = append(assetIDs, *st.assetID)
		}
	}
	before, err := assetAddresses(ctx, tx, assetIDs)
	if err != nil {
		return err
	}
	for _, st := range byExt {
		if err := syncNetwork(ctx, tx, st.id, *st.assetID, st.rec, vrfID); err != nil {
			return err
		}
	}
	after, err := assetAddresses(ctx, tx, assetIDs)
	if err != nil {
		return err
	}
	stats.fresh = freshAddresses(before, after)
	// Relations reported by this source.
	keep := []string{}
	for _, st := range byExt {
		for _, rel := range st.rec.Relations {
			t := byExt[rel.TargetExternalID]
			if t == nil || t.assetID == nil || *t.assetID == *st.assetID {
				continue
			}
			var rid string
			err := tx.QueryRow(ctx, `INSERT INTO relations(source_asset_id, target_asset_id, type, origin) VALUES ($1,$2,$3,$4)
				ON CONFLICT (source_asset_id, target_asset_id, type) DO UPDATE SET origin = CASE WHEN relations.origin='manual' THEN 'manual' ELSE EXCLUDED.origin END
				RETURNING id::text`, *st.assetID, *t.assetID, rel.Type, id).Scan(&rid)
			if err != nil {
				return err
			}
			keep = append(keep, rid)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM relations WHERE origin=$1 AND NOT (id::text = ANY($2))`, id, keep); err != nil {
		return err
	}
	// Assets whose records went away also need a recompute (last_seen).
	rows, err := tx.Query(ctx, `SELECT DISTINCT asset_id::text FROM source_records WHERE connector_id=$1 AND gone AND asset_id IS NOT NULL`, id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var a string
		if rows.Scan(&a) == nil {
			affected[a] = true
		}
	}
	rows.Close()
	prio := loadPriorities(ctx, tx)
	for a := range affected {
		changed, err := recompute(ctx, tx, a, prio)
		if err != nil {
			return err
		}
		if changed {
			stats.Updated++
		}
	}
	return tx.Commit(ctx)
}

// assetAddresses returns the addresses of the assets, by asset.
func assetAddresses(ctx context.Context, tx pgx.Tx, assetIDs []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(assetIDs) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT asset_id::text, host(address) FROM ip_addresses WHERE asset_id = ANY($1::uuid[])`, assetIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a, ip string
		if err := rows.Scan(&a, &ip); err != nil {
			return nil, err
		}
		out[a] = append(out[a], ip)
	}
	return out, rows.Err()
}

// freshAddresses returns, per asset, the addresses in after that were not in before.
func freshAddresses(before, after map[string][]string) map[string][]string {
	out := map[string][]string{}
	for a, ips := range after {
		for _, ip := range ips {
			if !slices.Contains(before[a], ip) && !slices.Contains(out[a], ip) {
				out[a] = append(out[a], ip)
			}
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	slices.Sort(k)
	return k
}

func createAssetFromRecord(ctx context.Context, tx pgx.Tx, r connector.Record) (string, error) {
	name := r.Name
	if name == "" {
		name = r.Hostname
	}
	if name == "" {
		name = r.ExternalID
	}
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO assets(name, type, hostname, fqdn, vendor, model, serial, os, os_version, environment, url, last_seen_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11, now()) RETURNING id::text`,
		truncate(name, 200), r.Type, r.Hostname, r.FQDN, r.Vendor, r.Model, r.Serial, r.OS, r.OSVersion, truncate(r.Environment, 100), truncate(r.AppURL, 500)).Scan(&id)
	return id, err
}

func syncNetwork(ctx context.Context, tx pgx.Tx, recordID, assetID string, r connector.Record, vrfID *string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM ip_addresses WHERE source_record_id=$1`, recordID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM interfaces WHERE source_record_id=$1`, recordID); err != nil {
		return err
	}
	hidden, err := hiddenNetworks(ctx, tx, assetID)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	addIP := func(ip string, ifID *string) error {
		a := normalizeAddr(ip)
		if a == "" || seen[a] || isHidden(hidden, a) {
			return nil
		}
		seen[a] = true
		_, err := tx.Exec(ctx, `INSERT INTO ip_addresses(address, vrf_id, asset_id, interface_id, source_record_id) VALUES ($1::inet,$2,$3,$4,$5)`,
			a, vrfID, assetID, ifID, recordID)
		return err
	}
	for _, it := range r.Interfaces {
		var mac *string
		if m := reconcile.NormalizeMAC(it.MAC, ""); m != "" {
			mac = &m
		}
		var ifID string
		if err := tx.QueryRow(ctx, `INSERT INTO interfaces(asset_id, name, mac, source_record_id) VALUES ($1,$2,$3::macaddr,$4) RETURNING id::text`,
			assetID, truncate(it.Name, 100), mac, recordID).Scan(&ifID); err != nil {
			return err
		}
		for _, ip := range it.IPs {
			if err := addIP(ip, &ifID); err != nil {
				return err
			}
		}
	}
	for _, ip := range r.IPs {
		if err := addIP(ip, nil); err != nil {
			return err
		}
	}
	return ApplyPrimary(ctx, tx, assetID)
}

// ApplyPrimary marks the asset's chosen primary addresses as the only primary
// ones of their scope: assets.primary_address for internal addresses,
// assets.primary_public_address for external ones. A scope without a choice
// keeps its existing flags.
func ApplyPrimary(ctx context.Context, tx pgx.Tx, assetID string) error {
	_, err := tx.Exec(ctx, `UPDATE ip_addresses i SET is_primary = (host(i.address) = host(c.chosen))
		FROM (SELECT i2.id, CASE WHEN ip_is_public(i2.address) THEN a.primary_public_address ELSE a.primary_address END AS chosen
			FROM ip_addresses i2 JOIN assets a ON a.id=i2.asset_id WHERE a.id=$1) c
		WHERE i.id=c.id AND c.chosen IS NOT NULL AND i.is_primary IS DISTINCT FROM (host(i.address) = host(c.chosen))`, assetID)
	return err
}

func hiddenNetworks(ctx context.Context, tx pgx.Tx, assetID string) ([]netip.Prefix, error) {
	rows, err := tx.Query(ctx, `SELECT network::text FROM asset_hidden_ips WHERE asset_id=$1`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netip.Prefix
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

func isHidden(hidden []netip.Prefix, addr string) bool {
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		addr = addr[:i]
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range hidden {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// normalizeAddr returns a host address without mask, or "" if not useful.
func normalizeAddr(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '%'); i >= 0 { // zone
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
		return ""
	}
	return a.Unmap().String()
}

func loadPriorities(ctx context.Context, q pgx.Tx) map[string][]string {
	p := reconcile.DefaultPriorities
	var raw []byte
	if q.QueryRow(ctx, `SELECT value FROM settings WHERE key='field_priorities'`).Scan(&raw) == nil {
		var m map[string][]string
		if json.Unmarshal(raw, &m) == nil && len(m) > 0 {
			p = m
		}
	}
	return p
}

// recompute projects record values into the asset. Returns true if changed.
func recompute(ctx context.Context, tx pgx.Tx, assetID string, prio map[string][]string) (bool, error) {
	cur := map[string]string{}
	var locked []string
	var name, typ, host, fqdn, vendor, model, serial, os, osv, env, appURL string
	err := tx.QueryRow(ctx, `SELECT name, type, hostname, fqdn, vendor, model, serial, os, os_version, environment, url, locked_fields FROM assets WHERE id=$1 FOR UPDATE`, assetID).
		Scan(&name, &typ, &host, &fqdn, &vendor, &model, &serial, &os, &osv, &env, &appURL, &locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	cur["name"], cur["type"], cur["hostname"], cur["fqdn"], cur["vendor"], cur["model"], cur["serial"], cur["os"], cur["os_version"] = name, typ, host, fqdn, vendor, model, serial, os, osv
	cur["environment"], cur["url"] = env, appURL
	// Scanner records (is_scanner_kind) only carry findings, never asset fields.
	rows, err := tx.Query(ctx, `SELECT c.kind, s.data FROM source_records s JOIN connectors c ON c.id=s.connector_id
		WHERE s.asset_id=$1 AND NOT s.gone AND NOT is_scanner_kind(c.kind)`, assetID)
	if err != nil {
		return false, err
	}
	var recs []reconcile.SourcedRecord
	for rows.Next() {
		var kind string
		var data []byte
		if err := rows.Scan(&kind, &data); err != nil {
			rows.Close()
			return false, err
		}
		var r connector.Record
		if json.Unmarshal(data, &r) == nil {
			recs = append(recs, reconcile.SourcedRecord{Kind: kind, Record: r})
		}
	}
	rows.Close()
	out := reconcile.Project(recs, prio, locked, cur)
	if !slices.Contains(validTypes, out["type"]) {
		out["type"] = cur["type"]
	}
	changed := false
	for k, v := range out {
		if cur[k] != v {
			changed = true
		}
	}
	_, err = tx.Exec(ctx, `UPDATE assets SET name=$2, type=$3, hostname=$4, fqdn=$5, vendor=$6, model=$7, serial=$8, os=$9, os_version=$10,
		environment=$12, url=$13,
		last_seen_at=(SELECT max(s.last_seen_at) FROM source_records s JOIN connectors c ON c.id=s.connector_id
			WHERE s.asset_id=$1 AND NOT s.gone AND NOT is_scanner_kind(c.kind)),
		updated_at=CASE WHEN $11 THEN now() ELSE updated_at END WHERE id=$1`,
		assetID, truncate(out["name"], 200), out["type"], out["hostname"], out["fqdn"], out["vendor"], out["model"], out["serial"], out["os"], out["os_version"], changed,
		truncate(out["environment"], 100), truncate(out["url"], 500))
	return changed, err
}

// Recompute is used after manual edits (e.g. unlocking a field).
func (e *Engine) Recompute(ctx context.Context, assetID string) error {
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := recompute(ctx, tx, assetID, loadPriorities(ctx, tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RunStatus refreshes health information of all records of a source.
func (e *Engine) RunStatus(ctx context.Context, id string) (err error) {
	if !e.acquire(id + ":status") {
		return ErrRunning
	}
	defer e.release(id + ":status")
	runID := e.startRun(ctx, id, "status")
	stats := map[string]int{}
	defer func() { e.finishRun(ctx, runID, id, "status", stats, err) }()
	_, conn, err := e.load(ctx, id)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	sts, err := conn.Status(cctx)
	if err != nil {
		return err
	}
	return e.applyStatus(ctx, id, sts, stats)
}

// IngestStatus stores health information an agent pushed for one of its sources.
func (e *Engine) IngestStatus(ctx context.Context, id string, sts []connector.Status, runErr error) (err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer cancel()
	if !e.acquire(id + ":status") {
		return ErrRunning
	}
	defer e.release(id + ":status")
	runID := e.startRun(ctx, id, "status")
	stats := map[string]int{}
	defer func() { e.finishRun(context.WithoutCancel(ctx), runID, id, "status", stats, err) }()
	if runErr != nil {
		return runErr
	}
	return e.applyStatus(ctx, id, sts, stats)
}

func (e *Engine) applyStatus(ctx context.Context, id string, sts []connector.Status, stats map[string]int) error {
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seen := []string{}
	for _, s := range sts {
		if !slices.Contains([]string{"ok", "warn", "crit", "unknown", "off"}, s.State) {
			s.State = "unknown"
		}
		d, _ := json.Marshal(s.Details)
		tag, err := tx.Exec(ctx, `UPDATE source_records SET status_state=$3, status_summary=$4, status_details=$5, status_at=now()
			WHERE connector_id=$1 AND external_id=$2 AND NOT gone`, id, s.ExternalID, s.State, truncate(s.Summary, 500), d)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			seen = append(seen, s.ExternalID)
			stats[s.State]++
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE source_records SET status_state='unknown', status_summary='no status reported', status_at=now()
		WHERE connector_id=$1 AND NOT gone AND NOT (external_id = ANY($2))`, id, seen); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ignoredNetworks returns the global IP ignore list (Settings).
func (e *Engine) ignoredNetworks(ctx context.Context) ([]netip.Prefix, error) {
	rows, err := e.db.Query(ctx, `SELECT network::text FROM ignored_networks`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netip.Prefix
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

// stripIgnored removes globally ignored addresses from the records, before
// they are stored and used for duplicate matching: the same Docker bridge
// address on many hosts must neither show up nor link those hosts.
func stripIgnored(recs []connector.Record, ignored []netip.Prefix) {
	if len(ignored) == 0 {
		return
	}
	keep := func(ips []string) []string {
		out := ips[:0]
		for _, ip := range ips {
			if !isHidden(ignored, normalizeAddr(ip)) {
				out = append(out, ip)
			}
		}
		return out
	}
	for i := range recs {
		r := &recs[i]
		r.IPs = keep(r.IPs)
		for j := range r.Interfaces {
			it := &r.Interfaces[j]
			it.IPs = keep(it.IPs)
		}
	}
}
