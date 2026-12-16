package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/audit"
)

// KindVulnscan is the source kind of the network vulnerability scanner
// (netventory-vulnscan). Its records only carry findings of assets that
// already exist: they never create, move or describe assets.
const KindVulnscan = "agent_vulnscan"

// IsScannerKind reports whether sources of the kind only deliver findings
// about existing systems (SQL: is_scanner_kind). Their records never create,
// move or describe an asset.
func IsScannerKind(kind string) bool { return kind == KindVulnscan || kind == KindASM }

const (
	// MaxScanTargets caps the assets handed to one scanner source.
	MaxScanTargets = 20_000
	// maxJobAssets caps the asset ids of one partial run job; beyond that
	// the job becomes a full scan.
	maxJobAssets = 5_000
)

// SplitList splits comma, semicolon, whitespace or newline separated option values.
func SplitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// ParseScanTarget accepts a CIDR or a single address; scans are limited to
// /16 (IPv4) and /112 (IPv6) per target so a typo cannot start a huge sweep.
func ParseScanTarget(t string) (netip.Prefix, error) {
	t = strings.TrimSpace(t)
	var p netip.Prefix
	if strings.Contains(t, "/") {
		var err error
		if p, err = netip.ParsePrefix(t); err != nil {
			return p, err
		}
	} else {
		a, err := netip.ParseAddr(t)
		if err != nil {
			return p, err
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	minBits := 16
	if p.Addr().Is6() {
		minBits = 112
	}
	if p.Bits() < minBits {
		return p, fmt.Errorf("%s is too large (at most /%d per target)", t, minBits)
	}
	return p, nil
}

// ResolveScanTargets merges the literal targets and the IPAM prefixes
// (prefix_ids) of a scan source into CIDRs. Entries that are invalid or too
// large are skipped (validation refuses them when the source is saved).
func ResolveScanTargets(ctx context.Context, q queryer, opts map[string]string) ([]netip.Prefix, error) {
	seen := map[netip.Prefix]bool{}
	out := []netip.Prefix{}
	add := func(p netip.Prefix) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, t := range SplitList(opts["targets"]) {
		if p, err := ParseScanTarget(t); err == nil {
			add(p)
		}
	}
	if ids := SplitList(opts["prefix_ids"]); len(ids) > 0 {
		rows, err := q.Query(ctx, `SELECT cidr::text FROM prefixes WHERE id::text = ANY($1) ORDER BY cidr`, ids)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				return nil, err
			}
			if p, err := ParseScanTarget(c); err == nil {
				add(p)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// VulnScope is the resolved scope of a vulnerability scan source: assets
// with an address inside CIDRs, optionally narrowed by type and tag.
type VulnScope struct {
	CIDRs []netip.Prefix
	Types []string
	Tags  []string
}

// ResolveVulnScope resolves the scope options of an agent_vulnscan source.
func ResolveVulnScope(ctx context.Context, q queryer, opts map[string]string) (VulnScope, error) {
	cidrs, err := ResolveScanTargets(ctx, q, opts)
	if err != nil {
		return VulnScope{}, err
	}
	return VulnScope{CIDRs: cidrs, Types: SplitList(opts["asset_types"]), Tags: splitTags(opts["tags"])}, nil
}

// splitTags splits the tag filter: tags may contain spaces, so only commas,
// semicolons and newlines separate them.
func splitTags(s string) []string {
	out := []string{}
	for _, t := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' }) {
		if t = strings.TrimSpace(t); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// SplitTags is splitTags for the API's validation.
func SplitTags(s string) []string { return splitTags(s) }

// Contains reports whether the address lies inside the scope's networks.
func (sc VulnScope) Contains(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range sc.CIDRs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ScanTarget is one asset a scanner source scans: only the addresses inside
// the scope are listed. Ports are the open ports a network scan reported.
type ScanTarget struct {
	AssetID  string   `json:"asset_id"`
	Name     string   `json:"name"`
	IPs      []string `json:"ips"`
	Hostname string   `json:"hostname,omitempty"`
	Ports    []int    `json:"ports,omitempty"`
}

// ScopeTargets lists the assets inside the scope. If only is not nil, the
// result is limited to those asset ids (ids that are not UUIDs are ignored).
// Decommissioned assets are never scanned.
func ScopeTargets(ctx context.Context, q queryer, sc VulnScope, only []string) ([]ScanTarget, error) {
	out := []ScanTarget{}
	if len(sc.CIDRs) == 0 {
		return out, nil
	}
	restrict := only != nil
	ids := []string{}
	for _, id := range only {
		if uuidRe.MatchString(id) && !slices.Contains(ids, strings.ToLower(id)) {
			ids = append(ids, strings.ToLower(id))
		}
	}
	if restrict && len(ids) == 0 {
		return out, nil
	}
	types := sc.Types
	if types == nil {
		types = []string{}
	}
	tags := sc.Tags
	if tags == nil {
		tags = []string{}
	}
	rows, err := q.Query(ctx, `SELECT a.id::text, a.name, a.hostname,
			array_agg(DISTINCT host(i.address) ORDER BY host(i.address)) AS ips,
			coalesce((SELECT string_agg(s.data->'attributes'->>'open_ports', ',') FROM source_records s JOIN connectors c ON c.id=s.connector_id
				WHERE s.asset_id=a.id AND NOT s.gone AND c.kind='agent_netscan'), '') AS ports
		FROM assets a JOIN ip_addresses i ON i.asset_id=a.id
		WHERE i.address <<= ANY($1::inet[]) AND a.status <> 'decommissioned'
			AND (cardinality($2::text[]) = 0 OR a.type = ANY($2::text[]))
			AND (cardinality($3::text[]) = 0 OR a.tags && $3::text[])
			AND (NOT $4 OR a.id::text = ANY($5::text[]))
		GROUP BY a.id ORDER BY a.name, a.id LIMIT $6`, sc.CIDRs, types, tags, restrict, ids, MaxScanTargets)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t ScanTarget
		var ports string
		if err := rows.Scan(&t.AssetID, &t.Name, &t.Hostname, &t.IPs, &ports); err != nil {
			return nil, err
		}
		t.Ports = parsePorts(ports)
		out = append(out, t)
	}
	return out, rows.Err()
}

func parsePorts(s string) []int {
	var out []int
	for _, p := range SplitList(s) {
		n, err := strconv.Atoi(p)
		if err == nil && n >= 1 && n <= 65535 && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	if len(out) > 1024 {
		out = out[:1024]
	}
	return out
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// vulnCVERe accepts what the scanner may report as identifier: a CVE id or
// NUCLEI-<template-id> for findings without a CVE.
var vulnCVERe = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,}|NUCLEI-[a-z0-9][a-z0-9_-]{0,100})$`)

// NormalizeScanCVE returns the canonical identifier of a scanner finding,
// or "" if it is not acceptable.
func NormalizeScanCVE(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 4 && strings.EqualFold(s[:4], "CVE-") {
		s = strings.ToUpper(s)
	} else if len(s) > 7 && strings.EqualFold(s[:7], "NUCLEI-") {
		s = "NUCLEI-" + strings.ToLower(s[7:])
	}
	if !vulnCVERe.MatchString(s) {
		return ""
	}
	return s
}

type vulnRunStats struct {
	Scanned int `json:"scanned"`
	Ignored int `json:"ignored,omitempty"`
	Vulns   int `json:"vulnerabilities"`
	Removed int `json:"removed,omitempty"`
}

// IngestVulns stores the result of a network vulnerability scan. scanned
// lists the assets that were fully scanned (also those without findings);
// their findings are replaced. Assets that do not exist or are outside the
// source's scope are ignored. runErr is the agent-side error: the run is
// recorded as failed, but findings of fully scanned assets are still kept.
func (e *Engine) IngestVulns(ctx context.Context, id string, scanned []string, vulns []connector.Vuln, runErr error) (err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
	defer cancel()
	if !e.acquire(id + ":inventory") {
		return ErrRunning
	}
	defer e.release(id + ":inventory")
	runID := e.startRun(ctx, id, "inventory")
	stats := &vulnRunStats{}
	defer func() {
		if err == nil && runErr != nil {
			err = runErr
		}
		e.finishRun(context.WithoutCancel(ctx), runID, id, "inventory", stats, err)
	}()
	c, err := e.loadRow(ctx, id)
	if err != nil {
		return err
	}
	if c.Kind != KindVulnscan {
		return errors.New("not a vulnerability scan source")
	}
	if len(scanned) == 0 && runErr != nil {
		return runErr
	}
	sc, err := ResolveVulnScope(ctx, e.db, c.Config.Options)
	if err != nil {
		return err
	}
	inScope, err := ScopeTargets(ctx, e.db, sc, nil)
	if err != nil {
		return err
	}
	scope := map[string]ScanTarget{}
	scopeIDs := make([]string, 0, len(inScope))
	for _, t := range inScope {
		scope[t.AssetID] = t
		scopeIDs = append(scopeIDs, t.AssetID)
	}
	done := []string{}
	for _, a := range scanned {
		a = strings.ToLower(strings.TrimSpace(a))
		if _, ok := scope[a]; ok && !slices.Contains(done, a) {
			done = append(done, a)
		} else if !ok {
			stats.Ignored++
		}
	}
	stats.Scanned = len(done)
	list := make([]connector.Vuln, 0, len(vulns))
	for _, v := range vulns {
		v.ExternalID = strings.ToLower(strings.TrimSpace(v.ExternalID))
		if v.CVE = NormalizeScanCVE(v.CVE); v.CVE == "" || !slices.Contains(done, v.ExternalID) {
			continue
		}
		// Network findings have no package; the template names the check.
		v.Package, v.Version, v.FixedVersion = "", "", ""
		list = append(list, v)
	}

	tx, err := e.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Records of assets that were deleted, merged into another one or left
	// the scope go away together with their findings.
	tag, err := tx.Exec(ctx, `DELETE FROM source_records WHERE connector_id=$1
		AND (asset_id IS NULL OR asset_id::text <> external_id OR NOT (external_id = ANY($2)))`, id, scopeIDs)
	if err != nil {
		return err
	}
	stats.Removed = int(tag.RowsAffected())
	for _, a := range done {
		data, _ := json.Marshal(map[string]string{"name": scope[a].Name})
		if _, err := tx.Exec(ctx, `INSERT INTO source_records(connector_id, external_id, data, asset_id, manual_link, link_reason)
			VALUES ($1, $2::text, $3, $2::text::uuid, true, 'vulnscan')
			ON CONFLICT (connector_id, external_id) DO UPDATE SET data=EXCLUDED.data, asset_id=EXCLUDED.asset_id, manual_link=true,
				link_reason='vulnscan', gone=false, last_seen_at=now()`, id, a, data); err != nil {
			return err
		}
	}
	n, err := ingestVulns(ctx, tx, id, list, done)
	if err != nil {
		return err
	}
	stats.Vulns = n
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	audit.Log(ctx, e.db, audit.System, "connector.vulnscan", "connector", c.ID, c.Name, stats)
	slog.Info("vulnerability scan stored", "connector", c.Name, "scanned", stats.Scanned, "vulnerabilities", stats.Vulns, "ignored", stats.Ignored)
	return nil
}

// EnqueueAgentRun creates a run job for an agent source. With assetIDs the
// job is partial ({"asset_ids": [...]}); a pending partial job of the same
// source absorbs further ids instead of creating another job, and a pending
// full job already covers them. Without assetIDs a pending partial job is
// widened to a full one. It returns the job id and whether a job was created.
func (e *Engine) EnqueueAgentRun(ctx context.Context, connectorID string, assetIDs []string) (string, bool, error) {
	return e.enqueue(ctx, connectorID, assetIDs, false)
}

func (e *Engine) enqueue(ctx context.Context, connectorID string, only []string, asm bool) (string, bool, error) {
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	id, created, err := enqueueRun(ctx, tx, connectorID, only, asm)
	if err != nil {
		return "", false, err
	}
	return id, created, tx.Commit(ctx)
}

// jobParams narrows a run job to some assets (agent_vulnscan) or attack
// surface targets (agent_asm).
type jobParams struct {
	AssetIDs []string `json:"asset_ids,omitempty"`
	ASMKeys  []string `json:"asm_keys,omitempty"`
}

// enqueueRun queues a run job for the given assets or targets; only == nil
// means a full run. asm tells which of the two the ids are.
func enqueueRun(ctx context.Context, tx pgx.Tx, connectorID string, only []string, asm bool) (string, bool, error) {
	field := func(p *jobParams) *[]string {
		if asm {
			return &p.ASMKeys
		}
		return &p.AssetIDs
	}
	var agentID string
	// Locking the source serialises concurrent enqueues of the same source.
	if err := tx.QueryRow(ctx, `SELECT agent_id::text FROM connectors WHERE id=$1 AND agent_id IS NOT NULL FOR UPDATE`, connectorID).Scan(&agentID); err != nil {
		return "", false, err
	}
	var jobID string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT id::text, params FROM agent_jobs WHERE connector_id=$1 AND type='run' AND state='pending'
		ORDER BY created_at LIMIT 1`, connectorID).Scan(&jobID, &raw)
	switch {
	case err == nil:
		if raw == nil {
			return jobID, false, nil // a full run is already queued
		}
		var p jobParams
		_ = json.Unmarshal(raw, &p)
		var params []byte
		if only != nil {
			ids := field(&p)
			for _, a := range only {
				if !slices.Contains(*ids, a) {
					*ids = append(*ids, a)
				}
			}
			if len(*ids) <= maxJobAssets {
				params, _ = json.Marshal(p)
			}
		}
		_, err = tx.Exec(ctx, `UPDATE agent_jobs SET params=$2 WHERE id=$1`, jobID, params)
		return jobID, false, err
	case !errors.Is(err, pgx.ErrNoRows):
		return "", false, err
	}
	if only == nil {
		// A full run that is already running is not started twice.
		err := tx.QueryRow(ctx, `SELECT id::text FROM agent_jobs WHERE connector_id=$1 AND type='run' AND state='running' AND params IS NULL LIMIT 1`,
			connectorID).Scan(&jobID)
		if err == nil {
			return jobID, false, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return "", false, err
		}
	}
	var params []byte
	if only != nil && len(only) <= maxJobAssets {
		var p jobParams
		*field(&p) = only
		params, _ = json.Marshal(p)
	}
	err = tx.QueryRow(ctx, `INSERT INTO agent_jobs(agent_id, connector_id, type, params) VALUES ($1,$2,'run',$3) RETURNING id::text`,
		agentID, connectorID, params).Scan(&jobID)
	return jobID, err == nil, err
}

// triggerVulnScans queues partial scans of assets that an inventory just
// created or that gained an address, for every enabled scanner source that
// opted in (scan_new_assets) and whose scope contains such an address. It
// runs in its own transaction; failures are only logged.
func (e *Engine) triggerVulnScans(ctx context.Context, fresh map[string][]string) {
	if len(fresh) == 0 {
		return
	}
	if err := e.doTriggerVulnScans(ctx, fresh); err != nil {
		slog.Warn("queueing vulnerability scans of new assets failed", "err", err)
	}
}

func (e *Engine) doTriggerVulnScans(ctx context.Context, fresh map[string][]string) error {
	rows, err := e.db.Query(ctx, `SELECT c.id::text, c.config FROM connectors c JOIN agents a ON a.id=c.agent_id
		WHERE c.kind='agent_vulnscan' AND c.enabled AND a.enabled AND 'vulnscan' = ANY(a.capabilities) ORDER BY c.id`)
	if err != nil {
		return err
	}
	type src struct {
		id  string
		cfg ConnectorConfig
	}
	var srcs []src
	for rows.Next() {
		var s src
		var raw []byte
		if err := rows.Scan(&s.id, &raw); err != nil {
			rows.Close()
			return err
		}
		if json.Unmarshal(raw, &s.cfg) == nil && s.cfg.Options["scan_new_assets"] != "false" {
			srcs = append(srcs, s)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, s := range srcs {
		sc, err := ResolveVulnScope(ctx, e.db, s.cfg.Options)
		if err != nil {
			return err
		}
		cand := []string{}
		for _, a := range sortedKeys(fresh) {
			if slices.ContainsFunc(fresh[a], sc.Contains) {
				cand = append(cand, a)
			}
		}
		if len(cand) == 0 {
			continue
		}
		// Applies the type/tag filters and skips decommissioned assets.
		ts, err := ScopeTargets(ctx, e.db, sc, cand)
		if err != nil {
			return err
		}
		if len(ts) == 0 {
			continue
		}
		ids := make([]string, len(ts))
		for i, t := range ts {
			ids[i] = t.AssetID
		}
		jobID, created, err := e.EnqueueAgentRun(ctx, s.id, ids)
		if err != nil {
			return err
		}
		slog.Info("vulnerability scan of new assets queued", "connector", s.id, "job", jobID, "assets", len(ids), "new_job", created)
	}
	return nil
}
