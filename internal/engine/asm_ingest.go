package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/audit"
)

// Limits of one uploaded block; everything beyond is dropped.
const (
	MaxASMBlock       = 512 // hosts per upload
	maxASMServices    = 1024
	maxASMFacts       = 128 // per service
	maxASMHostVulns   = 2000
	asmClosedAfter    = 2 // scans in a row without an answer
	asmEventRetention = 365
	// Addresses of a marked subnet without any open port for this long are
	// forgotten; a device that appears there later counts as new.
	asmForgetDays = 30
)

// ASMFact is one observation about a service.
type ASMFact struct {
	Kind  string `json:"kind"` // software, header, cookie, banner, tls, cert
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ASMService is one open port.
type ASMService struct {
	Port       int       `json:"port"`
	Name       string    `json:"name"`
	TLS        bool      `json:"tls"`
	Title      string    `json:"title"`
	HTTPStatus int       `json:"http_status"`
	Redirect   string    `json:"redirect"`
	Facts      []ASMFact `json:"facts"`
}

// ASMHost is the result for one address or name.
type ASMHost struct {
	Key      string       `json:"key"`
	State    string       `json:"state"` // ok, unreachable, outside, excluded, unresolved, error
	Detail   string       `json:"detail"`
	Resolved []string     `json:"resolved"`
	Services []ASMService `json:"services"`
	// VulnPorts were checked for vulnerabilities; VulnComplete: all open ones.
	VulnPorts    []int `json:"vuln_ports"`
	VulnComplete bool  `json:"vuln_complete"`
}

// ASMNet reports how far a marked subnet lies inside the scan boundary.
// Complete is set once all its addresses were scanned in this run.
type ASMNet struct {
	CIDR     string `json:"cidr"`
	State    string `json:"state"` // ok, partial, outside
	Complete bool   `json:"complete"`
}

// ASMResult is one block of a scan; the last one has Final set.
type ASMResult struct {
	Hosts     []ASMHost
	Nets      []ASMNet
	Vulns     []connector.Vuln
	Final     bool
	StartedAt *time.Time
}

// ASMIngestStats counts what a block changed.
type ASMIngestStats struct {
	Hosts   int `json:"hosts"`
	Ignored int `json:"ignored,omitempty"`
}

type asmRunStats struct {
	Hosts     int `json:"hosts"`
	Reachable int `json:"reachable"`
	Services  int `json:"services"`
	Vulns     int `json:"vulnerabilities"`
	Events    int `json:"changes"`
	Removed   int `json:"removed,omitempty"`
}

var (
	asmHostStates = []string{"ok", "unreachable", "outside", "excluded", "unresolved", "error"}
	asmNetStates  = []string{"ok", "partial", "outside"}
	asmFactKinds  = []string{"software", "header", "cookie", "banner", "tls", "cert"}
	asmServiceRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,31}$`)
	asmHeaderRe   = regexp.MustCompile(`^[a-z0-9!#$%&'*+.^_|~-]{1,64}$`)
)

// asmLostHeaders are the headers whose disappearance is an alert.
var asmLostHeaders = []string{"strict-transport-security", "content-security-policy"}

// cleanText makes a string from a scanned system safe to store and show:
// valid UTF-8, printable, no control or formatting characters, at most n runes.
func cleanText(s string, n int) string {
	var b strings.Builder
	count, space := 0, false
	for _, r := range strings.ToValidUTF8(s, "") {
		if count >= n {
			break
		}
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			space = b.Len() > 0
			continue
		}
		if !unicode.IsPrint(r) {
			continue // bidi overrides, zero-width characters, …
		}
		if space {
			b.WriteByte(' ')
			count++
			space = false
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// cleanASMService validates one reported service; ok is false if it is unusable.
func cleanASMService(s ASMService) (ASMService, bool) {
	if s.Port < 1 || s.Port > 65535 {
		return s, false
	}
	if s.Name = strings.ToLower(strings.TrimSpace(s.Name)); !asmServiceRe.MatchString(s.Name) {
		s.Name = ""
	}
	s.Title, s.Redirect = cleanText(s.Title, 300), cleanText(s.Redirect, 500)
	if s.HTTPStatus < 100 || s.HTTPStatus > 599 {
		s.HTTPStatus = 0
	}
	facts := []ASMFact{}
	seen := map[string]bool{}
	for _, f := range s.Facts {
		if len(facts) >= maxASMFacts {
			break
		}
		if !slices.Contains(asmFactKinds, f.Kind) {
			continue
		}
		limit := 512
		switch f.Kind {
		case "header":
			if f.Name = strings.ToLower(strings.TrimSpace(f.Name)); !asmHeaderRe.MatchString(f.Name) {
				continue
			}
		case "cookie":
			f.Value = "" // never store cookie contents, whatever the agent sends
		case "cert":
			if f.Name == "names" {
				limit = 4000
			}
			if f.Name == "not_after" || f.Name == "not_before" {
				t, err := time.Parse(time.RFC3339, f.Value)
				if err != nil || t.Year() < 1950 || t.Year() > 9999 {
					continue
				}
				f.Value = t.UTC().Format(time.RFC3339) // cast to timestamptz in queries
			}
		}
		f.Name, f.Value = cleanText(f.Name, 100), cleanText(f.Value, limit)
		key := f.Kind + "\x00" + f.Name
		if f.Name == "" || seen[key] {
			continue
		}
		seen[key] = true
		facts = append(facts, f)
	}
	s.Facts = facts
	return s, true
}

// IngestASM stores one block of an attack surface scan. Hosts that are not
// (or no longer) marked are ignored: the agent cannot add targets. Changes
// against the previous scan become events; the first complete scan of a host
// is the baseline. runErr is the agent-side error; blocks stored before it
// are kept.
func (e *Engine) IngestASM(ctx context.Context, id string, res ASMResult, runErr error) (stats ASMIngestStats, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
	defer cancel()
	if !e.acquire(id + ":inventory") {
		return stats, ErrRunning
	}
	defer e.release(id + ":inventory")
	c, err := e.loadRow(ctx, id)
	if err != nil {
		return stats, err
	}
	if c.Kind != KindASM {
		return stats, errors.New("not an attack surface source")
	}
	// Only the last block (or a failure) is a run in the source's history.
	if res.Final || runErr != nil {
		run := &asmRunStats{}
		runID := e.startRun(ctx, id, "inventory")
		started := time.Now()
		if res.StartedAt != nil && res.StartedAt.Before(started) && time.Since(*res.StartedAt) < 7*24*time.Hour {
			started = *res.StartedAt
			_, _ = e.db.Exec(ctx, `UPDATE connector_runs SET started_at=$2 WHERE id=$1`, runID, started)
		}
		defer func() {
			if err == nil {
				err = e.finishASM(ctx, id, started, run)
			}
			if err == nil && runErr != nil {
				err = runErr
			}
			e.finishRun(context.WithoutCancel(ctx), runID, id, "inventory", run, err)
			if err == nil {
				audit.Log(ctx, e.db, audit.System, "connector.asm", "connector", c.ID, c.Name, run)
				slog.Info("attack surface scan stored", "connector", c.Name, "hosts", run.Hosts, "services", run.Services, "changes", run.Events)
			}
		}()
	}

	tx, err := e.db.Begin(ctx)
	if err != nil {
		return stats, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	sc, err := ResolveASM(ctx, tx)
	if err != nil {
		return stats, err
	}
	in := &asmIngest{tx: tx, connectorID: id, external: asmExternal(c.Config.Options), scope: sc, vulns: map[string][]connector.Vuln{}}
	for _, v := range res.Vulns {
		if v.CVE = NormalizeScanCVE(v.CVE); v.CVE != "" && len(in.vulns[v.ExternalID]) < maxASMHostVulns {
			in.vulns[v.ExternalID] = append(in.vulns[v.ExternalID], v)
		}
	}
	if err := in.loadNets(ctx); err != nil {
		return stats, err
	}
	for i, h := range res.Hosts {
		if i >= MaxASMBlock || !sc.Contains(h.Key) || !slices.Contains(asmHostStates, h.State) {
			stats.Ignored++
			continue
		}
		if err := in.host(ctx, h); err != nil {
			return stats, fmt.Errorf("%s: %w", truncate(h.Key, 300), err)
		}
		stats.Hosts++
	}
	if runErr == nil {
		if err := in.storeNets(ctx, res.Nets); err != nil {
			return stats, err
		}
	}
	return stats, tx.Commit(ctx)
}

// finishASM closes a run: it removes what is no longer marked and counts.
func (e *Engine) finishASM(ctx context.Context, id string, started time.Time, run *asmRunStats) error {
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	sc, err := ResolveASM(ctx, tx)
	if err != nil {
		return err
	}
	if run.Removed, err = pruneASM(ctx, tx, sc); err != nil {
		return err
	}
	// Addresses of marked subnets that stopped answering for good.
	rows, err := tx.Query(ctx, `SELECT sr.id::text, sr.external_id FROM source_records sr JOIN asm_hosts h ON h.source_record_id=sr.id
		WHERE sr.connector_id=$1 AND h.kind='ip' AND NOT EXISTS(SELECT 1 FROM asm_services s WHERE s.source_record_id=h.source_record_id
			AND (s.closed_at IS NULL OR s.closed_at > now() - make_interval(days => $2)))`, id, asmForgetDays)
	if err != nil {
		return err
	}
	forget := []string{}
	for rows.Next() {
		var rid, key string
		if err := rows.Scan(&rid, &key); err != nil {
			rows.Close()
			return err
		}
		if !sc.keys[key] { // addresses marked on their own stay listed
			forget = append(forget, rid)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM source_records WHERE id::text = ANY($1)`, forget); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM asm_events WHERE at < now() - make_interval(days => $1)`, asmEventRetention); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE h.updated_at >= $2)::int, count(*) FILTER (WHERE h.updated_at >= $2 AND h.state='ok')::int,
			coalesce(sum((SELECT count(*) FROM asm_services s WHERE s.source_record_id=h.source_record_id AND s.closed_at IS NULL)), 0)::int,
			coalesce(sum((SELECT count(*) FROM vulnerabilities v WHERE v.source_record_id=h.source_record_id)), 0)::int,
			coalesce(sum((SELECT count(*) FROM asm_events x WHERE x.source_record_id=h.source_record_id AND x.at >= $2)), 0)::int
		FROM asm_hosts h JOIN source_records sr ON sr.id=h.source_record_id WHERE sr.connector_id=$1`, id, started).
		Scan(&run.Hosts, &run.Reachable, &run.Services, &run.Vulns, &run.Events); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// asmIngest stores the hosts of one block inside a transaction.
type asmIngest struct {
	tx          pgx.Tx
	connectorID string
	external    bool
	scope       *ASMScope
	vulns       map[string][]connector.Vuln
	baselined   []netip.Prefix // subnets that were completely scanned before
}

func (in *asmIngest) loadNets(ctx context.Context) error {
	rows, err := in.tx.Query(ctx, `SELECT cidr::text FROM asm_nets WHERE connector_id=$1 AND baseline_at IS NOT NULL`, in.connectorID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return err
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			in.baselined = append(in.baselined, p)
		}
	}
	return rows.Err()
}

func (in *asmIngest) storeNets(ctx context.Context, nets []ASMNet) error {
	for _, n := range nets {
		p, err := netip.ParsePrefix(n.CIDR)
		if err != nil || !slices.Contains(in.scope.nets, p) || !slices.Contains(asmNetStates, n.State) {
			continue
		}
		done := n.Complete && n.State != "outside"
		if _, err := in.tx.Exec(ctx, `INSERT INTO asm_nets(connector_id, cidr, state, baseline_at, scanned_at)
			VALUES ($1, $2::cidr, $3, CASE WHEN $4::boolean THEN now() END, CASE WHEN $4::boolean THEN now() END)
			ON CONFLICT (connector_id, cidr) DO UPDATE SET state=EXCLUDED.state, baseline_at=coalesce(asm_nets.baseline_at, EXCLUDED.baseline_at),
				scanned_at=coalesce(EXCLUDED.scanned_at, asm_nets.scanned_at)`, in.connectorID, p.String(), n.State, done); err != nil {
			return err
		}
	}
	return nil
}

type asmServiceRow struct {
	id       string
	port     int
	status   int
	closed   bool
	missed   int
	facts    map[string]asmFactRow
	reported bool
}

type asmFactRow struct {
	id          int64
	kind, name  string
	value       string
	missed      int
	stillListed bool
}

// host stores the result of one address or name.
func (in *asmIngest) host(ctx context.Context, h ASMHost) error {
	kind, value, _ := strings.Cut(h.Key, ":")
	scanned := h.State == "ok" || h.State == "unreachable"
	var rid string
	var baseline *time.Time
	var prev []string
	err := in.tx.QueryRow(ctx, `SELECT sr.id::text, h.baseline_at, h.resolved FROM source_records sr JOIN asm_hosts h ON h.source_record_id=sr.id
		WHERE sr.connector_id=$1 AND sr.external_id=$2`, in.connectorID, h.Key).Scan(&rid, &baseline, &prev)
	isNew := errors.Is(err, pgx.ErrNoRows)
	if err != nil && !isNew {
		return err
	}
	// Silent addresses of a subnet are no hosts.
	if isNew && !in.scope.keys[h.Key] && h.State != "ok" {
		return nil
	}
	resolved := []string{}
	if kind == "dns" {
		for _, s := range h.Resolved {
			if a, err := netip.ParseAddr(s); err == nil && len(resolved) < 32 && !slices.Contains(resolved, a.Unmap().String()) {
				resolved = append(resolved, a.Unmap().String())
			}
		}
		slices.Sort(resolved)
	}
	assetID, err := in.asset(ctx, kind, value, resolved)
	if err != nil {
		return err
	}
	if err := in.tx.QueryRow(ctx, `INSERT INTO source_records(connector_id, external_id, data, asset_id, manual_link, link_reason)
		VALUES ($1, $2, $3, $4::uuid, true, 'asm')
		ON CONFLICT (connector_id, external_id) DO UPDATE SET data=EXCLUDED.data, asset_id=EXCLUDED.asset_id, manual_link=true,
			link_reason='asm', gone=false, last_seen_at=now() RETURNING id::text`,
		in.connectorID, h.Key, asmRecordData(value), assetID).Scan(&rid); err != nil {
		return err
	}
	if len(resolved) == 0 {
		resolved = prev // keep the last known addresses when resolution failed
	}
	if resolved == nil {
		resolved = []string{}
	}
	if _, err := in.tx.Exec(ctx, `INSERT INTO asm_hosts(source_record_id, kind, value, resolved, state, detail, baseline_at, scanned_at, vuln_scanned_at)
		VALUES ($1,$2,$3,$4,$5,$6, CASE WHEN $7::boolean THEN now() END, CASE WHEN $7::boolean THEN now() END, CASE WHEN $8::boolean THEN now() END)
		ON CONFLICT (source_record_id) DO UPDATE SET resolved=EXCLUDED.resolved, state=EXCLUDED.state, detail=EXCLUDED.detail,
			baseline_at=coalesce(asm_hosts.baseline_at, EXCLUDED.baseline_at), scanned_at=coalesce(EXCLUDED.scanned_at, asm_hosts.scanned_at),
			vuln_scanned_at=coalesce(EXCLUDED.vuln_scanned_at, asm_hosts.vuln_scanned_at), updated_at=now()`,
		rid, kind, value, resolved, h.State, cleanText(h.Detail, 300), scanned, scanned && h.VulnComplete); err != nil {
		return err
	}
	if !scanned {
		return nil // what was found before stays until a scan replaces it
	}
	ev := &asmEvents{in: in, ctx: ctx, rid: rid, quiet: baseline == nil}
	if kind == "dns" && baseline != nil && len(prev) > 0 && len(h.Resolved) > 0 &&
		!slices.ContainsFunc(resolved, func(a string) bool { return slices.Contains(prev, a) }) {
		ev.add("asm_dns_moved", "warn", 0, "", strings.Join(prev, ", "), strings.Join(resolved, ", "))
	}
	open, err := in.services(ctx, ev, rid, h)
	if err != nil {
		return err
	}
	if isNew && len(open) > 0 && in.newInNet(kind, value) {
		code, sev := "asm_host_unknown", "crit"
		if assetID != nil {
			code, sev = "asm_host_new", "warn"
		}
		ports := make([]string, len(open))
		for i, p := range open {
			ports[i] = strconv.Itoa(p)
		}
		ev.quiet = false
		ev.add(code, sev, 0, "", "", truncate(strings.Join(ports, ", "), 500))
	}
	if err := in.storeVulns(ctx, ev, rid, h, open); err != nil {
		return err
	}
	return ev.err
}

// newInNet reports whether the address lies in a subnet that was completely
// scanned before, so a host that shows up there is a change.
func (in *asmIngest) newInNet(kind, value string) bool {
	if kind != "ip" {
		return false
	}
	a, err := netip.ParseAddr(value)
	return err == nil && slices.ContainsFunc(in.baselined, func(p netip.Prefix) bool { return p.Contains(a) })
}

// asset finds the inventory entry a host belongs to: for names the
// application that serves it, else the owner of the address.
func (in *asmIngest) asset(ctx context.Context, kind, value string, resolved []string) (*string, error) {
	addrs, name := resolved, value
	if kind == "ip" {
		addrs, name = []string{value}, ""
	}
	var id *string
	err := in.tx.QueryRow(ctx, `SELECT asm_asset($1, $2::text[])::text`, name, addrs).Scan(&id)
	return id, err
}

// RelinkASM assigns scanned hosts to assets again after the inventory changed,
// so a system that was just documented does not stay unknown until the next
// scan. Records that a running scan holds are skipped: it links them itself.
func (e *Engine) RelinkASM(ctx context.Context) error {
	if _, err := e.db.Exec(ctx, `UPDATE source_records s SET asset_id=x.asset_id FROM (
			SELECT sr.id, l.asset_id FROM asm_hosts h JOIN source_records sr ON sr.id=h.source_record_id
			CROSS JOIN LATERAL (SELECT asm_asset(CASE WHEN h.kind='dns' THEN h.value ELSE '' END,
				CASE WHEN h.kind='dns' THEN h.resolved ELSE ARRAY[h.value] END) AS asset_id) l
			WHERE sr.asset_id IS DISTINCT FROM l.asset_id FOR UPDATE OF sr SKIP LOCKED) x
		WHERE s.id=x.id`); err != nil {
		return err
	}
	_, err := e.db.Exec(ctx, `UPDATE asm_events ev SET resolved_at=now() FROM source_records sr
		WHERE sr.id=ev.source_record_id AND sr.asset_id IS NOT NULL AND ev.code='asm_host_unknown' AND ev.resolved_at IS NULL AND ev.done_at IS NULL`)
	return err
}

// asmEvents writes events of one host; quiet suppresses them during the
// baseline scan.
type asmEvents struct {
	in    *asmIngest
	ctx   context.Context
	rid   string
	quiet bool
	err   error
}

func (ev *asmEvents) add(code, severity string, port int, subject, oldValue, newValue string) {
	if ev.quiet || ev.err != nil {
		return
	}
	// An open event of the same kind is replaced: the newest state counts.
	if _, ev.err = ev.in.tx.Exec(ev.ctx, `UPDATE asm_events SET resolved_at=now() WHERE source_record_id=$1 AND code=$2 AND port IS NOT DISTINCT FROM nullif($3::int, 0)
		AND subject=$4 AND resolved_at IS NULL AND done_at IS NULL AND severity<>'info'`, ev.rid, code, port, subject); ev.err != nil {
		return
	}
	_, ev.err = ev.in.tx.Exec(ev.ctx, `INSERT INTO asm_events(source_record_id, code, severity, port, subject, old_value, new_value)
		VALUES ($1,$2,$3,nullif($4::int, 0),$5,$6,$7)`, ev.rid, code, severity, port, subject, cleanText(oldValue, 500), cleanText(newValue, 500))
}

// resolve closes open alerts that no longer apply.
func (ev *asmEvents) resolve(port int, subject string, codes ...string) {
	if ev.err != nil {
		return
	}
	_, ev.err = ev.in.tx.Exec(ev.ctx, `UPDATE asm_events SET resolved_at=now() WHERE source_record_id=$1 AND code = ANY($2)
		AND port IS NOT DISTINCT FROM nullif($3::int, 0) AND ($4='' OR subject=$4) AND resolved_at IS NULL`, ev.rid, codes, port, subject)
}

// services compares the open ports with the previous scan and returns them.
func (in *asmIngest) services(ctx context.Context, ev *asmEvents, rid string, h ASMHost) ([]int, error) {
	known := map[int]*asmServiceRow{}
	rows, err := in.tx.Query(ctx, `SELECT id::text, port, coalesce(http_status, 0), closed_at IS NOT NULL, missed FROM asm_services WHERE source_record_id=$1`, rid)
	if err != nil {
		return nil, err
	}
	byID := map[string]*asmServiceRow{}
	for rows.Next() {
		s := &asmServiceRow{facts: map[string]asmFactRow{}}
		if err := rows.Scan(&s.id, &s.port, &s.status, &s.closed, &s.missed); err != nil {
			rows.Close()
			return nil, err
		}
		known[s.port], byID[s.id] = s, s
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = in.tx.Query(ctx, `SELECT f.service_id::text, f.id, f.kind, f.name, f.value, f.missed FROM asm_facts f JOIN asm_services s ON s.id=f.service_id
		WHERE s.source_record_id=$1`, rid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var sid string
		var f asmFactRow
		if err := rows.Scan(&sid, &f.id, &f.kind, &f.name, &f.value, &f.missed); err != nil {
			rows.Close()
			return nil, err
		}
		if s := byID[sid]; s != nil {
			s.facts[f.kind+"\x00"+f.name] = f
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	open := []int{}
	for _, raw := range h.Services {
		svc, ok := cleanASMService(raw)
		if !ok || len(open) >= maxASMServices || slices.Contains(open, svc.Port) {
			continue
		}
		open = append(open, svc.Port)
		old := known[svc.Port]
		var sid string
		if err := in.tx.QueryRow(ctx, `INSERT INTO asm_services(source_record_id, port, name, tls, title, http_status, redirect)
			VALUES ($1,$2,$3,$4,$5,nullif($6::int, 0),$7)
			ON CONFLICT (source_record_id, port) DO UPDATE SET name=EXCLUDED.name, tls=EXCLUDED.tls, title=EXCLUDED.title, http_status=EXCLUDED.http_status,
				redirect=EXCLUDED.redirect, missed=0, last_seen_at=now(), closed_at=NULL,
				first_seen_at=CASE WHEN asm_services.closed_at IS NULL THEN asm_services.first_seen_at ELSE now() END RETURNING id::text`,
			rid, svc.Port, svc.Name, svc.TLS, svc.Title, svc.HTTPStatus, svc.Redirect).Scan(&sid); err != nil {
			return nil, err
		}
		fresh := old == nil || old.closed
		if fresh {
			// Risky ports have their own alert as long as they are open.
			var risky bool
			if err := in.tx.QueryRow(ctx, `SELECT asm_risky_port($1) IS NOT NULL`, svc.Port).Scan(&risky); err != nil {
				return nil, err
			}
			sev := "warn"
			if risky {
				sev = "info"
			}
			ev.add("asm_port_new", sev, svc.Port, "", "", asmServiceLabel(svc))
		}
		if old == nil {
			old = &asmServiceRow{facts: map[string]asmFactRow{}}
		}
		old.reported = true
		if err := in.facts(ctx, ev, sid, svc, old, fresh); err != nil {
			return nil, err
		}
	}
	slices.Sort(open)
	for _, port := range sortedPorts(known) {
		s := known[port]
		if s.reported || s.closed {
			continue
		}
		if s.missed+1 < asmClosedAfter {
			if _, err := in.tx.Exec(ctx, `UPDATE asm_services SET missed=missed+1 WHERE id=$1`, s.id); err != nil {
				return nil, err
			}
			open = append(open, port) // not confirmed yet
			continue
		}
		if _, err := in.tx.Exec(ctx, `UPDATE asm_services SET missed=missed+1, closed_at=now() WHERE id=$1`, s.id); err != nil {
			return nil, err
		}
		if _, err := in.tx.Exec(ctx, `DELETE FROM asm_facts WHERE service_id=$1`, s.id); err != nil {
			return nil, err
		}
		ev.resolve(port, "", "asm_port_new", "asm_header_lost")
		ev.add("asm_port_closed", "info", port, "", "", "")
	}
	if len(open) == 0 {
		ev.resolve(0, "", "asm_host_unknown", "asm_host_new")
	}
	return open, ev.err
}

func sortedPorts(m map[int]*asmServiceRow) []int {
	out := make([]int, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// asmServiceLabel describes a service for an event: "https – nginx 1.25.3".
func asmServiceLabel(s ASMService) string {
	var soft []string
	for _, f := range s.Facts {
		if f.Kind == "software" && len(soft) < 3 {
			soft = append(soft, strings.TrimSpace(f.Name+" "+f.Value))
		}
	}
	return strings.Trim(s.Name+" – "+strings.Join(soft, ", "), " –")
}

// facts compares what was read from a service with the previous scan.
func (in *asmIngest) facts(ctx context.Context, ev *asmEvents, serviceID string, svc ASMService, old *asmServiceRow, fresh bool) error {
	// A different answer (error page, maintenance) says nothing about what
	// the service normally sends.
	comparable := old.status == svc.HTTPStatus
	for _, f := range svc.Facts {
		key := f.Kind + "\x00" + f.Name
		prev, had := old.facts[key]
		if had {
			prev.stillListed = true
			old.facts[key] = prev
		}
		if _, err := in.tx.Exec(ctx, `INSERT INTO asm_facts(service_id, kind, name, value) VALUES ($1,$2,$3,$4)
			ON CONFLICT (service_id, kind, name) DO UPDATE SET changed_at=CASE WHEN asm_facts.value<>EXCLUDED.value THEN now() ELSE asm_facts.changed_at END,
				value=EXCLUDED.value, missed=0, last_seen_at=now()`, serviceID, f.Kind, f.Name, f.Value); err != nil {
			return err
		}
		if f.Kind == "header" && slices.Contains(asmLostHeaders, f.Name) {
			ev.resolve(svc.Port, f.Name, "asm_header_lost")
		}
		switch {
		case fresh:
		case !had:
			switch {
			case f.Kind == "software":
				ev.add("asm_software_new", "info", svc.Port, f.Name, "", f.Value)
			case f.Kind == "header" && comparable:
				ev.add("asm_header_new", "info", svc.Port, f.Name, "", f.Value)
			}
		case prev.value != f.Value:
			switch {
			case f.Kind == "software" && prev.value != "" && f.Value != "":
				ev.add("asm_version", "info", svc.Port, f.Name, prev.value, f.Value)
			case f.Kind == "header" && prev.value != "" && f.Value != "" && comparable:
				ev.add("asm_header_changed", "info", svc.Port, f.Name, prev.value, f.Value)
			case f.Kind == "cert" && f.Name == "fingerprint":
				ev.add("asm_cert_changed", "info", svc.Port, "", prev.value, f.Value)
			}
		}
	}
	for _, f := range old.facts {
		if f.stillListed || fresh {
			continue
		}
		if f.missed+1 < asmClosedAfter {
			if _, err := in.tx.Exec(ctx, `UPDATE asm_facts SET missed=missed+1 WHERE id=$1`, f.id); err != nil {
				return err
			}
			continue
		}
		if _, err := in.tx.Exec(ctx, `DELETE FROM asm_facts WHERE id=$1`, f.id); err != nil {
			return err
		}
		switch {
		case f.kind == "software":
			ev.add("asm_software_gone", "info", svc.Port, f.name, f.value, "")
		case f.kind == "header" && slices.Contains(asmLostHeaders, f.name):
			if comparable {
				ev.add("asm_header_lost", "warn", svc.Port, f.name, f.value, "")
			}
		case f.kind == "header" && comparable:
			ev.add("asm_header_gone", "info", svc.Port, f.name, f.value, "")
		}
	}
	return ev.err
}

// storeVulns replaces the findings of the ports that were checked and drops
// those of closed ports.
func (in *asmIngest) storeVulns(ctx context.Context, ev *asmEvents, rid string, h ASMHost, open []int) error {
	type finding struct{ cve, target string }
	existing := map[finding]int64{}
	rows, err := in.tx.Query(ctx, `SELECT id, cve, target FROM vulnerabilities WHERE source_record_id=$1`, rid)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var f finding
		if err := rows.Scan(&id, &f.cve, &f.target); err != nil {
			rows.Close()
			return err
		}
		existing[f] = id
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// A port that did not answer this time was not checked either.
	checked := func(port int) bool {
		return (h.VulnComplete || slices.Contains(h.VulnPorts, port)) &&
			slices.ContainsFunc(h.Services, func(s ASMService) bool { return s.Port == port })
	}
	seen := map[finding]bool{}
	_, value, _ := strings.Cut(h.Key, ":")
	for _, v := range in.vulns[h.Key] {
		port := asmTargetPort(v.Target)
		if !checked(port) || !slices.Contains(open, port) {
			continue
		}
		// The target is rebuilt: the agent only contributes the port.
		f := finding{v.CVE, net.JoinHostPort(value, strconv.Itoa(port))}
		if seen[f] {
			continue
		}
		seen[f] = true
		sev := connector.NormalizeSeverity(v.Severity)
		var cvss *float32
		if v.CVSS > 0 && v.CVSS <= 10 {
			c := v.CVSS
			cvss = &c
		}
		if _, err := in.tx.Exec(ctx, `INSERT INTO vulnerabilities(source_record_id, cve, severity, cvss, title, target, template_id) VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (source_record_id, cve, package, target) DO UPDATE SET severity=EXCLUDED.severity, cvss=EXCLUDED.cvss, title=EXCLUDED.title,
				template_id=EXCLUDED.template_id, last_seen_at=now()`,
			rid, f.cve, sev, cvss, cleanText(v.Title, 500), truncate(f.target, 300), cleanText(v.TemplateID, 200)); err != nil {
			return err
		}
		if _, had := existing[f]; had {
			delete(existing, f)
		} else if f.cve != implausibleID {
			ev.add("asm_vuln_new", "info", port, f.cve, "", sev)
		}
	}
	for f, id := range existing {
		port := asmTargetPort(f.target)
		if !checked(port) && slices.Contains(open, port) {
			continue
		}
		if _, err := in.tx.Exec(ctx, `DELETE FROM vulnerabilities WHERE id=$1`, id); err != nil {
			return err
		}
		if f.cve != implausibleID {
			ev.add("asm_vuln_fixed", "info", port, f.cve, "", "")
		}
	}
	return ev.err
}

// implausibleID marks a target whose findings the scanner discarded because
// too many templates matched. It is listed, but it is no change worth a note.
const implausibleID = "NUCLEI-implausible-results"

// asmTargetPort returns the port of host:port, 0 if there is none.
func asmTargetPort(target string) int {
	_, p, err := net.SplitHostPort(target)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}
