package engine

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/url"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/dnscheck"
)

const dnsCheckEvery = 5 * time.Minute

// syncDNS replaces the DNS records of one connector; description and check
// port set by users survive because only last_seen_at is updated.
func (e *Engine) syncDNS(ctx context.Context, connectorID string, ds connector.DNSSource) (int, error) {
	recs, err := ds.DNSRecords(ctx)
	if err != nil {
		return 0, err
	}
	tx, err := e.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	n := 0
	for _, r := range recs {
		// The value decides what the server probes, and a source (an agent
		// in particular) is not trusted: only well-formed records are kept.
		name, value, ok := dnscheck.NormRecord(r.Name, r.Type, r.Value)
		if !ok {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO dns_records(connector_id, name, type, value) VALUES ($1,$2,$3,$4)
			ON CONFLICT (connector_id, name, type, value) DO UPDATE SET last_seen_at=now()`, connectorID, name, r.Type, value); err != nil {
			return 0, err
		}
		n++
	}
	if _, err := tx.Exec(ctx, `DELETE FROM dns_records WHERE connector_id=$1 AND last_seen_at < now()`, connectorID); err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}

// TriggerDNSChecks runs the checks in the background unless already running.
func (e *Engine) TriggerDNSChecks() bool {
	if e.isRunning("dns") {
		return false
	}
	go func() { _ = e.RunDNSChecks(context.Background(), false) }()
	return true
}

func (e *Engine) isRunning(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running[key]
}

func (e *Engine) DNSChecksRunning() bool { return e.isRunning("dns") }

// dnsDue reports whether the periodic check is due and marks it started.
func (e *Engine) dnsDue() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if time.Since(e.lastDNS) < dnsCheckEvery {
		return false
	}
	e.lastDNS = time.Now()
	return true
}

type dnsRow struct {
	id, name, typ, value string
	port                 *int
	server               string
}

// RunDNSChecks resolves every record (Pi-hole records against that Pi-hole,
// manual ones against the configured or system resolver) and probes the
// service behind it.
func (e *Engine) RunDNSChecks(ctx context.Context, onlyUnchecked bool) error {
	if !e.acquire("dns") {
		return nil
	}
	defer e.release("dns")
	e.mu.Lock()
	e.lastDNS = time.Now()
	e.mu.Unlock()

	servers := map[string]string{}
	if rows, err := e.db.Query(ctx, `SELECT id::text, base_url, config FROM connectors WHERE kind='pihole'`); err == nil {
		for rows.Next() {
			var id, base string
			var cfg []byte
			if rows.Scan(&id, &base, &cfg) == nil {
				var c ConnectorConfig
				_ = json.Unmarshal(cfg, &c)
				servers[id] = dnsServerFor(base, c.Options["dns_server"])
			}
		}
		rows.Close()
	}
	var manualServer string
	var raw []byte
	if e.db.QueryRow(ctx, `SELECT value FROM settings WHERE key='dns_server'`).Scan(&raw) == nil {
		_ = json.Unmarshal(raw, &manualServer)
	}

	q := `SELECT id::text, name, type, value, check_port, coalesce(connector_id::text,'') FROM dns_records`
	if onlyUnchecked {
		q += ` WHERE check_at IS NULL`
	}
	rows, err := e.db.Query(ctx, q)
	if err != nil {
		return err
	}
	var list []dnsRow
	for rows.Next() {
		var r dnsRow
		var cid string
		if err := rows.Scan(&r.id, &r.name, &r.typ, &r.value, &r.port, &cid); err != nil {
			rows.Close()
			return err
		}
		r.server = manualServer
		if cid != "" {
			r.server = servers[cid]
		}
		list = append(list, r)
	}
	rows.Close()
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	connector.Parallel(cctx, list, 16, func(ctx context.Context, r dnsRow) {
		res := dnscheck.Check(ctx, dnscheck.Target{Name: r.name, Type: r.typ, Value: r.value, Port: r.port, Server: r.server})
		var port *int
		if res.ServicePort > 0 {
			port = &res.ServicePort
		}
		if res.Resolved == nil {
			res.Resolved = []string{}
		}
		if _, err := e.db.Exec(ctx, `UPDATE dns_records SET check_at=now(), resolve_state=$2, resolved=$3, resolve_error=$4,
			service_state=$5, service_port=$6, service_detail=$7, cert_expires=$8 WHERE id=$1`,
			r.id, res.ResolveState, res.Resolved, res.ResolveError, res.ServiceState, port, truncate(res.ServiceDetail, 300), res.CertExpires); err != nil {
			slog.Warn("dns check update", "err", err)
		}
	})
	slog.Info("dns checks done", "records", len(list))
	return nil
}

// dnsServerFor uses the explicit option, else the Pi-hole's own host on port 53.
func dnsServerFor(baseURL, opt string) string {
	if opt != "" {
		return opt
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return net.JoinHostPort(u.Hostname(), "53")
}
