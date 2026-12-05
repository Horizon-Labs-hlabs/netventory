// Command netventory-demo fills an empty Netventory database with a
// realistic, fictional environment for demos and screenshots.
//
// It registers in-process fake connectors (Proxmox, vCenter, Rancher,
// Checkmk, Wazuh, Pi-hole) that return generated data, adds agents whose
// results go through the agent ingest path, runs them through the
// real engine (reconcile, merge, status, vulnerabilities, DNS) and adds
// manually maintained infrastructure (sites, VLANs, prefixes, switches,
// firewalls, …) via SQL. It is a development tool and not part of the image.
//
//	docker compose -p netventory-demo -f docker-compose.yml -f docker-compose.demo.yml run --rm seed
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/config"
	"netventory/internal/db"
	"netventory/internal/engine"
	"netventory/internal/secretbox"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "demo seed failed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM assets) + (SELECT count(*) FROM connectors)`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("database is not empty (%d assets/connectors) – the demo seed only runs on a fresh database", n)
	}
	box, err := secretbox.New(cfg.EncryptionKey)
	if err != nil {
		return err
	}

	ds := buildDataset()
	for kind, f := range ds.sources {
		connector.Register(kind, func(connector.Config) (connector.Connector, error) { return f.conn(), nil })
	}

	step("manual infrastructure")
	ids, err := seedManual(ctx, pool, ds)
	if err != nil {
		return err
	}

	eng := engine.New(pool, box)
	for _, kind := range []string{"proxmox", "vcenter", "rancher", "checkmk", "wazuh", "pihole"} {
		f := ds.sources[kind]
		var id string
		cc, _ := json.Marshal(engine.ConnectorConfig{VerifyTLS: true, Options: f.options})
		if err := pool.QueryRow(ctx, `INSERT INTO connectors(name, kind, base_url, config, inventory_interval, status_interval)
			VALUES ($1,$2,$3,$4,3600,120) RETURNING id::text`, f.name, kind, f.baseURL, cc).Scan(&id); err != nil {
			return fmt.Errorf("connector %s: %w", kind, err)
		}
		step("inventory " + f.name)
		if err := eng.RunInventory(ctx, id); err != nil {
			return fmt.Errorf("inventory %s: %w", f.name, err)
		}
		if err := eng.RunStatus(ctx, id); err != nil {
			return fmt.Errorf("status %s: %w", f.name, err)
		}
	}

	step("agents")
	if err := seedAgents(ctx, pool, eng); err != nil {
		return fmt.Errorf("agents: %w", err)
	}

	// The engine starts DNS checks in the background after the Pi-hole sync.
	// They cannot reach the fictional network, so wait for them and then
	// write plausible results.
	step("waiting for DNS checks")
	time.Sleep(2 * time.Second)
	for deadline := time.Now().Add(10 * time.Minute); eng.DNSChecksRunning() && time.Now().Before(deadline); {
		time.Sleep(time.Second)
	}

	step("finishing touches")
	if err := finish(ctx, pool, ds, ids); err != nil {
		return err
	}
	var assets, ips, dns, vulns int
	_ = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM assets), (SELECT count(*) FROM ip_addresses), (SELECT count(*) FROM dns_records), (SELECT count(*) FROM vulnerabilities)`).
		Scan(&assets, &ips, &dns, &vulns)
	fmt.Printf("demo data ready: %d assets, %d IP addresses, %d DNS records, %d vulnerabilities\n", assets, ips, dns, vulns)
	return nil
}

func step(s string) { fmt.Println("→", s) }

// fakeSource is the generated content of one connector.
type fakeSource struct {
	name, baseURL string
	options       map[string]string
	records       []connector.Record
	status        []connector.Status
	vulns         []connector.Vuln
	dns           []connector.DNSRecord
}

func (f *fakeSource) conn() connector.Connector {
	b := base{f}
	switch {
	case f.dns != nil:
		return dnsConn{b}
	case f.vulns != nil:
		return vulnConn{b}
	}
	return b
}

type base struct{ f *fakeSource }

func (b base) Test(context.Context) (*connector.TestResult, error) {
	return &connector.TestResult{Version: "demo", Message: "demo data", Warnings: []string{}}, nil
}
func (b base) Inventory(context.Context) ([]connector.Record, error) { return b.f.records, nil }
func (b base) Status(context.Context) ([]connector.Status, error)    { return b.f.status, nil }

type vulnConn struct{ base }

func (v vulnConn) Vulnerabilities(context.Context) ([]connector.Vuln, error) { return v.f.vulns, nil }

type dnsConn struct{ base }

func (d dnsConn) DNSRecords(context.Context) ([]connector.DNSRecord, error) { return d.f.dns, nil }

// exec runs statements and stops at the first error.
func exec(ctx context.Context, pool *pgxpool.Pool, stmts ...string) error {
	for _, s := range stmts {
		if _, err := pool.Exec(ctx, s); err != nil {
			return fmt.Errorf("%w in: %.120s", err, s)
		}
	}
	return nil
}
