package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"netventory/internal/db"
)

// testServer returns a Server on a fresh, migrated database that is dropped
// after the test. Needs NV_TEST_DB_URL (see internal/db/sqlcheck_test.go).
func testServer(t *testing.T) *Server {
	t.Helper()
	dsn := os.Getenv("NV_TEST_DB_URL")
	if dsn == "" {
		t.Skip("NV_TEST_DB_URL not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(ctx) })
	name := fmt.Sprintf("nv_httpapi_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)") })
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return &Server{db: pool}
}

// call runs a handler and decodes its answer into out.
func call(t *testing.T, fn func(http.ResponseWriter, *http.Request) error, target, id string, out any) error {
	t.Helper()
	ctx := context.WithValue(context.Background(), ctxPrincipal, &Principal{Username: "test", Role: "admin"})
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	if err := fn(w, r); err != nil {
		return err
	}
	if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
		t.Fatal(err)
	}
	return nil
}

func mustExec(t *testing.T, s *Server, stmts ...string) {
	t.Helper()
	for _, q := range stmts {
		if _, err := s.db.Exec(context.Background(), q); err != nil {
			t.Fatalf("%v in %s", err, q)
		}
	}
}

func TestDBAlerts(t *testing.T) {
	s := testServer(t)
	type answer struct {
		Alerts []issue        `json:"alerts"`
		Counts map[string]int `json:"counts"`
	}
	var a answer
	if err := call(t, s.listAlerts, "/api/alerts", "", &a); err != nil {
		t.Fatalf("empty database: %v", err)
	}
	if a.Alerts == nil || len(a.Alerts) != 0 {
		t.Fatalf("empty database: got %+v", a.Alerts)
	}

	// checkmk and wazuh switch on the coverage checks, so every static check runs.
	mustExec(t, s,
		`INSERT INTO connectors(name, kind, base_url, last_inventory_at) VALUES ('cmk','checkmk','https://cmk',now()), ('wz','wazuh','https://wz',now())`,
		`UPDATE connectors SET last_error='no route to host' WHERE name='wz'`,
		`INSERT INTO assets(name, type) SELECT 'srv' || lpad(n::text, 2, '0'), 'server' FROM generate_series(1,15) n`,
		`INSERT INTO ip_addresses(address, asset_id) SELECT '192.0.2.7', id FROM assets WHERE name IN ('srv01','srv02')`,
		`INSERT INTO source_records(connector_id, external_id, asset_id, data) SELECT c.id, 'x', a.id,
			'{"name":"srv03","findings":[{"code":"demo_finding","severity":"crit","message":null}]}'
			FROM connectors c, assets a WHERE c.name='cmk' AND a.name='srv03'`)

	get := func(target string) map[string]issue {
		t.Helper()
		a = answer{}
		if err := call(t, s.listAlerts, target, "", &a); err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		m := map[string]issue{}
		for _, i := range a.Alerts {
			m[i.Code] = i
		}
		return m
	}
	m := get("/api/alerts")
	for code, n := range map[string]int{"ip_conflict": 1, "connector_error": 1, "no_owner": 15, "no_site": 15, "no_monitoring": 14, "no_agent": 15} {
		if m[code].Count != n {
			t.Errorf("%s: count %d, want %d", code, m[code].Count, n)
		}
	}
	if len(m["no_owner"].Items) != 10 {
		t.Errorf("default limit: %d items, want 10", len(m["no_owner"].Items))
	}
	if !slices.IsSortedFunc(a.Alerts, func(x, y issue) int {
		r := map[string]int{"crit": 0, "warn": 1, "info": 2}
		return r[x.Severity] - r[y.Severity]
	}) {
		t.Error("groups are not sorted by severity")
	}
	all := a.Counts

	m = get("/api/alerts?severity=crit")
	if len(m) == 0 || m["no_owner"].Count != 0 {
		t.Errorf("severity filter: %+v", m)
	}
	if fmt.Sprint(a.Counts) != fmt.Sprint(all) {
		t.Errorf("counts must not depend on the severity filter: %v, want %v", a.Counts, all)
	}
	if m = get("/api/alerts?code=no_owner&limit=100"); len(m) != 1 || len(m["no_owner"].Items) != 15 {
		t.Errorf("code and limit: %+v", m)
	}
	if m = get("/api/alerts?code=no_owner&q=SRV1"); m["no_owner"].Count != 6 {
		t.Errorf("search: %d, want 6 (srv10…srv15)", m["no_owner"].Count)
	}
	if m = get("/api/alerts?q=%25"); len(m) != 0 {
		t.Errorf("%% must be searched literally, got %d groups", len(m))
	}

	mustExec(t, s, `INSERT INTO dismissed_issues(code, item_key, label) SELECT 'no_owner', id::text, name FROM assets WHERE name='srv01'`)
	if m = get("/api/alerts"); m["no_owner"].Count != 14 || m["no_owner"].Dismissed != 1 || m["no_site"].Count != 15 {
		t.Errorf("dismissal: %+v", m["no_owner"])
	}
	for _, bad := range []string{"severity=high", "limit=0", "limit=x", "limit=100000"} {
		if err := call(t, s.listAlerts, "/api/alerts?"+bad, "", &a); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

func TestDBAssetGraph(t *testing.T) {
	s := testServer(t)
	// app → vm → host → switch; a second VM shares the host; the switch and
	// the host depend on each other.
	mustExec(t, s,
		`INSERT INTO assets(name, type) VALUES ('app','application'),('vm','vm'),('other-vm','vm'),('host','hypervisor'),('switch','switch')`,
		`INSERT INTO assets(name, type, status) VALUES ('old','server','decommissioned')`,
		`INSERT INTO relations(source_asset_id, target_asset_id, type) SELECT a.id, b.id, x.t FROM (VALUES
			('app','vm','runs_on'),('vm','host','runs_on'),('other-vm','host','runs_on'),('host','switch','uplink'),('switch','host','depends_on'),('old','vm','depends_on')) x(a, b, t)
			JOIN assets a ON a.name=x.a JOIN assets b ON b.name=x.b`,
		`INSERT INTO prefixes(cidr) VALUES ('192.0.2.0/24'),('192.0.2.0/28')`,
		`INSERT INTO ip_addresses(address, asset_id) SELECT '192.0.2.7', id FROM assets WHERE name='vm'`,
		`INSERT INTO dns_records(name, type, value) VALUES ('vm.example.com','A','192.0.2.7'),('www.example.com','CNAME','vm.example.com'),('x.example.com','A','192.0.2.99')`)
	type answer struct {
		Nodes   []graphNode   `json:"nodes"`
		Edges   []graphEdge   `json:"edges"`
		DNS     []graphDNS    `json:"dns"`
		Subnets []graphSubnet `json:"subnets"`
	}
	graph := func(name, depth string) (answer, map[string]int) {
		t.Helper()
		var id string
		if err := s.db.QueryRow(context.Background(), `SELECT id::text FROM assets WHERE name=$1`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		var a answer
		if err := call(t, s.assetGraph, "/api/assets/x/graph?depth="+depth, id, &a); err != nil {
			t.Fatal(err)
		}
		levels := map[string]int{}
		for _, n := range a.Nodes {
			levels[n.Name] = n.Level
		}
		return a, levels
	}

	a, lv := graph("vm", "1")
	if want := map[string]int{"vm": 0, "host": -1, "app": 1}; fmt.Sprint(lv) != fmt.Sprint(want) {
		t.Errorf("depth 1: %v, want %v", lv, want)
	}
	if len(a.Edges) != 2 || len(a.DNS) != 2 {
		t.Errorf("edges %v, dns %v", a.Edges, a.DNS)
	}
	if len(a.Subnets) != 1 || a.Subnets[0].CIDR != "192.0.2.0/28" {
		t.Errorf("only the smallest subnet expected, got %v", a.Subnets)
	}
	_, lv = graph("vm", "2")
	if want := map[string]int{"vm": 0, "host": -1, "switch": -2, "app": 1}; fmt.Sprint(lv) != fmt.Sprint(want) {
		t.Errorf("depth 2 must not contain siblings on the shared host: %v, want %v", lv, want)
	}
	if _, lv = graph("host", "2"); lv["host"] != 0 || lv["switch"] != -1 || lv["vm"] != 1 || lv["app"] != 2 {
		t.Errorf("cycle: %v", lv)
	}
	var x answer
	if err := call(t, s.assetGraph, "/api/assets/x/graph", "00000000-0000-0000-0000-000000000000", &x); err == nil {
		t.Error("unknown asset must be not found")
	}
	if err := call(t, s.assetGraph, "/api/assets/x/graph?depth=9", "00000000-0000-0000-0000-000000000000", &x); err == nil {
		t.Error("depth 9 must be refused")
	}
}
