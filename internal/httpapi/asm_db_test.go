package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"netventory/internal/auth"
	"netventory/internal/config"
	"netventory/internal/engine"
)

// asmEnv is a server with one user per role, a scanner agent and an attack
// surface source, driven only through its HTTP API.
type asmEnv struct {
	t      *testing.T
	s      *Server
	h      http.Handler
	source string
}

func newASMEnv(t *testing.T) *asmEnv {
	t.Helper()
	base := testServer(t)
	s := New(&config.Config{}, base.db, nil, engine.New(base.db, nil), nil)
	e := &asmEnv{t: t, s: s, h: s.Handler()}
	ctx := context.Background()
	for _, role := range []string{"admin", "editor", "viewer"} {
		if _, err := s.db.Exec(ctx, `WITH u AS (INSERT INTO users(username, role) VALUES ($1,$1) RETURNING id)
			INSERT INTO api_tokens(user_id, name, token_hash, prefix, scope) SELECT id, 't', $2, 'nv_', 'write' FROM u`, role, auth.HashToken("nv_"+role)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO agents(name, token_hash, prefix) VALUES ('scanner', $1, 'nva_')`, auth.HashToken("nva_scanner")); err != nil {
		t.Fatal(err)
	}
	return e
}

// do sends a request with a token and decodes the answer.
func (e *asmEnv) do(token, method, path string, body, out any) (int, string) {
	e.t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	r := httptest.NewRequestWithContext(context.Background(), method, path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if out != nil && w.Code < 300 {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			e.t.Fatalf("%s %s: %v in %s", method, path, err, w.Body)
		}
	}
	return w.Code, w.Body.String()
}

func (e *asmEnv) must(token, method, path string, body, out any) {
	e.t.Helper()
	if code, text := e.do(token, method, path, body, out); code >= 300 {
		e.t.Fatalf("%s %s: %d %s", method, path, code, text)
	}
}

func (e *asmEnv) register(extra map[string]any) int {
	e.t.Helper()
	body := map[string]any{"name": "scanner", "version": "0.2.0", "protocol": 1, "capabilities": []string{"vulnscan"}}
	for k, v := range extra {
		body[k] = v
	}
	code, _ := e.do("nva_scanner", "POST", "/api/agent/v1/register", body, nil)
	return code
}

func (e *asmEnv) addSource(view string) (int, string) {
	e.t.Helper()
	var agent string
	if err := e.s.db.QueryRow(context.Background(), `SELECT id::text FROM agents`).Scan(&agent); err != nil {
		e.t.Fatal(err)
	}
	var out struct{ ID string }
	code, text := e.do("nv_admin", "POST", "/api/connectors", map[string]any{"name": "asm " + view, "kind": "agent_asm", "agent_id": agent, "enabled": true,
		"options": map[string]string{"view": view}}, &out)
	e.source = out.ID
	return code, text
}

func (e *asmEnv) upload(body map[string]any) {
	e.t.Helper()
	body["type"] = "asm"
	if _, ok := body["final"]; !ok {
		body["final"] = true
	}
	e.must("nva_scanner", "POST", "/api/agent/v1/results/"+e.source, body, nil)
}

// alerts returns the open entries per attack surface alert.
func (e *asmEnv) alerts() map[string][]string {
	e.t.Helper()
	var out struct{ Alerts []issue }
	e.must("nv_viewer", "GET", "/api/alerts?limit=100", nil, &out)
	m := map[string][]string{}
	for _, a := range out.Alerts {
		if strings.HasPrefix(a.Code, "asm_") {
			for _, i := range a.Items {
				m[a.Code] = append(m[a.Code], i.Label)
			}
		}
	}
	return m
}

func (e *asmEnv) events() []string {
	e.t.Helper()
	var out struct{ Items []asmEventRow }
	e.must("nv_viewer", "GET", "/api/asm/events", nil, &out)
	l := []string{}
	for _, x := range out.Items {
		port := 0
		if x.Port != nil {
			port = *x.Port
		}
		l = append(l, fmt.Sprintf("%s %s:%d %s", x.Code, x.Host, port, x.Subject))
	}
	slices.Sort(l)
	return l
}

func (e *asmEnv) expect(step string, got map[string][]string, want map[string][]string) {
	e.t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		e.t.Fatalf("%s:\n got %v\nwant %v", step, got, want)
	}
}

type m = map[string]any

func svc(port int, facts ...[3]string) m {
	fs := []m{}
	for _, f := range facts {
		fs = append(fs, m{"kind": f[0], "name": f[1], "value": f[2]})
	}
	return m{"port": port, "name": "http", "tls": port == 443, "http_status": 200, "facts": fs}
}

func asmTestHost(key string, services ...m) m {
	state := "ok"
	if len(services) == 0 {
		state = "unreachable"
	}
	return m{"key": key, "state": state, "services": append([]m{}, services...)}
}

func TestDBASMAgentCompatibility(t *testing.T) {
	e := newASMEnv(t)
	// netventory-vulnscan 0.1.x: no features; it keeps working but gets no
	// attack surface source.
	if code := e.register(nil); code != 200 {
		t.Fatalf("old scanner: %d", code)
	}
	if code, text := e.addSource("internal"); code != 400 || !strings.Contains(text, "0.2.0") {
		t.Fatalf("source on an old scanner: %d %s", code, text)
	}
	if _, text := e.do("nv_viewer", "GET", "/api/agents", nil, nil); !strings.Contains(text, `"scan_allow":[]`) {
		t.Fatalf("a scanner that reports no boundary must have an empty list: %s", text)
	}
	// "asm" is a feature; as a capability it stays unknown.
	if code := e.register(m{"capabilities": []string{"vulnscan", "asm"}}); code != 400 {
		t.Fatalf("asm as capability: %d", code)
	}
	// An inventory agent cannot claim it.
	if code := e.register(m{"capabilities": []string{"netscan"}, "features": []string{"asm"}, "scan_allow": []string{"10.0.0.0/8"}}); code != 200 {
		t.Fatalf("netscan agent: %d", code)
	}
	if code, _ := e.addSource("internal"); code != 400 {
		t.Fatalf("source on an inventory agent: %d", code)
	}
	if code := e.register(m{"features": []string{"asm", "future"}, "scan_allow": []string{"192.0.2.0/24", "nonsense"}}); code != 200 {
		t.Fatalf("new scanner: %d", code)
	}
	if code, text := e.addSource("internal"); code != 201 {
		t.Fatalf("source: %d %s", code, text)
	}
	var sum struct{ Sources []asmSource }
	e.must("nv_viewer", "GET", "/api/asm", nil, &sum)
	if len(sum.Sources) != 1 || !sum.Sources[0].Supported || !slices.Equal(sum.Sources[0].ScanAllow, []string{"192.0.2.0/24"}) {
		t.Fatalf("sources %+v", sum.Sources)
	}
	// Downgraded scanner: the source stays but is not handed out any more.
	e.register(nil)
	var cfg struct{ Sources []agentSource }
	e.must("nva_scanner", "GET", "/api/agent/v1/config", nil, &cfg)
	if len(cfg.Sources) != 0 {
		t.Fatalf("old scanner got %+v", cfg.Sources)
	}
	e.must("nv_viewer", "GET", "/api/asm", nil, &sum)
	if sum.Sources[0].Supported {
		t.Fatal("source of an old scanner is shown as supported")
	}
}

func TestDBASMRoles(t *testing.T) {
	e := newASMEnv(t)
	var tg struct{ ID string }
	for _, role := range []string{"viewer", "editor"} {
		if code, _ := e.do("nv_"+role, "POST", "/api/asm/targets", m{"value": "192.0.2.1"}, nil); code != 403 {
			t.Errorf("%s may mark targets: %d", role, code)
		}
	}
	e.must("nv_admin", "POST", "/api/asm/targets", m{"value": "192.0.2.1"}, &tg)
	for _, role := range []string{"viewer", "editor"} {
		if code, _ := e.do("nv_"+role, "DELETE", "/api/asm/targets/"+tg.ID, nil, nil); code != 403 {
			t.Errorf("%s may remove targets: %d", role, code)
		}
	}
	for _, p := range []string{"/api/asm/scan", "/api/asm/events/1/done"} {
		if code, _ := e.do("nv_viewer", "POST", p, m{}, nil); code != 403 {
			t.Errorf("viewer may POST %s: %d", p, code)
		}
	}
	if code, text := e.do("nv_editor", "POST", "/api/asm/scan", m{}, nil); code != 409 || !strings.Contains(text, "asm_no_source") {
		t.Errorf("scan without a scanner: %d %s", code, text)
	}
	for _, p := range []string{"", "/hosts", "/services", "/facts?kind=software", "/vulnerabilities", "/certs", "/events", "/targets", "/targets/preview?value=*.example.com"} {
		if code, text := e.do("nv_viewer", "GET", "/api/asm"+p, nil, nil); code != 200 {
			t.Errorf("GET /api/asm%s: %d %s", p, code, text)
		}
	}
	for _, v := range []string{"127.0.0.1", "::1", "169.254.169.254", "224.0.0.1", "0.0.0.0", "10.0.0.0/8", "localhost", "*", "*.", "a*.example.com", "x y", ""} {
		if code, _ := e.do("nv_admin", "POST", "/api/asm/targets", m{"value": v}, nil); code != 400 {
			t.Errorf("target %q: %d, want 400", v, code)
		}
	}

	// A marked subnet can only be changed by admins and not be deleted.
	mustExec(t, e.s, `INSERT INTO prefixes(id, cidr) VALUES ('0195d3a0-0000-7000-8000-000000000001', '10.0.1.0/24')`)
	const p = "0195d3a0-0000-7000-8000-000000000001"
	e.must("nv_admin", "POST", "/api/asm/targets", m{"prefix_id": p}, nil)
	if code, _ := e.do("nv_editor", "PUT", "/api/prefixes/"+p, m{"cidr": "10.0.2.0/24", "status": "active"}, nil); code != 403 {
		t.Errorf("editor moved a marked subnet: %d", code)
	}
	if code, _ := e.do("nv_admin", "DELETE", "/api/prefixes/"+p, nil, nil); code != 409 {
		t.Errorf("marked subnet deleted: %d", code)
	}
}

func TestDBASMScope(t *testing.T) {
	e := newASMEnv(t)
	e.register(m{"features": []string{"asm"}, "scan_allow": []string{"10.0.0.0/16"}})
	if code, text := e.addSource("internal"); code != 201 {
		t.Fatal(text)
	}
	mustExec(t, e.s,
		`INSERT INTO dns_records(name, type, value) VALUES ('app.example.com','A','10.0.0.5'), ('a.b.example.com','A','10.0.0.6'), ('old.example.com','A','10.0.0.7'),
			('*.example.com','A','10.0.0.8'), ('app.other.net','A','10.0.0.9')`,
		`INSERT INTO assets(name, type, fqdn, url) VALUES ('web','application','','https://Shop.example.com/x'), ('srv','server','srv.example.com','')`,
		`INSERT INTO prefixes(id, cidr) VALUES ('0195d3a0-0000-7000-8000-000000000001','10.0.1.0/24'), ('0195d3a0-0000-7000-8000-000000000002','10.0.8.0/21')`,
		`INSERT INTO ip_addresses(address) VALUES ('10.0.8.4'), ('10.0.9.4'), ('10.0.9.5'), ('10.1.0.1')`)

	var pre asmPreview
	e.must("nv_viewer", "GET", "/api/asm/targets/preview?value=*.EXAMPLE.com", nil, &pre)
	names := []string{}
	for _, n := range pre.Names {
		names = append(names, n.Name+"/"+n.Origin)
	}
	if fmt.Sprint(names) != "[a.b.example.com/dns app.example.com/dns old.example.com/dns shop.example.com/url srv.example.com/asset]" {
		t.Fatalf("wildcard preview %v", names)
	}
	e.must("nv_viewer", "GET", "/api/asm/targets/preview?prefix_id=0195d3a0-0000-7000-8000-000000000002", nil, &pre)
	if pre.EveryIP || pre.Count != 3 {
		t.Fatalf("large subnet %+v", pre)
	}
	e.must("nv_viewer", "GET", "/api/asm/targets/preview?value=192.0.2.9", nil, &pre)
	if pre.Coverage[0].State != asmOutside {
		t.Fatalf("outside the boundary: %+v", pre.Coverage)
	}

	for _, in := range []m{
		{"value": "*.example.com"}, {"value": "old.example.com", "excluded": true},
		{"prefix_id": "0195d3a0-0000-7000-8000-000000000001"}, {"prefix_id": "0195d3a0-0000-7000-8000-000000000002"},
		{"value": "10.0.9.5", "excluded": true}, {"value": "192.0.2.9"},
	} {
		e.must("nv_admin", "POST", "/api/asm/targets", in, nil)
	}
	if code, _ := e.do("nv_admin", "POST", "/api/asm/targets", m{"value": "192.0.2.9"}, nil); code != 409 {
		t.Errorf("duplicate target: %d", code)
	}
	var cfg struct {
		Sources []struct {
			Kind    string
			Options map[string]string
			Targets []engine.ASMTarget `json:"asm_targets"`
			Exclude []string           `json:"asm_exclude"`
			Secret  map[string]string
		}
	}
	e.must("nva_scanner", "GET", "/api/agent/v1/config", nil, &cfg)
	if len(cfg.Sources) != 1 || cfg.Sources[0].Kind != "agent_asm" {
		t.Fatalf("config %+v", cfg)
	}
	src := cfg.Sources[0]
	keys := []string{}
	for _, x := range src.Targets {
		keys = append(keys, x.Key)
	}
	slices.Sort(keys)
	want := "[dns:a.b.example.com dns:app.example.com dns:shop.example.com dns:srv.example.com ip:10.0.8.4 ip:10.0.9.4 ip:192.0.2.9 net:10.0.1.0/24]"
	if fmt.Sprint(keys) != want {
		t.Fatalf("targets\n got %v\nwant %v", keys, want)
	}
	if fmt.Sprint(src.Exclude) != "[10.0.9.5/32]" || src.Options["ports"] != "common" || src.Options["rate"] != "50" || src.Options["vuln_days"] != "7" {
		t.Fatalf("exclude %v, options %v", src.Exclude, src.Options)
	}
	// Marking queues one job that collects the new targets.
	var poll struct {
		Jobs []struct {
			ID     string
			Params struct {
				Keys []string `json:"asm_keys"`
			}
		}
	}
	e.must("nva_scanner", "GET", "/api/agent/v1/poll", nil, &poll)
	if len(poll.Jobs) != 1 || len(poll.Jobs[0].Params.Keys) != 10 { // includes what was excluded later; the scanner checks the scope again
		t.Fatalf("jobs %+v", poll.Jobs)
	}
	// The scan counts as requested until its last block arrives.
	queued := func() bool {
		var sum struct{ Sources []asmSource }
		e.must("nv_viewer", "GET", "/api/asm", nil, &sum)
		return sum.Sources[0].Queued
	}
	if !queued() {
		t.Error("requested scan is not shown")
	}
	e.must("nva_scanner", "POST", "/api/agent/v1/jobs/"+poll.Jobs[0].ID+"/result", m{"ok": true}, nil)
	e.upload(m{"final": false, "hosts": []m{asmTestHost("ip:10.0.8.4", svc(80))}})
	if !queued() {
		t.Error("scan counts as finished after the first block")
	}
	e.upload(m{"hosts": []m{}})
	if queued() {
		t.Error("finished scan still counts as requested")
	}
}

func TestDBASMChanges(t *testing.T) {
	e := newASMEnv(t)
	e.register(m{"features": []string{"asm"}, "scan_allow": []string{"10.0.0.0/16"}})
	if code, text := e.addSource("external"); code != 201 {
		t.Fatal(text)
	}
	mustExec(t, e.s,
		`INSERT INTO prefixes(id, cidr) VALUES ('0195d3a0-0000-7000-8000-000000000001','10.0.1.0/24')`,
		`INSERT INTO assets(name, type) VALUES ('web01','server'), ('known','server')`,
		`INSERT INTO ip_addresses(address, asset_id) SELECT '10.0.0.5', id FROM assets WHERE name='web01'`,
		`INSERT INTO ip_addresses(address, asset_id) SELECT '10.0.1.20', id FROM assets WHERE name='known'`)
	for _, in := range []m{{"value": "app.example.com"}, {"prefix_id": "0195d3a0-0000-7000-8000-000000000001"}, {"value": "10.0.9.9"}} {
		e.must("nv_admin", "POST", "/api/asm/targets", in, nil)
	}
	hsts := [3]string{"header", "strict-transport-security", "max-age=1"}
	app := func(services ...m) m {
		h := asmTestHost("dns:app.example.com", services...)
		h["resolved"], h["vuln_complete"] = []string{"10.0.0.5"}, true
		return h
	}
	net := []m{{"cidr": "10.0.1.0/24", "state": "ok", "complete": true}}
	vuln := m{"external_id": "dns:app.example.com", "cve": "CVE-2021-41773", "severity": "high", "title": "Path traversal", "target": "whatever:443"}

	// Baseline: nothing is "new", but findings, certificates and risky ports
	// count at once. Unmarked hosts and silent addresses are not stored.
	e.upload(m{"nets": net, "vulns": []m{vuln, {"external_id": "ip:8.8.8.8", "cve": "CVE-2020-0001", "target": "8.8.8.8:53"}}, "hosts": []m{
		app(svc(443, hsts, [3]string{"software", "nginx", "1.25.3"}, [3]string{"cert", "not_after", "2020-01-01T00:00:00Z"}, [3]string{"tls", "legacy", "TLS 1.0"}), svc(22)),
		asmTestHost("ip:10.0.1.10", svc(80)), asmTestHost("ip:10.0.1.11"), asmTestHost("ip:8.8.8.8", svc(53)), {"key": "ip:10.0.9.9", "state": "outside"},
	}})
	base := map[string][]string{
		"asm_vuln":        {"CVE-2021-41773 · app.example.com:443"},
		"asm_port_risky":  {"app.example.com:22"},
		"asm_cert":        {"app.example.com:443"},
		"asm_tls_old":     {"app.example.com:443"},
		"asm_not_covered": {"10.0.9.9"},
	}
	e.expect("baseline", e.alerts(), base)
	if ev := e.events(); len(ev) != 0 {
		t.Fatalf("baseline created events: %v", ev)
	}
	var hosts struct{ Items []asmHostRow }
	e.must("nv_viewer", "GET", "/api/asm/hosts", nil, &hosts)
	if len(hosts.Items) != 3 || hosts.Items[0].Value != "app.example.com" || hosts.Items[0].AssetName == nil || *hosts.Items[0].AssetName != "web01" {
		t.Fatalf("hosts %+v", hosts.Items)
	}
	hostID := hosts.Items[0].ID
	var certs struct{ Items []asmCertRow }
	e.must("nv_viewer", "GET", "/api/asm/certs", nil, &certs)
	if len(certs.Items) != 1 || certs.Items[0].HostID != hostID || certs.Items[0].Legacy != "TLS 1.0" || certs.Items[0].NotAfter == nil {
		t.Fatalf("certificates %+v", certs.Items)
	}
	// The finding also shows up on the asset, but not as a second alert.
	var fs []vulnFinding
	e.must("nv_viewer", "GET", "/api/assets/"+*hosts.Items[0].AssetID+"/vulnerabilities", nil, &fs)
	if len(fs) != 1 || fs[0].Source != "agent_asm" {
		t.Fatalf("asset findings %+v", fs)
	}

	// Changes: a port, a version, new hosts (one unknown, one in the inventory).
	e.upload(m{"nets": net, "vulns": []m{{"external_id": "dns:app.example.com", "cve": "NUCLEI-implausible-results", "target": "app.example.com:8443"}}, "hosts": []m{
		func() m {
			h := app(svc(443, hsts, [3]string{"software", "nginx", "1.27.0"}), svc(22), svc(8443))
			h["vuln_complete"], h["vuln_ports"] = false, []int{8443}
			return h
		}(),
		asmTestHost("ip:10.0.1.10", svc(80)), asmTestHost("ip:10.0.1.20", svc(80)), asmTestHost("ip:10.0.1.30", svc(80)),
	}})
	want := map[string][]string{
		"asm_vuln":       base["asm_vuln"], // 443 was not checked this time: the finding stays
		"asm_port_risky": base["asm_port_risky"], "asm_not_covered": base["asm_not_covered"], "asm_port_new": {"app.example.com:8443"},
		"asm_host_unknown": {"10.0.1.30"}, "asm_host_new": {"10.0.1.20"},
		"asm_cert": base["asm_cert"], "asm_tls_old": base["asm_tls_old"], // facts are kept until missing twice
	}
	e.expect("changes", e.alerts(), want)
	if ev := e.events(); !slices.Contains(ev, "asm_version app.example.com:443 nginx") || strings.Contains(strings.Join(ev, "\n"), "asm_vuln_new") {
		t.Fatalf("events %v", ev)
	}

	// Documenting an unknown system resolves its alert without a new scan.
	mustExec(t, e.s, `INSERT INTO assets(name, type) VALUES ('printer','printer')`)
	var printer string
	if err := e.s.db.QueryRow(t.Context(), `SELECT id::text FROM assets WHERE name='printer'`).Scan(&printer); err != nil {
		t.Fatal(err)
	}
	var ip struct{ ID string }
	e.must("nv_editor", "POST", "/api/assets/"+printer+"/ips", m{"address": "10.0.1.30"}, &ip)
	var linked struct{ Items []asmHostRow }
	e.must("nv_viewer", "GET", "/api/asm/hosts?q=10.0.1.30", nil, &linked)
	if len(linked.Items) != 1 || linked.Items[0].AssetName == nil || *linked.Items[0].AssetName != "printer" {
		t.Fatalf("host was not linked: %+v", linked.Items)
	}
	without := maps.Clone(want)
	delete(without, "asm_host_unknown")
	e.expect("documented", e.alerts(), without)
	mustExec(t, e.s, `UPDATE asm_events SET resolved_at=NULL WHERE code='asm_host_unknown'`)
	e.must("nv_editor", "DELETE", "/api/ips/"+ip.ID, nil, nil)
	e.expect("removed again", e.alerts(), want)

	// "Done" closes an event; a port that does not answer once is not closed.
	var ev struct{ Items []asmEventRow }
	e.must("nv_viewer", "GET", "/api/asm/events?q=10.0.1.30", nil, &ev)
	if len(ev.Items) != 1 {
		t.Fatalf("search %+v", ev.Items)
	}
	e.must("nv_editor", "POST", fmt.Sprintf("/api/asm/events/%d/done", ev.Items[0].ID), m{"note": "new printer"}, nil)
	delete(want, "asm_host_unknown")
	noHSTS := svc(443, [3]string{"software", "nginx", "1.27.0"})
	e.upload(m{"hosts": []m{app(noHSTS, svc(22))}})
	delete(want, "asm_vuln") // 443 was checked completely and is clean now
	delete(want, "asm_cert")
	delete(want, "asm_tls_old")
	e.expect("first miss", e.alerts(), want)

	// Second miss: the port is closed, its alert resolved, HSTS gone for good.
	e.upload(m{"hosts": []m{app(noHSTS, svc(22))}})
	delete(want, "asm_port_new")
	want["asm_header_lost"] = []string{"app.example.com:443"}
	e.expect("second miss", e.alerts(), want)

	// The header comes back, the name moves to another address.
	h := app(svc(443, hsts, [3]string{"software", "nginx", "1.27.0"}), svc(22))
	h["resolved"] = []string{"10.0.0.77"}
	e.upload(m{"hosts": []m{h}})
	delete(want, "asm_header_lost")
	want["asm_dns_moved"] = []string{"app.example.com"}
	e.expect("moved", e.alerts(), want)

	// What is known goes back to the scanner with the configuration.
	var cfg struct {
		Sources []struct {
			Known map[string]engine.ASMKnown `json:"asm_known"`
		}
	}
	e.must("nva_scanner", "GET", "/api/agent/v1/config", nil, &cfg)
	if k := cfg.Sources[0].Known["dns:app.example.com"]; !slices.Equal(k.Ports, []int{22, 443}) || k.VulnsAt == nil {
		t.Fatalf("known %+v", k)
	}

	// A failed run keeps what is there and shows the reason at the source.
	e.upload(m{"error": "boom", "hosts": []m{}})
	e.expect("failed run", e.alerts(), want)
	var con struct{ Connector connectorRow }
	e.must("nv_viewer", "GET", "/api/connectors/"+e.source, nil, &con)
	if !strings.Contains(con.Connector.LastError, "boom") {
		t.Fatalf("last error %q", con.Connector.LastError)
	}

	// Removing the mark removes its results, not those of others.
	var tg struct{ Items []asmTargetRow }
	e.must("nv_viewer", "GET", "/api/asm/targets", nil, &tg)
	for _, x := range tg.Items {
		if x.Value == "app.example.com" {
			if x.Coverage[0].State != asmCovered {
				t.Errorf("coverage %+v", x)
			}
			e.must("nv_admin", "DELETE", "/api/asm/targets/"+x.ID, nil, nil)
		}
		if x.Kind == "prefix" && (!x.EveryIP || x.Keys != 256 || x.Hosts != 3) {
			t.Errorf("subnet %+v", x)
		}
	}
	if code, _ := e.do("nv_viewer", "GET", "/api/asm/hosts/"+hostID, nil, nil); code != 404 {
		t.Errorf("host of a removed target: %d", code)
	}
	e.must("nv_viewer", "GET", "/api/asm/hosts", nil, &hosts)
	if len(hosts.Items) != 4 {
		t.Errorf("%d hosts left, want 4", len(hosts.Items))
	}
	// Late results for it are ignored.
	e.upload(m{"hosts": []m{app(svc(443))}})
	e.must("nv_viewer", "GET", "/api/asm/hosts?q=app.example", nil, &hosts)
	if len(hosts.Items) != 0 {
		t.Error("result for an unmarked name was stored")
	}
	// Scanner records never turn into inventory data.
	var sources []string
	if err := e.s.db.QueryRow(context.Background(), `SELECT asset_sources(id) FROM assets WHERE name='known'`).Scan(&sources); err != nil || len(sources) != 0 {
		t.Errorf("asset sources %v, %v", sources, err)
	}
}
