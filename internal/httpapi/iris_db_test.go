package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"netventory/internal/auth"
	"netventory/internal/config"
	"netventory/internal/engine"
	"netventory/internal/iris/iristest"
	"netventory/internal/irisexport"
	"netventory/internal/secretbox"
)

type irisEnv struct {
	*asmEnv
	iris *iristest.Server
}

func newIRISEnv(t *testing.T) *irisEnv {
	t.Helper()
	base := testServer(t)
	box, err := secretbox.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://nv.example.com")
	s := New(&config.Config{BaseURL: u, SessionIdle: time.Hour, SessionMax: time.Hour}, base.db, box, engine.New(base.db, box), nil)
	s.iris.SetPace(0, time.Millisecond)
	ctx := context.Background()
	for _, role := range []string{"admin", "editor"} {
		if _, err := s.db.Exec(ctx, `WITH u AS (INSERT INTO users(username, role) VALUES ($1,$1) RETURNING id),
			s AS (INSERT INTO sessions(id_hash, user_id, expires_at) SELECT $2, id, now() + interval '1 hour' FROM u)
			INSERT INTO api_tokens(user_id, name, token_hash, prefix, scope) SELECT id, 't', $3, 'nv_', 'write' FROM u`,
			role, auth.HashToken("session-"+role), auth.HashToken("nv_"+role)); err != nil {
			t.Fatal(err)
		}
	}
	return &irisEnv{asmEnv: &asmEnv{t: t, s: s, h: s.Handler()}, iris: iristest.New(t)}
}

// as sends a request with a session.
func (e *irisEnv) as(user, method, path string, body, out any) (int, string) {
	e.t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	r := httptest.NewRequestWithContext(context.Background(), method, path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Cookie", e.s.cookieName()+"=session-"+user)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if out != nil && w.Code < 300 {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			e.t.Fatalf("%s %s: %v in %s", method, path, err, w.Body)
		}
	}
	return w.Code, w.Body.String()
}

func (e *irisEnv) settings(change map[string]any) map[string]any {
	m := map[string]any{"base_url": e.iris.URL, "verify_tls": true, "ca_pem": "", "api_key": iristest.Key, "enabled": true, "interval": 3600, "customer_id": 1, "customer_name": "Example",
		"options": map[string]any{"asset_types": []string{}, "tags": []string{}, "type_map": map[string]int{}, "fallback_type": 1, "min_severity": "high", "max_findings": 100}}
	for k, v := range change {
		m[k] = v
	}
	return m
}

func (e *irisEnv) save(change map[string]any) {
	e.t.Helper()
	if code, text := e.as("admin", "PUT", "/api/iris-export", e.settings(change), nil); code != 204 {
		e.t.Fatalf("save: %d %s", code, text)
	}
}

func (e *irisEnv) run() *irisexport.Stats {
	e.t.Helper()
	st, err := e.s.iris.Run(context.Background(), "")
	if err != nil {
		e.t.Fatalf("run: %v (%+v)", err, st)
	}
	if st.Errors != 0 {
		e.t.Fatalf("run: %+v", st)
	}
	return st
}

func TestDBIRISSettings(t *testing.T) {
	e := newIRISEnv(t)
	// Who may do what.
	if code, _ := e.do("nv_admin", "PUT", "/api/iris-export", e.settings(nil), nil); code != 403 {
		t.Errorf("a token of an admin may not configure: %d", code)
	}
	if code, _ := e.as("editor", "PUT", "/api/iris-export", e.settings(nil), nil); code != 403 {
		t.Errorf("editor: %d", code)
	}
	if code, _ := e.as("editor", "GET", "/api/iris-export", nil, nil); code != 403 {
		t.Errorf("editor reads: %d", code)
	}
	for _, p := range []string{"test", "preview", "run"} {
		if code, _ := e.as("admin", "POST", "/api/iris-export/"+p, map[string]any{}, nil); code != 404 {
			t.Errorf("%s before the setup: %d", p, code)
		}
	}
	for name, c := range map[string]map[string]any{
		"credentials_required": {"api_key": ""}, "invalid_url": {"base_url": "ftp://x"}, "incomplete": {"customer_id": nil}, "invalid_ca": {"ca_pem": "nonsense"},
		"invalid_interval": {"interval": 10}, "invalid_secret": {"api_key": "a\nb"},
	} {
		if code, text := e.as("admin", "PUT", "/api/iris-export", e.settings(c), nil); code != 400 || !strings.Contains(text, name) {
			t.Errorf("%s: %d %s", name, code, text)
		}
	}
	e.save(nil)
	if _, text := e.as("admin", "GET", "/api/iris-export", nil, nil); strings.Contains(text, iristest.Key) || !strings.Contains(text, `"has_key":true`) {
		t.Errorf("the key must never be returned: %s", text)
	}
	var sealed []byte
	var log string
	if err := e.s.db.QueryRow(context.Background(), `SELECT secret, (SELECT string_agg(diff::text, '') FROM audit_log WHERE action='iris_export.updated') FROM iris_export`).Scan(&sealed, &log); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte(iristest.Key)) || strings.Contains(log, iristest.Key) || !strings.Contains(log, `"api_key_changed": true`) {
		t.Errorf("key in plain text or no audit entry: %s", log)
	}

	// The stored key only goes to another place when it is entered again.
	e.save(map[string]any{"api_key": "", "interval": 7200})
	for name, c := range map[string]map[string]any{"url": {"base_url": "https://evil.example"}, "tls": {"verify_tls": false}} {
		c["api_key"] = ""
		if code, text := e.as("admin", "PUT", "/api/iris-export", e.settings(c), nil); code != 400 || !strings.Contains(text, "credentials_required") {
			t.Errorf("%s: %d %s", name, code, text)
		}
	}
	e.save(map[string]any{"verify_tls": false})
	e.save(map[string]any{"verify_tls": true, "api_key": ""}) // stricter is fine

	var res struct {
		OK     bool
		Error  string
		Result irisexport.TestResult
	}
	if e.as("admin", "POST", "/api/iris-export/test", map[string]any{}, &res); !res.OK || res.Result.Version != "v3.0.0" || len(res.Result.Customers) != 2 || len(res.Result.Types) != len(iristest.Types) {
		t.Errorf("test: %+v", res)
	}
	e.save(map[string]any{"api_key": "wrong"})
	res.OK = true
	if e.as("admin", "POST", "/api/iris-export/test", map[string]any{}, &res); res.OK || !strings.Contains(res.Error, "401") || strings.Contains(res.Error, "wrong") {
		t.Errorf("test with a wrong key: %+v", res)
	}
	if code, _ := e.as("admin", "DELETE", "/api/iris-export", nil, nil); code != 204 {
		t.Errorf("delete: %d", code)
	}
}

func irisInventory(t *testing.T, s *Server) {
	t.Helper()
	mustExec(t, s,
		`INSERT INTO sites(name) VALUES ('Berlin')`, `INSERT INTO sites(name, parent_id, kind) SELECT 'Rack 1', id, 'rack' FROM sites`,
		`INSERT INTO connectors(name, kind, base_url) VALUES ('wz','wazuh','https://wz'), ('scan','checkmk','https://cmk')`,
		`INSERT INTO assets(name, type, os, os_version, fqdn, owner, criticality, environment, tags, site_id) SELECT 'web01', 'server', 'Debian', '13', 'web01.example.com', 'Team <Web>', 'high', 'Prod', '{dmz,"a,b"}', id FROM sites WHERE name='Rack 1'`,
		`INSERT INTO assets(name, type) VALUES ('nas01', 'storage'), ('sw01', 'switch')`,
		`INSERT INTO assets(name, type, status) VALUES ('old01', 'server', 'decommissioned')`,
		`INSERT INTO ip_addresses(address, asset_id, is_primary, dns_name) SELECT a.ip::inet, x.id, a.p, a.n FROM assets x, (VALUES ('192.0.2.10', true, 'www.example.com'), ('192.0.2.9', false, '')) a(ip, p, n) WHERE x.name='web01'`,
		`INSERT INTO dns_records(name, type, value) VALUES ('shop.example.com', 'A', '192.0.2.10')`,
		`INSERT INTO source_records(connector_id, external_id, asset_id, data) SELECT c.id, c.name, a.id, '{}' FROM connectors c, assets a WHERE a.name='web01'`,
		`INSERT INTO vulnerabilities(source_record_id, cve, severity, cvss, package, version, fixed_version, title) SELECT r.id, v.* FROM source_records r, (VALUES
			('CVE-2026-1001', 'critical', 9.8::real, 'openssl', '3.0', '3.1', 'Bad [link](https://evil.example)'),
			('CVE-2026-1001', 'critical', 9.8::real, 'libssl', '3.0', '3.2', ''),
			('CVE-2026-1002', 'high', 7.5::real, 'curl', '8', '', 'Curl'),
			('CVE-2026-1003', 'low', 2::real, 'bash', '5', '', '')) v WHERE r.external_id='wz'`)
}

func TestDBIRISExport(t *testing.T) {
	e := newIRISEnv(t)
	irisInventory(t, e.s)
	e.save(nil)

	// The preview changes nothing.
	var pv struct {
		OK     bool
		Result irisexport.Preview
	}
	e.as("admin", "POST", "/api/iris-export/preview", map[string]any{}, &pv)
	if !pv.OK || pv.Result.Counts["create"] != 3 || pv.Result.Fallback["storage"] != 1 || len(e.iris.Writes()) != 0 {
		t.Fatalf("preview: %+v", pv)
	}

	st := e.run()
	if st.Created != 3 || st.FindingsCreated != 2 || st.Assets != 3 {
		t.Fatalf("first run: %+v", st)
	}
	web := e.iris.ByName(t, "web01")
	for k, v := range map[string]any{"ip": "192.0.2.10, 192.0.2.9", "domain": "web01.example.com", "owner": "Team ‹Web›", "location": "Berlin / Rack 1", "criticality": "high",
		"environment": "production", "tags": "dmz,a b", "is_active": true, "asset_type_id": 3.0} {
		if web[k] != v {
			t.Errorf("%s: %v, want %v", k, web[k], v)
		}
	}
	d, _ := web["description"].(string)
	for _, want := range []string{"Debian 13", "shop.example.com, www.example.com", "1 critical, 1 high, 0 medium, 1 low", "https://nv.example.com/assets/"} {
		if !strings.Contains(d, want) {
			t.Errorf("description lacks %q: %s", want, d)
		}
	}
	id := web["managed_asset_id"].(int)
	f := e.iris.Findings[id][0]
	if f["component"] != "libssl, openssl" || f["fixed_version"] != "libssl 3.2, openssl 3.1" || f["remediation_status"] != "affected" {
		t.Errorf("finding: %v", f)
	}
	if got := e.iris.Vulns[0]["title"]; got != "Bad [link] (https[:]//evil.example)" {
		t.Errorf("title: %v", got)
	}
	e.iris.Writes()

	// Nothing changed: not a single write.
	if st = e.run(); st.Unchanged != 3 {
		t.Errorf("second run: %+v", st)
	}
	if w := e.iris.Writes(); len(w) != 0 {
		t.Errorf("second run writes %v", w)
	}

	// Changes on both sides.
	e.iris.Set(id, iristest.Obj{"location": "Evidence room", "tags": "dmz,a b,case-7", "description": "Seen in case 7.\n\n" + d})
	e.iris.Findings[id][1]["remediation_status"] = "mitigated"
	mustExec(t, e.s, `UPDATE assets SET owner='Ops', site_id=NULL WHERE name='web01'`, `DELETE FROM vulnerabilities WHERE cve IN ('CVE-2026-1001','CVE-2026-1002')`,
		`UPDATE assets SET status='decommissioned' WHERE name='nas01'`, `DELETE FROM assets WHERE name='sw01'`)
	st = e.run()
	if st.Updated != 1 || st.Deactivated != 2 || st.FindingsPatched != 1 || st.Kept != 1 {
		t.Errorf("third run: %+v", st)
	}
	web = e.iris.ByName(t, "web01")
	if d, _ = web["description"].(string); web["owner"] != "Ops" || web["location"] != "Evidence room" || web["tags"] != "dmz,a b,case-7" || !strings.HasPrefix(d, "Seen in case 7.\n\n---") || !strings.Contains(d, "0 critical, 0 high") {
		t.Errorf("after the third run: %v", web)
	}
	if a, b := e.iris.Findings[id][0]["remediation_status"], e.iris.Findings[id][1]["remediation_status"]; a != "patched" || b != "mitigated" {
		t.Errorf("findings: %v, %v", a, b)
	}
	for _, n := range []string{"nas01", "sw01"} {
		if e.iris.ByName(t, n)["is_active"] != false {
			t.Errorf("%s is still active", n)
		}
	}

	// Back in service, and the vulnerability returns.
	mustExec(t, e.s, `UPDATE assets SET status='active' WHERE name='nas01'`,
		`INSERT INTO vulnerabilities(source_record_id, cve, severity) SELECT id, 'CVE-2026-1001', 'critical' FROM source_records WHERE external_id='wz'`)
	e.run()
	if e.iris.ByName(t, "nas01")["is_active"] != true || e.iris.Findings[id][0]["remediation_status"] != "affected" {
		t.Error("not active or not affected again")
	}
	// Accepted in Netventory, then the source goes away: no longer a statement about a fix.
	mustExec(t, e.s, `INSERT INTO accepted_vulnerabilities(cve, reason) VALUES ('CVE-2026-1001', 'isolated')`)
	e.run()
	if f = e.iris.Findings[id][0]; f["remediation_status"] != "risk-accepted" || f["status_reason"] != "Accepted in Netventory: isolated" {
		t.Errorf("accepted: %v", f)
	}
	mustExec(t, e.s, `DELETE FROM accepted_vulnerabilities`)
	e.run()
	mustExec(t, e.s, `DELETE FROM connectors WHERE name='wz'`)
	e.run()
	if f = e.iris.Findings[id][0]; f["remediation_status"] != "affected" {
		t.Errorf("a removed source must not count as a fix: %v", f)
	}
	// An entry deleted in IRIS is made again.
	e.iris.Lock()
	delete(e.iris.Assets, id)
	e.iris.Unlock()
	if st = e.run(); st.Created != 1 {
		t.Errorf("deleted in IRIS: %+v", st)
	}
}

func TestDBIRISTargetChange(t *testing.T) {
	e := newIRISEnv(t)
	irisInventory(t, e.s)
	e.iris.Add(iristest.Obj{"name": "WEB01", "client_id": 1, "asset_type_id": 4, "owner": "Forensics", "description": "From alert 12"})
	e.save(nil)
	if st := e.run(); st.Created != 2 || st.Linked != 1 || st.Kept != 1 {
		t.Fatalf("an entry IRIS has already is taken over: %+v", st)
	}
	web := e.iris.ByName(t, "WEB01")
	if d, _ := web["description"].(string); web["owner"] != "Forensics" || web["ip"] != "192.0.2.10, 192.0.2.9" || !strings.HasPrefix(d, "From alert 12\n\n---") {
		t.Errorf("taken over: %v", web)
	}
	// Another name for the same server: everything is found again.
	e.iris.Writes()
	e.save(map[string]any{"base_url": strings.Replace(e.iris.URL, "127.0.0.1", "localhost", 1)})
	if st := e.run(); st.Linked != 3 || st.Created != 0 {
		t.Errorf("new address: %+v", st)
	}
	if w := e.iris.Writes(); len(w) != 0 {
		t.Errorf("new address, same content, but writes: %v", w)
	}
	// Another customer starts empty.
	e.save(map[string]any{"customer_id": 2, "base_url": strings.Replace(e.iris.URL, "127.0.0.1", "localhost", 1)})
	if st := e.run(); st.Created != 3 {
		t.Errorf("other customer: %+v", st)
	}
}

func TestDBIRISFailures(t *testing.T) {
	e := newIRISEnv(t)
	irisInventory(t, e.s)
	e.save(nil)
	ctx := context.Background()

	// One entry fails, the rest goes through; the next run makes up for it.
	posts := 0
	e.iris.Fail = func(r *http.Request) int {
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/managed-assets") {
			if posts++; posts == 1 {
				return 500
			}
		}
		return 0
	}
	st, err := e.s.iris.Run(ctx, "")
	if err != nil || st.Created != 2 || st.Errors != 1 || len(st.Messages) != 1 {
		t.Fatalf("partial failure: %+v %v", st, err)
	}
	e.iris.Fail = nil
	if st = e.run(); st.Created != 1 || st.Unchanged != 2 {
		t.Errorf("made up for: %+v", st)
	}

	// No permission for findings: the assets still go through.
	mustExec(t, e.s, `UPDATE vulnerabilities SET version='9' WHERE cve='CVE-2026-1002'`, `UPDATE assets SET owner='x'`)
	e.iris.Fail = func(r *http.Request) int {
		if strings.HasSuffix(r.URL.Path, "/vulnerabilities") {
			return 403
		}
		return 0
	}
	if st, err = e.s.iris.Run(ctx, ""); err != nil || st.Updated != 3 || st.Errors != 1 {
		t.Errorf("no permission for findings: %+v %v", st, err)
	}

	// A revoked key ends the run at once.
	e.iris.Writes()
	e.iris.Fail = func(*http.Request) int { return 401 }
	if _, err = e.s.iris.Run(ctx, ""); err == nil {
		t.Error("401 must end the run")
	}
	e.iris.Lock()
	n := len(e.iris.Calls)
	e.iris.Unlock()
	if n != 1 {
		t.Errorf("%d requests with a revoked key, want 1", n)
	}
	var out struct {
		Settings irisSettings
		Runs     []irisRun
	}
	if e.as("admin", "GET", "/api/iris-export", nil, &out); len(out.Runs) != 4 || !strings.Contains(out.Settings.LastError, "401") || out.Runs[0].OK == nil || *out.Runs[0].OK {
		t.Errorf("history: %+v", out)
	}
	// Settings cannot change below a run.
	err = e.s.iris.Exclusive(func() error {
		if code, text := e.as("admin", "PUT", "/api/iris-export", e.settings(nil), nil); code != 409 {
			t.Errorf("save during a run: %d %s", code, text)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
