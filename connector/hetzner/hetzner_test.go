package hetzner

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// The fixtures in testdata are answers of the real API (servers, firewalls,
// networks, primary IPs, pricing; names, IDs and public addresses replaced)
// plus hand-written answers for resources that project did not have.
var fixtures = map[string]string{
	"/v1/servers": "servers", "/v1/pricing": "pricing", "/v1/primary_ips": "primary_ips", "/v1/floating_ips": "floating_ips",
	"/v1/firewalls": "firewalls", "/v1/volumes": "volumes", "/v1/networks": "networks", "/v1/load_balancers": "load_balancers",
	"/v1/certificates": "certificates", "/v1/images": "images_snapshot", "/v1/storage_boxes": "storage_boxes",
	"/v1/zones": "zones", "/v1/zones/701/rrsets": "rrsets",
}

const testToken = "test-token"

func fixtureServer(t *testing.T, requests *[]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("connector sent %s %s: only GET is allowed", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if requests != nil {
			*requests = append(*requests, r.URL.Path)
		}
		name, ok := fixtures[r.URL.Path]
		if r.URL.Path == "/v1/images" && r.URL.Query().Get("type") != "snapshot" {
			ok = false
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found"}}`))
			return
		}
		b, err := os.ReadFile("testdata/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestClient(t *testing.T, base string, opts map[string]string) *Client {
	t.Helper()
	c, err := New(connector.Config{BaseURL: base, VerifyTLS: true, Options: opts, Secret: map[string]string{"token": testToken}})
	if err != nil {
		t.Fatal(err)
	}
	return c.(*Client)
}

func byExt[T any](items []T, ext func(T) string) map[string]T {
	m := map[string]T{}
	for _, it := range items {
		m[ext(it)] = it
	}
	return m
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

func codes(st connector.Status) []string {
	fs, _ := st.Details["findings"].([]connector.Finding)
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func TestInventory(t *testing.T) {
	srv := fixtureServer(t, nil)
	c := newTestClient(t, srv.URL, nil)
	recs, err := c.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := byExt(recs, func(r connector.Record) string { return r.ExternalID })
	// 5 servers, 2 volumes, 1 LB, 13 firewalls, 2 networks, 1 floating IP,
	// 1 certificate, 1 orphan snapshot, 1 Storage Box.
	if len(recs) != 27 {
		t.Fatalf("got %d records", len(recs))
	}
	web1 := m["server/101"]
	if web1.Type != "vm" || web1.Name != "web-1" || web1.Model != "cx33" || web1.OS != "openSUSE" || web1.Vendor != "Hetzner" {
		t.Errorf("web-1: %+v", web1)
	}
	if web1.Attributes["location"] != "fsn1" || web1.Attributes["cores"] != "4" || web1.Attributes["backups"] != "false" {
		t.Errorf("web-1 attributes: %v", web1.Attributes)
	}
	if got := web1.Interfaces[0].IPs; len(got) != 2 || got[0] != "203.0.113.1" || got[1] != "2001:db8:1::1/64" {
		t.Errorf("web-1 public IPs: %v", got)
	}
	if len(web1.Interfaces) != 2 || web1.Interfaces[1].MAC == "" || len(web1.Interfaces[1].IPs) == 0 {
		t.Errorf("web-1 private interface: %+v", web1.Interfaces)
	}
	rel := map[string]bool{}
	for _, r := range web1.Relations {
		rel[r.Type+" "+r.TargetExternalID] = true
	}
	for _, want := range []string{"protected_by firewall/101", "protected_by firewall/112", "member_of network/102", "depends_on volume/201"} {
		if !rel[want] {
			t.Errorf("web-1 misses relation %s: %v", want, web1.Relations)
		}
	}
	// cx33 in fsn1 + IPv4 + 2.5 GB snapshot; the IPv6 is free.
	if c := web1.Cost; c == nil || !near(c.MonthlyNet, 8.49+0.5+2.5*0.0143) || c.Currency != "EUR" || !strings.HasPrefix(c.Since, "2025-11-17") || len(c.Items) != 3 {
		t.Errorf("web-1 cost: %+v", web1.Cost)
	}
	// Backups add 20 % of the server price.
	if c := m["server/102"].Cost; c == nil || !near(c.MonthlyNet, 5.49*1.2+0.5) {
		t.Errorf("web-2 cost: %+v", c)
	}
	if v := m["volume/202"]; v.Type != "storage" || v.Cost == nil || !near(v.Cost.MonthlyNet, 100*0.0572) {
		t.Errorf("volume: %+v", v)
	}
	if lb := m["load_balancer/401"]; lb.Cost == nil || !near(lb.Cost.MonthlyNet, 5.39) || len(lb.Relations) != 2 {
		t.Errorf("load balancer: %+v", lb)
	}
	if ip := m["floating_ip/301"]; ip.Cost == nil || !near(ip.Cost.MonthlyNet, 3) || ip.IPs[0] != "203.0.113.200" {
		t.Errorf("floating IP: %+v", ip)
	}
	if _, ok := m["snapshot/601"]; ok {
		t.Error("snapshot of an existing server must be billed with the server")
	}
	if s := m["snapshot/602"]; s.Cost == nil || !near(s.Cost.MonthlyNet, 10*0.0143) {
		t.Errorf("orphan snapshot: %+v", s)
	}
	if b := m["storage_box/801"]; b.FQDN != "u100001.your-storagebox.de" || b.Cost == nil || !near(b.Cost.MonthlyNet, 3.2) {
		t.Errorf("storage box: %+v", b)
	}
	if fw := m["firewall/103"]; fw.Type != "firewall" || fw.Attributes["servers"] == "" {
		t.Errorf("firewall: %+v", fw)
	}
	if n := m["network/102"]; n.Attributes["ip_range"] == "" || n.Attributes["subnets"] == "" {
		t.Errorf("network: %+v", n)
	}
}

func TestInventoryResourceSelection(t *testing.T) {
	var reqs []string
	srv := fixtureServer(t, &reqs)
	c := newTestClient(t, srv.URL, map[string]string{"resources": "volumes"})
	recs, err := c.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 7 { // 5 servers + 2 volumes
		t.Fatalf("got %d records", len(recs))
	}
	for _, r := range recs {
		for _, rel := range r.Relations {
			if !strings.HasPrefix(rel.TargetExternalID, "volume/") {
				t.Errorf("relation to a resource that is not read: %v", rel)
			}
		}
	}
	for _, p := range reqs {
		if p == "/v1/storage_boxes" || p == "/v1/load_balancers" {
			t.Errorf("unwanted request %s", p)
		}
	}
	// Assigned IPs and firewalls are still read for costs and alerts.
	if m := byExt(recs, func(r connector.Record) string { return r.ExternalID }); m["server/101"].Attributes["firewalls"] == "" {
		t.Error("firewall names missing")
	}
}

func TestStatus(t *testing.T) {
	srv := fixtureServer(t, nil)
	c := newTestClient(t, srv.URL, nil)
	s, err := c.snapshot(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	sts := c.statuses(s, time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	m := byExt(sts, func(s connector.Status) string { return s.ExternalID })

	for _, n := range s.networks {
		if st, ok := m[networkExt(n.ID)]; !ok || st.State != "ok" {
			t.Errorf("network %d: %+v", n.ID, st)
		}
	}
	web5 := m["server/105"]
	if web5.State != "warn" || !has(codes(web5), FindServerOff) {
		t.Errorf("stopped server: %+v", web5)
	}
	web1 := m["server/101"]
	if web1.State != "ok" || !has(codes(web1), FindNoBackup) || !has(codes(web1), FindNoProtection) || has(codes(web1), FindNoFirewall) {
		t.Errorf("web-1 (info findings must not change the state): %+v", web1)
	}
	if has(codes(m["server/102"]), FindNoBackup) {
		t.Error("web-2 has backups")
	}
	// Real data: a WireGuard port open to everyone is no admin port.
	open := false
	for _, st := range sts {
		if has(codes(st), FindOpenAdminPort) && strings.HasPrefix(st.ExternalID, "server/") {
			t.Errorf("unexpected admin port finding: %+v", st)
		}
		if has(codes(st), FindOpenPort) {
			open = true
		}
	}
	if !open {
		t.Error("open non-admin port not reported")
	}
	unused := 0
	for _, st := range sts {
		if strings.HasPrefix(st.ExternalID, "firewall/") && has(codes(st), FindFirewallUnused) {
			unused++
		}
	}
	// 13 firewalls, 6 of them applied to servers (the servers' view counts).
	if unused != 7 {
		t.Errorf("%d unused firewalls, want 7", unused)
	}
	if v := m["volume/202"]; v.State != "warn" || !has(codes(v), FindVolumeDetached) {
		t.Errorf("detached volume: %+v", v)
	}
	if v := m["volume/201"]; v.State != "ok" {
		t.Errorf("attached volume: %+v", v)
	}
	if lb := m["load_balancer/401"]; lb.State != "warn" || lb.Summary == "" || !has(codes(lb), FindLBUnhealthy) {
		t.Errorf("load balancer: %+v", lb)
	}
	if ct := m["certificate/501"]; ct.State != "warn" || !has(codes(ct), FindCertExpiring) {
		t.Errorf("certificate: %+v", ct)
	}
	if ip := m["floating_ip/301"]; ip.State != "warn" || !has(codes(ip), FindIPUnassigned) {
		t.Errorf("floating IP: %+v", ip)
	}
	if sn := m["snapshot/602"]; sn.State != "warn" || !has(codes(sn), FindSnapshotOrphan) {
		t.Errorf("orphan snapshot: %+v", sn)
	}
	// Findings must survive the JSON round trip into status_details.
	b, _ := json.Marshal(web5.Details)
	if !strings.Contains(string(b), `"code":"hz_server_off","severity":"warn"`) {
		t.Errorf("details JSON: %s", b)
	}
}

func TestServerFindings(t *testing.T) {
	var sv server
	sv.ID, sv.Status, sv.Name = 1, "running", "naked"
	sv.PublicNet.IPv4 = &struct {
		ID      int64  `json:"id"`
		IP      string `json:"ip"`
		Blocked bool   `json:"blocked"`
	}{IP: "203.0.113.9"}
	st := serverStatus(sv, nil)
	if st.State != "crit" || !has(codes(st), FindNoFirewall) {
		t.Errorf("server without firewall: %+v", st)
	}
	ssh := "22"
	fw := firewall{ID: 7, Name: "ssh", Rules: []firewallRule{{Direction: "in", Protocol: "tcp", Port: &ssh, SourceIPs: []string{"0.0.0.0/0", "::/0"}}}}
	sv.PublicNet.Firewalls = append(sv.PublicNet.Firewalls, struct {
		ID     int64  `json:"id"`
		Status string `json:"status"`
	}{ID: 7, Status: "applied"})
	sv.RescueEnabled = true
	st = serverStatus(sv, map[int64]firewall{7: fw})
	if st.State != "crit" || !has(codes(st), FindOpenAdminPort) || !has(codes(st), FindRescue) || has(codes(st), FindNoFirewall) {
		t.Errorf("open SSH: %+v", st)
	}
	if !strings.Contains(st.Summary, "SSH 22") {
		t.Errorf("summary: %q", st.Summary)
	}
}

func TestOpenRules(t *testing.T) {
	p := func(s string) *string { return &s }
	fw := firewall{Rules: []firewallRule{
		{Direction: "in", Protocol: "udp", Port: p("51820"), SourceIPs: []string{"0.0.0.0/0"}},
		{Direction: "in", Protocol: "tcp", Port: p("3300-3400"), SourceIPs: []string{"::/0"}},
		{Direction: "in", Protocol: "tcp", Port: nil, SourceIPs: []string{"0.0.0.0/0"}},
		{Direction: "in", Protocol: "tcp", Port: p("22"), SourceIPs: []string{"198.51.100.7/32"}},
		{Direction: "in", Protocol: "icmp", SourceIPs: []string{"0.0.0.0/0"}},
		{Direction: "out", Protocol: "tcp", Port: p("22"), SourceIPs: []string{"0.0.0.0/0"}},
	}}
	admin, other := openRules(fw)
	if len(other) != 1 || other[0] != "udp/51820" {
		t.Errorf("other: %v", other)
	}
	if len(admin) != 2 || admin[0] != "tcp/3300-3400" || admin[1] != "tcp/1-65535" {
		t.Errorf("admin: %v", admin)
	}
}

func TestDNSRecords(t *testing.T) {
	srv := fixtureServer(t, nil)
	c := newTestClient(t, srv.URL, nil)
	recs, err := c.DNSRecords(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []connector.DNSRecord{
		{Name: "example.com", Type: "A", Value: "203.0.113.1"},
		{Name: "www.example.com", Type: "CNAME", Value: "example.com"},
		{Name: "api.example.com", Type: "AAAA", Value: "2001:db8:1::1"},
		{Name: "mail.example.com", Type: "CNAME", Value: "mx.example.com"},
	}
	if len(recs) != len(want) {
		t.Fatalf("got %v", recs)
	}
	for i := range want {
		if recs[i] != want[i] {
			t.Errorf("%d: got %+v want %+v", i, recs[i], want[i])
		}
	}
	off := newTestClient(t, srv.URL, map[string]string{"resources": "volumes"})
	if recs, err := off.DNSRecords(context.Background()); err != nil || recs != nil {
		t.Errorf("dns switched off: %v %v", recs, err)
	}
}

func TestTestAndToken(t *testing.T) {
	srv := fixtureServer(t, nil)
	c := newTestClient(t, srv.URL+"/v1/", nil)
	res, err := c.Test(context.Background())
	if err != nil || !strings.Contains(res.Message, "5 server") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	bad, _ := New(connector.Config{BaseURL: srv.URL, VerifyTLS: true, Secret: map[string]string{"token": "wrong"}})
	if _, err := bad.Test(context.Background()); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Errorf("wrong token: %v", err)
	}
	if _, err := New(connector.Config{BaseURL: srv.URL, Secret: map[string]string{}}); err == nil {
		t.Error("missing token accepted")
	}
}

func TestPagination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("page") {
		case "1":
			_, _ = w.Write([]byte(`{"volumes":[{"id":1}],"meta":{"pagination":{"page":1,"next_page":2}}}`))
		case "2":
			_, _ = w.Write([]byte(`{"volumes":[{"id":2}],"meta":{"pagination":{"page":2,"next_page":null}}}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, srv.URL, nil)
	vols, err := list[volume](context.Background(), c, c.base, "/volumes", "volumes")
	if err != nil || len(vols) != 2 || vols[1].ID != 2 {
		t.Fatalf("vols=%v err=%v", vols, err)
	}
}

func TestStorageBoxBase(t *testing.T) {
	c := newTestClient(t, DefaultBaseURL, nil)
	if c.base != "https://api.hetzner.cloud/v1" || c.boxBase != "https://api.hetzner.com/v1" {
		t.Errorf("base=%s boxBase=%s", c.base, c.boxBase)
	}
	c = newTestClient(t, "https://proxy.example.com/hetzner", nil)
	if c.base != "https://proxy.example.com/hetzner/v1" || c.boxBase != c.base {
		t.Errorf("base=%s boxBase=%s", c.base, c.boxBase)
	}
}

func TestIPv6Host(t *testing.T) {
	if got := ipv6Host("2001:db8:1:2::/64"); got != "2001:db8:1:2::1/64" {
		t.Errorf("got %s", got)
	}
	if got := ipv6Host("bogus"); got != "" {
		t.Errorf("got %s", got)
	}
}
