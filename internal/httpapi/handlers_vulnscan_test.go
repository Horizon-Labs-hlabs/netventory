package httpapi

import (
	"bytes"
	"compress/gzip"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestParseCapabilities(t *testing.T) {
	got, err := parseCapabilities(nil)
	if err != nil || !slices.Equal(got, []string{"netscan", "snmp"}) {
		t.Fatalf("missing capabilities: %v, %v; want the netventory-agent default", got, err)
	}
	got, err = parseCapabilities(&[]string{"vulnscan", " VulnScan "})
	if err != nil || !slices.Equal(got, []string{"vulnscan"}) {
		t.Fatalf("vulnscan: %v, %v", got, err)
	}
	got, err = parseCapabilities(&[]string{"snmp", "http", "netscan"})
	if err != nil || !slices.Equal(got, []string{"http", "netscan", "snmp"}) {
		t.Fatalf("http: %v, %v", got, err)
	}
	got, err = parseCapabilities(&[]string{"snmp", "netscan"})
	if err != nil || !slices.Equal(got, []string{"netscan", "snmp"}) {
		t.Fatalf("sorted: %v, %v", got, err)
	}
	for _, bad := range [][]string{{}, {"shell"}, {"vulnscan", "exec"}, {""}} {
		if _, err := parseCapabilities(&bad); err == nil {
			t.Errorf("parseCapabilities(%q) accepted", bad)
		}
	}
}

func TestAgentSupportsKind(t *testing.T) {
	cases := []struct {
		caps []string
		kind string
		ok   bool
	}{
		{[]string{"netscan", "snmp"}, "agent_netscan", true},
		{[]string{"netscan", "snmp"}, "agent_snmp", true},
		{[]string{"netscan", "snmp"}, "agent_vulnscan", false},
		{[]string{"vulnscan"}, "agent_vulnscan", true},
		{[]string{"vulnscan"}, "agent_netscan", false},
		{[]string{"vulnscan"}, "agent_snmp", false},
		// A scanner never runs inventory sources, even if it claims to.
		{[]string{"netscan", "vulnscan"}, "agent_netscan", false},
		{[]string{"netscan", "vulnscan"}, "agent_vulnscan", true},
		{[]string{"snmp"}, "agent_netscan", false},
		// HTTP sources need the http capability (netventory-agent >= 0.2.0).
		{[]string{"netscan", "snmp"}, "proxmox", false},
		{[]string{"http", "netscan", "snmp"}, "proxmox", true},
		{[]string{"http", "netscan", "snmp"}, "wazuh", true},
		{[]string{"http", "vulnscan"}, "pihole", false},
	}
	for _, c := range cases {
		if err := agentSupportsKind(c.caps, c.kind); (err == nil) != c.ok {
			t.Errorf("agentSupportsKind(%v, %s) = %v, want ok=%v", c.caps, c.kind, err, c.ok)
		}
	}
}

func TestValidateVulnscanSource(t *testing.T) {
	agent := "0190a0c1-0000-7000-8000-000000000001"
	good := []connectorInput{
		{Name: "vs", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.0/24"}},
		{Name: "vs", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"prefix_ids": agent, "asset_types": "server,vm",
			"tags": "dmz, prod web", "severity": "high", "templates": "cve, default-login,exposure_x", "rate": "500", "scan_new_assets": "false"}},
		{Name: "vs", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "2001:db8::/120", "severity": "info", "rate": "1"},
			InventoryInterval: 86400},
	}
	for i := range good {
		if err := good[i].validate(); err != nil {
			t.Errorf("good[%d]: %v", i, err)
		}
	}
	if good[0].InventoryInterval != 7*86400 {
		t.Errorf("default interval %d, want weekly", good[0].InventoryInterval)
	}
	many := ""
	for i := range 51 {
		many += "t" + string(rune('a'+i%26)) + ","
	}
	bad := []connectorInput{
		{Name: "no scope", Kind: "agent_vulnscan", AgentID: agent},
		{Name: "huge", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.0/8"}},
		{Name: "bad prefix id", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"prefix_ids": "1; DROP TABLE"}},
		{Name: "secret", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1"}, Secret: map[string]string{"token": "x"}},
		{Name: "netscan option", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "ports": "22"}},
		{Name: "vrf", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "vrf_id": agent}},
		{Name: "type", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "asset_types": "server,toaster"}},
		{Name: "severity", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "severity": "unknown"}},
		{Name: "template chars", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "templates": "../../etc/passwd"}},
		{Name: "template upper", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "templates": "CVE"}},
		{Name: "template code", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "templates": "code:x"}},
		{Name: "templates many", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "templates": many}},
		{Name: "rate high", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "rate": "501"}},
		{Name: "rate zero", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "rate": "0"}},
		{Name: "scan_new", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "scan_new_assets": "yes"}},
		{Name: "interval", Kind: "agent_vulnscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1"}, InventoryInterval: 3600},
	}
	for i := range bad {
		if err := bad[i].validate(); err == nil {
			t.Errorf("bad[%d] (%s) accepted", i, bad[i].Name)
		}
	}
}

func TestVulnscanAgentOptions(t *testing.T) {
	got := vulnscanAgentOptions(map[string]string{"targets": "10.0.0.0/24", "prefix_ids": "x", "tags": "dmz", "asset_types": "server",
		"scan_new_assets": "true", "templates": "CVE; default-login\nexposure"})
	want := map[string]string{"severity": "medium", "rate": "50", "templates": "cve,default-login,exposure"}
	if len(got) != len(want) {
		t.Fatalf("options %v: scope and filters must stay server-side", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestDecodeVulnsResult(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(`{"type":"vulns","scanned":["a","b"],"vulns":[{"external_id":"a","cve":"CVE-2024-1234","severity":"high","cvss":8.1,
		"title":"t","target":"10.0.0.5:443","template_id":"CVE-2024-1234"}],"error":"","started_at":"2026-12-05T10:00:00Z","finished_at":"2026-12-05T10:05:00Z"}`))
	_ = zw.Close()
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/", &buf)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	var in agentResultInput
	if err := decodeAgent(r, 1<<20, &in); err != nil {
		t.Fatal(err)
	}
	if in.Type != "vulns" || len(in.Scanned) != 2 || len(in.vulns()) != 1 || in.vulns()[0].TemplateID != "CVE-2024-1234" || in.vulns()[0].Target != "10.0.0.5:443" {
		t.Fatalf("decoded %+v", in)
	}
}
