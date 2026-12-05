package httpapi

import (
	"bytes"
	"compress/gzip"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	ok := map[string]string{
		"10.0.0.0/24":    "10.0.0.0/24",
		"10.0.0.17/24":   "10.0.0.0/24",
		"192.168.1.5":    "192.168.1.5/32",
		"172.16.0.0/16":  "172.16.0.0/16",
		"2001:db8::/120": "2001:db8::/120",
	}
	for in, want := range ok {
		p, err := parseTarget(in)
		if err != nil || p.String() != want {
			t.Errorf("parseTarget(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
	for _, in := range []string{"10.0.0.0/8", "0.0.0.0/0", "2001:db8::/64", "nope", "10.0.0.300"} {
		if _, err := parseTarget(in); err == nil {
			t.Errorf("parseTarget(%q) accepted", in)
		}
	}
}

func TestValidatePorts(t *testing.T) {
	for _, v := range []string{"", "common", "22,80,443", "1-1024", "8000-8010 9100"} {
		if err := validatePorts(v); err != nil {
			t.Errorf("validatePorts(%q): %v", v, err)
		}
	}
	for _, v := range []string{"0", "70000", "10-5", "abc", "1-2000"} {
		if err := validatePorts(v); err == nil {
			t.Errorf("validatePorts(%q) accepted", v)
		}
	}
}

func TestValidateAgentSource(t *testing.T) {
	agent := "0190a0c1-0000-7000-8000-000000000001"
	good := []connectorInput{
		{Name: "scan", Kind: "agent_netscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.0/24, 10.0.1.0/24", "ports": "common"}},
		{Name: "scan", Kind: "agent_netscan", AgentID: agent, Options: map[string]string{"prefix_ids": agent}},
		{Name: "nas", Kind: "agent_snmp", AgentID: agent, Options: map[string]string{"hosts": "10.0.0.5 nas.example.lan", "version": "3", "profile": "synology"},
			Secret: map[string]string{"v3_user": "nv", "v3_auth_proto": "SHA256", "v3_priv_proto": "AES"}},
		{Name: "custom", Kind: "agent_snmp", AgentID: agent, Options: map[string]string{"hosts": "10.0.0.9", "profile": "custom", "type": "iot",
			"custom_oids": `[{"name":"temp","oid":"1.3.6.1.4.1.99.1.0","mode":"get"}]`}},
	}
	for i := range good {
		if err := good[i].validate(); err != nil {
			t.Errorf("good[%d]: %v", i, err)
		}
		if !strings.HasPrefix(good[i].BaseURL, "agent:") {
			t.Errorf("good[%d]: base url %q", i, good[i].BaseURL)
		}
	}
	bad := []connectorInput{
		{Name: "no agent", Kind: "agent_netscan", Options: map[string]string{"targets": "10.0.0.0/24"}},
		{Name: "no targets", Kind: "agent_netscan", AgentID: agent},
		{Name: "huge", Kind: "agent_netscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.0/8"}},
		{Name: "unknown opt", Kind: "agent_netscan", AgentID: agent, Options: map[string]string{"targets": "10.0.0.1", "cmd": "x"}},
		{Name: "no hosts", Kind: "agent_snmp", AgentID: agent},
		{Name: "bad host", Kind: "agent_snmp", AgentID: agent, Options: map[string]string{"hosts": "a;rm -rf"}},
		{Name: "bad version", Kind: "agent_snmp", AgentID: agent, Options: map[string]string{"hosts": "10.0.0.1", "version": "1"}},
		{Name: "bad oid", Kind: "agent_snmp", AgentID: agent, Options: map[string]string{"hosts": "10.0.0.1", "custom_oids": `[{"name":"x","oid":"abc","mode":"get"}]`}},
		{Name: "bad proto", Kind: "agent_snmp", AgentID: agent, Options: map[string]string{"hosts": "10.0.0.1"}, Secret: map[string]string{"v3_auth_proto": "CRC32"}},
		{Name: "bad secret key", Kind: "agent_snmp", AgentID: agent, Options: map[string]string{"hosts": "10.0.0.1"}, Secret: map[string]string{"password": "x"}},
	}
	for i := range bad {
		if err := bad[i].validate(); err == nil {
			t.Errorf("bad[%d] (%s) accepted", i, bad[i].Name)
		}
	}
	// HTTP sources may be fetched by an agent: the agent id and the base URL stay.
	viaAgent := connectorInput{Name: "pve", Kind: "proxmox", BaseURL: "https://pve.example.lan:8006/", AgentID: agent}
	if err := viaAgent.validate(); err != nil || viaAgent.AgentID != agent || viaAgent.BaseURL != "https://pve.example.lan:8006" {
		t.Errorf("HTTP source via agent: %v, agent %q, url %q", err, viaAgent.AgentID, viaAgent.BaseURL)
	}
	direct := connectorInput{Name: "pve", Kind: "proxmox", BaseURL: "https://pve.example.lan:8006"}
	if err := direct.validate(); err != nil || direct.AgentID != "" {
		t.Errorf("HTTP source via server: %v, agent %q", err, direct.AgentID)
	}
	for _, in := range []connectorInput{
		{Name: "pve", Kind: "proxmox", BaseURL: "https://pve.example.lan:8006", AgentID: "not-a-uuid"},
		{Name: "pve", Kind: "proxmox", BaseURL: "ftp://pve.example.lan", AgentID: agent},
	} {
		if err := in.validate(); err == nil {
			t.Errorf("accepted %+v", in)
		}
	}
}

func TestDecodeAgentGzipAndLimits(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(`{"type":"inventory","records":[{"external_id":"a","type":"server","name":"a"}],"future_field":1}`))
	_ = zw.Close()
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/", &buf)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	var in agentResultInput
	if err := decodeAgent(r, 1<<20, &in); err != nil {
		t.Fatal(err)
	}
	if in.Type != "inventory" || len(in.Records) != 1 {
		t.Fatalf("decoded %+v", in)
	}

	// Decompressed size is limited (zip bomb).
	buf.Reset()
	zw = gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(`{"error":"` + strings.Repeat("x", 4096) + `"}`))
	_ = zw.Close()
	r = httptest.NewRequestWithContext(t.Context(), "POST", "/", &buf)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	if err := decodeAgent(r, 1024, &in); err == nil {
		t.Fatal("oversized body accepted")
	}

	r = httptest.NewRequestWithContext(t.Context(), "POST", "/", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "br")
	if err := decodeAgent(r, 1024, &in); err == nil {
		t.Fatal("unsupported encoding accepted")
	}
}
