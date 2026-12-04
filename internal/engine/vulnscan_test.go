package engine

import (
	"net/netip"
	"slices"
	"testing"
)

func TestNormalizeScanCVE(t *testing.T) {
	ok := map[string]string{
		"CVE-2024-1234":             "CVE-2024-1234",
		"cve-2021-44228":            "CVE-2021-44228",
		" CVE-2024-123456 ":         "CVE-2024-123456",
		"NUCLEI-default-login":      "NUCLEI-default-login",
		"nuclei-Exposed_Panel-2":    "NUCLEI-exposed_panel-2",
		"NUCLEI-tech-detect-nginx1": "NUCLEI-tech-detect-nginx1",
	}
	for in, want := range ok {
		if got := NormalizeScanCVE(in); got != want {
			t.Errorf("NormalizeScanCVE(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"", "CVE-24-1", "GHSA-xxxx", "NUCLEI-", "NUCLEI-a b", "NUCLEI-<script>", "CVE-2024-1234; drop"} {
		if got := NormalizeScanCVE(in); got != "" {
			t.Errorf("NormalizeScanCVE(%q) = %q, want rejected", in, got)
		}
	}
}

func TestVulnScopeContains(t *testing.T) {
	sc := VulnScope{CIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8::/120")}}
	for _, ip := range []string{"10.0.0.1", "10.0.0.255", "2001:db8::5", "::ffff:10.0.0.7"} {
		if !sc.Contains(ip) {
			t.Errorf("%s should be in scope", ip)
		}
	}
	for _, ip := range []string{"10.0.1.1", "192.168.0.1", "2001:db8::1:0", "nope", ""} {
		if sc.Contains(ip) {
			t.Errorf("%s should be out of scope", ip)
		}
	}
	if (VulnScope{}).Contains("10.0.0.1") {
		t.Error("empty scope contains nothing")
	}
}

func TestSplitTagsAndPorts(t *testing.T) {
	if got := splitTags(" dmz, prod web;dmz\n"); !slices.Equal(got, []string{"dmz", "prod web"}) {
		t.Errorf("splitTags = %q", got)
	}
	if got := parsePorts("443,22,80,22,0,70000,x, 8443"); !slices.Equal(got, []int{22, 80, 443, 8443}) {
		t.Errorf("parsePorts = %v", got)
	}
	if got := parsePorts(""); got != nil {
		t.Errorf("parsePorts(\"\") = %v", got)
	}
}

func TestParseScanTarget(t *testing.T) {
	if p, err := ParseScanTarget("10.0.0.17/24"); err != nil || p.String() != "10.0.0.0/24" {
		t.Errorf("masked: %v %v", p, err)
	}
	for _, in := range []string{"10.0.0.0/15", "::/0", "2001:db8::/111"} {
		if _, err := ParseScanTarget(in); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

func TestFreshAddresses(t *testing.T) {
	before := map[string][]string{"a": {"10.0.0.1"}, "b": {"10.0.0.2"}}
	after := map[string][]string{"a": {"10.0.0.1"}, "b": {"10.0.0.2", "10.0.0.3"}, "new": {"10.0.0.9", "10.0.0.9"}}
	got := freshAddresses(before, after)
	if len(got) != 2 || !slices.Equal(got["b"], []string{"10.0.0.3"}) || !slices.Equal(got["new"], []string{"10.0.0.9"}) {
		t.Errorf("freshAddresses = %v", got)
	}
}
