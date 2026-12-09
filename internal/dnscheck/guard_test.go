package dnscheck

import (
	"context"
	"net/netip"
	"testing"
)

func TestNormRecord(t *testing.T) {
	ok := []struct{ name, typ, value, wantName, wantValue string }{
		{"Web.Lab.Local.", "A", "10.0.0.5", "web.lab.local", "10.0.0.5"},
		{"v6.lab", "AAAA", "2001:db8::1", "v6.lab", "2001:db8::1"},
		{"*.apps.lab", "CNAME", "Ingress.Lab.", "*.apps.lab", "ingress.lab"},
	}
	for _, c := range ok {
		n, v, good := NormRecord(c.name, c.typ, c.value)
		if !good || n != c.wantName || v != c.wantValue {
			t.Errorf("%v: got %q %q %v", c, n, v, good)
		}
	}
	for _, c := range [][3]string{
		{"x", "A", "not-an-ip"}, {"x", "A", "2001:db8::1"}, {"x", "AAAA", "10.0.0.1"}, {"x", "A", "fe80::1%eth0"},
		{"x", "CNAME", "http://evil/"}, {"x", "CNAME", "a b"}, {"x", "CNAME", "*.wild"}, {"bad name", "A", "10.0.0.1"},
		{"x", "MX", "mail"}, {"x", "A", ""},
	} {
		if _, _, good := NormRecord(c[0], c[1], c[2]); good {
			t.Errorf("%v: accepted", c)
		}
	}
}

func TestProbeable(t *testing.T) {
	for addr, want := range map[string]bool{
		"10.0.0.5": true, "192.168.1.1": true, "8.8.8.8": true, "fd12::1": true,
		"127.0.0.1": false, "::1": false, "169.254.169.254": false, "fe80::1": false, "0.0.0.0": false,
		"::ffff:127.0.0.1": false, "224.0.0.1": false, "fd00:ec2::254": false,
	} {
		if got := Probeable(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Probeable(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestProbeSkipsLoopback(t *testing.T) {
	port := 22
	var r Result
	r.probe(context.Background(), "127.0.0.1", "x", &port)
	if r.ServiceState != "skipped" {
		t.Fatalf("got %q %q", r.ServiceState, r.ServiceDetail)
	}
	r = Result{}
	r.probe(context.Background(), "localhost", "x", &port) // name resolving to loopback
	if r.ServiceState != "skipped" {
		t.Fatalf("name: got %q %q", r.ServiceState, r.ServiceDetail)
	}
}
