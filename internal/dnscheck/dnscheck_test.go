package dnscheck

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
)

func TestProbe(t *testing.T) {
	allowLocal(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer srv.Close()
	host, ps, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(ps)

	var r Result
	r.probe(context.Background(), host, host, &port)
	if r.ServiceState != "up" || r.ServicePort != port {
		t.Fatalf("open port: %+v", r)
	}
	zero := 0
	r = Result{}
	r.probe(context.Background(), host, host, &zero)
	if r.ServiceState != "skipped" {
		t.Fatalf("port 0: %+v", r)
	}
	srv.Close()
	r = Result{}
	r.probe(context.Background(), host, host, &port)
	if r.ServiceState != "down" {
		t.Fatalf("closed port: %+v", r)
	}
}

func TestHTTPProbe(t *testing.T) {
	allowLocal(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer srv.Close()
	host, ps, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(ps)
	r := Result{ServiceState: "up"}
	// 8080-style plain HTTP probe against the test server's port.
	r.httpProbeScheme(context.Background(), host, "localhost", port, "http")
	if r.ServiceState != "warn" || r.ServiceDetail != "HTTP 502" {
		t.Fatalf("http 502: %+v", r)
	}
}

func TestResolveMismatch(t *testing.T) {
	r := Check(context.Background(), Target{Name: "localhost", Type: "A", Value: "10.9.9.9", Port: new(int)})
	if r.ResolveState != "mismatch" || len(r.Resolved) == 0 {
		t.Fatalf("localhost: %+v", r)
	}
}

// allowLocal lets a test probe its own httptest server on 127.0.0.1.
func allowLocal(t *testing.T) {
	t.Helper()
	allowed = func(netip.Addr) bool { return true }
	t.Cleanup(func() { allowed = Probeable })
}
