// Package dnscheck verifies DNS records: does the name resolve to the
// expected value, and does a service answer behind it. Probes are read-only:
// a TCP connect, and for web ports one GET / without following redirects.
package dnscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Target struct {
	Name   string
	Type   string // A | AAAA | CNAME
	Value  string
	Port   *int   // nil = auto, 0 = no service check
	Server string // DNS server host:port; "" = system resolver
}

type Result struct {
	ResolveState  string // ok | mismatch | nxdomain | error
	Resolved      []string
	ResolveError  string
	ServiceState  string // up | warn | down | skipped
	ServicePort   int
	ServiceDetail string
	CertExpires   *time.Time
}

// AutoPorts are probed in order when a record has no explicit port.
var AutoPorts = []int{443, 80, 22}

var (
	dialTimeout = 3 * time.Second
	httpTimeout = 6 * time.Second
)

func resolver(server string) *net.Resolver {
	if server == "" {
		return net.DefaultResolver
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: dialTimeout}
		return d.DialContext(ctx, network, server)
	}}
}

func Check(ctx context.Context, t Target) Result {
	var r Result
	rs := resolver(t.Server)
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// The service probe targets what the record points to: its address for
	// A/AAAA (even if the name does not resolve), its target for CNAME.
	host := t.Value
	switch t.Type {
	case "CNAME":
		cn, err := rs.LookupCNAME(rctx, t.Name)
		if err != nil {
			r.setErr(err)
			break
		}
		got := strings.TrimSuffix(strings.ToLower(cn), ".")
		r.Resolved = []string{got}
		r.ResolveState = "ok"
		if got != strings.ToLower(t.Value) {
			r.ResolveState = "mismatch"
		}
	default:
		addrs, err := rs.LookupNetIP(rctx, map[string]string{"A": "ip4", "AAAA": "ip6"}[t.Type], t.Name)
		if err != nil {
			r.setErr(err)
			break
		}
		want, _ := netip.ParseAddr(t.Value)
		r.ResolveState = "mismatch"
		for _, a := range addrs {
			r.Resolved = append(r.Resolved, a.Unmap().String())
			if a.Unmap() == want.Unmap() {
				r.ResolveState = "ok"
			}
		}
		slices.Sort(r.Resolved)
	}
	r.probe(ctx, host, t.Name, t.Port)
	return r
}

func (r *Result) setErr(err error) {
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		r.ResolveState = "nxdomain"
		return
	}
	r.ResolveState = "error"
	r.ResolveError = err.Error()
	if len(r.ResolveError) > 300 {
		r.ResolveError = r.ResolveError[:300]
	}
}

func (r *Result) probe(ctx context.Context, host, sni string, port *int) {
	ports := AutoPorts
	if port != nil {
		if *port == 0 {
			r.ServiceState = "skipped"
			return
		}
		ports = []int{*port}
	}
	if a, err := netip.ParseAddr(host); err == nil && !allowed(a) {
		r.ServiceState, r.ServiceDetail = "skipped", errNotProbeable.Error()
		return
	}
	for _, p := range ports {
		addr := net.JoinHostPort(host, strconv.Itoa(p))
		c, err := dialer().DialContext(ctx, "tcp", addr)
		if err != nil {
			if errors.Is(err, errNotProbeable) {
				r.ServiceState, r.ServiceDetail = "skipped", errNotProbeable.Error()
				return
			}
			continue
		}
		_ = c.Close()
		r.ServicePort, r.ServiceState, r.ServiceDetail = p, "up", fmt.Sprintf("tcp/%d open", p)
		if p == 443 || p == 80 || p == 8443 || p == 8080 {
			r.httpProbe(ctx, host, sni, p)
		}
		return
	}
	r.ServiceState = "down"
	r.ServiceDetail = "no answer on tcp/" + strings.Trim(strings.Join(strings.Fields(fmt.Sprint(ports)), ","), "[]")
}

// httpProbe sends one GET / with the record's name as Host and SNI. The
// certificate is not trusted blindly: its validity is reported separately.
func (r *Result) httpProbe(ctx context.Context, host, name string, port int) {
	scheme := "http"
	if port == 443 || port == 8443 {
		scheme = "https"
	}
	r.httpProbeScheme(ctx, host, name, port, scheme)
}

func (r *Result) httpProbeScheme(ctx context.Context, host, name string, port int, scheme string) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer().DialContext(ctx, network, net.JoinHostPort(host, strconv.Itoa(port)))
		},
		Proxy: nil, // probe the target itself, never through a proxy
		// Reachability is checked even with an invalid certificate; the
		// certificate state is evaluated below and reported as a warning.
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: name, MinVersion: tls.VersionTLS12}, //nolint:gosec // see comment above
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: httpTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(name, strconv.Itoa(port))+"/", nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "netventory-dnscheck")
	resp, err := cl.Do(req) //nolint:gosec // G704: probing configured DNS records is the purpose
	if err != nil {
		r.ServiceState, r.ServiceDetail = "warn", fmt.Sprintf("%s/%d open, HTTP failed: %v", scheme, port, shortErr(err))
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	r.ServiceDetail = fmt.Sprintf("%s %d", strings.ToUpper(scheme), resp.StatusCode)
	if resp.StatusCode >= 500 {
		r.ServiceState = "warn"
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		exp := cert.NotAfter
		r.CertExpires = &exp
		inter := x509.NewCertPool()
		for _, c := range resp.TLS.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, verr := cert.Verify(x509.VerifyOptions{DNSName: name, Intermediates: inter})
		switch {
		case time.Now().After(exp):
			r.ServiceState, r.ServiceDetail = "warn", r.ServiceDetail+" · certificate expired"
		case time.Until(exp) < 14*24*time.Hour:
			r.ServiceState, r.ServiceDetail = "warn", r.ServiceDetail+" · certificate expires soon"
		}
		// Internal CAs and self-signed certificates are common at home and in
		// labs: an untrusted certificate is noted, not raised as a problem.
		if verr != nil {
			r.ServiceDetail += " · certificate not publicly trusted"
		}
	}
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}
