// Package connector defines the data-source contract and shared, hardened
// HTTP plumbing. Connectors only ever read from the remote systems.
package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Record is one system as seen by one source, normalised.
type Record struct {
	ExternalID string            `json:"external_id"`
	Type       string            `json:"type"`
	Name       string            `json:"name"`
	Hostname   string            `json:"hostname,omitempty"`
	FQDN       string            `json:"fqdn,omitempty"`
	Vendor     string            `json:"vendor,omitempty"`
	Model      string            `json:"model,omitempty"`
	Serial     string            `json:"serial,omitempty"`
	BIOSUUID   string            `json:"bios_uuid,omitempty"`
	OS         string            `json:"os,omitempty"`
	OSVersion  string            `json:"os_version,omitempty"`
	Interfaces []Interface       `json:"interfaces,omitempty"`
	IPs        []string          `json:"ips,omitempty"`
	Relations  []RelationRef     `json:"relations,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Labels     []string          `json:"labels,omitempty"`
	URL        string            `json:"url,omitempty"`
	// Applications only: deployment environment and the user-facing URL.
	Environment string `json:"environment,omitempty"`
	AppURL      string `json:"app_url,omitempty"`
	// Cost is what the resource costs at the source's list prices (cloud
	// sources only). nil means the source does not know.
	Cost *Cost `json:"cost,omitempty"`
}

// Cost is the recurring price of a resource, net of VAT. Cloud providers
// bill by the hour up to a monthly cap: every item is capped on its own.
type Cost struct {
	Currency string `json:"currency"`
	// MonthlyNet is the sum of the items' monthly prices.
	MonthlyNet float64 `json:"monthly_net"`
	// Since is when billing started (RFC 3339), usually the creation time.
	Since string     `json:"since,omitempty"`
	Items []CostItem `json:"items,omitempty"`
}

// CostItem is one billed part of a resource (server, backups, an IPv4, …).
// HourlyNet is 0 for items billed per month.
type CostItem struct {
	Kind       string  `json:"kind"`             // server | backup | ipv4 | ipv6 | floating_ip | volume | snapshot | load_balancer | storage_box | object_storage
	Detail     string  `json:"detail,omitempty"` // e.g. "cx33 · fsn1" or "40 GB"
	MonthlyNet float64 `json:"monthly_net"`
	HourlyNet  float64 `json:"hourly_net,omitempty"`
}

// AddItem appends an item and keeps MonthlyNet in step.
func (c *Cost) AddItem(it CostItem) {
	c.Items = append(c.Items, it)
	c.MonthlyNet += it.MonthlyNet
}

// Finding is one rule a record violates (e.g. "server without firewall").
// Sources put them into Status.Details["findings"]; the dashboard lists each
// code as its own entry. Severity info never changes the record's state.
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // crit | warn | info
	Message  string `json:"message"`
}

type Interface struct {
	Name string   `json:"name"`
	MAC  string   `json:"mac,omitempty"`
	IPs  []string `json:"ips,omitempty"`
}

// RelationRef points at another record of the same source: this record
// depends on the target (e.g. VM runs_on host).
type RelationRef struct {
	Type             string `json:"type"`
	TargetExternalID string `json:"target"`
}

// Status is the current health of one record.
type Status struct {
	ExternalID string         `json:"external_id"`
	State      string         `json:"state"` // ok | warn | crit | unknown | off
	Summary    string         `json:"summary"`
	Details    map[string]any `json:"details,omitempty"`
}

type TestResult struct {
	Version  string   `json:"version"`
	Message  string   `json:"message"`
	Warnings []string `json:"warnings"`
}

type Connector interface {
	Test(ctx context.Context) (*TestResult, error)
	Inventory(ctx context.Context) ([]Record, error)
	Status(ctx context.Context) ([]Status, error)
}

// Vuln is one finding (CVE) a source reports for one of its records.
type Vuln struct {
	ExternalID   string  `json:"external_id"`
	CVE          string  `json:"cve"`
	Severity     string  `json:"severity"` // critical | high | medium | low | unknown
	CVSS         float32 `json:"cvss,omitempty"`
	Package      string  `json:"package,omitempty"`
	Version      string  `json:"version,omitempty"`
	FixedVersion string  `json:"fixed_version,omitempty"`
	Title        string  `json:"title,omitempty"`
	Target       string  `json:"target,omitempty"`
	// Network scanner only: the detection template that matched.
	TemplateID string `json:"template_id,omitempty"`
}

// VulnSource is implemented by connectors that report vulnerabilities. It
// returns ErrNotConfigured when the optional data path is not set up, so
// existing findings are kept untouched.
type VulnSource interface {
	Vulnerabilities(ctx context.Context) ([]Vuln, error)
}

var ErrNotConfigured = errors.New("not configured")

// DNSRecord is a DNS entry managed in a source (e.g. Pi-hole local DNS).
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"` // A | AAAA | CNAME
	Value string `json:"value"`
}

// DNSSource is implemented by connectors that provide DNS records.
type DNSSource interface {
	DNSRecords(ctx context.Context) ([]DNSRecord, error)
}

// NormalizeSeverity maps source severities to the fixed set.
func NormalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high", "important":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low", "negligible":
		return "low"
	}
	return "unknown"
}

// Config is what the engine hands to a connector. Secret values are
// decrypted only in memory for the duration of a run.
type Config struct {
	BaseURL   string
	VerifyTLS bool
	CAPEM     string
	Options   map[string]string
	Secret    map[string]string
	// DialContext, if set, replaces the dialer of every HTTP connection
	// (netventory-agent uses it to enforce NV_HTTP_ALLOW after DNS
	// resolution). Proxies from the environment are then not used, so no
	// connection can bypass it.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

type Factory func(Config) (Connector, error)

var registry = map[string]Factory{}

func Register(kind string, f Factory) { registry[kind] = f }

// Registered reports whether a connector of this kind is registered.
func Registered(kind string) bool {
	_, ok := registry[kind]
	return ok
}

func New(kind string, cfg Config) (Connector, error) {
	f, ok := registry[kind]
	if !ok {
		return nil, fmt.Errorf("unknown connector kind %q", kind)
	}
	if _, err := ParseBaseURL(cfg.BaseURL); err != nil {
		return nil, err
	}
	return f(cfg)
}

func ParseBaseURL(s string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(s), "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return nil, errors.New("base URL must be http(s)://host[:port][/path] without credentials")
	}
	return u, nil
}

// HTTPClient builds a client with TLS verification (optionally a custom CA),
// strict timeouts and redirects disabled (no credential leaks to other hosts).
func HTTPClient(cfg Config) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, errors.New("CA certificate could not be parsed")
		}
		tc.RootCAs = pool
	}
	if !cfg.VerifyTLS {
		tc.InsecureSkipVerify = true //nolint:gosec // explicit, per-connector admin opt-out, shown as warning in UI
	}
	dial := (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	proxy := http.ProxyFromEnvironment
	if cfg.DialContext != nil {
		dial, proxy = cfg.DialContext, nil
	}
	tr := &http.Transport{
		Proxy:                 proxy,
		DialContext:           dial,
		TLSClientConfig:       tc,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       120 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

const maxBody = 64 << 20 // 64 MiB per response

// HTTPError carries the status code so callers can treat 403/404 as "optional data missing".
type HTTPError struct {
	Code int
	Body string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Code, e.Body) }

func IsStatus(err error, codes ...int) bool {
	var he *HTTPError
	if errors.As(err, &he) {
		for _, c := range codes {
			if he.Code == c {
				return true
			}
		}
	}
	return false
}

// DoJSON executes req and decodes a JSON response into out.
func DoJSON(c *http.Client, req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req) //nolint:gosec // G704: target URL is configured by an admin; that is the purpose of a connector
	if err != nil {
		return redactURLError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body := io.LimitReader(resp.Body, maxBody)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(body, 512))
		return &HTTPError{Code: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, body)
		return nil
	}
	return json.NewDecoder(body).Decode(out)
}

// Parallel runs fn for every item with at most n concurrent workers.
func Parallel[T any](ctx context.Context, items []T, n int, fn func(context.Context, T)) {
	sem := make(chan struct{}, n)
	done := make(chan struct{})
	pending := len(items)
	if pending == 0 {
		return
	}
	for _, it := range items {
		select {
		case <-ctx.Done():
			return
		case sem <- struct{}{}:
		}
		go func(it T) {
			defer func() { <-sem; done <- struct{}{} }()
			fn(ctx, it)
		}(it)
	}
	for range items {
		<-done
	}
}

// CleanIPs drops loopback, link-local and unspecified addresses and
// returns "addr/bits" or plain "addr" strings untouched otherwise.
func UsefulIP(s string) bool {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast()
}

// redactURLError removes the query from the URL in a transport error. Some
// APIs (Pi-hole v5) take the credential as a query parameter, and the error
// text ends up in logs and in the run history. The wrapped cause stays, so
// errors.Is (timeouts, cancellation) still works.
func redactURLError(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	u, perr := url.Parse(ue.URL)
	if perr != nil {
		return &url.Error{Op: ue.Op, URL: "(invalid URL)", Err: ue.Err}
	}
	if u.RawQuery == "" && u.User == nil {
		return err
	}
	u.RawQuery, u.ForceQuery, u.User = "", false, nil
	return &url.Error{Op: ue.Op, URL: u.String(), Err: ue.Err}
}
