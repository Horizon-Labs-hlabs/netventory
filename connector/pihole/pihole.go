// Package pihole reads local DNS records (A/AAAA and CNAME) from Pi-hole.
// Pi-hole v6 is used through its REST API (/api, session login with the web
// or an app password); Pi-hole v5 through the legacy /admin/api.php with the
// API token. Pi-hole contributes no assets, only DNS records.
package pihole

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func init() { connector.Register("pihole", New) }

type Client struct {
	base string
	pass string
	http *http.Client
	sid  string
	v5   bool
}

func New(cfg connector.Config) (connector.Connector, error) {
	hc, err := connector.HTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(cfg.BaseURL, "/")
	for _, suf := range []string{"/admin", "/api"} {
		base = strings.TrimSuffix(base, suf)
	}
	return &Client{base: base, pass: cfg.Secret["password"], http: hc}, nil
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.sid != "" {
		req.Header.Set("X-FTL-SID", c.sid)
	}
	return connector.DoJSON(c.http, req, out)
}

// login opens a v6 session or detects Pi-hole v5.
func (c *Client) login(ctx context.Context) error {
	var res struct {
		Session struct {
			Valid   bool   `json:"valid"`
			SID     string `json:"sid"`
			Message string `json:"message"`
		} `json:"session"`
	}
	err := c.do(ctx, http.MethodPost, "/api/auth", map[string]string{"password": c.pass}, &res)
	if connector.IsStatus(err, http.StatusNotFound) {
		c.v5 = true
		return nil
	}
	if connector.IsStatus(err, http.StatusUnauthorized) {
		return errors.New("pi-hole rejected the password (use the web password or an app password)")
	}
	if err != nil {
		return err
	}
	if !res.Session.Valid {
		return fmt.Errorf("pi-hole login failed: %s", res.Session.Message)
	}
	c.sid = res.Session.SID
	return nil
}

// logout frees the session: Pi-hole allows only a few concurrent ones.
func (c *Client) logout() {
	if c.sid == "" {
		return
	}
	_ = c.do(context.Background(), http.MethodDelete, "/api/auth", nil, nil)
	c.sid = ""
}

func (c *Client) Test(ctx context.Context) (*connector.TestResult, error) {
	if err := c.login(ctx); err != nil {
		return nil, err
	}
	defer c.logout()
	res := &connector.TestResult{Warnings: []string{}}
	if c.v5 {
		res.Version = "Pi-hole v5 (legacy API)"
		res.Warnings = append(res.Warnings, "Pi-hole v5 is end of life – consider upgrading to v6")
	} else {
		var v struct {
			Version struct {
				Core struct {
					Local struct {
						Version string `json:"version"`
					} `json:"local"`
				} `json:"core"`
			} `json:"version"`
		}
		_ = c.do(ctx, http.MethodGet, "/api/info/version", nil, &v)
		res.Version = strings.TrimSpace("Pi-hole " + v.Version.Core.Local.Version)
	}
	recs, err := c.records(ctx)
	if err != nil {
		return nil, err
	}
	res.Message = fmt.Sprintf("%d local DNS record(s)", len(recs))
	return res, nil
}

func (c *Client) Inventory(context.Context) ([]connector.Record, error) { return nil, nil }
func (c *Client) Status(context.Context) ([]connector.Status, error)    { return nil, nil }

func (c *Client) DNSRecords(ctx context.Context) ([]connector.DNSRecord, error) {
	if err := c.login(ctx); err != nil {
		return nil, err
	}
	defer c.logout()
	return c.records(ctx)
}

func (c *Client) records(ctx context.Context) ([]connector.DNSRecord, error) {
	var hosts, cnames []string
	if c.v5 {
		var err error
		if hosts, cnames, err = c.recordsV5(ctx); err != nil {
			return nil, err
		}
	} else {
		var h struct {
			Config struct {
				DNS struct {
					Hosts []string `json:"hosts"`
				} `json:"dns"`
			} `json:"config"`
		}
		if err := c.do(ctx, http.MethodGet, "/api/config/dns/hosts", nil, &h); err != nil {
			return nil, err
		}
		var cn struct {
			Config struct {
				DNS struct {
					CNAME []string `json:"cnameRecords"`
				} `json:"dns"`
			} `json:"config"`
		}
		if err := c.do(ctx, http.MethodGet, "/api/config/dns/cnameRecords", nil, &cn); err != nil {
			return nil, err
		}
		hosts, cnames = h.Config.DNS.Hosts, cn.Config.DNS.CNAME
	}
	return parse(hosts, cnames), nil
}

// recordsV5 converts the legacy answers into the v6 text formats.
func (c *Client) recordsV5(ctx context.Context) (hosts, cnames []string, err error) {
	get := func(list string) ([][]string, error) {
		q := url.Values{list: {""}, "action": {"get"}, "auth": {c.pass}}
		var res struct {
			Data [][]string `json:"data"`
		}
		err := c.do(ctx, http.MethodGet, "/admin/api.php?"+q.Encode(), nil, &res)
		return res.Data, err
	}
	dns, err := get("customdns")
	if err != nil {
		return nil, nil, err
	}
	for _, d := range dns {
		if len(d) == 2 {
			hosts = append(hosts, d[1]+" "+d[0])
		}
	}
	cn, err := get("customcname")
	if err != nil {
		return nil, nil, err
	}
	for _, d := range cn {
		if len(d) == 2 {
			cnames = append(cnames, d[0]+","+d[1])
		}
	}
	return hosts, cnames, nil
}

// parse reads "IP name [name …]" host lines and "alias,target[,ttl]" CNAME lines.
func parse(hosts, cnames []string) []connector.DNSRecord {
	var out []connector.DNSRecord
	seen := map[connector.DNSRecord]bool{}
	add := func(r connector.DNSRecord) {
		if r.Name != "" && r.Value != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	for _, h := range hosts {
		f := strings.Fields(h)
		if len(f) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		typ := "A"
		if ip.Unmap().Is6() {
			typ = "AAAA"
		}
		for _, n := range f[1:] {
			add(connector.DNSRecord{Name: NormalizeName(n), Type: typ, Value: ip.Unmap().String()})
		}
	}
	for _, c := range cnames {
		p := strings.Split(c, ",")
		if len(p) >= 2 {
			add(connector.DNSRecord{Name: NormalizeName(p[0]), Type: "CNAME", Value: NormalizeName(p[1])})
		}
	}
	return out
}

// NormalizeName lower-cases a DNS name and drops the trailing dot.
func NormalizeName(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}
