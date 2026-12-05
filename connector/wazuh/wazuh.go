// Package wazuh reads agents, their syscollector inventory, SCA scores and
// (optionally, via the indexer) vulnerability counts from Wazuh 4.8+.
package wazuh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func init() { connector.Register("wazuh", New) }

type Client struct {
	base, user, pass      string
	indexer, iuser, ipass string
	dashboard             string
	http                  *http.Client
	token                 string
}

func New(cfg connector.Config) (connector.Connector, error) {
	if cfg.Secret["username"] == "" || cfg.Secret["password"] == "" {
		return nil, errors.New("API username and password are required")
	}
	hc, err := connector.HTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{base: strings.TrimRight(cfg.BaseURL, "/"), user: cfg.Secret["username"], pass: cfg.Secret["password"],
		indexer: strings.TrimRight(cfg.Options["indexer_url"], "/"), iuser: cfg.Secret["indexer_username"], ipass: cfg.Secret["indexer_password"],
		dashboard: strings.TrimRight(cfg.Options["dashboard_url"], "/"), http: hc}, nil
}

func (c *Client) login(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/security/user/authenticate", nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.user, c.pass)
	var res struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := connector.DoJSON(c.http, req, &res); err != nil {
		if connector.IsStatus(err, http.StatusNotFound, http.StatusMethodNotAllowed) {
			return fmt.Errorf("%w – this does not look like the Wazuh server API; use its URL on port 55000 (e.g. https://wazuh-manager:55000), not the dashboard or indexer", err)
		}
		return err
	}
	if res.Data.Token == "" {
		return errors.New("no token returned")
	}
	c.token = res.Data.Token
	return nil
}

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	return connector.DoJSON(c.http, req, out)
}

type items[T any] struct {
	Data struct {
		AffectedItems []T `json:"affected_items"`
		Total         int `json:"total_affected_items"`
	} `json:"data"`
}

func (c *Client) Test(ctx context.Context) (*connector.TestResult, error) {
	if err := c.login(ctx); err != nil {
		return nil, err
	}
	var info struct {
		Data struct {
			APIVersion string `json:"api_version"`
			Revision   string `json:"revision"`
		} `json:"data"`
	}
	if err := c.get(ctx, "/", nil, &info); err != nil {
		return nil, err
	}
	res := &connector.TestResult{Version: "Wazuh API " + info.Data.APIVersion, Warnings: []string{}}
	var pol struct {
		Data map[string]map[string]string `json:"data"`
	}
	if c.get(ctx, "/security/users/me/policies", nil, &pol) == nil {
		var write []string
		for action, resources := range pol.Data {
			if strings.HasSuffix(action, ":read") || action == "rbac_mode" {
				continue
			}
			for _, eff := range resources {
				if eff == "allow" {
					write = append(write, action)
					break
				}
			}
		}
		sort.Strings(write)
		if len(write) > 0 {
			if len(write) > 6 {
				write = append(write[:6], "…")
			}
			res.Warnings = append(res.Warnings, "API user may perform write actions ("+strings.Join(write, ", ")+") – a read-only policy is sufficient")
		}
	}
	var ag items[struct{ ID string }]
	if err := c.get(ctx, "/agents", url.Values{"limit": {"1"}, "select": {"id"}}, &ag); err != nil {
		return nil, err
	}
	res.Message = fmt.Sprintf("%d agent(s) visible", ag.Data.Total)
	if c.indexer != "" {
		if _, err := c.vulnerabilities(ctx); err != nil {
			res.Warnings = append(res.Warnings, "indexer not reachable for vulnerability data: "+err.Error())
		} else {
			res.Message += ", indexer OK"
		}
	}
	return res, nil
}

type agent struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	IP       string   `json:"ip"`
	Status   string   `json:"status"`
	Version  string   `json:"version"`
	LastKeep string   `json:"lastKeepAlive"`
	Group    []string `json:"group"`
	NodeName string   `json:"node_name"`
	OS       struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		Platform string `json:"platform"`
	} `json:"os"`
}

func (c *Client) agents(ctx context.Context) ([]agent, error) {
	var all []agent
	for offset := 0; ; offset += 500 {
		var page items[agent]
		q := url.Values{"limit": {"500"}, "offset": {fmt.Sprint(offset)},
			"select": {"id,name,ip,status,version,lastKeepAlive,group,node_name,os.name,os.version,os.platform"}}
		if err := c.get(ctx, "/agents", q, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data.AffectedItems...)
		if len(page.Data.AffectedItems) < 500 || len(all) >= page.Data.Total || offset > 200000 {
			return all, nil
		}
	}
}

func (c *Client) agentURL(id string) string {
	if c.dashboard == "" {
		return ""
	}
	return c.dashboard + "/app/endpoints-summary#/agents?tab=welcome&agent=" + url.QueryEscape(id)
}

func classify(a agent) string {
	p, n := strings.ToLower(a.OS.Platform), strings.ToLower(a.OS.Name)
	switch {
	case p == "windows" && !strings.Contains(n, "server"):
		return "client"
	case p == "darwin":
		return "client"
	}
	return "server"
}

func (c *Client) Inventory(ctx context.Context) ([]connector.Record, error) {
	if err := c.login(ctx); err != nil {
		return nil, err
	}
	agents, err := c.agents(ctx)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	out := make([]connector.Record, 0, len(agents))
	connector.Parallel(ctx, agents, 8, func(ctx context.Context, a agent) {
		rec := connector.Record{ExternalID: a.ID, Type: classify(a), Name: a.Name, OS: a.OS.Name, OSVersion: a.OS.Version, URL: c.agentURL(a.ID),
			Attributes: map[string]string{"agent_version": a.Version, "groups": strings.Join(a.Group, ","), "manager_node": a.NodeName}}
		if a.ID == "000" {
			rec.Attributes["role"] = "wazuh-manager"
		}
		if connector.UsefulIP(a.IP) {
			rec.IPs = []string{a.IP}
		}
		if a.Status == "active" || a.Status == "disconnected" {
			c.syscollector(ctx, a.ID, &rec)
		}
		mu.Lock()
		out = append(out, rec)
		mu.Unlock()
	})
	return out, ctx.Err()
}

func (c *Client) syscollector(ctx context.Context, id string, rec *connector.Record) {
	p := "/syscollector/" + url.PathEscape(id)
	var hw items[struct {
		BoardSerial string `json:"board_serial"`
		CPU         struct {
			Name  string `json:"name"`
			Cores int    `json:"cores"`
		} `json:"cpu"`
		RAM struct {
			Total int64 `json:"total"`
		} `json:"ram"`
	}]
	if c.get(ctx, p+"/hardware", nil, &hw) == nil && len(hw.Data.AffectedItems) > 0 {
		h := hw.Data.AffectedItems[0]
		rec.Serial = h.BoardSerial
		rec.Attributes["cpu"] = h.CPU.Name
		if h.CPU.Cores > 0 {
			rec.Attributes["cpus"] = fmt.Sprint(h.CPU.Cores)
		}
		if h.RAM.Total > 0 {
			rec.Attributes["memory_mb"] = fmt.Sprint(h.RAM.Total / 1024)
		}
		if strings.HasPrefix(strings.ToLower(h.BoardSerial), "vmware-") {
			rec.Vendor, rec.Model = "VMware", "Virtual Machine"
		}
	}
	var osi items[struct {
		Hostname     string `json:"hostname"`
		Architecture string `json:"architecture"`
		OS           struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"os"`
	}]
	if c.get(ctx, p+"/os", nil, &osi) == nil && len(osi.Data.AffectedItems) > 0 {
		o := osi.Data.AffectedItems[0]
		rec.Hostname = o.Hostname
		if strings.Contains(o.Hostname, ".") {
			rec.FQDN = o.Hostname
		}
		if o.OS.Name != "" {
			rec.OS, rec.OSVersion = o.OS.Name, o.OS.Version
		}
		rec.Attributes["arch"] = o.Architecture
	}
	var nif items[struct {
		Name  string `json:"name"`
		MAC   string `json:"mac"`
		Type  string `json:"type"`
		State string `json:"state"`
	}]
	byName := map[string]int{}
	if c.get(ctx, p+"/netiface", url.Values{"limit": {"200"}}, &nif) == nil {
		for _, n := range nif.Data.AffectedItems {
			if n.Name == "lo" {
				continue
			}
			byName[n.Name] = len(rec.Interfaces)
			rec.Interfaces = append(rec.Interfaces, connector.Interface{Name: n.Name, MAC: n.MAC})
		}
	}
	var na items[struct {
		Iface   string `json:"iface"`
		Address string `json:"address"`
		Netmask string `json:"netmask"`
		Proto   string `json:"proto"`
	}]
	if c.get(ctx, p+"/netaddr", url.Values{"limit": {"500"}}, &na) == nil {
		for _, a := range na.Data.AffectedItems {
			if !connector.UsefulIP(a.Address) {
				continue
			}
			if i, ok := byName[a.Iface]; ok {
				rec.Interfaces[i].IPs = append(rec.Interfaces[i].IPs, a.Address)
			} else {
				rec.IPs = append(rec.IPs, a.Address)
			}
		}
	}
}

type sca struct {
	PolicyID string `json:"policy_id"`
	Name     string `json:"name"`
	Score    int    `json:"score"`
	Pass     int    `json:"pass"`
	Fail     int    `json:"fail"`
}

func (c *Client) Status(ctx context.Context) ([]connector.Status, error) {
	if err := c.login(ctx); err != nil {
		return nil, err
	}
	agents, err := c.agents(ctx)
	if err != nil {
		return nil, err
	}
	var vulns map[string]map[string]int
	var vulnErr error
	if c.indexer != "" {
		vulns, vulnErr = c.vulnerabilities(ctx)
	}
	var mu sync.Mutex
	out := make([]connector.Status, 0, len(agents))
	connector.Parallel(ctx, agents, 8, func(ctx context.Context, a agent) {
		st := connector.Status{ExternalID: a.ID}
		switch a.Status {
		case "active":
			st.State = "ok"
		case "disconnected":
			st.State = "warn"
		default:
			st.State = "unknown"
		}
		d := map[string]any{"agent_status": a.Status, "last_keepalive": a.LastKeep, "agent_version": a.Version, "url": c.agentURL(a.ID)}
		parts := []string{a.Status}
		if a.Status == "active" || a.Status == "disconnected" {
			var s items[sca]
			if c.get(ctx, "/sca/"+url.PathEscape(a.ID), nil, &s) == nil && len(s.Data.AffectedItems) > 0 {
				d["sca"] = s.Data.AffectedItems
				minScore := 100
				for _, p := range s.Data.AffectedItems {
					minScore = min(minScore, p.Score)
				}
				d["sca_score"] = minScore
				parts = append(parts, fmt.Sprintf("SCA %d %%", minScore))
			}
		}
		if vulns != nil {
			v := vulns[a.ID]
			if v == nil {
				v = map[string]int{}
			}
			counts := map[string]int{"critical": v["critical"], "high": v["high"], "medium": v["medium"], "low": v["low"]}
			d["vulnerabilities"] = counts
			if counts["critical"]+counts["high"] > 0 {
				parts = append(parts, fmt.Sprintf("%d critical / %d high CVEs", counts["critical"], counts["high"]))
			}
		} else if vulnErr != nil {
			d["vulnerabilities_error"] = "indexer unavailable"
		}
		st.Summary = strings.Join(parts, " · ")
		st.Details = d
		mu.Lock()
		out = append(out, st)
		mu.Unlock()
	})
	return out, ctx.Err()
}

// vulnerabilities returns per-agent counts by severity from the
// wazuh-states-vulnerabilities-* index (Wazuh 4.8+).
func (c *Client) vulnerabilities(ctx context.Context) (map[string]map[string]int, error) {
	body := []byte(`{"size":0,"aggs":{"agents":{"terms":{"field":"agent.id","size":50000},"aggs":{"sev":{"terms":{"field":"vulnerability.severity","size":10}}}}}}`)
	var res struct {
		Aggregations struct {
			Agents struct {
				Buckets []struct {
					Key string `json:"key"`
					Sev struct {
						Buckets []struct {
							Key   string `json:"key"`
							Count int    `json:"doc_count"`
						} `json:"buckets"`
					} `json:"sev"`
				} `json:"buckets"`
			} `json:"agents"`
		} `json:"aggregations"`
	}
	if err := c.search(ctx, body, &res); err != nil {
		return nil, err
	}
	out := map[string]map[string]int{}
	for _, b := range res.Aggregations.Agents.Buckets {
		m := map[string]int{}
		for _, s := range b.Sev.Buckets {
			m[strings.ToLower(s.Key)] += s.Count
		}
		out[b.Key] = m
	}
	return out, nil
}

func (c *Client) search(ctx context.Context, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.indexer+"/wazuh-states-vulnerabilities-*/_search", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.iuser != "" {
		req.SetBasicAuth(c.iuser, c.ipass)
	}
	return connector.DoJSON(c.http, req, out)
}

const vulnPage = 5000

// Vulnerabilities returns every finding of the vulnerability detector from
// the indexer, paged with search_after over a stable sort.
func (c *Client) Vulnerabilities(ctx context.Context) ([]connector.Vuln, error) {
	if c.indexer == "" {
		return nil, connector.ErrNotConfigured
	}
	type hit struct {
		Sort   []any `json:"sort"`
		Source struct {
			Agent struct {
				ID string `json:"id"`
			} `json:"agent"`
			Package struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Path    string `json:"path"`
			} `json:"package"`
			Vulnerability struct {
				ID          string `json:"id"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
				Score       struct {
					Base *float32 `json:"base"`
				} `json:"score"`
			} `json:"vulnerability"`
		} `json:"_source"`
	}
	var out []connector.Vuln
	var after []any
	for range 200 { // at most 1M findings
		q := map[string]any{
			"size":    vulnPage,
			"_source": []string{"agent.id", "package.name", "package.version", "package.path", "vulnerability.id", "vulnerability.severity", "vulnerability.description", "vulnerability.score.base"},
			"sort":    []map[string]string{{"agent.id": "asc"}, {"vulnerability.id": "asc"}, {"package.name": "asc"}, {"package.version": "asc"}},
			"query":   map[string]any{"match_all": map[string]any{}},
		}
		if after != nil {
			q["search_after"] = after
		}
		body, _ := json.Marshal(q)
		var res struct {
			Hits struct {
				Hits []hit `json:"hits"`
			} `json:"hits"`
		}
		if err := c.search(ctx, body, &res); err != nil {
			return nil, err
		}
		for _, h := range res.Hits.Hits {
			s := h.Source
			v := connector.Vuln{ExternalID: s.Agent.ID, CVE: s.Vulnerability.ID, Severity: s.Vulnerability.Severity,
				Package: s.Package.Name, Version: s.Package.Version, Title: firstLine(s.Vulnerability.Description, 300), Target: s.Package.Path}
			if s.Vulnerability.Score.Base != nil {
				v.CVSS = *s.Vulnerability.Score.Base
			}
			out = append(out, v)
		}
		if len(res.Hits.Hits) < vulnPage {
			return out, nil
		}
		after = res.Hits.Hits[len(res.Hits.Hits)-1].Sort
	}
	return out, nil
}

func firstLine(s string, n int) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "…"
	}
	return s
}
