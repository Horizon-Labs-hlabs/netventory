// Package checkmk reads hosts and their monitoring state from the Checkmk
// REST API (2.2+) with an automation user that only has read permissions.
package checkmk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func init() { connector.Register("checkmk", New) }

type Client struct {
	site string // https://monitoring.example.com/mysite
	api  string
	auth string
	http *http.Client
}

func New(cfg connector.Config) (connector.Connector, error) {
	u, s := cfg.Secret["username"], cfg.Secret["secret"]
	if u == "" || s == "" {
		return nil, errors.New("automation user and secret are required")
	}
	hc, err := connector.HTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	site := strings.TrimSuffix(strings.TrimRight(cfg.BaseURL, "/"), "/check_mk")
	return &Client{site: site, api: site + "/check_mk/api/1.0", auth: "Bearer " + u + " " + s, http: hc}, nil
}

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	u := c.api + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	return connector.DoJSON(c.http, req, out)
}

func (c *Client) Test(ctx context.Context) (*connector.TestResult, error) {
	var v struct {
		Site     string `json:"site"`
		Edition  string `json:"edition"`
		Versions struct {
			Checkmk string `json:"checkmk"`
		} `json:"versions"`
	}
	if err := c.get(ctx, "/version", nil, &v); err != nil {
		return nil, err
	}
	var hosts struct {
		Value []json.RawMessage `json:"value"`
	}
	if err := c.get(ctx, "/domain-types/host/collections/all", url.Values{"columns": {"name"}}, &hosts); err != nil {
		return nil, err
	}
	warnings := []string{}
	if n := len(c.hostConfigs(ctx)); n < len(hosts.Value) {
		warnings = append(warnings, fmt.Sprintf("Setup API shows only %d of %d hosts – folder and IPv6 details are limited (grant the role read access to the Setup folders for full details)", n, len(hosts.Value)))
	}
	return &connector.TestResult{Version: fmt.Sprintf("Checkmk %s (%s, site %s)", v.Versions.Checkmk, strings.ToUpper(v.Edition), v.Site),
		Message: fmt.Sprintf("%d host(s) visible", len(hosts.Value)), Warnings: warnings}, nil
}

func (c *Client) hostURL(host string) string {
	return c.site + "/check_mk/index.py?start_url=" + url.QueryEscape("view.py?view_name=host&host="+url.QueryEscape(host))
}

// Inventory builds the host list from the monitoring core, which every user
// with read access sees. The Setup API (host_config) silently filters hosts by
// folder permission – a read-only automation user often gets an empty list –
// so it is only used to enrich records with folder and IPv6 where visible.
func (c *Client) Inventory(ctx context.Context) ([]connector.Record, error) {
	var mon struct {
		Value []struct {
			Extensions struct {
				Name       string            `json:"name"`
				Address    string            `json:"address"`
				Alias      string            `json:"alias"`
				Labels     map[string]any    `json:"labels"`
				Tags       map[string]string `json:"tags"`
				CustomVars map[string]string `json:"custom_variables"`
			} `json:"extensions"`
		} `json:"value"`
	}
	cols := url.Values{"columns": {"name", "address", "alias", "labels", "tags", "custom_variables"}}
	if err := c.get(ctx, "/domain-types/host/collections/all", cols, &mon); err != nil {
		return nil, err
	}
	cfg := c.hostConfigs(ctx)

	out := make([]connector.Record, 0, len(mon.Value))
	for _, h := range mon.Value {
		e := h.Extensions
		if e.Name == "" {
			continue
		}
		rec := connector.Record{ExternalID: e.Name, Type: "server", Name: e.Name, Hostname: e.Name, URL: c.hostURL(e.Name),
			Attributes: map[string]string{}}
		if strings.Contains(e.Name, ".") && !connector.UsefulIP(e.Name) {
			rec.FQDN = e.Name
		}
		addIP := func(ip string) {
			if ip != "" && connector.UsefulIP(ip) && !contains(rec.IPs, ip) {
				rec.IPs = append(rec.IPs, ip)
			}
		}
		addIP(e.Address)
		if e.Alias != "" && e.Alias != e.Name {
			rec.Attributes["alias"] = e.Alias
		}
		if f := folderFromFilename(e.CustomVars["FILENAME"]); f != "" {
			rec.Attributes["folder"] = f
		}
		if e.Tags["agent"] == "no-agent" && strings.HasPrefix(e.Tags["snmp_ds"], "snmp") {
			rec.Type = "other" // SNMP-only device (switch, AP, UPS …) – let other sources decide
			rec.Attributes["monitoring"] = "snmp"
		}
		if hc, ok := cfg[e.Name]; ok {
			if hc.Folder != "" {
				rec.Attributes["folder"] = hc.Folder
			}
			for _, k := range []string{"ipaddress", "ipv6address"} {
				if s, _ := hc.Attributes[k].(string); s != "" {
					addIP(s)
				}
			}
		}
		keys := make([]string, 0, len(e.Labels))
		for k := range e.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			rec.Labels = append(rec.Labels, k+":"+fmt.Sprint(e.Labels[k]))
		}
		out = append(out, rec)
	}
	return out, nil
}

type hostConfig struct {
	Folder     string         `json:"folder"`
	Attributes map[string]any `json:"attributes"`
}

// hostConfigs returns the Setup view of all hosts the user may see there.
// Errors are ignored on purpose: the data is optional enrichment.
func (c *Client) hostConfigs(ctx context.Context) map[string]hostConfig {
	var res struct {
		Value []struct {
			ID         string     `json:"id"`
			Extensions hostConfig `json:"extensions"`
		} `json:"value"`
	}
	m := map[string]hostConfig{}
	if err := c.get(ctx, "/domain-types/host_config/collections/all", nil, &res); err != nil {
		return m
	}
	for _, h := range res.Value {
		m[h.ID] = h.Extensions
	}
	return m
}

// folderFromFilename turns the FILENAME custom variable ("/wato/dc1/linux/hosts.mk")
// into the Setup folder path ("/dc1/linux").
func folderFromFilename(f string) string {
	if !strings.HasPrefix(f, "/wato/") {
		return ""
	}
	f = strings.TrimSuffix(strings.TrimPrefix(f, "/wato"), "/hosts.mk")
	if f == "" {
		return "/"
	}
	return f
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

var stateNames = map[int]string{0: "OK", 1: "WARN", 2: "CRIT", 3: "UNKNOWN"}
var hostStates = map[int]string{0: "UP", 1: "DOWN", 2: "UNREACH"}

type problem struct {
	Service      string `json:"service"`
	State        string `json:"state"`
	Output       string `json:"output"`
	Acknowledged bool   `json:"acknowledged"`
	Downtime     bool   `json:"downtime"`
}

func (c *Client) Status(ctx context.Context) ([]connector.Status, error) {
	var hosts struct {
		Value []struct {
			Extensions struct {
				Name         string  `json:"name"`
				State        int     `json:"state"`
				HasBeenCheck int     `json:"has_been_checked"`
				LastCheck    float64 `json:"last_check"`
				Acknowledged int     `json:"acknowledged"`
				Downtime     int     `json:"scheduled_downtime_depth"`
				Output       string  `json:"plugin_output"`
				OK           int     `json:"num_services_ok"`
				Warn         int     `json:"num_services_warn"`
				Crit         int     `json:"num_services_crit"`
				Unknown      int     `json:"num_services_unknown"`
				Pending      int     `json:"num_services_pending"`
			} `json:"extensions"`
		} `json:"value"`
	}
	cols := url.Values{"columns": {"name", "state", "has_been_checked", "last_check", "acknowledged", "scheduled_downtime_depth", "plugin_output",
		"num_services_ok", "num_services_warn", "num_services_crit", "num_services_unknown", "num_services_pending"}}
	if err := c.get(ctx, "/domain-types/host/collections/all", cols, &hosts); err != nil {
		return nil, err
	}
	var svcs struct {
		Value []struct {
			Extensions struct {
				Host         string `json:"host_name"`
				Description  string `json:"description"`
				State        int    `json:"state"`
				Output       string `json:"plugin_output"`
				Acknowledged int    `json:"acknowledged"`
				Downtime     int    `json:"scheduled_downtime_depth"`
			} `json:"extensions"`
		} `json:"value"`
	}
	sq := url.Values{"query": {`{"op":"!=","left":"state","right":"0"}`},
		"columns": {"host_name", "description", "state", "plugin_output", "acknowledged", "scheduled_downtime_depth"}}
	if err := c.get(ctx, "/domain-types/service/collections/all", sq, &svcs); err != nil {
		return nil, err
	}
	problems := map[string][]problem{}
	worst := map[string]int{} // unacknowledged, not in downtime
	for _, s := range svcs.Value {
		e := s.Extensions
		p := problem{Service: e.Description, State: stateNames[e.State], Output: truncate(e.Output, 300), Acknowledged: e.Acknowledged > 0, Downtime: e.Downtime > 0}
		if len(problems[e.Host]) < 50 {
			problems[e.Host] = append(problems[e.Host], p)
		}
		if !p.Acknowledged && !p.Downtime {
			rank := map[int]int{1: 2, 2: 3, 3: 1}[e.State]
			worst[e.Host] = max(worst[e.Host], rank)
		}
	}
	out := make([]connector.Status, 0, len(hosts.Value))
	for _, h := range hosts.Value {
		e := h.Extensions
		hs := hostStates[e.State]
		if e.HasBeenCheck == 0 {
			hs = "PENDING"
		}
		st := connector.Status{ExternalID: e.Name}
		switch {
		case e.Downtime > 0:
			st.State = "off"
		case e.HasBeenCheck == 0:
			st.State = "unknown"
		case e.State == 1 && e.Acknowledged == 0:
			st.State = "crit"
		case e.State == 2 && e.Acknowledged == 0:
			st.State = "warn"
		case worst[e.Name] == 3:
			st.State = "crit"
		case worst[e.Name] == 2:
			st.State = "warn"
		case worst[e.Name] == 1:
			st.State = "unknown"
		default:
			st.State = "ok"
		}
		parts := []string{hs, fmt.Sprintf("%d OK", e.OK)}
		if e.Warn > 0 {
			parts = append(parts, fmt.Sprintf("%d WARN", e.Warn))
		}
		if e.Crit > 0 {
			parts = append(parts, fmt.Sprintf("%d CRIT", e.Crit))
		}
		if e.Unknown > 0 {
			parts = append(parts, fmt.Sprintf("%d UNKNOWN", e.Unknown))
		}
		st.Summary = strings.Join(parts, " · ")
		probs := problems[e.Name]
		if probs == nil {
			probs = []problem{}
		}
		st.Details = map[string]any{
			"host_state": hs, "host_output": truncate(e.Output, 300), "last_check": int64(e.LastCheck),
			"acknowledged": e.Acknowledged > 0, "in_downtime": e.Downtime > 0, "url": c.hostURL(e.Name),
			"services": map[string]int{"ok": e.OK, "warn": e.Warn, "crit": e.Crit, "unknown": e.Unknown, "pending": e.Pending},
			"problems": probs,
		}
		out = append(out, st)
	}
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
