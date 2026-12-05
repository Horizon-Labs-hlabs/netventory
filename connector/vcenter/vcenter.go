// Package vcenter reads hosts, clusters and VMs from the vSphere Automation
// REST API (vCenter 7.0 U2 or newer) with a read-only account.
package vcenter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func init() { connector.Register("vcenter", New) }

type Client struct {
	base       string
	user, pass string
	http       *http.Client
	session    string
}

func New(cfg connector.Config) (connector.Connector, error) {
	if cfg.Secret["username"] == "" || cfg.Secret["password"] == "" {
		return nil, errors.New("username and password are required")
	}
	hc, err := connector.HTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{base: strings.TrimRight(cfg.BaseURL, "/"), user: cfg.Secret["username"], pass: cfg.Secret["password"], http: hc}, nil
}

func (c *Client) login(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/session", nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.user, c.pass)
	var tok string
	if err := connector.DoJSON(c.http, req, &tok); err != nil {
		if connector.IsStatus(err, 404) {
			return errors.New("vSphere REST API (/api) not found – vCenter 7.0 U2 or newer is required")
		}
		return err
	}
	c.session = tok
	return nil
}

func (c *Client) logout() {
	if c.session == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.base+"/api/session", nil)
	if err != nil {
		return
	}
	req.Header.Set("vmware-api-session-id", c.session)
	_ = connector.DoJSON(c.http, req, nil)
	c.session = ""
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("vmware-api-session-id", c.session)
	return connector.DoJSON(c.http, req, out)
}

func (c *Client) Test(ctx context.Context) (*connector.TestResult, error) {
	if err := c.login(ctx); err != nil {
		return nil, err
	}
	defer c.logout()
	var dcs []struct{ Name string }
	if err := c.get(ctx, "/api/vcenter/datacenter", &dcs); err != nil {
		return nil, err
	}
	var hosts []struct{ Host string }
	_ = c.get(ctx, "/api/vcenter/host", &hosts)
	return &connector.TestResult{Version: "vSphere REST API", Message: fmt.Sprintf("%d datacenter(s), %d host(s) visible", len(dcs), len(hosts)), Warnings: []string{}}, nil
}

type hostSummary struct {
	Host            string `json:"host"`
	Name            string `json:"name"`
	ConnectionState string `json:"connection_state"`
	PowerState      string `json:"power_state"`
}

type vmSummary struct {
	VM         string `json:"vm"`
	Name       string `json:"name"`
	PowerState string `json:"power_state"`
	CPUCount   int    `json:"cpu_count"`
	MemoryMiB  int    `json:"memory_size_MiB"`
}

func (c *Client) Inventory(ctx context.Context) ([]connector.Record, error) {
	if err := c.login(ctx); err != nil {
		return nil, err
	}
	defer c.logout()
	var hosts []hostSummary
	if err := c.get(ctx, "/api/vcenter/host", &hosts); err != nil {
		return nil, err
	}
	var clusters []struct {
		Cluster string `json:"cluster"`
		Name    string `json:"name"`
	}
	_ = c.get(ctx, "/api/vcenter/cluster", &clusters)
	hostCluster := map[string]string{}
	var out []connector.Record
	for _, cl := range clusters {
		out = append(out, connector.Record{ExternalID: cl.Cluster, Type: "other", Name: cl.Name, Vendor: "VMware", Model: "vSphere Cluster",
			Attributes: map[string]string{"role": "cluster"}})
		var members []hostSummary
		if c.get(ctx, "/api/vcenter/host?clusters="+url.QueryEscape(cl.Cluster), &members) == nil {
			for _, m := range members {
				hostCluster[m.Host] = cl.Cluster
			}
		}
	}
	vmHost := map[string]string{}
	var vms []vmSummary
	for _, h := range hosts {
		rec := connector.Record{ExternalID: h.Host, Type: "hypervisor", Name: h.Name, Hostname: h.Name, Vendor: "VMware", OS: "VMware ESXi",
			Attributes: map[string]string{"connection_state": h.ConnectionState}}
		if strings.Contains(h.Name, ".") {
			rec.FQDN = h.Name
		}
		if connector.UsefulIP(h.Name) {
			rec.IPs = []string{h.Name}
			rec.Hostname, rec.FQDN = "", ""
		}
		if cl := hostCluster[h.Host]; cl != "" {
			rec.Relations = []connector.RelationRef{{Type: "member_of", TargetExternalID: cl}}
		}
		out = append(out, rec)
		var hv []vmSummary
		if err := c.get(ctx, "/api/vcenter/vm?hosts="+url.QueryEscape(h.Host), &hv); err == nil {
			for _, v := range hv {
				vmHost[v.VM] = h.Host
			}
			vms = append(vms, hv...)
		}
	}
	// VMs on hosts we cannot see (permissions) are still listed.
	var all []vmSummary
	if err := c.get(ctx, "/api/vcenter/vm", &all); err == nil {
		for _, v := range all {
			if _, ok := vmHost[v.VM]; !ok {
				vms = append(vms, v)
			}
		}
	}
	var mu sync.Mutex
	connector.Parallel(ctx, vms, 8, func(ctx context.Context, v vmSummary) {
		rec := c.vm(ctx, v)
		if h := vmHost[v.VM]; h != "" {
			rec.Relations = []connector.RelationRef{{Type: "runs_on", TargetExternalID: h}}
		}
		mu.Lock()
		out = append(out, rec)
		mu.Unlock()
	})
	return out, ctx.Err()
}

func (c *Client) vm(ctx context.Context, v vmSummary) connector.Record {
	rec := connector.Record{ExternalID: v.VM, Type: "vm", Name: v.Name, Vendor: "VMware", Model: "Virtual Machine",
		Attributes: map[string]string{"cpus": fmt.Sprint(v.CPUCount), "memory_mb": fmt.Sprint(v.MemoryMiB), "power_state": v.PowerState}}
	var info struct {
		GuestOS  string `json:"guest_OS"`
		Identity *struct {
			BIOSUUID     string `json:"bios_uuid"`
			InstanceUUID string `json:"instance_uuid"`
		} `json:"identity"`
		NICs map[string]struct {
			MAC     string `json:"mac_address"`
			Label   string `json:"label"`
			Backing struct {
				NetworkName string `json:"network_name"`
				Network     string `json:"network"`
			} `json:"backing"`
		} `json:"nics"`
	}
	if c.get(ctx, "/api/vcenter/vm/"+url.PathEscape(v.VM), &info) == nil {
		rec.OS = humanGuestOS(info.GuestOS)
		if info.Identity != nil {
			rec.BIOSUUID = info.Identity.BIOSUUID
		}
		for _, n := range info.NICs {
			name := n.Label
			if name == "" {
				name = "nic"
			}
			if n.Backing.NetworkName != "" {
				name += " (" + n.Backing.NetworkName + ")"
			}
			rec.Interfaces = append(rec.Interfaces, connector.Interface{Name: name, MAC: n.MAC})
		}
	}
	if v.PowerState != "POWERED_ON" {
		return rec
	}
	var gid struct {
		HostName string `json:"host_name"`
		IP       string `json:"ip_address"`
		FullName struct {
			DefaultMessage string `json:"default_message"`
		} `json:"full_name"`
	}
	if c.get(ctx, "/api/vcenter/vm/"+url.PathEscape(v.VM)+"/guest/identity", &gid) == nil {
		rec.Hostname = gid.HostName
		if strings.Contains(gid.HostName, ".") {
			rec.FQDN = gid.HostName
		}
		if gid.FullName.DefaultMessage != "" {
			rec.OS = gid.FullName.DefaultMessage
		}
	}
	var gn []struct {
		MAC string `json:"mac_address"`
		IP  struct {
			IPs []struct {
				IP     string `json:"ip_address"`
				Prefix int    `json:"prefix_length"`
			} `json:"ip_addresses"`
		} `json:"ip"`
	}
	if c.get(ctx, "/api/vcenter/vm/"+url.PathEscape(v.VM)+"/guest/networking/interfaces", &gn) == nil {
		for _, g := range gn {
			var ips []string
			for _, ip := range g.IP.IPs {
				if connector.UsefulIP(ip.IP) {
					ips = append(ips, fmt.Sprintf("%s/%d", ip.IP, ip.Prefix))
				}
			}
			matched := false
			for i := range rec.Interfaces {
				if strings.EqualFold(rec.Interfaces[i].MAC, g.MAC) {
					rec.Interfaces[i].IPs = append(rec.Interfaces[i].IPs, ips...)
					matched = true
				}
			}
			if !matched && len(ips) > 0 {
				rec.Interfaces = append(rec.Interfaces, connector.Interface{Name: "guest", MAC: g.MAC, IPs: ips})
			}
		}
	}
	return rec
}

func humanGuestOS(s string) string {
	s = strings.TrimSuffix(strings.ToLower(s), "_64")
	s = strings.ReplaceAll(s, "_", " ")
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (c *Client) Status(ctx context.Context) ([]connector.Status, error) {
	if err := c.login(ctx); err != nil {
		return nil, err
	}
	defer c.logout()
	var hosts []hostSummary
	if err := c.get(ctx, "/api/vcenter/host", &hosts); err != nil {
		return nil, err
	}
	var out []connector.Status
	for _, h := range hosts {
		st := connector.Status{ExternalID: h.Host, Summary: strings.ToLower(h.ConnectionState + " · " + h.PowerState),
			Details: map[string]any{"connection_state": h.ConnectionState, "power_state": h.PowerState}}
		switch {
		case h.ConnectionState != "CONNECTED":
			st.State = "crit"
		case h.PowerState == "STANDBY" || h.PowerState == "POWERED_OFF":
			st.State = "off"
		default:
			st.State = "ok"
		}
		out = append(out, st)
	}
	var vms []vmSummary
	if err := c.get(ctx, "/api/vcenter/vm", &vms); err != nil {
		return nil, err
	}
	for _, v := range vms {
		st := connector.Status{ExternalID: v.VM, Summary: strings.ToLower(strings.ReplaceAll(v.PowerState, "_", " ")), Details: map[string]any{"power_state": v.PowerState}}
		switch v.PowerState {
		case "POWERED_ON":
			st.State = "ok"
		case "POWERED_OFF":
			st.State = "off"
		case "SUSPENDED":
			st.State = "warn"
		default:
			st.State = "unknown"
		}
		out = append(out, st)
	}
	return out, nil
}
