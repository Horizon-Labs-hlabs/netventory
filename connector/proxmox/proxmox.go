// Package proxmox reads nodes, VMs and containers from the Proxmox VE API
// using a read-only API token (role PVEAuditor).
package proxmox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func init() { connector.Register("proxmox", New) }

type Client struct {
	base string
	auth string
	http *http.Client
}

func New(cfg connector.Config) (connector.Connector, error) {
	id, secret := cfg.Secret["token_id"], cfg.Secret["token_secret"]
	if id == "" || secret == "" {
		return nil, errors.New("API token ID and secret are required")
	}
	hc, err := connector.HTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{base: strings.TrimRight(cfg.BaseURL, "/") + "/api2/json", auth: "PVEAPIToken=" + id + "=" + secret, http: hc}, nil
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	env := struct {
		Data any `json:"data"`
	}{Data: out}
	return connector.DoJSON(c.http, req, &env)
}

// Privileges that indicate the token can change something.
var writePrivs = []string{"VM.Allocate", "VM.Config", "VM.PowerMgmt", "VM.Migrate", "VM.Clone", "VM.Snapshot", "VM.Backup", "VM.Console",
	"Sys.Modify", "Sys.PowerMgmt", "Sys.Console", "Datastore.Allocate", "Permissions.Modify", "User.Modify", "Realm.Allocate", "Pool.Allocate", "SDN.Allocate", "Mapping.Modify"}

func (c *Client) Test(ctx context.Context) (*connector.TestResult, error) {
	var v struct {
		Version string `json:"version"`
		Release string `json:"release"`
	}
	if err := c.get(ctx, "/version", &v); err != nil {
		return nil, err
	}
	res := &connector.TestResult{Version: "Proxmox VE " + v.Version, Warnings: []string{}}
	var perms map[string]map[string]int
	if err := c.get(ctx, "/access/permissions", &perms); err == nil {
		found := map[string]bool{}
		for _, privs := range perms {
			for p := range privs {
				for _, w := range writePrivs {
					if strings.HasPrefix(p, w) {
						found[p] = true
					}
				}
			}
		}
		if len(found) > 0 {
			list := make([]string, 0, len(found))
			for p := range found {
				list = append(list, p)
			}
			sort.Strings(list)
			res.Warnings = append(res.Warnings, "token has write privileges ("+strings.Join(list, ", ")+") – PVEAuditor is sufficient")
		}
	}
	var nodes []struct{ Node string }
	if err := c.get(ctx, "/nodes", &nodes); err != nil {
		return nil, err
	}
	res.Message = fmt.Sprintf("%d node(s) reachable", len(nodes))
	return res, nil
}

type resource struct {
	ID       string  `json:"id"`
	Type     string  `json:"type"`
	Node     string  `json:"node"`
	Name     string  `json:"name"`
	VMID     int     `json:"vmid"`
	Status   string  `json:"status"`
	Template int     `json:"template"`
	MaxCPU   float64 `json:"maxcpu"`
	MaxMem   float64 `json:"maxmem"`
	Uptime   float64 `json:"uptime"`
	CPU      float64 `json:"cpu"`
	Mem      float64 `json:"mem"`
}

// parseKV parses "virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=20".
func parseKV(s string) (first string, kv map[string]string) {
	kv = map[string]string{}
	for i, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			if i == 0 {
				first = part
			}
			continue
		}
		if i == 0 {
			first = k
		}
		kv[k] = v
	}
	return
}

var osTypes = map[string]string{"l26": "Linux", "l24": "Linux", "win11": "Windows 11 / Server 2022+", "win10": "Windows 10 / Server 2016+",
	"win8": "Windows 8 / Server 2012", "win7": "Windows 7 / Server 2008 R2", "wvista": "Windows Vista", "wxp": "Windows XP", "solaris": "Solaris", "other": ""}

func (c *Client) Inventory(ctx context.Context) ([]connector.Record, error) {
	var nodes []struct {
		Node   string `json:"node"`
		Status string `json:"status"`
	}
	if err := c.get(ctx, "/nodes", &nodes); err != nil {
		return nil, err
	}
	var out []connector.Record
	var mu sync.Mutex
	for _, n := range nodes {
		rec := connector.Record{ExternalID: "node/" + n.Node, Type: "hypervisor", Name: n.Node, Hostname: n.Node, Vendor: "Proxmox", OS: "Proxmox VE",
			Attributes: map[string]string{"node_status": n.Status}, URL: c.uiURL("node/" + n.Node)}
		if n.Status == "online" {
			var ver struct {
				Version string `json:"version"`
			}
			if c.get(ctx, "/nodes/"+url.PathEscape(n.Node)+"/version", &ver) == nil {
				rec.OSVersion = ver.Version
			}
			var ifaces []struct {
				Iface    string `json:"iface"`
				Type     string `json:"type"`
				CIDR     string `json:"cidr"`
				Address  string `json:"address"`
				CIDR6    string `json:"cidr6"`
				Active   int    `json:"active"`
				VLANAwar int    `json:"bridge_vlan_aware"`
			}
			if c.get(ctx, "/nodes/"+url.PathEscape(n.Node)+"/network", &ifaces) == nil {
				for _, i := range ifaces {
					it := connector.Interface{Name: i.Iface}
					for _, a := range []string{i.CIDR, i.CIDR6} {
						if a != "" && connector.UsefulIP(a) {
							it.IPs = append(it.IPs, a)
						}
					}
					if len(it.IPs) > 0 {
						rec.Interfaces = append(rec.Interfaces, it)
					}
				}
			}
		}
		out = append(out, rec)
	}
	var res []resource
	if err := c.get(ctx, "/cluster/resources?type=vm", &res); err != nil {
		return nil, err
	}
	res = slices.DeleteFunc(res, func(r resource) bool { return r.Template == 1 || (r.Type != "qemu" && r.Type != "lxc") })
	var firstErr error
	connector.Parallel(ctx, res, 6, func(ctx context.Context, r resource) {
		rec, err := c.guest(ctx, r)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			if firstErr == nil && !connector.IsStatus(err, 403, 500, 595) {
				firstErr = err
			}
			// still record the guest with what the cluster view knows
			rec = connector.Record{ExternalID: r.ID, Type: guestType(r.Type), Name: r.Name, Vendor: "Proxmox",
				Relations: []connector.RelationRef{{Type: "runs_on", TargetExternalID: "node/" + r.Node}}}
		}
		out = append(out, rec)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if firstErr != nil && len(out) == len(nodes) {
		return nil, firstErr
	}
	return out, nil
}

func guestType(t string) string {
	if t == "lxc" {
		return "container"
	}
	return "vm"
}

func (c *Client) uiURL(id string) string {
	u := strings.TrimSuffix(c.base, "/api2/json")
	return u + "/#v1:0:=" + url.QueryEscape(id)
}

func (c *Client) guest(ctx context.Context, r resource) (connector.Record, error) {
	path := fmt.Sprintf("/nodes/%s/%s/%d", url.PathEscape(r.Node), r.Type, r.VMID)
	rec := connector.Record{ExternalID: r.ID, Type: guestType(r.Type), Name: r.Name, Vendor: "Proxmox",
		Relations:  []connector.RelationRef{{Type: "runs_on", TargetExternalID: "node/" + r.Node}},
		Attributes: map[string]string{"vmid": fmt.Sprint(r.VMID), "node": r.Node, "cpus": fmt.Sprint(r.MaxCPU), "memory_mb": fmt.Sprint(int64(r.MaxMem / 1048576))},
		URL:        c.uiURL(r.ID)}
	if r.Type == "qemu" {
		rec.Model = "QEMU/KVM"
	} else {
		rec.Model = "LXC"
	}
	var cfg map[string]any
	if err := c.get(ctx, path+"/config", &cfg); err != nil {
		return rec, err
	}
	byMAC := map[string]*connector.Interface{}
	var vlans []string
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := fmt.Sprint(cfg[k])
		switch {
		case strings.HasPrefix(k, "net") && len(k) <= 5:
			first, kv := parseKV(v)
			mac := kv["hwaddr"]
			if r.Type == "qemu" {
				mac = kv[first]
			}
			it := connector.Interface{Name: k, MAC: mac}
			if r.Type == "lxc" {
				if n := kv["name"]; n != "" {
					it.Name = n
				}
				for _, ipk := range []string{"ip", "ip6"} {
					if ip := kv[ipk]; ip != "" && ip != "dhcp" && ip != "manual" && ip != "auto" && connector.UsefulIP(ip) {
						it.IPs = append(it.IPs, ip)
					}
				}
			}
			if t := kv["tag"]; t != "" {
				vlans = append(vlans, t)
			}
			rec.Interfaces = append(rec.Interfaces, it)
			byMAC[strings.ToLower(mac)] = &rec.Interfaces[len(rec.Interfaces)-1]
		case k == "smbios1":
			_, kv := parseKV(v)
			rec.BIOSUUID = kv["uuid"]
		case k == "ostype":
			rec.OS = osTypes[v]
			if rec.OS == "" && r.Type == "lxc" {
				rec.OS = v
			}
		case k == "hostname":
			rec.Hostname = v
		}
	}
	if len(vlans) > 0 {
		rec.Attributes["vlan_tags"] = strings.Join(vlans, ",")
	}
	// Rebuild pointer map after appends may have reallocated.
	byMAC = map[string]*connector.Interface{}
	for i := range rec.Interfaces {
		byMAC[strings.ToLower(rec.Interfaces[i].MAC)] = &rec.Interfaces[i]
	}
	if r.Status != "running" {
		return rec, nil
	}
	if r.Type == "qemu" {
		var ga struct {
			Result []struct {
				Name string `json:"name"`
				MAC  string `json:"hardware-address"`
				IPs  []struct {
					IP     string `json:"ip-address"`
					Prefix int    `json:"prefix"`
				} `json:"ip-addresses"`
			} `json:"result"`
		}
		if c.get(ctx, path+"/agent/network-get-interfaces", &ga) == nil {
			for _, gi := range ga.Result {
				var ips []string
				for _, ip := range gi.IPs {
					if connector.UsefulIP(ip.IP) {
						ips = append(ips, fmt.Sprintf("%s/%d", ip.IP, ip.Prefix))
					}
				}
				if it := byMAC[strings.ToLower(gi.MAC)]; it != nil && gi.MAC != "" {
					it.IPs = append(it.IPs, ips...)
					it.Name = gi.Name
				} else if len(ips) > 0 && gi.Name != "lo" {
					rec.Interfaces = append(rec.Interfaces, connector.Interface{Name: gi.Name, MAC: gi.MAC, IPs: ips})
				}
			}
		}
		var osi struct {
			Result struct {
				Name       string `json:"name"`
				Version    string `json:"version"`
				PrettyName string `json:"pretty-name"`
				VersionID  string `json:"version-id"`
			} `json:"result"`
		}
		if c.get(ctx, path+"/agent/get-osinfo", &osi) == nil && osi.Result.Name != "" {
			rec.OS, rec.OSVersion = osi.Result.Name, osi.Result.VersionID
			if rec.OSVersion == "" {
				rec.OSVersion = osi.Result.Version
			}
		}
		var hn struct {
			Result struct {
				HostName string `json:"host-name"`
			} `json:"result"`
		}
		if c.get(ctx, path+"/agent/get-host-name", &hn) == nil {
			rec.Hostname = hn.Result.HostName
		}
	} else {
		var li []struct {
			Name   string `json:"name"`
			HWAddr string `json:"hwaddr"`
			Inet   string `json:"inet"`
			Inet6  string `json:"inet6"`
		}
		if c.get(ctx, path+"/interfaces", &li) == nil {
			for _, gi := range li {
				var ips []string
				for _, a := range []string{gi.Inet, gi.Inet6} {
					if a != "" && connector.UsefulIP(a) {
						ips = append(ips, a)
					}
				}
				if it := byMAC[strings.ToLower(gi.HWAddr)]; it != nil && gi.HWAddr != "" {
					for _, ip := range ips {
						if !slices.Contains(it.IPs, ip) {
							it.IPs = append(it.IPs, ip)
						}
					}
				}
			}
		}
	}
	return rec, nil
}

func (c *Client) Status(ctx context.Context) ([]connector.Status, error) {
	var res []resource
	if err := c.get(ctx, "/cluster/resources", &res); err != nil {
		return nil, err
	}
	var out []connector.Status
	for _, r := range res {
		switch r.Type {
		case "node":
			st := connector.Status{ExternalID: "node/" + r.Node, State: "crit", Summary: r.Status,
				Details: map[string]any{"status": r.Status, "uptime": r.Uptime, "cpu": r.CPU, "mem_used": r.Mem, "mem_total": r.MaxMem}}
			if r.Status == "online" {
				st.State = "ok"
			}
			out = append(out, st)
		case "qemu", "lxc":
			if r.Template == 1 {
				continue
			}
			st := connector.Status{ExternalID: r.ID, Summary: r.Status, Details: map[string]any{"status": r.Status, "uptime": r.Uptime, "cpu": r.CPU, "mem_used": r.Mem, "mem_total": r.MaxMem}}
			switch r.Status {
			case "running":
				st.State = "ok"
			case "stopped":
				st.State = "off"
			case "paused", "suspended":
				st.State = "warn"
			default:
				st.State = "unknown"
			}
			out = append(out, st)
		}
	}
	return out, nil
}
