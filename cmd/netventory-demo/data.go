package main

import (
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// All names, addresses and serial numbers below are fictional. Public
// addresses use made-up ranges; domains use example.com / example.net.

type host struct {
	name, typ, os, osv string
	ip                 string
	extra              []string // further addresses (storage, public, IPv6)
	node               string   // hypervisor the guest runs on
	cpus, memGB        int
	off                bool
	site               string
	owner, crit        string
	tags               []string
	cmk                string // "" not monitored, ok | warn | crit
	wazuh              string // "" no agent, active | disconnected
	vuln               string // vulnerability profile
	vendor, model, ser string
	mac                string
}

type manualAsset struct {
	name, typ, vendor, model, serial, os, osv string
	site, owner, crit, status, notes          string
	env, url                                  string
	tags                                      []string
	ips                                       []string
	warranty, eol, purchase                   string
}

type vlan struct {
	site string
	vid  int
	name string
}

type prefix struct {
	cidr, site, purpose, gw, desc, vrf string
	vid                                int
	dhcp                               [2]string
	pool                               bool
}

type dataset struct {
	sources      map[string]*fakeSource
	hosts        []*host
	manual       []*manualAsset
	vlans        []vlan
	prefixes     []prefix
	relations    [][3]string // source, target, type
	reservations [][2]string // address, description
	manualDNS    []connector.DNSRecord
}

func days(d int) string { return time.Now().AddDate(0, 0, d).Format("2006-01-02") }

// rnd returns a stable pseudo-random number in [0,n) for a key.
func rnd(key string, n int) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return int(h.Sum32() % uint32(n)) //nolint:gosec // n is small and positive
}

func mac(prefix, key string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	s := h.Sum32()
	return fmt.Sprintf("%s:%02x:%02x:%02x", prefix, (s>>16)&0xff, (s>>8)&0xff, s&0xff)
}

func buildDataset() *dataset {
	d := &dataset{sources: map[string]*fakeSource{}}
	d.network()
	d.manualAssets()
	pve := d.proxmox()
	vc := d.vcenter()
	d.rancher()
	d.laptops()
	d.checkmk(append(pve, vc...))
	d.wazuh()
	d.pihole()
	return d
}

func (d *dataset) network() {
	d.vlans = []vlan{
		{"ham", 10, "MGMT"}, {"ham", 20, "SERVER"}, {"ham", 30, "CLIENTS"}, {"ham", 40, "VOICE"},
		{"ham", 50, "GUEST-WLAN"}, {"ham", 60, "IOT"}, {"ham", 70, "STORAGE"},
		{"fra", 10, "MGMT"}, {"fra", 20, "SERVER"}, {"fra", 30, "K8S"}, {"fra", 100, "DMZ"},
		{"ber", 10, "MGMT"}, {"ber", 30, "CLIENTS"}, {"ber", 50, "GUEST-WLAN"},
	}
	d.prefixes = []prefix{
		{cidr: "10.0.0.0/8", desc: "Corporate network", pool: true},
		{cidr: "10.10.0.0/16", site: "ham", desc: "Hamburg HQ", pool: true},
		{cidr: "10.10.10.0/24", site: "ham", vid: 10, purpose: "mgmt", gw: "10.10.10.1", desc: "Management"},
		{cidr: "10.10.20.0/24", site: "ham", vid: 20, purpose: "server", gw: "10.10.20.1", desc: "Servers"},
		{cidr: "10.10.30.0/23", site: "ham", vid: 30, purpose: "client", gw: "10.10.30.1", desc: "Clients", dhcp: [2]string{"10.10.30.50", "10.10.31.250"}},
		{cidr: "10.10.40.0/24", site: "ham", vid: 40, purpose: "voice", gw: "10.10.40.1", desc: "VoIP phones", dhcp: [2]string{"10.10.40.20", "10.10.40.240"}},
		{cidr: "10.10.50.0/24", site: "ham", vid: 50, purpose: "guest", gw: "10.10.50.1", desc: "Guest Wi-Fi", dhcp: [2]string{"10.10.50.20", "10.10.50.250"}},
		{cidr: "10.10.60.0/24", site: "ham", vid: 60, purpose: "iot", gw: "10.10.60.1", desc: "Printers, cameras, building tech"},
		{cidr: "10.10.70.0/24", site: "ham", vid: 70, purpose: "storage", desc: "Storage / backup network"},
		{cidr: "fd00:10:20::/64", site: "ham", vid: 20, purpose: "server", gw: "fd00:10:20::1", desc: "Servers (IPv6)"},
		{cidr: "10.20.0.0/16", site: "fra", desc: "Frankfurt DC", pool: true},
		{cidr: "10.20.10.0/24", site: "fra", vid: 10, purpose: "mgmt", gw: "10.20.10.1", desc: "Management"},
		{cidr: "10.20.20.0/24", site: "fra", vid: 20, purpose: "server", gw: "10.20.20.1", desc: "Production servers"},
		{cidr: "10.20.30.0/24", site: "fra", vid: 30, purpose: "server", gw: "10.20.30.1", desc: "Kubernetes nodes"},
		{cidr: "81.200.16.0/28", site: "fra", vid: 100, purpose: "dmz", gw: "81.200.16.1", desc: "Public DMZ"},
		{cidr: "81.200.20.0/29", site: "ham", purpose: "transfer", gw: "81.200.20.1", desc: "Hamburg WAN uplink"},
		{cidr: "10.30.0.0/16", site: "ber", desc: "Berlin office", pool: true},
		{cidr: "10.30.10.0/24", site: "ber", vid: 10, purpose: "mgmt", gw: "10.30.10.1", desc: "Management"},
		{cidr: "10.30.30.0/24", site: "ber", vid: 30, purpose: "client", gw: "10.30.30.1", desc: "Clients", dhcp: [2]string{"10.30.30.50", "10.30.30.250"}},
		{cidr: "10.30.50.0/24", site: "ber", vid: 50, purpose: "guest", gw: "10.30.50.1", desc: "Guest Wi-Fi", dhcp: [2]string{"10.30.50.20", "10.30.50.250"}},
		{cidr: "10.99.0.0/24", vrf: "LAB", purpose: "other", desc: "Isolated test lab"},
	}
	d.reservations = [][2]string{
		{"81.200.16.4", "VIP shop.example.com"}, {"81.200.16.7", "VIP api.example.com"},
		{"81.200.16.9", "Reserved: mail02"}, {"81.200.16.10", "Reserved: WAF appliance"}, {"81.200.16.14", "Reserved: VPN failover"},
		{"10.10.20.200", "Reserved: new ERP app server"}, {"10.10.20.201", "Reserved: new ERP app server"},
	}
}

func (d *dataset) manualAssets() {
	m := func(a manualAsset) { d.manual = append(d.manual, &a) }
	net, sec, ops := "Network Team", "Security", "IT Operations"
	m(manualAsset{name: "core-sw01", typ: "switch", vendor: "Cisco", model: "Catalyst 9500-24Y4C", serial: "FCW2531L0AB", os: "IOS-XE", osv: "17.12.4", site: "ham-a01", owner: net, crit: "critical", tags: []string{"core"}, ips: []string{"10.10.10.2"}, warranty: days(410), purchase: days(-680)})
	m(manualAsset{name: "core-sw02", typ: "switch", vendor: "Cisco", model: "Catalyst 9500-24Y4C", serial: "FCW2531L0AC", os: "IOS-XE", osv: "17.12.4", site: "ham-a02", owner: net, crit: "critical", tags: []string{"core"}, ips: []string{"10.10.10.3"}, warranty: days(410), purchase: days(-680)})
	for i, w := range []int{520, 520, 38, 61} {
		a := manualAsset{name: fmt.Sprintf("access-sw%02d", i+1), typ: "switch", vendor: "Cisco", model: "Catalyst 9300-48P", serial: fmt.Sprintf("FOC2417X%03d", 100+i*7), os: "IOS-XE", osv: "17.9.5",
			site: "ham", owner: net, crit: "high", tags: []string{"access", "poe"}, ips: []string{fmt.Sprintf("10.10.10.%d", 4+i)}, warranty: days(w), purchase: days(-1400)}
		if i == 3 {
			a.model, a.osv, a.eol = "Catalyst 2960X-48FPD-L", "15.2(7)E10", days(-35)
			a.notes = "Replacement ordered (Catalyst 9300-48P), swap planned for next maintenance window."
		}
		m(a)
	}
	m(manualAsset{name: "fw-ham01", typ: "firewall", vendor: "Fortinet", model: "FortiGate-100F", serial: "FG100FTK22004711", os: "FortiOS", osv: "7.4.8", site: "ham-a01", owner: sec, crit: "critical", tags: []string{"perimeter"}, ips: []string{"10.10.10.254", "81.200.20.2"}, warranty: days(190), purchase: days(-900)})
	for i := range 6 {
		m(manualAsset{name: fmt.Sprintf("ap-ham-%02d", i+1), typ: "access_point", vendor: "Ubiquiti", model: "U7 Pro", serial: strings.ToUpper(mac("9c05d6", fmt.Sprint("ap", i))[7:]), os: "UniFi", osv: "8.1.113",
			site: "ham", owner: net, crit: "medium", tags: []string{"wifi"}, ips: []string{fmt.Sprintf("10.10.10.%d", 31+i)}, warranty: days(620)})
	}
	for i := range 3 {
		m(manualAsset{name: fmt.Sprintf("prn-ham-%02d", i+1), typ: "printer", vendor: "HP", model: "Color LaserJet Enterprise M554dn", serial: fmt.Sprintf("JPBCS%05d", 3100+i*17),
			site: "ham", owner: ops, crit: "low", ips: []string{fmt.Sprintf("10.10.60.%d", 20+i)}, warranty: days(-120 + i*200)})
	}
	m(manualAsset{name: "hvac-ham-01", typ: "iot", vendor: "Siemens", model: "Desigo PXC5", serial: "SIE-PXC5-77812", site: "ham", owner: "Facility Management", crit: "medium", ips: []string{"10.10.60.21"},
		notes: "Building automation controller. IP was configured by the facility contractor."})
	m(manualAsset{name: "cam-ham-01", typ: "iot", vendor: "Axis", model: "P3265-LVE", serial: "ACCC8EF21A01", os: "AXIS OS", osv: "11.11.89", site: "ham", owner: sec, crit: "low", tags: []string{"cctv"}, ips: []string{"10.10.60.30"}})
	m(manualAsset{name: "cam-ham-02", typ: "iot", vendor: "Axis", model: "P3265-LVE", serial: "ACCC8EF21A02", os: "AXIS OS", osv: "11.11.89", site: "ham", owner: sec, crit: "low", tags: []string{"cctv"}, ips: []string{"10.10.60.31"}})
	m(manualAsset{name: "ups-ham01", typ: "iot", vendor: "APC", model: "Smart-UPS SRT 5000", serial: "AS2214123456", site: "ham-a01", owner: ops, crit: "high", tags: []string{"power"}, ips: []string{"10.10.60.10"}, warranty: days(75)})
	m(manualAsset{name: "nas01", typ: "storage", vendor: "Synology", model: "RS3621xs+", serial: "2140QWR0123", os: "DSM", osv: "7.2.2", site: "ham-a02", owner: ops, crit: "high", tags: []string{"backup-target"}, ips: []string{"10.10.70.10", "10.10.10.40"}, warranty: days(25), purchase: days(-1800)})
	m(manualAsset{name: "pve04", typ: "hypervisor", status: "planned", vendor: "Supermicro", model: "SYS-1029P-WTR", site: "ham-a02", owner: ops, crit: "high", ips: []string{"10.10.10.14"},
		notes: "Fourth Proxmox node, delivery expected next month."})

	m(manualAsset{name: "fw-fra01", typ: "firewall", vendor: "Fortinet", model: "FortiGate-600F", serial: "FG6H0FTB23000815", os: "FortiOS", osv: "7.4.8", site: "fra-f01", owner: sec, crit: "critical", tags: []string{"perimeter", "ha"}, ips: []string{"10.20.10.2", "81.200.16.2"}, warranty: days(700)})
	m(manualAsset{name: "fw-fra02", typ: "firewall", vendor: "Fortinet", model: "FortiGate-600F", serial: "FG6H0FTB23000816", os: "FortiOS", osv: "7.4.8", site: "fra-f02", owner: sec, crit: "critical", tags: []string{"perimeter", "ha"}, ips: []string{"10.20.10.3", "81.200.16.13"}, warranty: days(700)})
	m(manualAsset{name: "dc-sw01", typ: "switch", vendor: "Arista", model: "DCS-7050SX3-48YC8", serial: "JPE21330112", os: "EOS", osv: "4.33.1F", site: "fra-f01", owner: net, crit: "critical", tags: []string{"core", "leaf"}, ips: []string{"10.20.10.5"}, warranty: days(300)})
	m(manualAsset{name: "dc-sw02", typ: "switch", vendor: "Arista", model: "DCS-7050SX3-48YC8", serial: "JPE21330113", os: "EOS", osv: "4.33.1F", site: "fra-f02", owner: net, crit: "critical", tags: []string{"core", "leaf"}, ips: []string{"10.20.10.6"}, warranty: days(300)})
	m(manualAsset{name: "netapp01", typ: "storage", vendor: "NetApp", model: "AFF A250", serial: "721951000123", os: "ONTAP", osv: "9.15.1", site: "fra-f02", owner: ops, crit: "critical", tags: []string{"san"}, ips: []string{"10.20.10.30"}, warranty: days(510)})

	m(manualAsset{name: "fw-ber01", typ: "firewall", vendor: "Fortinet", model: "FortiGate-60F", serial: "FGT60FTK21099123", os: "FortiOS", osv: "7.2.11", site: "ber", owner: sec, crit: "high", tags: []string{"perimeter"}, ips: []string{"10.30.10.1", "81.200.24.2"}, warranty: days(160)})
	m(manualAsset{name: "sw-ber01", typ: "switch", vendor: "Cisco", model: "CBS350-24FP-4G", serial: "PSZ24291ABC", os: "CBS", osv: "3.4.1.3", site: "ber", owner: net, crit: "medium", ips: []string{"10.30.10.2"}, warranty: days(-30)})
	m(manualAsset{name: "ap-ber-01", typ: "access_point", vendor: "Ubiquiti", model: "U7 Pro", serial: "9C05D6B2E011", os: "UniFi", osv: "8.1.113", site: "ber", owner: net, crit: "low", tags: []string{"wifi"}, ips: []string{"10.30.10.31"}})
	m(manualAsset{name: "ap-ber-02", typ: "access_point", vendor: "Ubiquiti", model: "U7 Pro", serial: "9C05D6B2E012", os: "UniFi", osv: "8.1.113", site: "ber", owner: net, crit: "low", tags: []string{"wifi"}, ips: []string{"10.30.10.32"}})
	m(manualAsset{name: "prn-ber-01", typ: "printer", vendor: "Brother", model: "MFC-L8900CDW", serial: "E78123K9N123456", site: "ber", owner: ops, crit: "low", ips: []string{"10.30.30.20"}})

	m(manualAsset{name: "ERP (Business Suite)", typ: "application", site: "ham", owner: "ERP Team", crit: "critical", env: "production", url: "https://erp.ham.example.net",
		tags: []string{"erp"}, notes: "Order management and accounting. Maintenance window: Sunday 02:00–06:00."})

	d.relations = [][3]string{
		{"core-sw02", "core-sw01", "connected_to"},
		{"access-sw01", "core-sw01", "uplink"}, {"access-sw02", "core-sw01", "uplink"}, {"access-sw03", "core-sw02", "uplink"}, {"access-sw04", "core-sw02", "uplink"},
		{"core-sw01", "fw-ham01", "uplink"}, {"core-sw02", "fw-ham01", "uplink"},
		{"pve01", "core-sw01", "uplink"}, {"pve02", "core-sw01", "uplink"}, {"pve03", "core-sw02", "uplink"},
		{"nas01", "core-sw02", "uplink"}, {"ups-ham01", "core-sw01", "connected_to"},
		{"ap-ham-01", "access-sw01", "uplink"}, {"ap-ham-02", "access-sw01", "uplink"}, {"ap-ham-03", "access-sw02", "uplink"},
		{"ap-ham-04", "access-sw02", "uplink"}, {"ap-ham-05", "access-sw03", "uplink"}, {"ap-ham-06", "access-sw04", "uplink"},
		{"prn-ham-01", "access-sw01", "uplink"}, {"prn-ham-02", "access-sw03", "uplink"}, {"prn-ham-03", "access-sw04", "uplink"},
		{"cam-ham-01", "access-sw02", "uplink"}, {"cam-ham-02", "access-sw02", "uplink"}, {"hvac-ham-01", "access-sw04", "uplink"},
		{"dc-sw01", "fw-fra01", "uplink"}, {"dc-sw02", "fw-fra02", "uplink"}, {"dc-sw02", "dc-sw01", "connected_to"}, {"fw-fra02", "fw-fra01", "connected_to"},
		{"esx01", "dc-sw01", "uplink"}, {"esx02", "dc-sw01", "uplink"}, {"esx03", "dc-sw02", "uplink"}, {"esx04", "dc-sw02", "uplink"},
		{"netapp01", "dc-sw02", "uplink"}, {"esx01", "netapp01", "depends_on"}, {"esx02", "netapp01", "depends_on"}, {"esx03", "netapp01", "depends_on"}, {"esx04", "netapp01", "depends_on"},
		{"sw-ber01", "fw-ber01", "uplink"}, {"ap-ber-01", "sw-ber01", "uplink"}, {"ap-ber-02", "sw-ber01", "uplink"}, {"prn-ber-01", "sw-ber01", "uplink"},
		{"backup01", "nas01", "depends_on"}, {"fs01", "nas01", "depends_on"},
		{"ERP (Business Suite)", "erp01", "runs_on"}, {"ERP (Business Suite)", "erp-db01", "depends_on"}, {"ERP (Business Suite)", "sql01", "depends_on"},
		{"erp01", "dc01", "depends_on"}, {"shop-api", "shop-db01", "depends_on"}, {"shop-api", "redis01", "depends_on"}, {"checkout", "shop-db01", "depends_on"},
		{"shop-api", "kafka01", "depends_on"}, {"lb01", "fw-fra01", "protected_by"}, {"lb02", "fw-fra01", "protected_by"},
	}
	d.manualDNS = []connector.DNSRecord{
		{Name: "shop.example.com", Type: "A", Value: "81.200.16.5"}, {Name: "api.example.com", Type: "A", Value: "81.200.16.5"},
		{Name: "checkout.example.com", Type: "A", Value: "81.200.16.5"}, {Name: "sso.example.com", Type: "A", Value: "81.200.16.6"},
		{Name: "registry.example.com", Type: "A", Value: "81.200.16.6"}, {Name: "argocd.example.com", Type: "A", Value: "81.200.16.6"},
		{Name: "vpn.example.com", Type: "A", Value: "81.200.16.3"}, {Name: "mail.example.com", Type: "A", Value: "81.200.16.8"},
		{Name: "sftp.example.com", Type: "A", Value: "81.200.16.12"}, {Name: "www.example.com", Type: "CNAME", Value: "shop.example.com"},
	}
}

var osInfo = map[string][2]string{
	"ws2025": {"Microsoft Windows Server 2025 Datacenter", "10.0.26100.2605"},
	"ws2022": {"Microsoft Windows Server 2022 Standard", "10.0.20348.2966"},
	"ws2012": {"Microsoft Windows Server 2012 R2 Standard", "6.3.9600"},
	"u2404":  {"Ubuntu", "24.04.1 LTS (Noble Numbat)"},
	"u2204":  {"Ubuntu", "22.04.5 LTS (Jammy Jellyfish)"},
	"d13":    {"Debian GNU/Linux", "13 (trixie)"},
	"d12":    {"Debian GNU/Linux", "12 (bookworm)"},
	"rhel9":  {"Red Hat Enterprise Linux", "9.5 (Plow)"},
	"pbs":    {"Proxmox Backup Server", "4.0"},
	"w11":    {"Microsoft Windows 11 Pro", "10.0.26100.2605"},
	"mac15":  {"macOS", "15.1.1 (Sequoia)"},
}

func (d *dataset) add(h *host) *host {
	if o, ok := osInfo[h.os]; ok {
		if h.vuln == "" {
			h.vuln = h.os
		}
		h.os, h.osv = o[0], o[1]
	}
	d.hosts = append(d.hosts, h)
	return h
}

func (d *dataset) proxmox() []*host {
	src := &fakeSource{name: "Proxmox Hamburg", baseURL: "https://pve01.ham.example.net:8006"}
	d.sources["proxmox"] = src
	plat, ops, erp, sec := "Platform Team", "IT Operations", "ERP Team", "Security"
	var hosts []*host
	for i := range 3 {
		h := d.add(&host{name: fmt.Sprintf("pve%02d", i+1), typ: "hypervisor", os: "Proxmox VE", osv: "9.1.2", ip: fmt.Sprintf("10.10.10.%d", 11+i),
			cpus: 64, memGB: 512, site: []string{"ham-a01", "ham-a01", "ham-a02"}[i], owner: ops, crit: "critical", tags: []string{"virtualization"}, cmk: "ok",
			vendor: "Supermicro", model: "SYS-1029P-WTR", ser: fmt.Sprintf("S4120%05d", 3311+i*9)})
		hosts = append(hosts, h)
	}
	g := func(node, name, typ, os, ip string, cpus, mem int, owner, crit, cmk, wazuh string, tags ...string) *host {
		site := "ham-a01"
		if node == "pve03" {
			site = "ham-a02"
		}
		h := d.add(&host{name: name, typ: typ, os: os, ip: ip, node: node, cpus: cpus, memGB: mem, owner: owner, crit: crit, cmk: cmk, wazuh: wazuh, tags: tags, site: site})
		hosts = append(hosts, h)
		return h
	}
	g("pve01", "dc01", "vm", "ws2025", "10.10.20.10", 4, 8, ops, "critical", "ok", "active", "active-directory").extra = []string{"fd00:10:20::10"}
	g("pve01", "fs01", "vm", "ws2022", "10.10.20.20", 4, 16, ops, "high", "warn", "active", "fileserver").extra = []string{"10.10.70.20"}
	g("pve01", "sql01", "vm", "ws2022", "10.10.20.21", 8, 32, erp, "critical", "ok", "active", "database", "mssql")
	g("pve01", "erp01", "vm", "u2404", "10.10.20.30", 8, 16, erp, "critical", "ok", "active", "erp")
	g("pve01", "erp-db01", "vm", "d13", "10.10.20.31", 8, 64, erp, "critical", "warn", "active", "database", "postgresql").extra = []string{"10.10.70.31"}
	g("pve01", "gitlab01", "vm", "u2404", "10.10.20.40", 8, 32, plat, "high", "ok", "active", "devops")
	g("pve01", "pihole01", "container", "d12", "10.10.20.53", 1, 1, plat, "high", "ok", "", "dns")
	g("pve01", "kea01", "container", "d12", "10.10.20.54", 1, 1, plat, "high", "ok", "", "dhcp")
	g("pve02", "dc02", "vm", "ws2025", "10.10.20.11", 4, 8, ops, "critical", "ok", "active", "active-directory").extra = []string{"fd00:10:20::11"}
	g("pve02", "mon01", "vm", "d13", "10.10.20.50", 4, 8, plat, "high", "ok", "active", "monitoring")
	g("pve02", "wazuh01", "vm", "u2404", "10.10.20.51", 8, 16, sec, "high", "ok", "active", "security")
	g("pve02", "vault01", "vm", "d13", "10.10.20.61", 2, 4, sec, "critical", "ok", "active", "secrets")
	g("pve02", "nextcloud01", "container", "d12", "10.10.20.60", 4, 8, ops, "medium", "ok", "active", "collaboration")
	g("pve02", "print01", "vm", "ws2022", "10.10.20.80", 2, 4, ops, "low", "ok", "disconnected", "print")
	g("pve02", "grafana01", "container", "d12", "10.10.20.101", 2, 2, plat, "medium", "ok", "", "monitoring")
	g("pve02", "docker01", "vm", "u2204", "10.10.20.100", 4, 16, plat, "medium", "crit", "active", "docker")
	g("pve03", "rdsh01", "vm", "ws2022", "10.10.20.90", 8, 32, ops, "medium", "ok", "active", "rds")
	g("pve03", "rdsh02", "vm", "ws2022", "10.10.20.91", 8, 32, ops, "medium", "ok", "active", "rds")
	g("pve03", "backup01", "vm", "pbs", "10.10.20.70", 4, 16, ops, "high", "ok", "", "backup").extra = []string{"10.10.70.70"}
	g("pve03", "wiki01", "container", "d12", "10.10.20.42", 2, 4, ops, "low", "ok", "active", "docs")
	g("pve03", "radius01", "container", "d12", "10.10.20.55", 1, 1, sec, "high", "ok", "", "network-auth")
	g("pve03", "k8s-ham-01", "vm", "u2404", "10.10.20.110", 4, 16, plat, "medium", "ok", "active", "kubernetes")
	g("pve03", "k8s-ham-02", "vm", "u2404", "10.10.20.111", 4, 16, plat, "medium", "ok", "active", "kubernetes")
	g("pve03", "ham-legacy01", "vm", "ws2012", "10.10.20.120", 2, 8, erp, "medium", "warn", "", "legacy")
	g("pve03", "test-vm01", "vm", "u2404", "10.10.20.150", 2, 4, plat, "low", "", "", "lab").off = true

	for _, h := range hosts {
		h.mac = mac("bc:24:11", h.name)
		if h.typ == "hypervisor" {
			h.mac = mac("3c:ec:ef", h.name)
			src.records = append(src.records, connector.Record{ExternalID: "node/" + h.name, Type: "hypervisor", Name: h.name, Hostname: h.name,
				FQDN: h.name + ".ham.example.net", Vendor: h.vendor, Model: h.model, Serial: h.ser, OS: h.os, OSVersion: h.osv,
				Interfaces: []connector.Interface{{Name: "vmbr0", MAC: h.mac, IPs: []string{h.ip}}}, IPs: []string{h.ip},
				Attributes: map[string]string{"node_status": "online"}, URL: src.baseURL + "/#v1:0:=node%2F" + h.name})
			mem := float64(h.memGB) * (1 << 30)
			src.status = append(src.status, connector.Status{ExternalID: "node/" + h.name, State: "ok", Summary: "online",
				Details: map[string]any{"status": "online", "uptime": 86400 * (40 + rnd(h.name, 60)), "cpu": float64(18+rnd(h.name+"c", 40)) / 100,
					"mem_total": mem, "mem_used": mem * float64(45+rnd(h.name+"m", 35)) / 100}})
			continue
		}
		vmid := 100 + len(src.records)
		kind := "qemu"
		if h.typ == "container" {
			kind = "lxc"
		}
		ext := fmt.Sprintf("%s/%d", kind, vmid)
		ips := append([]string{h.ip}, h.extra...)
		ifs := []connector.Interface{{Name: "net0", MAC: h.mac, IPs: ips}}
		src.records = append(src.records, connector.Record{ExternalID: ext, Type: h.typ, Name: h.name, Hostname: h.name, OS: h.os, OSVersion: h.osv,
			BIOSUUID: uuidFor(h.name), Interfaces: ifs, IPs: ips,
			Relations:  []connector.RelationRef{{Type: "runs_on", TargetExternalID: "node/" + h.node}},
			Attributes: map[string]string{"vmid": fmt.Sprint(vmid), "node": h.node, "cpus": fmt.Sprint(h.cpus), "memory_mb": fmt.Sprint(h.memGB * 1024), "vlan_tags": "20"},
			URL:        fmt.Sprintf("%s/#v1:0:=%s%%2F%d", src.baseURL, kind, vmid)})
		mem := float64(h.memGB) * (1 << 30)
		st := connector.Status{ExternalID: ext, State: "ok", Summary: "running",
			Details: map[string]any{"status": "running", "uptime": 3600 * (20 + rnd(h.name, 900)), "cpu": float64(2+rnd(h.name+"c", 45)) / 100,
				"mem_total": mem, "mem_used": mem * float64(30+rnd(h.name+"m", 55)) / 100}}
		if h.off {
			st = connector.Status{ExternalID: ext, State: "off", Summary: "stopped", Details: map[string]any{"status": "stopped"}}
		}
		src.status = append(src.status, st)
	}
	return hosts
}

func uuidFor(name string) string {
	a, b := fnv.New64a(), fnv.New64()
	_, _ = a.Write([]byte(name))
	_, _ = b.Write([]byte(name))
	x, y := a.Sum64(), b.Sum64()
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", uint32(x>>32), uint16(x>>16), uint16(x)&0x0fff|0x4000, uint16(y>>48)&0x3fff|0x8000, y&0xffffffffffff) //nolint:gosec // formatting only
}

func (d *dataset) vcenter() []*host {
	src := &fakeSource{name: "vCenter Frankfurt", baseURL: "https://vcsa.fra.example.net"}
	d.sources["vcenter"] = src
	plat, ops, shop, sec := "Platform Team", "IT Operations", "E-Commerce", "Security"
	src.records = append(src.records, connector.Record{ExternalID: "domain-c8", Type: "cluster", Name: "FRA-Prod", Attributes: map[string]string{"role": "cluster"},
		URL: src.baseURL + "/ui/app/cluster;nav=h/urn:vmomi:ClusterComputeResource:domain-c8/summary"})
	src.status = append(src.status, connector.Status{ExternalID: "domain-c8", State: "ok", Summary: "green"})
	var hosts []*host
	for i := range 4 {
		h := d.add(&host{name: fmt.Sprintf("esx%02d", i+1), typ: "hypervisor", os: "VMware ESXi", osv: "8.0.3", ip: fmt.Sprintf("10.20.10.%d", 21+i),
			cpus: 96, memGB: 1024, site: []string{"fra-f01", "fra-f01", "fra-f02", "fra-f02"}[i], owner: ops, crit: "critical", tags: []string{"virtualization"}, cmk: "ok",
			vendor: "Dell Inc.", model: "PowerEdge R760", ser: fmt.Sprintf("%dHX%dR3", 7+i, 40+i*3), mac: mac("b0:7b:25", fmt.Sprint("esx", i))})
		hosts = append(hosts, h)
		ext := fmt.Sprintf("host-%d", 1001+i)
		src.records = append(src.records, connector.Record{ExternalID: ext, Type: "hypervisor", Name: h.name + ".fra.example.net", Hostname: h.name, FQDN: h.name + ".fra.example.net",
			Vendor: h.vendor, Model: h.model, Serial: h.ser, OS: h.os, OSVersion: h.osv, IPs: []string{h.ip},
			Interfaces: []connector.Interface{{Name: "vmk0", MAC: h.mac, IPs: []string{h.ip}}},
			Relations:  []connector.RelationRef{{Type: "member_of", TargetExternalID: "domain-c8"}},
			Attributes: map[string]string{"connection_state": "CONNECTED"}, URL: src.baseURL + "/ui/app/host;nav=h/urn:vmomi:HostSystem:" + ext + "/summary"})
		mem := float64(h.memGB) * (1 << 30)
		src.status = append(src.status, connector.Status{ExternalID: ext, State: "ok", Summary: "connected",
			Details: map[string]any{"connection_state": "CONNECTED", "power_state": "POWERED_ON", "cpu": float64(25+rnd(h.name, 35)) / 100,
				"mem_total": mem, "mem_used": mem * float64(55+rnd(h.name+"m", 25)) / 100, "uptime": 86400 * (20 + rnd(h.name+"u", 90))}})
	}
	g := func(name, os, ip string, pub string, cpus, mem int, owner, crit, cmk, wazuh string, tags ...string) *host {
		h := d.add(&host{name: name, typ: "vm", os: os, ip: ip, cpus: cpus, memGB: mem, owner: owner, crit: crit, cmk: cmk, wazuh: wazuh, tags: tags,
			site: "fra", node: "esx0" + fmt.Sprint(1+rnd(name, 4))})
		if pub != "" {
			h.extra = []string{pub}
		}
		hosts = append(hosts, h)
		return h
	}
	g("lb01", "d12", "10.20.20.5", "81.200.16.5", 4, 8, shop, "critical", "ok", "active", "loadbalancer", "dmz")
	g("lb02", "d12", "10.20.20.6", "81.200.16.6", 4, 8, shop, "critical", "ok", "active", "loadbalancer", "dmz")
	g("vpn01", "u2404", "10.20.20.3", "81.200.16.3", 2, 4, sec, "high", "ok", "active", "vpn", "dmz")
	g("mail01", "d12", "10.20.20.8", "81.200.16.8", 4, 8, ops, "high", "warn", "active", "mail", "dmz")
	g("sftp01", "u2204", "10.20.20.12", "81.200.16.12", 2, 4, shop, "medium", "ok", "active", "dmz")
	g("web01", "u2404", "10.20.20.10", "", 4, 8, shop, "high", "ok", "active", "web")
	g("web02", "u2404", "10.20.20.11", "", 4, 8, shop, "high", "ok", "active", "web")
	for i := range 3 {
		g(fmt.Sprintf("shop-app%02d", i+1), "rhel9", fmt.Sprintf("10.20.20.%d", 20+i), "", 8, 16, shop, "critical", "ok", "active", "shop")
	}
	g("shop-db01", "rhel9", "10.20.20.30", "", 16, 128, shop, "critical", "ok", "active", "database", "postgresql")
	g("shop-db02", "rhel9", "10.20.20.31", "", 16, 128, shop, "critical", "ok", "active", "database", "postgresql")
	g("redis01", "d12", "10.20.20.35", "", 4, 32, shop, "high", "ok", "active", "cache")
	for i := range 3 {
		w, c := "active", "ok"
		if i == 2 {
			w, c = "", "crit"
		}
		g(fmt.Sprintf("kafka%02d", i+1), "u2204", fmt.Sprintf("10.20.20.%d", 40+i), "", 8, 32, plat, "high", c, w, "kafka")
	}
	for i := range 3 {
		g(fmt.Sprintf("elastic%02d", i+1), "u2404", fmt.Sprintf("10.20.20.%d", 50+i), "", 8, 64, plat, "high", "ok", "active", "logging")
	}
	for i := range 3 {
		g(fmt.Sprintf("k8s-fra-%02d", i+1), "u2404", fmt.Sprintf("10.20.30.%d", 11+i), "", 16, 64, plat, "critical", "ok", "active", "kubernetes")
	}
	g("jump01", "ws2022", "10.20.20.60", "", 2, 8, sec, "high", "ok", "active", "admin")

	for i, h := range hosts {
		if h.typ != "vm" {
			continue
		}
		h.mac = mac("00:50:56", h.name)
		ext := fmt.Sprintf("vm-%d", 2001+i)
		ips := append([]string{h.ip}, h.extra...)
		guest := map[string]string{"Ubuntu": "Ubuntu Linux (64-bit)", "Debian GNU/Linux": "Debian GNU/Linux 12 (64-bit)", "Red Hat Enterprise Linux": "Red Hat Enterprise Linux 9 (64-bit)"}[h.os]
		if guest == "" {
			guest = "Microsoft Windows Server 2022 (64-bit)"
		}
		src.records = append(src.records, connector.Record{ExternalID: ext, Type: "vm", Name: h.name, Hostname: h.name, FQDN: h.name + ".fra.example.net",
			BIOSUUID: uuidFor(h.name), OS: guest, IPs: ips, Interfaces: []connector.Interface{{Name: "Network adapter 1", MAC: h.mac, IPs: ips}},
			Relations:  []connector.RelationRef{{Type: "runs_on", TargetExternalID: fmt.Sprintf("host-%d", 1000+int(h.node[4]-'0'))}},
			Attributes: map[string]string{"cpus": fmt.Sprint(h.cpus), "memory_mb": fmt.Sprint(h.memGB * 1024), "power_state": "POWERED_ON", "tools": "guestToolsRunning"},
			URL:        src.baseURL + "/ui/app/vm;nav=h/urn:vmomi:VirtualMachine:" + ext + "/summary"})
		src.status = append(src.status, connector.Status{ExternalID: ext, State: "ok", Summary: "powered on", Details: map[string]any{"power_state": "POWERED_ON"}})
	}
	return hosts
}

type app struct {
	cluster, ns, name, host, image string
	workloads                      [][3]any // kind, name, desired/ready as "d/r"
	cves                           []string
}

func (d *dataset) rancher() {
	src := &fakeSource{name: "Rancher", baseURL: "https://rancher.example.net", vulns: []connector.Vuln{}}
	d.sources["rancher"] = src
	clusters := map[string][]string{"prod-fra": {"k8s-fra-01", "k8s-fra-02", "k8s-fra-03"}, "staging-ham": {"k8s-ham-01", "k8s-ham-02"}}
	ids := map[string]string{"prod-fra": "c-m-7xk2p9qd", "staging-ham": "c-m-4hn8w2zr"}
	apps := []app{
		{"prod-fra", "shop", "shop-frontend", "shop.example.com", "ghcr.io/example/shop-frontend:2.14.1", [][3]any{{"Deployment", "shop-frontend", [2]int{3, 3}}}, []string{"nginx-rr"}},
		{"prod-fra", "shop", "shop-api", "api.example.com", "ghcr.io/example/shop-api:2.14.1", [][3]any{{"Deployment", "shop-api", [2]int{4, 4}}, {"Deployment", "shop-worker", [2]int{2, 2}}}, []string{"go-netip", "go-xcrypto"}},
		{"prod-fra", "shop", "checkout", "checkout.example.com", "ghcr.io/example/checkout:1.9.0", [][3]any{{"Deployment", "checkout", [2]int{2, 1}}}, []string{"openssl", "krb5"}},
		{"prod-fra", "identity", "keycloak", "sso.example.com", "quay.io/keycloak/keycloak:26.4.2", [][3]any{{"StatefulSet", "keycloak", [2]int{2, 2}}}, nil},
		{"prod-fra", "harbor", "harbor", "registry.example.com", "docker.io/goharbor/harbor-core:v2.13.1", [][3]any{{"Deployment", "harbor-core", [2]int{2, 2}}, {"Deployment", "harbor-portal", [2]int{2, 2}}, {"StatefulSet", "harbor-database", [2]int{1, 1}}}, []string{"go-http2"}},
		{"prod-fra", "argocd", "argocd", "argocd.example.com", "quay.io/argoproj/argocd:v3.1.5", [][3]any{{"Deployment", "argocd-server", [2]int{2, 2}}, {"StatefulSet", "argocd-application-controller", [2]int{1, 1}}}, nil},
		{"prod-fra", "monitoring", "kube-prometheus-stack", "metrics.example.com", "quay.io/prometheus/prometheus:v3.5.0", [][3]any{{"StatefulSet", "prometheus", [2]int{2, 2}}, {"Deployment", "grafana", [2]int{1, 1}}}, nil},
		{"staging-ham", "shop-staging", "shop-frontend", "staging.shop.example.com", "ghcr.io/example/shop-frontend:2.15.0-rc.2", [][3]any{{"Deployment", "shop-frontend", [2]int{1, 1}}}, nil},
		{"staging-ham", "shop-staging", "shop-api", "staging-api.example.com", "ghcr.io/example/shop-api:2.15.0-rc.2", [][3]any{{"Deployment", "shop-api", [2]int{1, 1}}}, nil},
		{"staging-ham", "tools", "netventory", "netventory.ham.example.net", "ghcr.io/horizon-labs-hlabs/netventory:0.5.1", [][3]any{{"Deployment", "netventory", [2]int{1, 1}}, {"StatefulSet", "postgres", [2]int{1, 1}}}, nil},
		{"staging-ham", "tools", "uptime-kuma", "status.ham.example.net", "docker.io/louislam/uptime-kuma:1.23.16", [][3]any{{"Deployment", "uptime-kuma", [2]int{1, 0}}}, []string{"zlib", "ncurses"}},
	}
	napps := map[string]int{}
	for _, a := range apps {
		napps[a.cluster]++
	}
	for _, cl := range []string{"prod-fra", "staging-ham"} {
		id := ids[cl]
		rec := connector.Record{ExternalID: "cluster/" + id, Type: "cluster", Name: cl, OS: "Kubernetes", OSVersion: "v1.33.5+rke2r1", URL: src.baseURL + "/dashboard/c/" + id + "/explorer",
			Attributes: map[string]string{"rancher_id": id, "provider": "rke2", "state": "active"}}
		for _, n := range clusters[cl] {
			h := d.find(n)
			ext := "node/" + id + "/" + n
			rec.Relations = append(rec.Relations, connector.RelationRef{Type: "runs_on", TargetExternalID: ext})
			src.records = append(src.records, connector.Record{ExternalID: ext, Type: "vm", Name: n, Hostname: n, OS: h.os, OSVersion: h.osv, IPs: []string{h.ip},
				Attributes: map[string]string{"cluster": cl, "kubelet": "v1.33.5+rke2r1", "kernel": "6.8.0-88-generic", "container_runtime": "containerd://2.1.4", "arch": "amd64", "roles": "control-plane,etcd,worker"}})
			src.status = append(src.status, connector.Status{ExternalID: ext, State: "ok", Summary: "Ready"})
		}
		src.records = append(src.records, rec)
		backup := map[string]any{"state": "ok", "alert": false, "last_success": time.Now().Add(-5 * time.Hour).UTC().Format(time.RFC3339),
			"last_name": "daily-" + time.Now().Add(-5*time.Hour).UTC().Format("20060102150405"), "last_phase": "Completed", "schedules": []string{"daily", "weekly"}, "max_age_hours": 26}
		state, sum := "ok", "active"
		if cl == "staging-ham" {
			backup = map[string]any{"state": "stale", "alert": true, "last_success": time.Now().Add(-74 * time.Hour).UTC().Format(time.RFC3339),
				"last_name": "daily-" + time.Now().Add(-26*time.Hour).UTC().Format("20060102150405"), "last_phase": "PartiallyFailed", "errors": 2, "warnings": 5,
				"reason": "last successful backup is older than 26 h", "schedules": []string{"daily"}, "max_age_hours": 26}
			state, sum = "warn", "active · backup stale"
		}
		src.status = append(src.status, connector.Status{ExternalID: "cluster/" + id, State: state, Summary: sum,
			Details: map[string]any{"state": "active", "nodes": len(clusters[cl]), "applications": napps[cl], "velero": true, "backup": backup}})
	}
	for _, a := range apps {
		id := ids[a.cluster]
		ext := fmt.Sprintf("app/%s/%s/%s", id, a.ns, a.name)
		var kinds []string
		var wl []map[string]any
		desired, ready := 0, 0
		for _, w := range a.workloads {
			dr := w[2].([2]int)
			desired += dr[0]
			ready += dr[1]
			kinds = append(kinds, strings.ToLower(w[0].(string))+"/"+w[1].(string))
			wl = append(wl, map[string]any{"kind": w[0], "name": w[1], "desired": dr[0], "ready": dr[1]})
		}
		src.records = append(src.records, connector.Record{ExternalID: ext, Type: "application", Name: a.name, Environment: a.cluster, AppURL: "https://" + a.host,
			URL:        src.baseURL + "/dashboard/c/" + id + "/explorer/namespace/" + a.ns,
			Relations:  []connector.RelationRef{{Type: "runs_on", TargetExternalID: "cluster/" + id}},
			Attributes: map[string]string{"cluster": a.cluster, "namespace": a.ns, "workloads": strings.Join(kinds, ", "), "images": a.image, "replicas": fmt.Sprintf("%d/%d", ready, desired), "hosts": a.host}})
		st := connector.Status{ExternalID: ext, State: "ok", Summary: fmt.Sprintf("%d/%d ready", ready, desired), Details: map[string]any{"workloads": wl}}
		if ready == 0 {
			st.State = "crit"
		} else if ready < desired {
			st.State = "warn"
		}
		src.status = append(src.status, st)
		for _, c := range a.cves {
			v := imageCVEs[c]
			v.ExternalID, v.Target = ext, a.image
			src.vulns = append(src.vulns, v)
		}
	}
}

var imageCVEs = map[string]connector.Vuln{
	"nginx-rr":   {CVE: "CVE-2023-44487", Severity: "high", CVSS: 7.5, Package: "nginx", Version: "1.25.2", FixedVersion: "1.25.3", Title: "HTTP/2 Rapid Reset can cause excessive resource consumption"},
	"go-netip":   {CVE: "CVE-2024-24790", Severity: "critical", CVSS: 9.8, Package: "stdlib", Version: "1.22.3", FixedVersion: "1.22.4", Title: "net/netip: unexpected behavior from Is methods for IPv4-mapped IPv6 addresses"},
	"go-xcrypto": {CVE: "CVE-2024-45337", Severity: "critical", CVSS: 9.1, Package: "golang.org/x/crypto", Version: "v0.25.0", FixedVersion: "0.31.0", Title: "Misuse of ServerConfig.PublicKeyCallback may cause authorization bypass"},
	"openssl":    {CVE: "CVE-2023-5363", Severity: "high", CVSS: 7.5, Package: "libssl3", Version: "3.0.11-1~deb12u1", FixedVersion: "3.0.11-1~deb12u2", Title: "openssl: incorrect cipher key and IV length processing"},
	"krb5":       {CVE: "CVE-2024-37371", Severity: "critical", CVSS: 9.1, Package: "libkrb5-3", Version: "1.20.1-2+deb12u1", FixedVersion: "1.20.1-2+deb12u2", Title: "krb5: GSS message token handling"},
	"go-http2":   {CVE: "CVE-2023-45288", Severity: "high", CVSS: 7.5, Package: "golang.org/x/net", Version: "v0.17.0", FixedVersion: "0.23.0", Title: "net/http, x/net/http2: unlimited number of CONTINUATION frames causes DoS"},
	"zlib":       {CVE: "CVE-2023-45853", Severity: "critical", CVSS: 9.8, Package: "zlib1g", Version: "1:1.2.13.dfsg-1", Title: "zlib: integer overflow and heap-based buffer overflow in zipOpenNewFileInZip4_6"},
	"ncurses":    {CVE: "CVE-2023-29491", Severity: "high", CVSS: 7.8, Package: "libncursesw6", Version: "6.4-4", FixedVersion: "6.4+20240113-1", Title: "ncurses: local users can trigger security-relevant memory corruption via malformed data"},
}

func (d *dataset) find(name string) *host {
	for _, h := range d.hosts {
		if h.name == name {
			return h
		}
	}
	panic("unknown host " + name)
}

func (d *dataset) laptops() {
	models := [][3]string{{"Lenovo", "ThinkPad T14 Gen 5", "w11"}, {"Dell Inc.", "Latitude 7450", "w11"}, {"Apple Inc.", "MacBook Pro (14-inch, M4)", "mac15"}, {"Lenovo", "ThinkPad X1 Carbon Gen 12", "w11"}}
	users := []string{"a.schmidt", "j.becker", "m.wagner", "s.hoffmann", "l.schulz", "t.koch", "k.richter", "n.klein", "p.wolf", "c.neumann", "f.schwarz", "e.zimmermann", "h.braun", "r.krueger", "d.hartmann", "v.lange", "g.werner"}
	for i, u := range users {
		site, ip := "ham", fmt.Sprintf("10.10.30.%d", 60+i*7)
		name := fmt.Sprintf("nb-ham-%03d", 101+i)
		if i >= 12 {
			site, ip, name = "ber", fmt.Sprintf("10.30.30.%d", 50+(i-12)*11), fmt.Sprintf("nb-ber-%03d", 101+i-12)
		}
		if i == 5 {
			ip = "10.10.31.42"
		}
		md := models[rnd(u, len(models))]
		h := d.add(&host{name: name, typ: "client", os: md[2], ip: ip, site: site, owner: u, crit: "low", wazuh: "active", vendor: md[0], model: md[1],
			ser: fmt.Sprintf("PF%06X", rnd(u+"s", 1<<24)), mac: mac("a4:83:e7", name)})
		switch i {
		case 3:
			h.ip = "192.168.178.23" // home office: outside every known subnet
		case 9, 16:
			h.wazuh = "disconnected"
		}
	}
}

func (d *dataset) checkmk(managed []*host) {
	src := &fakeSource{name: "Checkmk", baseURL: "https://monitoring.example.net/main"}
	d.sources["checkmk"] = src
	type mon struct {
		name, typ, ip, folder, state string
	}
	var list []mon
	for _, h := range managed {
		if h.cmk == "" {
			continue
		}
		folder := "/hamburg/servers"
		if strings.HasPrefix(h.site, "fra") {
			folder = "/frankfurt/servers"
		}
		ip := h.ip
		if h.name == "erp01" {
			ip = "10.10.20.130" // stale address in Checkmk → merge suggestion instead of automatic merge
		}
		list = append(list, mon{h.name, h.typ, ip, folder, h.cmk})
	}
	for _, a := range d.manual {
		if a.status == "planned" || len(a.ips) == 0 || a.typ == "printer" || a.typ == "access_point" || strings.HasPrefix(a.name, "cam-") || a.name == "hvac-ham-01" {
			continue
		}
		folder := "/network"
		if a.typ == "storage" || a.typ == "iot" {
			folder = "/infrastructure"
		}
		state := "ok"
		switch a.name {
		case "access-sw03":
			state = "warn"
		case "ups-ham01":
			state = "warn"
		}
		list = append(list, mon{a.name, a.typ, a.ips[0], folder, state})
	}
	list = append(list, mon{"old-nas01", "storage", "10.10.70.21", "/infrastructure", "down"})

	problems := map[string][]map[string]any{
		"fs01":         {{"service": "Filesystem D:\\", "state": "WARN", "output": "Used: 87.4% - 1.75 TiB of 2.00 TiB (warn/crit at 85.0%/90.0%)"}},
		"erp-db01":     {{"service": "PostgreSQL replication lag erp", "state": "WARN", "output": "Lag: 42 s (warn/crit at 30 s/120 s)"}},
		"docker01":     {{"service": "Filesystem /", "state": "CRIT", "output": "Used: 96.1% - 76.9 GiB of 80.0 GiB (warn/crit at 80.0%/90.0%)"}, {"service": "Systemd Service docker.service", "state": "OK", "output": "Status: active"}},
		"ham-legacy01": {{"service": "Windows Updates", "state": "WARN", "output": "Operating system is out of support, no further security updates", "acknowledged": true}},
		"mail01":       {{"service": "Postfix Queue", "state": "WARN", "output": "Deferred: 214 mails (warn/crit at 200/500)"}},
		"kafka03":      {{"service": "Kafka broker", "state": "CRIT", "output": "Connection refused on port 9092"}, {"service": "NTP Time", "state": "UNKNOWN", "output": "No response from chrony"}},
		"access-sw03":  {{"service": "Interface Gi1/0/48", "state": "WARN", "output": "Speed 100 Mbit/s (expected 1 Gbit/s), 1.4k input errors"}},
		"ups-ham01":    {{"service": "UPS Battery", "state": "WARN", "output": "Battery replacement recommended (capacity 61%)"}},
	}
	for _, m := range list {
		// Keep only the non-OK problems for display.
		var probs []map[string]any
		for _, p := range problems[m.name] {
			if p["state"] != "OK" {
				if _, ok := p["acknowledged"]; !ok {
					p["acknowledged"] = false
				}
				p["downtime"] = false
				probs = append(probs, p)
			}
		}
		if probs == nil {
			probs = []map[string]any{}
		}
		attrs := map[string]string{"folder": m.folder, "alias": m.name}
		if m.typ == "switch" || m.typ == "firewall" || m.typ == "iot" {
			attrs["monitoring"] = "snmp"
		}
		src.records = append(src.records, connector.Record{ExternalID: m.name, Type: m.typ, Name: m.name, Hostname: m.name, IPs: []string{m.ip},
			Attributes: attrs, Labels: []string{"cmk/site:main"}, URL: src.baseURL + "/check_mk/index.py?start_url=view.py%3Fhost%3D" + m.name + "%26view_name%3Dhost"})
		svc := map[string]int{"ok": 18 + rnd(m.name, 50), "warn": 0, "crit": 0, "unknown": 0, "pending": 0}
		for _, p := range probs {
			svc[strings.ToLower(p["state"].(string))]++
		}
		state, hs, sum := m.state, "UP", "UP"
		if state == "down" {
			state, hs, sum = "crit", "DOWN", "DOWN · host unreachable for 6 days"
			svc = map[string]int{"ok": 0, "warn": 0, "crit": 0, "unknown": 9, "pending": 0}
		} else {
			if svc["warn"] > 0 {
				sum += fmt.Sprintf(" · %d WARN", svc["warn"])
			}
			if svc["crit"] > 0 {
				sum += fmt.Sprintf(" · %d CRIT", svc["crit"])
			}
			if svc["unknown"] > 0 {
				sum += fmt.Sprintf(" · %d UNKNOWN", svc["unknown"])
			}
		}
		out := "OK - " + m.ip + ": rta 0.4" + fmt.Sprint(rnd(m.name, 9)) + "ms, lost 0%"
		if hs == "DOWN" {
			out = "CRIT - " + m.ip + ": rta nan, lost 100%"
		}
		src.status = append(src.status, connector.Status{ExternalID: m.name, State: state, Summary: sum, Details: map[string]any{
			"host_state": hs, "host_output": out, "last_check": time.Now().Add(-time.Duration(10+rnd(m.name, 50)) * time.Second).Unix(),
			"acknowledged": false, "in_downtime": false, "services": svc, "problems": probs,
			"url": src.baseURL + "/check_mk/index.py?start_url=view.py%3Fhost%3D" + m.name + "%26view_name%3Dhost"}})
	}
}

var hostCVEs = map[string][]connector.Vuln{
	"u2404": {
		{CVE: "CVE-2024-6387", Severity: "high", CVSS: 8.1, Package: "openssh-server", Version: "1:9.6p1-3ubuntu13", FixedVersion: "1:9.6p1-3ubuntu13.3", Title: "regreSSHion: signal handler race condition in OpenSSH's server (sshd)"},
		{CVE: "CVE-2024-2961", Severity: "high", CVSS: 8.8, Package: "libc6", Version: "2.39-0ubuntu8", FixedVersion: "2.39-0ubuntu8.1", Title: "glibc: out-of-bounds write in iconv ISO-2022-CN-EXT"},
		{CVE: "CVE-2023-48795", Severity: "medium", CVSS: 5.9, Package: "openssh-client", Version: "1:9.6p1-3ubuntu13", FixedVersion: "1:9.6p1-3ubuntu13.3", Title: "Terrapin: prefix truncation attack on the SSH protocol"},
	},
	"u2204": {
		{CVE: "CVE-2023-4911", Severity: "high", CVSS: 7.8, Package: "libc6", Version: "2.35-0ubuntu3.3", FixedVersion: "2.35-0ubuntu3.4", Title: "Looney Tunables: buffer overflow in ld.so GLIBC_TUNABLES"},
		{CVE: "CVE-2023-44487", Severity: "high", CVSS: 7.5, Package: "libnghttp2-14", Version: "1.43.0-1ubuntu0.1", FixedVersion: "1.43.0-1ubuntu0.2", Title: "HTTP/2 Rapid Reset can cause excessive resource consumption"},
		{CVE: "CVE-2023-48795", Severity: "medium", CVSS: 5.9, Package: "openssh-client", Version: "1:8.9p1-3ubuntu0.4", FixedVersion: "1:8.9p1-3ubuntu0.6", Title: "Terrapin: prefix truncation attack on the SSH protocol"},
	},
	"d12": {
		{CVE: "CVE-2024-2961", Severity: "high", CVSS: 8.8, Package: "libc6", Version: "2.36-9+deb12u4", FixedVersion: "2.36-9+deb12u7", Title: "glibc: out-of-bounds write in iconv ISO-2022-CN-EXT"},
		{CVE: "CVE-2023-48795", Severity: "medium", CVSS: 5.9, Package: "openssh-client", Version: "1:9.2p1-2+deb12u1", FixedVersion: "1:9.2p1-2+deb12u2", Title: "Terrapin: prefix truncation attack on the SSH protocol"},
	},
	"d13": {},
	"rhel9": {
		{CVE: "CVE-2024-6387", Severity: "high", CVSS: 8.1, Package: "openssh-server", Version: "8.7p1-38.el9", FixedVersion: "8.7p1-38.el9_4.1", Title: "regreSSHion: signal handler race condition in OpenSSH's server (sshd)"},
	},
	"ws2022": {
		{CVE: "CVE-2024-38063", Severity: "critical", CVSS: 9.8, Package: "Microsoft Windows Server 2022", Version: "10.0.20348.2582", FixedVersion: "KB5041160", Title: "Windows TCP/IP remote code execution vulnerability (IPv6)"},
		{CVE: "CVE-2024-43451", Severity: "medium", CVSS: 6.5, Package: "Microsoft Windows Server 2022", Version: "10.0.20348.2582", FixedVersion: "KB5046616", Title: "NTLM hash disclosure spoofing vulnerability"},
	},
	"ws2025": {},
	"w11": {
		{CVE: "CVE-2024-30078", Severity: "high", CVSS: 8.8, Package: "Microsoft Windows 11", Version: "10.0.22631.3593", FixedVersion: "KB5039212", Title: "Windows Wi-Fi driver remote code execution vulnerability"},
		{CVE: "CVE-2024-7971", Severity: "high", CVSS: 8.8, Package: "Google Chrome", Version: "127.0.6533.100", FixedVersion: "128.0.6613.84", Title: "Type confusion in V8"},
	},
	"mac15": {},
}

var scaPolicies = map[string][3]any{
	"u2404": {"cis_ubuntu24-04", "CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0", 71}, "u2204": {"cis_ubuntu22-04", "CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0", 64},
	"d12": {"cis_debian12", "CIS Debian Linux 12 Benchmark v1.1.0", 68}, "d13": {"cis_debian12", "CIS Debian Linux 12 Benchmark v1.1.0", 74},
	"rhel9": {"cis_rhel9_linux", "CIS Red Hat Enterprise Linux 9 Benchmark v2.0.0", 78}, "ws2022": {"cis_win2022", "CIS Microsoft Windows Server 2022 Benchmark v3.0.0", 59},
	"ws2025": {"cis_win2025", "CIS Microsoft Windows Server 2025 Benchmark v1.0.0", 66}, "w11": {"cis_win11_enterprise", "CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0", 52},
	"mac15": {"cis_apple_macOS_15.x", "CIS Apple macOS 15.0 Sequoia Benchmark v1.0.0", 81},
}

func (d *dataset) wazuh() {
	src := &fakeSource{name: "Wazuh", baseURL: "https://wazuh.example.net", vulns: []connector.Vuln{}}
	d.sources["wazuh"] = src
	n := 0
	for _, h := range d.hosts {
		if h.wazuh == "" {
			continue
		}
		n++
		id := fmt.Sprintf("%03d", n)
		ips := append([]string{h.ip}, h.extra...)
		rec := connector.Record{ExternalID: id, Type: h.typ, Name: h.name, Hostname: h.name, OS: h.os, OSVersion: h.osv,
			Vendor: h.vendor, Model: h.model, Serial: h.ser, IPs: ips,
			Interfaces: []connector.Interface{{Name: "eth0", MAC: h.mac, IPs: ips}},
			Attributes: map[string]string{"agent_version": "v4.14.1", "groups": "default", "manager_node": "wazuh01"},
			URL:        src.baseURL + "/app/endpoints-summary#/agents?tab=welcome&agent=" + id}
		if h.typ == "client" {
			rec.Interfaces[0].Name = "Wi-Fi"
			rec.Attributes["groups"] = "default,clients"
		}
		if h.name == "wazuh01" {
			rec.Attributes["role"] = "wazuh-manager"
		}
		src.records = append(src.records, rec)

		counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
		for i, v := range hostCVEs[h.vuln] {
			// Not every host carries every finding; patched hosts drop some.
			if h.vuln != "w11" && rnd(h.name+v.CVE, 3) == 0 && i > 0 {
				continue
			}
			v.ExternalID, v.Target = id, h.name
			src.vulns = append(src.vulns, v)
			counts[v.Severity]++
		}
		ka := time.Now().Add(-time.Duration(5+rnd(h.name, 50)) * time.Second)
		st := connector.Status{ExternalID: id, State: "ok"}
		if h.wazuh == "disconnected" {
			ka = time.Now().Add(-time.Duration(30+rnd(h.name, 200)) * time.Hour)
			st.State = "warn"
		}
		det := map[string]any{"agent_status": h.wazuh, "last_keepalive": ka.UTC().Format(time.RFC3339), "agent_version": "v4.14.1",
			"vulnerabilities": counts, "url": rec.URL}
		parts := []string{h.wazuh}
		if p, ok := scaPolicies[h.vuln]; ok {
			score := p[2].(int) - 6 + rnd(h.name, 12)
			total := 180 + rnd(h.vuln, 120)
			pass := total * score / 100
			det["sca"] = []map[string]any{{"policy_id": p[0], "name": p[1], "score": score, "pass": pass, "fail": total - pass}}
			det["sca_score"] = score
			parts = append(parts, fmt.Sprintf("SCA %d %%", score))
		}
		if counts["critical"]+counts["high"] > 0 {
			parts = append(parts, fmt.Sprintf("%d critical / %d high CVEs", counts["critical"], counts["high"]))
			if counts["critical"] > 0 && st.State == "ok" {
				st.State = "warn"
			}
		}
		st.Summary = strings.Join(parts, " · ")
		st.Details = det
		src.status = append(src.status, st)
	}
}

func (d *dataset) pihole() {
	src := &fakeSource{name: "Pi-hole", baseURL: "http://10.10.20.53", dns: []connector.DNSRecord{}}
	d.sources["pihole"] = src
	a := func(name, typ, value string) {
		src.dns = append(src.dns, connector.DNSRecord{Name: name, Type: typ, Value: value})
	}
	for _, h := range d.hosts {
		if h.typ == "client" || h.off {
			continue
		}
		dom := ".ham.example.net"
		if strings.HasPrefix(h.site, "fra") {
			dom = ".fra.example.net"
		}
		a(h.name+dom, "A", h.ip)
		for _, x := range h.extra {
			if strings.Contains(x, ":") {
				a(h.name+dom, "AAAA", x)
			}
		}
	}
	for _, m := range d.manual {
		if len(m.ips) == 0 || m.status == "planned" || m.typ == "printer" || strings.HasPrefix(m.name, "cam-") || strings.HasPrefix(m.name, "ap-") {
			continue
		}
		dom := ".ham.example.net"
		switch {
		case strings.HasPrefix(m.site, "fra"):
			dom = ".fra.example.net"
		case m.site == "ber":
			dom = ".ber.example.net"
		}
		a(m.name+dom, "A", m.ips[0])
	}
	a("git.ham.example.net", "CNAME", "gitlab01.ham.example.net")
	a("wiki.ham.example.net", "CNAME", "wiki01.ham.example.net")
	a("cloud.ham.example.net", "CNAME", "nextcloud01.ham.example.net")
	a("grafana.ham.example.net", "CNAME", "grafana01.ham.example.net")
	a("vault.ham.example.net", "CNAME", "vault01.ham.example.net")
	a("erp.ham.example.net", "A", "10.10.20.130")
	a("intranet.ham.example.net", "CNAME", "sharepoint01.ham.example.net")
	a("jenkins.ham.example.net", "A", "10.10.20.199")
	a("old-nas01.ham.example.net", "A", "10.10.70.21")
	a("netventory.ham.example.net", "A", "10.10.20.110")
	a("status.ham.example.net", "A", "10.10.20.110")
}
