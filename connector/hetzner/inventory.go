package hetzner

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func serverExt(id int64) string   { return fmt.Sprintf("server/%d", id) }
func volumeExt(id int64) string   { return fmt.Sprintf("volume/%d", id) }
func firewallExt(id int64) string { return fmt.Sprintf("firewall/%d", id) }
func networkExt(id int64) string  { return fmt.Sprintf("network/%d", id) }
func lbExt(id int64) string       { return fmt.Sprintf("load_balancer/%d", id) }

func labels(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v == "" {
			out = append(out, k)
		} else {
			out = append(out, k+"="+v)
		}
	}
	sort.Strings(out)
	return out
}

// ipv6Host turns the /64 of a server ("2001:db8:1:2::/64") into the address
// Hetzner images configure (::1), keeping the prefix length.
func ipv6Host(network string) string {
	p, err := netip.ParsePrefix(network)
	if err != nil {
		return ""
	}
	a := p.Addr().As16()
	a[15] = 1
	return netip.AddrFrom16(a).String() + fmt.Sprintf("/%d", p.Bits())
}

func osName(flavor string) string {
	switch flavor {
	case "ubuntu":
		return "Ubuntu"
	case "debian":
		return "Debian"
	case "centos":
		return "CentOS"
	case "fedora":
		return "Fedora"
	case "rocky":
		return "Rocky Linux"
	case "alma":
		return "AlmaLinux"
	case "opensuse":
		return "openSUSE"
	case "unknown", "":
		return ""
	}
	return flavor
}

func (c *Client) Inventory(ctx context.Context) ([]connector.Record, error) {
	s, err := c.snapshot(ctx, true)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return c.records(s), nil
}

func (c *Client) records(s *snapshot) []connector.Record {
	var out []connector.Record
	fwName := map[int64]string{}
	for _, f := range s.firewalls {
		fwName[f.ID] = f.Name
	}
	netName := map[int64]string{}
	for _, n := range s.networks {
		netName[n.ID] = n.Name
	}
	serverIDs := map[int64]bool{}
	for _, sv := range s.servers {
		serverIDs[sv.ID] = true
		out = append(out, c.serverRecord(s, sv, fwName, netName))
	}
	if c.include["volumes"] {
		for _, v := range s.volumes {
			r := connector.Record{ExternalID: volumeExt(v.ID), Type: "storage", Name: v.Name, Vendor: "Hetzner", Model: "Volume",
				Labels: labels(v.Labels), Cost: s.volumeCost(v),
				Attributes: map[string]string{"size_gb": fmt.Sprintf("%.0f", v.Size), "location": v.Location.Name, "linux_device": v.Linux, "status": v.Status, "created": v.Created}}
			if v.Format != nil {
				r.Attributes["format"] = *v.Format
			}
			if id := v.serverID(); id != 0 {
				r.Attributes["server_id"] = fmt.Sprint(id)
			}
			out = append(out, r)
		}
	}
	if c.include["load_balancers"] {
		for _, lb := range s.lbs {
			out = append(out, c.lbRecord(s, lb, netName))
		}
	}
	if c.include["firewalls"] {
		for _, f := range s.firewalls {
			used := len(serversOfFirewall(s, f.ID))
			out = append(out, connector.Record{ExternalID: firewallExt(f.ID), Type: "firewall", Name: f.Name, Vendor: "Hetzner", Model: "Cloud Firewall",
				Labels: labels(f.Labels), Attributes: map[string]string{"rules": fmt.Sprint(len(f.Rules)), "rule_list": ruleList(f.Rules), "servers": fmt.Sprint(used), "created": f.Created}})
		}
	}
	if c.include["networks"] {
		for _, n := range s.networks {
			var subnets, routes []string
			for _, sn := range n.Subnets {
				subnets = append(subnets, sn.IPRange+" ("+sn.Type+", "+sn.NetworkZone+")")
			}
			for _, rt := range n.Routes {
				routes = append(routes, rt.Destination+" → "+rt.Gateway)
			}
			out = append(out, connector.Record{ExternalID: networkExt(n.ID), Type: "cloud_resource", Name: n.Name, Vendor: "Hetzner", Model: "Network",
				Labels: labels(n.Labels), Attributes: map[string]string{"ip_range": n.IPRange, "subnets": strings.Join(subnets, ", "), "routes": strings.Join(routes, ", "),
					"servers": fmt.Sprint(len(n.Servers)), "created": n.Created}})
		}
	}
	if c.include["ips"] {
		// Assigned IPs are part of their server; unassigned ones cost money on their own.
		for _, ip := range s.primaryIPs {
			if ip.AssigneeID != nil && *ip.AssigneeID != 0 {
				continue
			}
			out = append(out, connector.Record{ExternalID: fmt.Sprintf("primary_ip/%d", ip.ID), Type: "cloud_resource", Name: ip.Name, Vendor: "Hetzner", Model: "Primary IP",
				IPs: []string{ip.IP}, Labels: labels(ip.Labels), Cost: s.primaryIPCost(ip),
				Attributes: map[string]string{"ip_type": ip.Type, "location": ip.Location.Name, "created": ip.Created}})
		}
		for _, ip := range s.floatingIPs {
			if ip.Server != nil && serverIDs[*ip.Server] {
				continue
			}
			out = append(out, connector.Record{ExternalID: fmt.Sprintf("floating_ip/%d", ip.ID), Type: "cloud_resource", Name: ip.Name, Vendor: "Hetzner", Model: "Floating IP",
				IPs: []string{ip.IP}, Labels: labels(ip.Labels), Cost: s.floatingIPCost(ip),
				Attributes: map[string]string{"ip_type": ip.Type, "location": ip.HomeLocation.Name, "description": ip.Description, "created": ip.Created}})
		}
	}
	if c.include["certificates"] {
		for _, ct := range s.certs {
			out = append(out, connector.Record{ExternalID: fmt.Sprintf("certificate/%d", ct.ID), Type: "cloud_resource", Name: ct.Name, Vendor: "Hetzner", Model: "Certificate",
				Labels: labels(ct.Labels), Attributes: map[string]string{"cert_type": ct.Type, "domains": strings.Join(ct.DomainNames, ", "),
					"not_valid_after": ct.NotValidAfter, "used_by": fmt.Sprint(len(ct.UsedBy)), "created": ct.Created}})
		}
	}
	if c.include["snapshots"] {
		// Snapshots of an existing server are billed with it.
		for _, im := range s.images {
			if im.CreatedFrom != nil && serverIDs[im.CreatedFrom.ID] {
				continue
			}
			name := im.Description
			if name == "" {
				name = fmt.Sprintf("snapshot-%d", im.ID)
			}
			cost := newCost(s.pricing.Currency, im.Created)
			cost.AddItem(s.snapshotItem(im))
			r := connector.Record{ExternalID: fmt.Sprintf("snapshot/%d", im.ID), Type: "cloud_resource", Name: name, Vendor: "Hetzner", Model: "Snapshot",
				Labels: labels(im.Labels), Cost: cost, Attributes: map[string]string{"size_gb": fmt.Sprintf("%.1f", im.ImageSize), "created": im.Created}}
			if im.CreatedFrom != nil {
				r.Attributes["created_from"] = im.CreatedFrom.Name
			}
			out = append(out, r)
		}
	}
	if c.include["storage_boxes"] {
		for _, b := range s.boxes {
			name := b.Name
			if name == "" {
				name = b.Username
			}
			out = append(out, connector.Record{ExternalID: fmt.Sprintf("storage_box/%d", b.ID), Type: "storage", Name: name, FQDN: b.Server, Vendor: "Hetzner",
				Model: "Storage Box " + b.Type.Name, Labels: labels(b.Labels), Cost: s.boxCost(b),
				Attributes: map[string]string{"location": b.Location.Name, "size_bytes": fmt.Sprint(b.Type.Size), "used_bytes": fmt.Sprint(b.Stats.Size),
					"used_snapshots_bytes": fmt.Sprint(b.Stats.SizeSnapshots), "status": b.Status, "created": b.Created}})
		}
	}
	if len(s.buckets) > 0 {
		costs := bucketCosts(s.buckets, c.s3Prices, s.pricing.Currency)
		for i, b := range s.buckets {
			attrs := map[string]string{"location": b.Location, "size_bytes": fmt.Sprint(b.Size), "objects": fmt.Sprint(b.Objects), "created": b.Created}
			if b.Truncated {
				attrs["size_partial"] = "true"
			}
			out = append(out, connector.Record{ExternalID: "bucket/" + b.Location + "/" + b.Name, Type: "storage", Name: b.Name, Vendor: "Hetzner", Model: "Object Storage",
				FQDN: b.Name + "." + b.Location + ".your-objectstorage.com", Cost: costs[i], Attributes: attrs})
		}
	}
	return out
}

func (c *Client) serverRecord(s *snapshot, sv server, fwName, netName map[int64]string) connector.Record {
	r := connector.Record{ExternalID: serverExt(sv.ID), Type: "vm", Name: sv.Name, Hostname: sv.Name, Vendor: "Hetzner", Model: sv.ServerType.Name,
		Labels: labels(sv.Labels), Cost: s.serverCost(sv)}
	if sv.Image != nil {
		r.OS, r.OSVersion = osName(sv.Image.OSFlavor), sv.Image.OSVersion
		if r.OSVersion == "unknown" {
			r.OSVersion = ""
		}
	}
	pub := connector.Interface{Name: "eth0"}
	if v4 := sv.PublicNet.IPv4; v4 != nil && v4.IP != "" {
		pub.IPs = append(pub.IPs, v4.IP)
	}
	if v6 := sv.PublicNet.IPv6; v6 != nil && v6.IP != "" {
		if h := ipv6Host(v6.IP); h != "" {
			pub.IPs = append(pub.IPs, h)
		}
	}
	for _, ip := range s.floatingIPs {
		if ip.Server != nil && *ip.Server == sv.ID {
			pub.IPs = append(pub.IPs, ip.IP)
		}
	}
	if len(pub.IPs) > 0 {
		r.Interfaces = append(r.Interfaces, pub)
	}
	var nets []string
	for i, pn := range sv.PrivateNet {
		it := connector.Interface{Name: fmt.Sprintf("private%d", i), MAC: pn.MAC}
		if n := netName[pn.Network]; n != "" {
			it.Name = n
			nets = append(nets, n)
		}
		for _, ip := range append([]string{pn.IP}, pn.AliasIPs...) {
			if connector.UsefulIP(ip) {
				it.IPs = append(it.IPs, ip)
			}
		}
		r.Interfaces = append(r.Interfaces, it)
		if c.include["networks"] {
			r.Relations = append(r.Relations, connector.RelationRef{Type: "member_of", TargetExternalID: networkExt(pn.Network)})
		}
	}
	var fws []string
	for _, f := range sv.PublicNet.Firewalls {
		fws = append(fws, fwName[f.ID])
		if c.include["firewalls"] {
			r.Relations = append(r.Relations, connector.RelationRef{Type: "protected_by", TargetExternalID: firewallExt(f.ID)})
		}
	}
	var vols []string
	for _, v := range s.volumes {
		if v.serverID() == sv.ID {
			vols = append(vols, fmt.Sprintf("%s (%.0f GB)", v.Name, v.Size))
			if c.include["volumes"] {
				r.Relations = append(r.Relations, connector.RelationRef{Type: "depends_on", TargetExternalID: volumeExt(v.ID)})
			}
		}
	}
	r.Attributes = map[string]string{
		"server_id": fmt.Sprint(sv.ID), "status": sv.Status, "location": sv.Location.Name, "city": sv.Location.City, "country": sv.Location.Country,
		"network_zone": sv.Location.NetworkZone, "server_type": sv.ServerType.Name, "cores": fmt.Sprint(sv.ServerType.Cores),
		"memory_gb": fmt.Sprintf("%g", sv.ServerType.Memory), "disk_gb": fmt.Sprint(sv.PrimaryDiskSize), "cpu_type": sv.ServerType.CPUType,
		"architecture": sv.ServerType.Architecture, "backups": fmt.Sprint(sv.BackupWindow != nil), "rescue": fmt.Sprint(sv.RescueEnabled),
		"delete_protection": fmt.Sprint(sv.Protection.Delete), "firewalls": strings.Join(fws, ", "), "networks": strings.Join(nets, ", "),
		"volumes": strings.Join(vols, ", "), "created": sv.Created,
	}
	if sv.BackupWindow != nil {
		r.Attributes["backup_window"] = *sv.BackupWindow
	}
	if sv.Image != nil {
		r.Attributes["image"] = sv.Image.Description
	}
	if sv.PlacementGroup != nil {
		r.Attributes["placement_group"] = sv.PlacementGroup.Name
	}
	if sv.OutgoingTraffic != nil {
		r.Attributes["traffic_out_bytes"] = fmt.Sprint(*sv.OutgoingTraffic)
		r.Attributes["traffic_included_bytes"] = fmt.Sprint(sv.IncludedTraffic)
	}
	return r
}

func (c *Client) lbRecord(s *snapshot, lb loadBalancer, netName map[int64]string) connector.Record {
	r := connector.Record{ExternalID: lbExt(lb.ID), Type: "cloud_resource", Name: lb.Name, Vendor: "Hetzner", Model: "Load Balancer " + lb.LBType.Name,
		Labels: labels(lb.Labels), Cost: s.lbCost(lb)}
	pub := connector.Interface{Name: "public"}
	for _, ip := range []string{lb.PublicNet.IPv4.IP, lb.PublicNet.IPv6.IP} {
		if ip != "" && lb.PublicNet.Enabled {
			pub.IPs = append(pub.IPs, ip)
		}
	}
	if len(pub.IPs) > 0 {
		r.Interfaces = append(r.Interfaces, pub)
	}
	for _, pn := range lb.PrivateNet {
		r.Interfaces = append(r.Interfaces, connector.Interface{Name: netName[pn.Network], IPs: []string{pn.IP}})
	}
	var services []string
	for _, sv := range lb.Services {
		services = append(services, fmt.Sprintf("%s %d→%d", sv.Protocol, sv.ListenPort, sv.DestinationPort))
	}
	seen := map[int64]bool{}
	var walk func([]lbTarget)
	walk = func(ts []lbTarget) {
		for _, t := range ts {
			if t.Server != nil && !seen[t.Server.ID] {
				seen[t.Server.ID] = true
				r.Relations = append(r.Relations, connector.RelationRef{Type: "depends_on", TargetExternalID: serverExt(t.Server.ID)})
			}
			walk(t.Targets)
		}
	}
	walk(lb.Targets)
	r.Attributes = map[string]string{"location": lb.Location.Name, "algorithm": lb.Algorithm.Type, "services": strings.Join(services, ", "),
		"targets": fmt.Sprint(len(seen)), "created": lb.Created}
	return r
}

// serversOfFirewall lists the servers a firewall is applied to (directly or
// through a label selector), as the servers report it.
func serversOfFirewall(s *snapshot, id int64) []int64 {
	var out []int64
	for _, sv := range s.servers {
		for _, f := range sv.PublicNet.Firewalls {
			if f.ID == id {
				out = append(out, sv.ID)
			}
		}
	}
	return out
}

func ruleList(rules []firewallRule) string {
	parts := make([]string, 0, len(rules))
	for _, r := range rules {
		if r.Direction != "in" {
			continue
		}
		p := r.Protocol
		if r.Port != nil && *r.Port != "" {
			p += "/" + *r.Port
		}
		parts = append(parts, p+" ← "+strings.Join(r.SourceIPs, " "))
	}
	return strings.Join(parts, "; ")
}
