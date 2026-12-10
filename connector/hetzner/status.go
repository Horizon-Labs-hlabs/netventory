package hetzner

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// Finding codes. The dashboard lists every code as its own entry.
const (
	FindNoFirewall      = "hz_no_firewall"
	FindOpenAdminPort   = "hz_fw_open_admin"
	FindOpenPort        = "hz_fw_open_other"
	FindFirewallPending = "hz_fw_pending"
	FindFirewallUnused  = "hz_fw_unused"
	FindServerOff       = "hz_server_off"
	FindRescue          = "hz_rescue"
	FindNoBackup        = "hz_no_backup"
	FindNoProtection    = "hz_no_delete_protection"
	FindDeprecated      = "hz_deprecated"
	FindTraffic         = "hz_traffic"
	FindVolumeDetached  = "hz_volume_detached"
	FindIPUnassigned    = "hz_ip_unassigned"
	FindSnapshotOrphan  = "hz_snapshot_orphan"
	FindCertExpiring    = "hz_cert_expiring"
	FindCertExpired     = "hz_cert_expired"
	FindLBUnhealthy     = "hz_lb_unhealthy"
	FindBucketPublic    = "hz_bucket_public"
)

// FindingSeverity is the severity of each code.
var FindingSeverity = map[string]string{
	FindNoFirewall: "crit", FindOpenAdminPort: "crit", FindCertExpired: "crit", FindLBUnhealthy: "crit", FindBucketPublic: "crit",
	FindServerOff: "warn", FindRescue: "warn", FindFirewallPending: "warn", FindVolumeDetached: "warn", FindIPUnassigned: "warn",
	FindDeprecated: "warn", FindTraffic: "warn", FindCertExpiring: "warn", FindSnapshotOrphan: "warn",
	FindNoBackup: "info", FindNoProtection: "info", FindFirewallUnused: "info", FindOpenPort: "info",
}

// adminPorts are remote administration and database ports that must never
// be reachable from the whole internet.
var adminPorts = map[int]string{
	22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL", 1521: "Oracle", 2375: "Docker", 2376: "Docker",
	2379: "etcd", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 9200: "Elasticsearch",
	10250: "Kubelet", 11211: "Memcached", 27017: "MongoDB",
}

const (
	trafficWarnPct = 80
	certWarnDays   = 21
)

func finding(code, msg string) connector.Finding {
	return connector.Finding{Code: code, Severity: FindingSeverity[code], Message: msg}
}

// worldOpen reports whether the source list contains the whole IPv4 or IPv6
// internet.
func worldOpen(src []string) bool {
	for _, s := range src {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil && p.Bits() == 0 {
			return true
		}
	}
	return false
}

// portRange parses "22", "1000-2000" or "" / nil (every port).
func portRange(p *string) (lo, hi int, ok bool) {
	if p == nil || *p == "" || *p == "any" {
		return 1, 65535, true
	}
	a, b, isRange := strings.Cut(*p, "-")
	l, err1 := strconv.Atoi(strings.TrimSpace(a))
	h := l
	var err2 error
	if isRange {
		h, err2 = strconv.Atoi(strings.TrimSpace(b))
	}
	if err1 != nil || err2 != nil || l < 1 || h < l {
		return 0, 0, false
	}
	return l, h, true
}

// openRules checks the inbound rules of a firewall that allow the whole
// internet: admin lists the exposed administration ports, other the rest.
func openRules(f firewall) (admin, other []string) {
	for _, r := range f.Rules {
		if r.Direction != "in" || (r.Protocol != "tcp" && r.Protocol != "udp") || !worldOpen(r.SourceIPs) {
			continue
		}
		lo, hi, ok := portRange(r.Port)
		if !ok {
			continue
		}
		label := r.Protocol + "/" + strconv.Itoa(lo)
		if hi != lo {
			label = fmt.Sprintf("%s/%d-%d", r.Protocol, lo, hi)
		}
		var hits []string
		if r.Protocol == "tcp" {
			for port, name := range adminPorts {
				if port >= lo && port <= hi {
					hits = append(hits, fmt.Sprintf("%s %d", name, port))
				}
			}
		}
		if len(hits) > 0 {
			slices.Sort(hits)
			if hi-lo > 20 {
				admin = append(admin, label)
			} else {
				admin = append(admin, strings.Join(hits, ", "))
			}
		} else {
			other = append(other, label)
		}
	}
	return admin, other
}

func (c *Client) Status(ctx context.Context) ([]connector.Status, error) {
	s, err := c.snapshot(ctx, false)
	if err != nil {
		return nil, err
	}
	if c.s3 != nil {
		s.buckets = c.bucketExposure(ctx)
	}
	return c.statuses(s, time.Now()), nil
}

func newStatus(ext, state, summary string, details map[string]any) connector.Status {
	if details == nil {
		details = map[string]any{}
	}
	return connector.Status{ExternalID: ext, State: state, Summary: summary, Details: details}
}

// withFindings raises the state to the worst finding (info never counts)
// and leads the summary with the findings that do.
func withFindings(st connector.Status, fs []connector.Finding) connector.Status {
	if len(fs) == 0 {
		return st
	}
	st.Details["findings"] = fs
	rank := map[string]int{"off": 0, "ok": 1, "unknown": 2, "warn": 3, "crit": 4}
	var msgs []string
	for _, f := range fs {
		if f.Severity == "info" {
			continue
		}
		msgs = append(msgs, f.Message)
		if rank[f.Severity] > rank[st.State] {
			st.State = f.Severity
		}
	}
	if len(msgs) > 0 {
		st.Summary = strings.Join(msgs, " · ")
	}
	return st
}

func (c *Client) statuses(s *snapshot, now time.Time) []connector.Status {
	var out []connector.Status
	fws := map[int64]firewall{}
	for _, f := range s.firewalls {
		fws[f.ID] = f
	}
	serverIDs := map[int64]bool{}
	for _, sv := range s.servers {
		serverIDs[sv.ID] = true
		out = append(out, serverStatus(sv, fws))
	}
	if c.include["volumes"] {
		for _, v := range s.volumes {
			st := newStatus(volumeExt(v.ID), "ok", v.Status, map[string]any{"status": v.Status})
			var fs []connector.Finding
			if v.serverID() == 0 {
				st.Summary = "not attached"
				fs = append(fs, finding(FindVolumeDetached, "volume is not attached to a server but is billed"))
			}
			out = append(out, withFindings(st, fs))
		}
	}
	if c.include["load_balancers"] {
		for _, lb := range s.lbs {
			out = append(out, lbStatus(lb))
		}
	}
	if c.include["firewalls"] {
		for _, f := range s.firewalls {
			n := len(serversOfFirewall(s, f.ID))
			st := newStatus(firewallExt(f.ID), "ok", fmt.Sprintf("%d rule(s), %d server(s)", len(f.Rules), n), map[string]any{"rules": len(f.Rules), "servers": n})
			var fs []connector.Finding
			admin, other := openRules(f)
			if len(admin) > 0 {
				fs = append(fs, finding(FindOpenAdminPort, "open to the internet: "+strings.Join(admin, "; ")))
			}
			if len(other) > 0 {
				fs = append(fs, finding(FindOpenPort, "open to the internet: "+strings.Join(other, ", ")))
			}
			if n == 0 {
				fs = append(fs, finding(FindFirewallUnused, "not applied to any server"))
			}
			// An unused firewall exposes nothing.
			if n == 0 {
				for i := range fs {
					if fs[i].Code == FindOpenAdminPort {
						fs[i].Severity = "info"
					}
				}
			}
			out = append(out, withFindings(st, fs))
		}
	}
	if c.include["networks"] {
		for _, n := range s.networks {
			out = append(out, newStatus(networkExt(n.ID), "ok", fmt.Sprintf("%d subnet(s), %d server(s)", len(n.Subnets), len(n.Servers)),
				map[string]any{"subnets": len(n.Subnets), "servers": len(n.Servers)}))
		}
	}
	if c.include["ips"] {
		for _, ip := range s.primaryIPs {
			if ip.AssigneeID != nil && *ip.AssigneeID != 0 {
				continue
			}
			st := newStatus(fmt.Sprintf("primary_ip/%d", ip.ID), "ok", "unassigned", nil)
			out = append(out, withFindings(st, []connector.Finding{finding(FindIPUnassigned, "primary IP "+ip.IP+" is not assigned but is billed")}))
		}
		for _, ip := range s.floatingIPs {
			if ip.Server != nil && serverIDs[*ip.Server] {
				continue
			}
			st := newStatus(fmt.Sprintf("floating_ip/%d", ip.ID), "ok", "unassigned", nil)
			out = append(out, withFindings(st, []connector.Finding{finding(FindIPUnassigned, "floating IP "+ip.IP+" is not assigned but is billed")}))
		}
	}
	if c.include["certificates"] {
		for _, ct := range s.certs {
			out = append(out, certStatus(ct, now))
		}
	}
	if c.include["snapshots"] {
		for _, im := range s.images {
			if im.CreatedFrom != nil && serverIDs[im.CreatedFrom.ID] {
				continue
			}
			st := newStatus(fmt.Sprintf("snapshot/%d", im.ID), "ok", "snapshot", nil)
			var fs []connector.Finding
			if im.CreatedFrom != nil {
				fs = append(fs, finding(FindSnapshotOrphan, "snapshot of deleted server "+im.CreatedFrom.Name+" is still billed"))
			}
			out = append(out, withFindings(st, fs))
		}
	}
	if c.include["storage_boxes"] {
		for _, b := range s.boxes {
			state := "ok"
			if b.Status != "active" {
				state = "warn"
			}
			st := newStatus(fmt.Sprintf("storage_box/%d", b.ID), state, b.Status, map[string]any{"status": b.Status, "used_bytes": b.Stats.Size, "size_bytes": b.Type.Size})
			var fs []connector.Finding
			if !b.Protection.Delete {
				fs = append(fs, finding(FindNoProtection, "delete protection is off"))
			}
			out = append(out, withFindings(st, fs))
		}
	}
	for _, b := range s.buckets {
		st := newStatus("bucket/"+b.Location+"/"+b.Name, "ok", "private", nil)
		var fs []connector.Finding
		switch {
		case b.Public:
			st.Summary = "public"
			fs = append(fs, finding(FindBucketPublic, "bucket is readable by anyone: "+b.PublicReason))
		case b.CheckError != "":
			st.State, st.Summary = "unknown", "access check failed: "+b.CheckError
		}
		out = append(out, withFindings(st, fs))
	}
	return out
}

func serverStatus(sv server, fws map[int64]firewall) connector.Status {
	st := newStatus(serverExt(sv.ID), "ok", sv.Status, map[string]any{"status": sv.Status})
	switch sv.Status {
	case "running":
	case "off":
		st.State = "off"
	case "deleting":
		st.State = "off"
	default: // initializing, starting, stopping, migrating, rebuilding, unknown
		st.State = "warn"
	}
	var fs []connector.Finding
	public := (sv.PublicNet.IPv4 != nil && sv.PublicNet.IPv4.IP != "") || (sv.PublicNet.IPv6 != nil && sv.PublicNet.IPv6.IP != "")
	applied := 0
	var admin, other, names []string
	for _, f := range sv.PublicNet.Firewalls {
		if f.Status == "applied" {
			applied++
		} else {
			fs = append(fs, finding(FindFirewallPending, fmt.Sprintf("firewall %s is %s", fws[f.ID].Name, f.Status)))
		}
		names = append(names, fws[f.ID].Name)
		a, o := openRules(fws[f.ID])
		for _, x := range a {
			admin = append(admin, x+" ("+fws[f.ID].Name+")")
		}
		other = append(other, o...)
	}
	st.Details["firewalls"] = names
	if public && len(sv.PublicNet.Firewalls) == 0 {
		fs = append(fs, finding(FindNoFirewall, "public server without firewall"))
	}
	if len(admin) > 0 {
		fs = append(fs, finding(FindOpenAdminPort, "open to the internet: "+strings.Join(admin, "; ")))
	}
	if len(other) > 0 {
		slices.Sort(other)
		fs = append(fs, finding(FindOpenPort, "open to the internet: "+strings.Join(slices.Compact(other), ", ")))
	}
	if sv.Status == "off" {
		fs = append(fs, finding(FindServerOff, "server is switched off but still billed"))
	}
	if sv.RescueEnabled {
		fs = append(fs, finding(FindRescue, "rescue system is enabled"))
	}
	if sv.BackupWindow == nil {
		fs = append(fs, finding(FindNoBackup, "backups are off"))
	}
	if !sv.Protection.Delete {
		fs = append(fs, finding(FindNoProtection, "delete protection is off"))
	}
	if d := serverTypeDeprecation(sv); d != nil {
		fs = append(fs, finding(FindDeprecated, "server type "+sv.ServerType.Name+" is deprecated (unavailable after "+dateOnly(d.UnavailableAfter)+")"))
	}
	if sv.Image != nil && sv.Image.Deprecation != nil && sv.Image.Type == "system" {
		fs = append(fs, finding(FindDeprecated, "image "+sv.Image.Description+" is deprecated"))
	}
	if sv.OutgoingTraffic != nil && sv.IncludedTraffic > 0 {
		pct := float64(*sv.OutgoingTraffic) * 100 / float64(sv.IncludedTraffic)
		st.Details["traffic_pct"] = pct
		if pct >= trafficWarnPct {
			fs = append(fs, finding(FindTraffic, fmt.Sprintf("%.0f %% of the included traffic used", pct)))
		}
	}
	return withFindings(st, fs)
}

func serverTypeDeprecation(sv server) deprecation {
	for _, l := range sv.ServerType.Locations {
		if l.Name == sv.Location.Name && l.Deprecation != nil {
			return l.Deprecation
		}
	}
	return sv.ServerType.Deprecation
}

func dateOnly(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

func lbStatus(lb loadBalancer) connector.Status {
	st := newStatus(lbExt(lb.ID), "ok", "", nil)
	total, healthy := 0, 0
	var bad []string
	var walk func([]lbTarget)
	walk = func(ts []lbTarget) {
		for _, t := range ts {
			if len(t.Targets) > 0 {
				walk(t.Targets)
				continue
			}
			if len(t.HealthStatus) == 0 {
				continue
			}
			total++
			ok := true
			for _, h := range t.HealthStatus {
				if h.Status != "healthy" {
					ok = false
				}
			}
			if ok {
				healthy++
			} else if t.Server != nil {
				bad = append(bad, fmt.Sprintf("server %d", t.Server.ID))
			} else if t.IP != nil {
				bad = append(bad, t.IP.IP)
			}
		}
	}
	walk(lb.Targets)
	st.Summary = fmt.Sprintf("%d/%d targets healthy", healthy, total)
	st.Details["targets"], st.Details["healthy"] = total, healthy
	var fs []connector.Finding
	if healthy < total {
		fs = append(fs, finding(FindLBUnhealthy, fmt.Sprintf("%d of %d targets unhealthy", total-healthy, total)))
		if healthy > 0 {
			fs[0].Severity = "warn"
		}
	}
	if total == 0 {
		st.State = "warn"
		st.Summary = "no targets"
	}
	return withFindings(st, fs)
}

func certStatus(ct certificate, now time.Time) connector.Status {
	st := newStatus(fmt.Sprintf("certificate/%d", ct.ID), "ok", "valid until "+dateOnly(ct.NotValidAfter), map[string]any{"not_valid_after": ct.NotValidAfter})
	var fs []connector.Finding
	if t, err := time.Parse(time.RFC3339, ct.NotValidAfter); err == nil {
		days := int(t.Sub(now).Hours() / 24)
		st.Details["days_left"] = days
		switch {
		case t.Before(now):
			fs = append(fs, finding(FindCertExpired, "certificate expired on "+dateOnly(ct.NotValidAfter)))
		case days < certWarnDays:
			fs = append(fs, finding(FindCertExpiring, fmt.Sprintf("certificate expires in %d day(s)", days)))
		}
	}
	if ct.Status != nil && (ct.Status.Issuance == "failed" || ct.Status.Renewal == "failed") {
		st.State = "warn"
		st.Summary = "issuance or renewal failed"
	}
	return withFindings(st, fs)
}
