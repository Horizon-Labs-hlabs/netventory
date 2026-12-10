// Package reconcile decides whether observations from different sources
// describe the same system and projects field values from many records into
// one asset. Everything here is pure and deterministic.
package reconcile

import (
	"encoding/hex"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// Identity is the set of identifying keys of a record or an asset.
type Identity struct {
	Serials   []string `json:"serials,omitempty"` // normalised serials and UUIDs (both byte orders)
	MACs      []string `json:"macs,omitempty"`
	FQDNs     []string `json:"fqdns,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	IPs       []string `json:"ips,omitempty"`
	Sources   []string `json:"sources,omitempty"` // connector ids that contributed
}

var junkSerials = map[string]bool{
	"": true, "0": true, "none": true, "null": true, "n/a": true, "na": true, "unknown": true,
	"notspecified": true, "notapplicable": true, "tobefilledbyoem": true, "defaultstring": true,
	"systemserialnumber": true, "0123456789": true, "123456789": true, "chassisserialnumber": true,
	"serialnumber": true, "invalid": true, "notavailable": true, "xxxxxxxxxx": true, "ffffffff": true,
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]`)

// NormalizeSerial returns comparable keys for a serial number or UUID.
// VMware serials ("VMware-42 1a 2b ... 3c-4d ...") are converted to the BIOS
// UUID they encode; UUIDs are emitted in RFC and SMBIOS (byte-swapped) order
// because Linux, hypervisors and agents disagree on the byte order.
func NormalizeSerial(s string) []string {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(s, "vmware-") {
		h := nonAlnum.ReplaceAllString(strings.TrimPrefix(s, "vmware-"), "")
		if len(h) == 32 {
			return uuidKeys(h)
		}
	}
	compact := nonAlnum.ReplaceAllString(s, "")
	if junkSerials[compact] || len(compact) < 4 || strings.Trim(compact, "0") == "" {
		return nil
	}
	if len(compact) == 32 && isHex(compact) && strings.Count(s, "-") == 4 {
		return uuidKeys(compact)
	}
	return []string{"s:" + compact}
}

func isHex(s string) bool { _, err := hex.DecodeString(s); return err == nil }

func uuidKeys(h string) []string {
	if strings.Trim(h, "0") == "" || strings.Trim(h, "f") == "" {
		return nil
	}
	b, _ := hex.DecodeString(h)
	sw := slices.Clone(b)
	slices.Reverse(sw[0:4])
	slices.Reverse(sw[4:6])
	slices.Reverse(sw[6:8])
	return []string{"u:" + hex.EncodeToString(b), "u:" + hex.EncodeToString(sw)}
}

var ignoredIfPrefixes = []string{"lo", "docker", "veth", "br-", "virbr", "cni", "flannel", "cali", "vxlan", "tun", "tap", "kube", "cilium", "wg", "zt", "tailscale", "fwbr", "fwpr", "fwln", "vmnet"}

// UsefulMAC filters MACs that cannot identify hardware.
func NormalizeMAC(mac, ifName string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) != 6 {
		return ""
	}
	n := strings.ToLower(ifName)
	for _, p := range ignoredIfPrefixes {
		if strings.HasPrefix(n, p) {
			return ""
		}
	}
	if hw[0]&1 == 1 { // multicast/broadcast
		return ""
	}
	s := hw.String()
	if s == "00:00:00:00:00:00" || strings.HasPrefix(s, "02:42:") { // docker default
		return ""
	}
	return s
}

var hostClean = regexp.MustCompile(`[^a-z0-9-]`)

// NormalizeHost returns the lower-case short host name.
func NormalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.IndexByte(h, '.'); i > 0 {
		if _, err := netip.ParseAddr(h); err == nil {
			return "" // an IP is not a hostname
		}
		h = h[:i]
	}
	h = hostClean.ReplaceAllString(h, "")
	if h == "localhost" || h == "" {
		return ""
	}
	return h
}

func NormalizeFQDN(f string) string {
	f = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(f)), ".")
	if !strings.Contains(f, ".") || strings.HasSuffix(f, ".localdomain") || strings.HasSuffix(f, ".local") {
		return ""
	}
	if _, err := netip.ParseAddr(f); err == nil {
		return ""
	}
	return f
}

func NormalizeIP(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return ""
	}
	return a.Unmap().String()
}

// Logical reports whether a type describes a logical object (application,
// cluster) rather than a machine. Logical objects only match each other by
// name, never by hardware or network keys.
func Logical(typ string) bool { return typ == "application" || typ == "cluster" }

// FromRecord derives identity keys from a source record.
func FromRecord(r connector.Record, connectorID string) Identity {
	var id Identity
	if connectorID != "" {
		id.Sources = []string{connectorID}
	}
	if Logical(r.Type) {
		if n := strings.ToLower(strings.TrimSpace(r.Name)); n != "" {
			id.Hostnames = []string{r.Type + ":" + n}
		}
		return id.dedupe()
	}
	id.Serials = append(id.Serials, NormalizeSerial(r.Serial)...)
	if r.BIOSUUID != "" {
		h := nonAlnum.ReplaceAllString(strings.ToLower(r.BIOSUUID), "")
		if len(h) == 32 {
			id.Serials = append(id.Serials, uuidKeys(h)...)
		}
	}
	for _, it := range r.Interfaces {
		if m := NormalizeMAC(it.MAC, it.Name); m != "" {
			id.MACs = append(id.MACs, m)
		}
		for _, ip := range it.IPs {
			if n := NormalizeIP(ip); n != "" {
				id.IPs = append(id.IPs, n)
			}
		}
	}
	for _, ip := range r.IPs {
		if n := NormalizeIP(ip); n != "" {
			id.IPs = append(id.IPs, n)
		}
	}
	if f := NormalizeFQDN(r.FQDN); f != "" {
		id.FQDNs = append(id.FQDNs, f)
	}
	if f := NormalizeFQDN(r.Hostname); f != "" {
		id.FQDNs = append(id.FQDNs, f)
	}
	for _, h := range []string{r.Hostname, r.FQDN} {
		if n := NormalizeHost(h); n != "" {
			id.Hostnames = append(id.Hostnames, n)
		}
	}
	if len(id.Hostnames) == 0 {
		if n := NormalizeHost(r.Name); n != "" {
			id.Hostnames = append(id.Hostnames, n)
		}
	}
	return id.dedupe()
}

// Union merges identities.
func Union(ids ...Identity) Identity {
	var out Identity
	for _, i := range ids {
		out.Serials = append(out.Serials, i.Serials...)
		out.MACs = append(out.MACs, i.MACs...)
		out.FQDNs = append(out.FQDNs, i.FQDNs...)
		out.Hostnames = append(out.Hostnames, i.Hostnames...)
		out.IPs = append(out.IPs, i.IPs...)
		out.Sources = append(out.Sources, i.Sources...)
	}
	return out.dedupe()
}

func (i Identity) dedupe() Identity {
	u := func(s []string) []string { slices.Sort(s); return slices.Compact(s) }
	i.Serials, i.MACs, i.FQDNs, i.Hostnames, i.IPs, i.Sources = u(i.Serials), u(i.MACs), u(i.FQDNs), u(i.Hostnames), u(i.IPs), u(i.Sources)
	return i
}

// Keys returns all lookup keys usable for candidate search.
func (i Identity) Keys() []string {
	var k []string
	k = append(k, i.Serials...)
	for _, m := range i.MACs {
		k = append(k, "m:"+m)
	}
	for _, f := range i.FQDNs {
		k = append(k, "f:"+f)
	}
	for _, h := range i.Hostnames {
		k = append(k, "h:"+h)
	}
	for _, ip := range i.IPs {
		k = append(k, "i:"+ip)
	}
	return k
}

type Decision int

const (
	None Decision = iota
	Suggest
	Auto
)

// Reason codes are translated in the UI.
const (
	ReasonSerial         = "serial_match"
	ReasonMAC            = "mac_match"
	ReasonFQDN           = "fqdn_match"
	ReasonHostname       = "hostname_match"
	ReasonIP             = "ip_match"
	ReasonSerialConflict = "serial_conflict"
	ReasonSameSource     = "same_source"
)

type Result struct {
	Decision Decision `json:"-"`
	Score    int      `json:"score"`
	Reasons  []string `json:"reasons"`
	Conflict bool     `json:"conflict"`
}

func overlap(a, b []string) bool {
	for _, x := range a {
		if _, ok := slices.BinarySearch(b, x); ok {
			return true
		}
	}
	return false
}

// Compare decides whether a and b describe the same system.
//
//	strong match (serial/UUID or MAC) without serial conflict -> Auto
//	two medium matches (FQDN, hostname, IP) without conflict  -> Auto
//	one medium match, or any match with serial conflict       -> Suggest
//	both sides contain the same source                        -> at most Suggest
func Compare(a, b Identity) Result {
	a, b = a.dedupe(), b.dedupe()
	var r Result
	strong, medium := 0, 0
	if overlap(a.Serials, b.Serials) {
		strong++
		r.Score += 60
		r.Reasons = append(r.Reasons, ReasonSerial)
	} else if len(a.Serials) > 0 && len(b.Serials) > 0 {
		r.Conflict = true
		r.Score -= 50
		r.Reasons = append(r.Reasons, ReasonSerialConflict)
	}
	if overlap(a.MACs, b.MACs) {
		strong++
		r.Score += 50
		r.Reasons = append(r.Reasons, ReasonMAC)
	}
	if overlap(a.FQDNs, b.FQDNs) {
		medium += 2
		r.Score += 35
		r.Reasons = append(r.Reasons, ReasonFQDN)
	} else if overlap(a.Hostnames, b.Hostnames) {
		medium++
		r.Score += 20
		r.Reasons = append(r.Reasons, ReasonHostname)
	}
	if overlap(a.IPs, b.IPs) {
		medium++
		r.Score += 15
		r.Reasons = append(r.Reasons, ReasonIP)
	}
	r.Score = max(0, min(100, r.Score))
	switch {
	case r.Conflict:
		if strong+medium > 0 {
			r.Decision = Suggest
		}
	case strong > 0 || medium >= 2:
		r.Decision = Auto
	case medium == 1:
		r.Decision = Suggest
	}
	if r.Decision == Auto && overlap(a.Sources, b.Sources) {
		r.Decision = Suggest
		r.Reasons = append(r.Reasons, ReasonSameSource)
	}
	return r
}

// ---------------------------------------------------------- projection

// Fields that sources may fill in an asset.
var ProjectedFields = []string{"name", "type", "hostname", "fqdn", "vendor", "model", "serial", "os", "os_version", "environment", "url"}

// DefaultPriorities: which source kind wins per field ("*" = fallback).
var DefaultPriorities = map[string][]string{
	"*":          {"vcenter", "proxmox", "wazuh", "checkmk", "rancher", "hetzner"},
	"os":         {"wazuh", "vcenter", "proxmox", "checkmk", "hetzner"},
	"os_version": {"wazuh", "vcenter", "proxmox", "checkmk", "hetzner"},
	"serial":     {"wazuh", "vcenter", "proxmox", "checkmk"},
}

type SourcedRecord struct {
	Kind   string
	Record connector.Record
}

func FieldValue(r connector.Record, f string) string {
	switch f {
	case "name":
		return r.Name
	case "type":
		return r.Type
	case "hostname":
		return r.Hostname
	case "fqdn":
		return r.FQDN
	case "vendor":
		return r.Vendor
	case "model":
		return r.Model
	case "serial":
		return r.Serial
	case "os":
		return r.OS
	case "os_version":
		return r.OSVersion
	case "environment":
		return r.Environment
	case "url":
		return r.AppURL
	}
	return ""
}

// Project returns the new values for unlocked fields. Fields no source
// provides keep their current (manual) value.
func Project(recs []SourcedRecord, prio map[string][]string, locked []string, current map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range current {
		out[k] = v
	}
	for _, f := range ProjectedFields {
		if slices.Contains(locked, f) {
			continue
		}
		order := prio[f]
		if order == nil {
			order = prio["*"]
		}
		if order == nil {
			order = DefaultPriorities["*"]
		}
		rank := func(kind string) int {
			if i := slices.Index(order, kind); i >= 0 {
				return i
			}
			return len(order)
		}
		best, bestRank := "", 1<<30
		for _, r := range recs {
			v := strings.TrimSpace(FieldValue(r.Record, f))
			if v == "" || (f == "type" && v == "other") {
				continue
			}
			if rk := rank(r.Kind); rk < bestRank {
				best, bestRank = v, rk
			}
		}
		if best != "" {
			out[f] = best
		}
	}
	return out
}
