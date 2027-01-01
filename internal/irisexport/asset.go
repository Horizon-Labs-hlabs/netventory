package irisexport

import (
	"fmt"
	"slices"
	"strings"

	"netventory/internal/iris"
)

// Asset is what the export reads of a Netventory asset.
type Asset struct {
	ID, Name, Type, Status         string
	Hostname, FQDN                 string
	Vendor, Model, Serial          string
	OS, OSVersion                  string
	Owner, Criticality, Site       string
	Environment                    string
	Tags, IPs, DNS                 []string
	Critical, High, Medium, Lowest int // open vulnerabilities
}

const (
	maxName  = 400 // IRIS allows 512; leaves room for a suffix
	maxIPs   = 64
	maxNames = 50
)

// Fields of an IRIS entry the export fills.
const (
	fName        = "name"
	fIP          = "ip"
	fDomain      = "domain"
	fOwner       = "owner"
	fLocation    = "location"
	fCriticality = "criticality"
	fEnvironment = "environment"
	fTags        = "tags"
	fDescription = "description"
	fActive      = "is_active"
)

// scalarFields are merged as a whole, list fields entry by entry.
var (
	scalarFields = []string{fName, fDomain, fOwner, fLocation, fCriticality, fEnvironment}
	listFields   = []string{fIP, fTags}
)

func remoteField(a *iris.Asset, f string) string {
	switch f {
	case fName:
		return a.Name
	case fIP:
		return a.IP
	case fDomain:
		return a.Domain
	case fOwner:
		return a.Owner
	case fLocation:
		return a.Location
	case fCriticality:
		return unknownEmpty(a.Criticality)
	case fEnvironment:
		return unknownEmpty(a.Environment)
	case fTags:
		return a.Tags
	case fDescription:
		return a.Description
	}
	return ""
}

func unknownEmpty(s string) string {
	if s == "unknown" {
		return ""
	}
	return s
}

// environments maps the free text of Netventory to the values of IRIS.
func environment(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case s == "":
		return ""
	case s == "dr" || strings.HasPrefix(s, "disaster"):
		return "dr"
	case strings.HasPrefix(s, "prod") || s == "live":
		return "production"
	case strings.HasPrefix(s, "stag") || strings.HasPrefix(s, "preprod") || strings.HasPrefix(s, "pre-prod"):
		return "staging"
	case strings.HasPrefix(s, "dev") || strings.HasPrefix(s, "entw"):
		return "development"
	case strings.HasPrefix(s, "test") || s == "qa" || s == "uat":
		return "test"
	}
	return ""
}

// fields returns the values for IRIS, without name, description and state.
func (a *Asset) fields() map[string]string {
	ips := a.IPs
	if len(ips) > maxIPs {
		ips = ips[:maxIPs]
	}
	var tags []string
	for _, t := range a.Tags {
		if t = cleanTag(t); t != "" && !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	domain := clean(a.FQDN, 255)
	if domain == "" && len(a.DNS) > 0 {
		domain = clean(a.DNS[0], 255)
	}
	return map[string]string{
		fIP: strings.Join(ips, ", "), fDomain: domain, fOwner: cleanText(a.Owner, 200), fLocation: cleanText(a.Site, 250),
		fCriticality: a.Criticality, fEnvironment: environment(a.Environment), fTags: strings.Join(tags, ","),
	}
}

// block renders the managed part of the description. It must only change
// when the asset changes, so there are no dates in it.
func (a *Asset) block(baseURL string, minSeverity string, maxFindings int) string {
	var b strings.Builder
	line := func(label string, parts ...string) {
		var p []string
		for _, s := range parts {
			if s = cleanText(s, 200); s != "" {
				p = append(p, s)
			}
		}
		if len(p) > 0 {
			fmt.Fprintf(&b, "%s: %s\n", label, strings.Join(p, " "))
		}
	}
	b.WriteString(blockStart + "\n")
	line("Type", strings.ReplaceAll(a.Type, "_", " "))
	if a.Status != "active" {
		line("Status", a.Status)
	}
	line("Operating system", a.OS, a.OSVersion)
	line("Hardware", a.Vendor, a.Model)
	line("Serial number", a.Serial)
	line("Host name", a.Hostname)
	line("Environment", a.Environment)
	if names := a.DNS; len(names) > 0 {
		more := ""
		if len(names) > maxNames {
			names, more = names[:maxNames], fmt.Sprintf(" and %d more", len(names)-maxNames)
		}
		fmt.Fprintf(&b, "DNS names: %s%s\n", clean(strings.Join(names, ", "), 4000), more)
	}
	if len(a.IPs) > maxIPs {
		fmt.Fprintf(&b, "IP addresses: %d, the first %d are listed\n", len(a.IPs), maxIPs)
	}
	fmt.Fprintf(&b, "Open vulnerabilities: %d critical, %d high, %d medium, %d low\n", a.Critical, a.High, a.Medium, a.Lowest)
	if n := a.openFrom(minSeverity); maxFindings > 0 && n > maxFindings {
		fmt.Fprintf(&b, "Only the %d most severe are listed as findings.\n", maxFindings)
	}
	if baseURL != "" {
		fmt.Fprintf(&b, "Details: %s/assets/%s\n", strings.TrimRight(baseURL, "/"), a.ID)
	}
	fmt.Fprintf(&b, "Netventory ID: %s\n", a.ID)
	b.WriteString(blockEnd)
	return b.String()
}

// openFrom counts the open vulnerabilities from a severity on.
func (a *Asset) openFrom(minSeverity string) int {
	n, r := a.Critical, sevRank(minSeverity)
	if r <= sevRank("high") {
		n += a.High
	}
	if r <= sevRank("medium") {
		n += a.Medium
	}
	if r <= sevRank("low") {
		n += a.Lowest
	}
	return n
}

// autoType names the IRIS asset type for an asset, "" if none fits. The
// names are those IRIS ships.
func autoType(a *Asset) string {
	os := strings.ToLower(a.OS + " " + a.OSVersion)
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(os, w) })
	}
	windows := has("windows", "microsoft")
	linux := has("linux", "debian", "ubuntu", "proxmox", "red hat", "rhel", "centos", "rocky", "alma", "fedora", "suse", "alpine", "talos", "flatcar", "raspbian", "nixos")
	switch a.Type {
	case "firewall":
		return "Firewall"
	case "router":
		return "Router"
	case "switch":
		return "Switch"
	case "phone":
		switch {
		case has("android"):
			return "Phone - Android"
		case has("ios", "iphone"):
			return "Phone - IOS"
		}
	case "server", "vm", "hypervisor", "client":
		desktop := a.Type == "client"
		switch {
		case has("macos", "mac os", "darwin"):
			return "Mac - Computer"
		case windows && (desktop || has("windows 10", "windows 11", "windows 7", "windows 8")) && !has("server"):
			return "Windows - Computer"
		case windows:
			return "Windows - Server"
		case linux && desktop:
			return "Linux - Computer"
		case linux:
			return "Linux - Server"
		}
	}
	return ""
}

// typeResolver chooses IRIS asset types.
type typeResolver struct {
	byName map[string]int64
	known  map[int64]bool
	opt    Options
}

func newTypeResolver(types []iris.AssetType, opt Options) (*typeResolver, error) {
	t := &typeResolver{byName: map[string]int64{}, known: map[int64]bool{}, opt: opt}
	for _, x := range types {
		t.byName[strings.ToLower(x.Name)] = x.ID
		t.known[x.ID] = true
	}
	if !t.known[opt.FallbackType] {
		return nil, fmt.Errorf("the fallback asset type (%d) does not exist in IRIS", opt.FallbackType)
	}
	return t, nil
}

// resolve returns the type and whether it is only the fallback.
func (t *typeResolver) resolve(a *Asset) (id int64, fallback bool) {
	if id := t.opt.TypeMap[a.Type]; t.known[id] {
		return id, false
	}
	if id, ok := t.byName[strings.ToLower(autoType(a))]; ok {
		return id, false
	}
	return t.opt.FallbackType, true
}
