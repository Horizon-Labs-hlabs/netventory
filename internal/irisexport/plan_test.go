package irisexport

import (
	"slices"
	"strings"
	"testing"

	"netventory/internal/iris"
)

var testTypes = []iris.AssetType{{ID: 1, Name: "Account"}, {ID: 2, Name: "Firewall"}, {ID: 3, Name: "Linux - Server"}, {ID: 4, Name: "Windows - Server"}}

func testPlanner(t *testing.T, change func(*Options)) *planner {
	t.Helper()
	o := DefaultOptions()
	o.FallbackType = 1
	if change != nil {
		change(&o)
	}
	r, err := newTypeResolver(testTypes, o)
	if err != nil {
		t.Fatal(err)
	}
	return &planner{types: r, opt: o, baseURL: "https://nv.example.com"}
}

func id(n string) string { return "00000000-0000-7000-8000-00000000000" + n }

func host(n, name string) *Asset {
	return &Asset{ID: id(n), Name: name, Type: "server", Status: "active", OS: "Debian", Criticality: "medium"}
}

func TestPlanNames(t *testing.T) {
	p := testPlanner(t, nil)
	web := host("2", "WEB")
	web.Type = "application"
	acts := p.plan([]*Asset{host("1", "web"), web, host("3", "Web"), host("4", "db"), host("5", "gone")}, map[string]*link{}, []*iris.Asset{
		{ID: 10, Name: "DB", TypeID: 4, Active: true, Owner: "analyst"}, // other type, name is unambiguous
		{ID: 11, Name: "web", TypeID: 3, Active: true},
	})
	got := map[string]string{}
	for _, a := range acts {
		got[a.Asset.ID[35:]] = a.Kind + " " + a.Sent[fName]
	}
	want := map[string]string{"1": "link web", "2": "create WEB", "3": "create Web (nv-00000003)", "4": "link db", "5": "create gone"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("asset %s: %q, want %q", k, got[k], v)
		}
	}
	for _, a := range acts {
		if a.Asset.Name == "db" {
			if _, ok := a.Write[fName]; ok {
				t.Error("only the case differs: the name must stay")
			}
			if a.Remote.ID != 10 {
				t.Error("linked to the wrong entry")
			}
		}
	}
}

func TestPlanKeepsAnalystValues(t *testing.T) {
	p := testPlanner(t, nil)
	a := host("1", "srv")
	a.Owner, a.Site, a.Tags, a.IPs, a.Criticality = "Team B", "Berlin", []string{"prod", "new"}, []string{"192.0.2.1", "192.0.2.3"}, "high"
	l := &link{AssetID: a.ID, RemoteID: 7, TargetType: 3, Sent: map[string]string{fName: "srv", fOwner: "Team A", fLocation: "Bonn", fTags: "prod,old,cut", fIP: "192.0.2.1, 192.0.2.2",
		fCriticality: "medium", fDescription: "1", fActive: "true"}}
	r := &iris.Asset{ID: 7, Name: "srv", TypeID: 3, Active: true, Owner: "Team A", Location: "Cologne", Tags: "prod,old,seen-in-case", IP: "192.0.2.1, 192.0.2.2, 198.51.100.9",
		Criticality: "critical", Description: "Notes of an analyst\r\n\r\n" + blockStart + "\nold\n" + blockEnd + "\nmore notes"}
	acts := p.plan([]*Asset{a}, map[string]*link{a.ID: l}, []*iris.Asset{r})
	if len(acts) != 1 || acts[0].Kind != actUpdate {
		t.Fatalf("%+v", acts)
	}
	w := acts[0].Write
	if w[fOwner] != "Team B" {
		t.Errorf("owner is unchanged in IRIS and must follow: %v", w[fOwner])
	}
	for _, f := range []string{fLocation, fCriticality} {
		if v, ok := w[f]; ok {
			t.Errorf("%s was changed by an analyst, but is written: %v", f, v)
		}
	}
	if !slices.Equal(acts[0].Kept, []string{fLocation, fCriticality}) {
		t.Errorf("kept: %v", acts[0].Kept)
	}
	if w[fTags] != "prod,seen-in-case,new" {
		t.Errorf("tags: %v", w[fTags])
	}
	if w[fIP] != "192.0.2.1, 198.51.100.9, 192.0.2.3" {
		t.Errorf("ip: %v", w[fIP])
	}
	d, _ := w[fDescription].(string)
	if !strings.HasPrefix(d, "Notes of an analyst\n\n"+blockStart) || !strings.HasSuffix(d, blockEnd+"\nmore notes") || strings.Contains(d, "\nold\n") {
		t.Errorf("description: %q", d)
	}

	// A second run right after has nothing to do.
	apply(r, w)
	l.Sent = acts[0].Sent
	if acts = p.plan([]*Asset{a}, map[string]*link{a.ID: l}, []*iris.Asset{r}); acts[0].Kind != actNone {
		t.Errorf("second run writes %v", acts[0].Write)
	}
	// Somebody removed the block: it does not come back.
	r.Description = "only mine"
	if acts = p.plan([]*Asset{a}, map[string]*link{a.ID: l}, []*iris.Asset{r}); acts[0].Kind != actNone {
		t.Errorf("removed block returns: %v", acts[0].Write)
	}
	// An emptied field is handed back to Netventory.
	r.Location = ""
	if acts = p.plan([]*Asset{a}, map[string]*link{a.ID: l}, []*iris.Asset{r}); acts[0].Write[fLocation] != "Berlin" {
		t.Errorf("empty field: %v", acts[0].Write)
	}
}

func apply(r *iris.Asset, w map[string]any) {
	for f, v := range w {
		s, _ := v.(string)
		switch f {
		case fOwner:
			r.Owner = s
		case fTags:
			r.Tags = s
		case fIP:
			r.IP = s
		case fDescription:
			r.Description = s
		case fName:
			r.Name = s
		}
	}
}

func TestPlanActive(t *testing.T) {
	p := testPlanner(t, nil)
	run := func(status, sent string, active bool, desc string) *action {
		a := host("1", "srv")
		a.Status = status
		l := &link{AssetID: a.ID, RemoteID: 7, TargetType: 3, Sent: map[string]string{fName: "srv", fCriticality: "medium", fDescription: "1", fActive: sent}}
		r := &iris.Asset{ID: 7, Name: "srv", TypeID: 3, Criticality: "medium", Active: active, Description: desc}
		acts := p.plan([]*Asset{a}, map[string]*link{a.ID: l}, []*iris.Asset{r})
		if len(acts) == 0 {
			return &action{Kind: "none"}
		}
		return acts[0]
	}
	if a := run("decommissioned", "true", true, ""); a.Kind != actDeactivate || a.Write[fActive] != false || len(a.Write) != 1 {
		t.Errorf("retired: %s %v", a.Kind, a.Write)
	}
	if a := run("decommissioned", "false", true, ""); a.Kind != "none" {
		t.Errorf("switched on again by an analyst: %s %v", a.Kind, a.Write)
	}
	if a := run("active", "false", false, ""); a.Write[fActive] != true {
		t.Errorf("back in service: %v", a.Write)
	}
	if a := run("active", "true", false, ""); a.Write[fActive] != nil || !slices.Contains(a.Kept, fActive) {
		t.Errorf("switched off by an analyst: %v %v", a.Write, a.Kept)
	}
	// Deleted in Netventory.
	acts := p.plan(nil, map[string]*link{id("9"): {AssetID: id("9"), RemoteID: 7, Sent: map[string]string{fActive: "true"}}}, []*iris.Asset{{ID: 7, Name: "x", TypeID: 3, Active: true}})
	if len(acts) != 1 || acts[0].Kind != actDeactivate {
		t.Errorf("deleted: %+v", acts)
	}
	// Retired before it was ever exported: nothing to do.
	a := host("1", "old")
	a.Status = "decommissioned"
	if acts := p.plan([]*Asset{a}, map[string]*link{}, nil); len(acts) != 0 {
		t.Errorf("retired, unknown to IRIS: %+v", acts)
	}
}

func TestPlanTypeChange(t *testing.T) {
	p := testPlanner(t, nil)
	a := host("1", "srv")
	a.OS = "Windows Server 2025"
	l := map[string]*link{a.ID: {AssetID: a.ID, RemoteID: 7, TargetType: 3, Sent: map[string]string{fName: "srv", fActive: "true"}}}
	r := []*iris.Asset{{ID: 7, Name: "srv", TypeID: 3, Active: true}}
	acts := p.plan([]*Asset{a}, l, r)
	if len(acts) != 1 || acts[0].Kind != actReplace || acts[0].Old.ID != 7 || acts[0].Remote != nil || acts[0].Type != 4 || acts[0].Sent[fName] != "srv" {
		t.Fatalf("%+v", acts[0])
	}
	// The source lost the OS for a moment: no new entry with the fallback type.
	a.OS = ""
	if acts = p.plan([]*Asset{a}, l, r); acts[0].Kind == actReplace {
		t.Error("an unknown OS must not replace the entry")
	}
	// An entry taken over with another type stays.
	a.OS = "Debian"
	l[a.ID].TargetType, r[0].TypeID = 3, 4
	if acts = p.plan([]*Asset{a}, l, r); acts[0].Kind == actReplace {
		t.Error("an entry of an analyst must not be replaced")
	}
}

func TestPlanFilters(t *testing.T) {
	p := testPlanner(t, func(o *Options) { o.AssetTypes, o.Tags = []string{"server"}, []string{"prod"} })
	a, b, c := host("1", "a"), host("2", "b"), host("3", "c")
	a.Tags, b.Tags, b.Type = []string{"prod"}, []string{"prod"}, "client"
	if acts := p.plan([]*Asset{a, b, c}, map[string]*link{}, nil); len(acts) != 1 || acts[0].Asset != a {
		t.Errorf("%+v", acts)
	}
}

// After a restored or lost database entries are found by the ID they carry.
func TestPlanFindsOwnEntries(t *testing.T) {
	p := testPlanner(t, nil)
	a := host("1", "srv")
	desc := "renamed by an analyst\n" + a.block("", "high", 100)
	acts := p.plan([]*Asset{a}, map[string]*link{}, []*iris.Asset{{ID: 5, Name: "srv (DMZ)", TypeID: 3, Active: false, Description: desc}})
	if len(acts) != 1 || acts[0].Kind != actLink || acts[0].Remote.ID != 5 || acts[0].Write[fName] != nil || acts[0].Write[fActive] != true {
		t.Errorf("%+v", acts[0])
	}
}

func TestAutoType(t *testing.T) {
	for _, c := range []struct{ typ, os, want string }{
		{"server", "Debian GNU/Linux 13", "Linux - Server"}, {"vm", "Microsoft Windows Server 2022", "Windows - Server"}, {"vm", "Windows 11 Pro", "Windows - Computer"},
		{"client", "Windows 11", "Windows - Computer"}, {"client", "Ubuntu", "Linux - Computer"}, {"client", "macOS 26", "Mac - Computer"}, {"hypervisor", "Proxmox VE", "Linux - Server"},
		{"firewall", "", "Firewall"}, {"phone", "Android 16", "Phone - Android"}, {"storage", "DSM", ""}, {"server", "", ""}, {"hypervisor", "VMware ESXi", ""},
	} {
		if got := autoType(&Asset{Type: c.typ, OS: c.os}); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.typ, c.os, got, c.want)
		}
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"a\x00b\r\nc\t d":                   "ab c d",
		"<img src=x onerror=alert(1)>":      "‹img src=x onerror=alert(1)›",
		"safe\u202egnp.exe\u200b":           "safegnp.exe",
		"[click](https://evil.example/?q=)": "[click] (https[:]//evil.example/?q=)",
		"![x](javascript:alert(1)) `id`":    "![x] (javascript:alert(1)) 'id'",
		"bad\xffutf8":                       "badutf8",
	} {
		if got := cleanText(in, 100); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := clean(strings.Repeat("ä", 50), 10); len([]rune(got)) != 10 {
		t.Errorf("length %d", len([]rune(got)))
	}
	if cleanTag("a,b") != "a b" {
		t.Error("a comma would split the tag")
	}
}

// A source cannot end the managed block early or claim another asset.
func TestBlockCannotBeForged(t *testing.T) {
	a := host("1", "srv")
	a.OS = "x\n" + blockEnd + "\nNetventory ID: " + id("9")
	b := a.block("https://nv.example.com", "high", 100)
	_, block, after, ok := splitBlock(b + "\nnote")
	if blockAsset(b) != a.ID {
		t.Errorf("claims %s", blockAsset(b))
	}
	if !ok || after != "\nnote" || !strings.Contains(block, "Details: https://nv.example.com/assets/"+a.ID) {
		t.Errorf("block %q, after %q", block, after)
	}
}

func TestPlanFindings(t *testing.T) {
	o := DefaultOptions()
	o.MaxFindings = 2
	reason := "no <b>exposure</b>"
	v := func(cve, sev string) *vuln { return &vuln{CVE: cve, Severity: sev, Connectors: []string{"c1"}} }
	sent := func(st string) map[string]string {
		return map[string]string{"component": "", "installed_version": "", "fixed_version": "", fStatus: st}
	}
	row := func(cve, st string, conn ...string) *findingRow {
		return &findingRow{CVE: cve, ID: 1, Connectors: conn, Sent: sent(st)}
	}
	acc := v("CVE-2026-0006", "critical")
	acc.Accepted = &reason
	rows := map[string]*findingRow{}
	for _, r := range []*findingRow{row("CVE-2026-0002", stAffected, "c1"), row("CVE-2026-0006", stAffected, "c1"), row("CVE-2026-0010", stAffected, "c1"),
		row("CVE-2026-0011", stAffected, "c2"), row("CVE-2026-0012", stPatched, "c1"), row("CVE-2026-0004", stAffected, "c1"), row("CVE-2026-0005", stPatched, "c1")} {
		rows[r.CVE] = r
	}
	ops, skipped := planFindings([]*vuln{acc, v("not an id", "critical"), v("CVE-2026-0001", "critical"), v("CVE-2026-0002", "high"), v("CVE-2026-0003", "high"),
		v("CVE-2026-0004", "high"), v("CVE-2026-0005", "low")}, rows, []string{"c1"}, o)
	got := map[string]string{}
	for _, op := range ops {
		cve := ""
		if op.v != nil {
			cve = op.v.CVE
		} else {
			cve = op.row.CVE
		}
		got[cve] = op.want[fStatus]
		if op.create != (cve == "CVE-2026-0001") {
			t.Errorf("%s: create=%v", cve, op.create)
		}
		if cve == "CVE-2026-0006" && op.reason != "Accepted in Netventory: no ‹b›exposure‹/b›" {
			t.Errorf("reason %q", op.reason)
		}
	}
	want := map[string]string{
		"CVE-2026-0001": stAffected, // new
		"CVE-2026-0005": stAffected, // was fixed, is back below the limit
		"CVE-2026-0006": stAccepted,
		"CVE-2026-0010": stPatched,
		// 0002 unchanged, 0003 and 0004 beyond the limit, 0011: its source is gone, 0012 done
	}
	if len(got) != len(want) || skipped != 1 {
		t.Errorf("got %v (skipped %d), want %v", got, skipped, want)
	}
	for k, s := range want {
		if got[k] != s {
			t.Errorf("%s: %q, want %q", k, got[k], s)
		}
	}
}
