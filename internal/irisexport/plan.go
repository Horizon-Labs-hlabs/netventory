package irisexport

import (
	"maps"
	"slices"
	"strings"

	"netventory/internal/iris"
)

// Kinds of actions.
const (
	actCreate     = "create"
	actLink       = "link"    // an existing entry of IRIS is taken over
	actReplace    = "replace" // the type changed: IRIS cannot change it, so a new entry
	actUpdate     = "update"
	actDeactivate = "deactivate"
	actNone       = "unchanged"
)

// link is a row of iris_assets.
type link struct {
	AssetID    string
	RemoteID   int64 // 0: not linked (any more)
	TargetType int64
	Sent       map[string]string
}

// action is one step of a run.
type action struct {
	Kind   string
	Asset  *Asset // nil for deactivate of a deleted asset
	Link   *link
	Remote *iris.Asset // entry to change, nil = create
	Old    *iris.Asset // replace: the entry to deactivate first
	Type   int64       // create, link, replace: wanted type
	Write  map[string]any
	Sent   map[string]string
	Kept   []string // fields with a value of an analyst
}

type identity struct {
	name   string
	typeID int64
}

// normName is how IRIS compares names.
func normName(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

type planner struct {
	types   *typeResolver
	opt     Options
	baseURL string

	byID    map[int64]*iris.Asset
	byIdent map[identity]*iris.Asset
	byName  map[string][]*iris.Asset
	claimed map[int64]bool
}

func (p *planner) index(remote []*iris.Asset) {
	p.byID, p.byIdent = map[int64]*iris.Asset{}, map[identity]*iris.Asset{}
	p.byName, p.claimed = map[string][]*iris.Asset{}, map[int64]bool{}
	for _, r := range remote {
		if p.byID[r.ID] != nil {
			continue // a page moved while it was read
		}
		p.add(r)
	}
}

func (p *planner) add(r *iris.Asset) {
	n := normName(r.Name)
	p.byID[r.ID] = r
	p.byIdent[identity{n, r.TypeID}] = r
	p.byName[n] = append(p.byName[n], r)
}

// exported reports whether an asset belongs to the export.
func (o *Options) exported(a *Asset) bool {
	if a.Status == "decommissioned" {
		return false
	}
	if len(o.AssetTypes) > 0 && !slices.Contains(o.AssetTypes, a.Type) {
		return false
	}
	return len(o.Tags) == 0 || slices.ContainsFunc(o.Tags, func(t string) bool { return slices.Contains(a.Tags, t) })
}

// plan compares both sides. assets must be sorted by ID, so that the oldest
// of several assets with one name keeps the plain name. links whose entry is
// gone must have RemoteID 0.
func (p *planner) plan(assets []*Asset, links map[string]*link, remote []*iris.Asset) []*action {
	p.index(remote)
	for _, l := range links {
		if l.RemoteID != 0 {
			p.claimed[l.RemoteID] = true
		}
	}
	var out []*action
	seen := map[string]bool{}
	var open []*Asset // not linked yet
	for _, a := range assets {
		seen[a.ID] = true
		l := links[a.ID]
		if !p.opt.exported(a) {
			if act := p.deactivate(a, l); act != nil {
				out = append(out, act)
			}
			continue
		}
		if l == nil || l.RemoteID == 0 {
			open = append(open, a)
			continue
		}
		cur := p.byID[l.RemoteID]
		want, fallback := p.types.resolve(a)
		if want != l.TargetType && want != cur.TypeID && !fallback {
			act := &action{Kind: actReplace, Asset: a, Link: l, Old: cur, Type: want}
			if r := p.byIdent[identity{normName(p.cleanName(a)), want}]; r != nil && !p.claimed[r.ID] {
				p.claimed[r.ID] = true
				act.Remote = r
			}
			p.merge(act, nil)
			out = append(out, act)
			continue
		}
		act := &action{Kind: actUpdate, Asset: a, Link: l, Remote: cur, Type: l.TargetType}
		p.merge(act, l.Sent)
		if len(act.Write) == 0 {
			act.Kind = actNone
		}
		out = append(out, act)
	}
	out = append(out, p.linkOpen(open, links)...)
	for _, id := range slices.Sorted(maps.Keys(links)) {
		if !seen[id] {
			if act := p.deactivate(nil, links[id]); act != nil {
				out = append(out, act)
			}
		}
	}
	return out
}

// linkOpen finds entries for assets without one: first by the Netventory ID
// in the description, then by name and type, then by name alone if that is
// unambiguous on both sides. The rest is created.
func (p *planner) linkOpen(open []*Asset, links map[string]*link) []*action {
	byAsset := map[string]*iris.Asset{}
	for _, r := range p.byID {
		if id := blockAsset(r.Description); id != "" && !p.claimed[r.ID] {
			if o := byAsset[id]; o == nil || (r.Active && !o.Active) || (r.Active == o.Active && r.ID > o.ID) {
				byAsset[id] = r
			}
		}
	}
	names := map[string]int{}
	for _, a := range open {
		names[normName(p.cleanName(a))]++
	}
	found := map[string]*iris.Asset{}
	take := func(a *Asset, r *iris.Asset) {
		if r != nil && found[a.ID] == nil && !p.claimed[r.ID] {
			found[a.ID], p.claimed[r.ID] = r, true
		}
	}
	for _, a := range open {
		take(a, byAsset[a.ID])
	}
	for _, a := range open {
		want, _ := p.types.resolve(a)
		take(a, p.byIdent[identity{normName(p.cleanName(a)), want}])
	}
	for _, a := range open {
		n := normName(p.cleanName(a))
		var free []*iris.Asset
		for _, r := range p.byName[n] {
			if !p.claimed[r.ID] {
				free = append(free, r)
			}
		}
		if names[n] == 1 && len(free) == 1 {
			take(a, free[0])
		}
	}
	var out []*action
	for _, a := range open {
		want, _ := p.types.resolve(a)
		act := &action{Kind: actCreate, Asset: a, Link: links[a.ID], Type: want, Remote: found[a.ID]}
		var sent map[string]string
		if act.Remote != nil {
			act.Kind = actLink
			if act.Link != nil { // linked before the target changed
				sent = act.Link.Sent
			}
		}
		p.merge(act, sent)
		out = append(out, act)
	}
	return out
}

// deactivate switches the entry of an asset off that is retired, deleted or
// no longer part of the export, unless somebody switched it on again.
func (p *planner) deactivate(a *Asset, l *link) *action {
	if l == nil || l.RemoteID == 0 {
		return nil
	}
	r := p.byID[l.RemoteID]
	if l.Sent[fActive] == "false" {
		return nil
	}
	act := &action{Kind: actDeactivate, Asset: a, Link: l, Remote: r, Type: l.TargetType, Write: map[string]any{}, Sent: cloneMap(l.Sent)}
	act.Sent[fActive] = "false"
	if r.Active {
		act.Write[fActive] = false
	} else {
		act.Kind = actNone
	}
	return act
}

func (p *planner) cleanName(a *Asset) string {
	if n := clean(a.Name, maxName); n != "" {
		return n
	}
	return "Asset " + a.ID
}

// suffixed tells assets with the same name and type apart. The suffix comes
// from the asset alone, so it does not change when others come or go.
func suffixed(name, assetID string) string {
	return name + " (nv-" + assetID[max(0, len(assetID)-8):] + ")"
}

// uniqueName returns the name an asset can have in IRIS.
func (p *planner) uniqueName(a *Asset, typeID, self int64) string {
	name := p.cleanName(a)
	if o := p.byIdent[identity{normName(name), typeID}]; o != nil && (self == 0 || o.ID != self) {
		return suffixed(name, a.ID)
	}
	return name
}

// merge fills Write, Sent and Kept of an action. sent holds the values of
// the last run; a field is written when IRIS still has that value or none.
func (p *planner) merge(act *action, sent map[string]string) {
	a, r := act.Asset, act.Remote
	act.Write = map[string]any{}
	want := a.fields()
	typeID, self := act.Type, int64(0)
	if r != nil {
		typeID, self = r.TypeID, r.ID
	}
	want[fName] = p.uniqueName(a, typeID, self)
	block := a.block(p.baseURL, p.opt.MinSeverity, p.opt.MaxFindings)
	act.Sent = cloneMap(want)
	act.Sent[fDescription], act.Sent[fActive] = "1", "true"
	if r == nil {
		for f, v := range want {
			if v != "" {
				act.Write[f] = v
			}
		}
		act.Write[fDescription] = block
		act.Write[fActive] = true
		// Keep the name from being used twice in this run.
		p.byIdent[identity{normName(want[fName]), typeID}] = &iris.Asset{ID: -1, Name: want[fName], TypeID: typeID}
		return
	}
	for _, f := range scalarFields {
		cur, last, next := remoteField(r, f), sent[f], want[f]
		switch {
		case cur == next:
		case f == fName && cur != last && normName(cur) == normName(next): // only the case differs
		case cur == "" || cur == last:
			act.Write[f] = next
			if next == "" && f == fCriticality || next == "" && f == fEnvironment {
				act.Write[f] = "unknown"
			}
		case next != "" || last != "":
			act.Kept = append(act.Kept, f)
		}
	}
	if n, ok := act.Write[fName].(string); ok {
		delete(p.byIdent, identity{normName(r.Name), typeID})
		p.byIdent[identity{normName(n), typeID}] = r
	}
	for _, f := range listFields {
		cur := remoteField(r, f)
		if next := mergeList(cur, sent[f], want[f]); next != cur {
			act.Write[f] = next
		}
	}
	if next, changed := mergeDescription(r.Description, block, sent[fDescription] != ""); changed {
		act.Write[fDescription] = next
	}
	if !r.Active {
		// Ours to switch on again: switched off by the export, or an entry
		// Netventory managed before.
		if sent[fActive] == "false" || (sent[fActive] == "" && blockAsset(r.Description) != "") {
			act.Write[fActive] = true
		} else {
			act.Kept = append(act.Kept, fActive)
		}
	}
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ';' }) {
		if x = strings.TrimSpace(x); x != "" && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// mergeList applies what changed between last and next to cur, so entries
// that analysts added or removed stay that way.
func mergeList(cur, last, next string) string {
	if cur == last || cur == "" {
		return next
	}
	c, l, n := splitList(cur), splitList(last), splitList(next)
	var out []string
	for _, x := range c {
		if slices.Contains(n, x) || !slices.Contains(l, x) {
			out = append(out, x)
		}
	}
	for _, x := range n {
		if !slices.Contains(l, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	if slices.Equal(out, c) {
		return cur // only the separators differ
	}
	sep := ","
	if strings.Contains(next, ", ") || strings.Contains(cur, ", ") {
		sep = ", "
	}
	return strings.Join(out, sep)
}

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return maps.Clone(m)
}
