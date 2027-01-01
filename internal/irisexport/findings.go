package irisexport

import (
	"context"
	"slices"
	"strings"

	"netventory/internal/iris"
)

// Values of remediation_status the export uses.
const (
	stAffected = "affected"
	stPatched  = "patched"
	stAccepted = "risk-accepted"
)

const fStatus = "status"

// findingOp is a wanted change of one finding.
type findingOp struct {
	v      *vuln // nil when the vulnerability is no longer open
	row    *findingRow
	want   map[string]string
	reason string
	create bool // add the finding if IRIS has none
}

func (v *vuln) fields() map[string]string {
	return map[string]string{"component": cleanText(v.Component, 500), "installed_version": cleanText(v.Installed, 250), "fixed_version": cleanText(v.Fixed, 250), fStatus: stAffected}
}

// errStop carries the reason to end a run that was counted already.
type errStop struct{ error }

func (e errStop) Unwrap() error { return e.error }

// planFindings compares the open vulnerabilities of an asset with what was
// sent. vulns are sorted by severity; live are the sources that report the
// asset now.
func planFindings(vulns []*vuln, rows map[string]*findingRow, live []string, opt Options) (ops []*findingOp, skipped int) {
	open := map[string]bool{}
	n := 0
	for _, v := range vulns {
		open[v.CVE] = true
		row := rows[v.CVE]
		if v.Accepted != nil {
			if row != nil && row.Sent[fStatus] != stAccepted {
				want := cloneMap(row.Sent)
				want[fStatus] = stAccepted
				reason := "Accepted in Netventory"
				if r := cleanText(*v.Accepted, 2000); r != "" {
					reason += ": " + r
				}
				ops = append(ops, &findingOp{v: v, row: row, want: want, reason: reason})
			}
			continue
		}
		if n < opt.MaxFindings && sevRank(v.Severity) >= sevRank(opt.MinSeverity) {
			if !validIdentifier(v.CVE) {
				skipped++
				continue
			}
			n++
			want := v.fields()
			if row == nil || row.ID == 0 || !sameMap(row.Sent, want) || !slices.Equal(sorted(row.Connectors), sorted(v.Connectors)) {
				ops = append(ops, &findingOp{v: v, row: row, want: want, create: true})
			}
			continue
		}
		// Below the limit: no new finding, but one that was closed is open again.
		if row != nil && row.Sent[fStatus] != stAffected {
			want := cloneMap(row.Sent)
			want[fStatus] = stAffected
			ops = append(ops, &findingOp{v: v, row: row, want: want})
		}
	}
	for cve, row := range rows {
		if open[cve] || row.Sent[fStatus] == stPatched || len(row.Connectors) == 0 {
			continue
		}
		// Only fixed if every source that reported it still sees the asset.
		// A source that was removed or lost the asset says nothing.
		if slices.ContainsFunc(row.Connectors, func(c string) bool { return !slices.Contains(live, c) }) {
			continue
		}
		want := cloneMap(row.Sent)
		want[fStatus] = stPatched
		ops = append(ops, &findingOp{row: row, want: want})
	}
	return ops, skipped
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

func sameMap(a, b map[string]string) bool {
	for k, v := range b {
		if a[k] != v {
			return false
		}
	}
	return true
}

func remoteFinding(f *iris.Finding, k string) string {
	switch k {
	case "component":
		return f.Component
	case "installed_version":
		return f.Installed
	case "fixed_version":
		return f.Fixed
	case fStatus:
		return f.Status
	}
	return ""
}

// findingWrites is the three-way merge of a finding.
func findingWrites(cur *iris.Finding, sent map[string]string, op *findingOp) map[string]any {
	w := map[string]any{}
	for k, next := range op.want {
		c := remoteFinding(cur, k)
		if c == next || (c != "" && c != sent[k]) {
			continue
		}
		if k == fStatus {
			w["remediation_status"] = next
			if op.reason != "" {
				w["status_reason"] = op.reason
			} else if sent[k] == stAccepted {
				w["status_reason"] = nil
			}
			continue
		}
		w[k] = next
	}
	return w
}

// syncFindings brings the findings of one IRIS entry up to date. IRIS is
// only asked when something changed in Netventory.
func (r *run) syncFindings(ctx context.Context, a *Asset, remoteID int64) error {
	vulns, err := r.e.loadVulns(ctx, a.ID)
	if err != nil {
		return err
	}
	rows, err := r.e.loadFindings(ctx, a.ID)
	if err != nil {
		return err
	}
	live, err := r.e.liveConnectors(ctx, a.ID)
	if err != nil {
		return err
	}
	ops, skipped := planFindings(vulns, rows, live, r.s.Options)
	r.stats.FindingsSkipped += skipped
	if len(ops) == 0 {
		return nil
	}
	current, err := r.c.Findings(ctx, remoteID)
	if err != nil {
		return err
	}
	byID, byIdent := map[int64]*iris.Finding{}, map[string]*iris.Finding{}
	for i := range current {
		f := &current[i]
		byID[f.ID] = f
		byIdent[strings.ToUpper(f.Vulnerability.Identifier)] = f
	}
	for _, op := range ops {
		err := r.applyFinding(ctx, a, remoteID, op, byID, byIdent)
		if iris.Fatal(err) {
			return err
		}
		if err != nil {
			if stop := r.failed(a.Name, err); stop != nil {
				return errStop{stop}
			}
		}
	}
	return nil
}

func (r *run) applyFinding(ctx context.Context, a *Asset, remoteID int64, op *findingOp, byID map[int64]*iris.Finding, byIdent map[string]*iris.Finding) error {
	row := op.row
	if row == nil {
		row = &findingRow{CVE: op.v.CVE, Sent: map[string]string{}}
	}
	var cur *iris.Finding
	if row.ID != 0 {
		cur = byID[row.ID]
	} else if cur = byIdent[strings.ToUpper(row.CVE)]; cur == nil && op.create {
		id, err := r.vulnerability(ctx, op.v)
		if err != nil {
			return err
		}
		// The catalogue may know the identifier as an alias of an entry
		// that is recorded already.
		for _, f := range byID {
			if f.Vulnerability.ID == id {
				cur = f
			}
		}
		if cur == nil {
			f, err := r.c.CreateFinding(ctx, remoteID, map[string]any{"vulnerability_id": id, "remediation_status": stAffected,
				"component": op.want["component"], "installed_version": op.want["installed_version"], "fixed_version": op.want["fixed_version"],
				"detection_source": "Netventory", "detected_at": op.v.FirstSeen.UTC().Format("2006-01-02")})
			if err != nil {
				return err
			}
			r.ok()
			r.stats.FindingsCreated++
			cur = &f
			byID[f.ID] = cur
			row.Sent = op.want
		}
	}
	// A finding somebody deleted in IRIS stays deleted (cur is nil then).
	if cur != nil {
		if w := findingWrites(cur, row.Sent, op); len(w) > 0 {
			if _, err := r.c.UpdateFinding(ctx, remoteID, cur.ID, w); err != nil {
				return err
			}
			r.ok()
			if w["remediation_status"] == stPatched {
				r.stats.FindingsPatched++
			} else {
				r.stats.FindingsUpdated++
			}
		}
		row.ID = cur.ID
	}
	row.Sent = op.want
	if op.v != nil {
		row.Connectors = op.v.Connectors
	}
	return r.e.saveFinding(ctx, a.ID, row)
}

// vulnerability returns the catalogue entry, adding it if IRIS has none.
// With a title in the catalogue IRIS need not ask cve.org for every CVE.
// Existing entries are never changed.
func (r *run) vulnerability(ctx context.Context, v *vuln) (int64, error) {
	key := strings.ToUpper(v.CVE)
	if id := r.catalogue[key]; id != 0 {
		return id, nil
	}
	e, err := r.c.LookupVulnerability(ctx, v.CVE)
	if err != nil {
		return 0, err
	}
	if e == nil {
		title := cleanText(v.Title, 500)
		if title == "" {
			title = key
		}
		f := map[string]any{"identifier": v.CVE, "title": title, "severity": v.Severity}
		if v.CVSS != nil {
			f["cvss_score"] = *v.CVSS
		}
		n, err := r.c.CreateVulnerability(ctx, f)
		if iris.IsDuplicate(err) { // added by somebody else meanwhile
			if e, err = r.c.LookupVulnerability(ctx, v.CVE); err == nil && e != nil {
				n = *e
			}
		}
		if err != nil {
			return 0, err
		}
		e = &n
	}
	r.catalogue[key] = e.ID
	return e.ID, nil
}
