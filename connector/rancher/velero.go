package rancher

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// Velero backups (velero.io/v1) are checked per application: which backups
// cover the app's namespace, did the newest one succeed and is the last
// successful one recent enough.

type backupSpec struct {
	IncludedNamespaces []string `json:"includedNamespaces"`
	ExcludedNamespaces []string `json:"excludedNamespaces"`
	LabelSelector      *struct {
		MatchLabels map[string]string `json:"matchLabels"`
	} `json:"labelSelector"`
}

type veleroBackup struct {
	Metadata struct {
		Name              string            `json:"name"`
		Labels            map[string]string `json:"labels"`
		CreationTimestamp time.Time         `json:"creationTimestamp"`
	} `json:"metadata"`
	Spec   backupSpec `json:"spec"`
	Status struct {
		Phase               string     `json:"phase"`
		StartTimestamp      *time.Time `json:"startTimestamp"`
		CompletionTimestamp *time.Time `json:"completionTimestamp"`
		Errors              int        `json:"errors"`
		Warnings            int        `json:"warnings"`
		FailureReason       string     `json:"failureReason"`
	} `json:"status"`
}

func (b veleroBackup) at() time.Time {
	if b.Status.StartTimestamp != nil {
		return *b.Status.StartTimestamp
	}
	return b.Metadata.CreationTimestamp
}

type veleroSchedule struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		Schedule string     `json:"schedule"`
		Paused   bool       `json:"paused"`
		Template backupSpec `json:"template"`
	} `json:"spec"`
}

// covers reports whether a backup spec includes the namespace and, with a
// label selector, at least one of the app's label sets.
func (s backupSpec) covers(ns string, labels []map[string]string) bool {
	if len(s.IncludedNamespaces) > 0 && !slices.Contains(s.IncludedNamespaces, "*") && !slices.Contains(s.IncludedNamespaces, ns) {
		return false
	}
	if slices.Contains(s.ExcludedNamespaces, ns) {
		return false
	}
	if s.LabelSelector == nil || len(s.LabelSelector.MatchLabels) == 0 {
		return true
	}
	for _, l := range labels {
		ok := true
		for k, v := range s.LabelSelector.MatchLabels {
			if l[k] != v {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// backupInfo is stored in the status details of an application.
type backupInfo struct {
	State       string     `json:"state"` // ok | partial | failed | stale | missing | running
	Alert       bool       `json:"alert"` // affects the application's health
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastName    string     `json:"last_name,omitempty"`
	LastPhase   string     `json:"last_phase,omitempty"`
	LastAt      *time.Time `json:"last_at,omitempty"`
	Errors      int        `json:"errors,omitempty"`
	Warnings    int        `json:"warnings,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	Schedules   []string   `json:"schedules,omitempty"`
	MaxAgeHours int        `json:"max_age_hours"`
}

var finished = []string{"Completed", "PartiallyFailed", "Failed", "FailedValidation"}

func evalBackup(ns string, labels []map[string]string, backups []veleroBackup, schedules []veleroSchedule, required bool, now time.Time, maxAge time.Duration) backupInfo {
	bi := backupInfo{MaxAgeHours: int(maxAge.Hours())}
	for _, s := range schedules {
		if !s.Spec.Paused && s.Spec.Template.covers(ns, labels) {
			bi.Schedules = append(bi.Schedules, s.Metadata.Name+" ("+s.Spec.Schedule+")")
		}
	}
	sort.Strings(bi.Schedules)
	var cov []veleroBackup
	for _, b := range backups {
		if b.Spec.covers(ns, labels) {
			cov = append(cov, b)
		}
	}
	sort.Slice(cov, func(i, j int) bool { return cov[i].at().After(cov[j].at()) })
	running := false
	var latest *veleroBackup
	for i := range cov {
		b := &cov[i]
		if b.Status.Phase == "Completed" && bi.LastSuccess == nil {
			t := b.at()
			if b.Status.CompletionTimestamp != nil {
				t = *b.Status.CompletionTimestamp
			}
			bi.LastSuccess = &t
		}
		if latest == nil {
			if slices.Contains(finished, b.Status.Phase) {
				latest = b
			} else if b.Status.Phase == "InProgress" || b.Status.Phase == "New" || b.Status.Phase == "" {
				running = true
			}
		}
	}
	if latest != nil {
		t := latest.at()
		bi.LastName, bi.LastPhase, bi.LastAt = latest.Metadata.Name, latest.Status.Phase, &t
		bi.Errors, bi.Warnings, bi.Reason = latest.Status.Errors, latest.Status.Warnings, latest.Status.FailureReason
	}
	switch {
	case latest == nil && len(bi.Schedules) == 0:
		bi.State, bi.Alert = "missing", required
		if running {
			bi.State, bi.Alert = "running", false
		}
		return bi
	case latest != nil && (latest.Status.Phase == "Failed" || latest.Status.Phase == "FailedValidation"):
		bi.State = "failed"
	case latest != nil && latest.Status.Phase == "PartiallyFailed":
		bi.State = "partial"
	case bi.LastSuccess == nil || now.Sub(*bi.LastSuccess) > maxAge:
		bi.State = "stale"
		if running && bi.LastSuccess == nil {
			bi.State = "running"
		}
	default:
		bi.State = "ok"
	}
	bi.Alert = bi.State != "ok" && bi.State != "running"
	return bi
}

// backupState maps the backup result onto a health state.
func backupState(bi backupInfo) string {
	if !bi.Alert {
		return "ok"
	}
	if bi.State == "failed" {
		return "crit"
	}
	return "warn"
}

func (bi backupInfo) summary(now time.Time) string {
	switch bi.State {
	case "ok":
		return "backup ok " + shortAge(now.Sub(*bi.LastSuccess)) + " ago"
	case "running":
		return "backup running"
	case "missing":
		return "no backup"
	case "failed":
		return "backup failed"
	case "partial":
		return "backup partially failed"
	}
	if bi.LastSuccess == nil {
		return "no successful backup"
	}
	return "last backup " + shortAge(now.Sub(*bi.LastSuccess)) + " ago"
}

func shortAge(d time.Duration) string {
	switch {
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + "m"
	case d < 72*time.Hour:
		return strconv.Itoa(int(d.Hours())) + "h"
	}
	return strconv.Itoa(int(d.Hours()/24)) + "d"
}

// loadVelero reads backups and schedules of a cluster. ok is false when
// Velero is not installed (or not readable); err explains the latter.
func (c *Client) loadVelero(ctx context.Context, cid string) (backups []veleroBackup, schedules []veleroSchedule, ok bool, errMsg string) {
	backups, err := list[veleroBackup](ctx, c, cid, "/apis/velero.io/v1/backups", 500)
	switch {
	case connector.IsStatus(err, 404):
		return nil, nil, false, ""
	case connector.IsStatus(err, 403):
		return nil, nil, false, "no permission to read velero.io backups"
	case err != nil:
		return nil, nil, false, err.Error()
	}
	schedules, err = list[veleroSchedule](ctx, c, cid, "/apis/velero.io/v1/schedules", 500)
	if err != nil && !connector.IsStatus(err, 403, 404) {
		return nil, nil, false, err.Error()
	}
	return backups, schedules, true, ""
}

// requiresBackup applies the backup_check option: "stateful" (default) only
// demands backups for apps with a StatefulSet, "all" for every app, "off" never.
func (c *Client) requiresBackup(a *app) bool {
	switch c.backupCheck {
	case "off":
		return false
	case "all":
		return true
	}
	return slices.ContainsFunc(a.Workloads, func(w workload) bool { return w.Kind == "StatefulSet" })
}

func appLabels(a *app) []map[string]string {
	var out []map[string]string
	for _, w := range a.Workloads {
		out = append(out, w.Metadata.Labels, w.Spec.Template.Metadata.Labels)
	}
	return out
}

func worse(a, b string) string {
	rank := map[string]int{"off": 0, "ok": 1, "unknown": 2, "warn": 3, "crit": 4}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func parseHours(s string, def int) time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 && n <= 24*90 {
		return time.Duration(n) * time.Hour
	}
	return time.Duration(def) * time.Hour
}
