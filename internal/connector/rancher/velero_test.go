package rancher

import (
	"testing"
	"time"
)

func bk(name, phase string, ago time.Duration, now time.Time, included ...string) veleroBackup {
	var b veleroBackup
	b.Metadata.Name = name
	t := now.Add(-ago)
	b.Status.StartTimestamp = &t
	done := t.Add(5 * time.Minute)
	b.Status.CompletionTimestamp = &done
	b.Status.Phase = phase
	b.Spec.IncludedNamespaces = included
	return b
}

func TestEvalBackup(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	maxAge := 26 * time.Hour
	cases := []struct {
		name     string
		backups  []veleroBackup
		required bool
		state    string
		alert    bool
	}{
		{"recent success", []veleroBackup{bk("a", "Completed", 3*time.Hour, now, "shop")}, true, "ok", false},
		{"wildcard", []veleroBackup{bk("a", "Completed", 3*time.Hour, now, "*")}, true, "ok", false},
		{"all namespaces by default", []veleroBackup{bk("a", "Completed", 3*time.Hour, now)}, true, "ok", false},
		{"other namespace only", []veleroBackup{bk("a", "Completed", 3*time.Hour, now, "wiki")}, true, "missing", true},
		{"not required", nil, false, "missing", false},
		{"latest failed", []veleroBackup{bk("b", "Failed", time.Hour, now, "shop"), bk("a", "Completed", 25*time.Hour, now, "shop")}, false, "failed", true},
		{"partial", []veleroBackup{bk("b", "PartiallyFailed", time.Hour, now, "shop")}, false, "partial", true},
		{"too old", []veleroBackup{bk("a", "Completed", 50*time.Hour, now, "shop")}, false, "stale", true},
		{"running after success", []veleroBackup{bk("b", "InProgress", time.Minute, now, "shop"), bk("a", "Completed", 3*time.Hour, now, "shop")}, true, "ok", false},
		{"first run in progress", []veleroBackup{bk("b", "InProgress", time.Minute, now, "shop")}, true, "running", false},
	}
	for _, c := range cases {
		bi := evalBackup("shop", nil, c.backups, nil, c.required, now, maxAge)
		if bi.State != c.state || bi.Alert != c.alert {
			t.Errorf("%s: got %s/%v, want %s/%v", c.name, bi.State, bi.Alert, c.state, c.alert)
		}
	}
	// A schedule without any backup yet counts as stale, not missing.
	var s veleroSchedule
	s.Metadata.Name, s.Spec.Schedule = "daily", "0 2 * * *"
	if bi := evalBackup("shop", nil, nil, []veleroSchedule{s}, true, now, maxAge); bi.State != "stale" || len(bi.Schedules) != 1 {
		t.Errorf("schedule only: %+v", bi)
	}
	// Label selectors must match the app's labels.
	b := bk("a", "Completed", time.Hour, now)
	b.Spec.LabelSelector = &struct {
		MatchLabels map[string]string `json:"matchLabels"`
	}{MatchLabels: map[string]string{"backup": "yes"}}
	if bi := evalBackup("shop", []map[string]string{{"app": "shop"}}, []veleroBackup{b}, nil, true, now, maxAge); bi.State != "missing" {
		t.Errorf("selector mismatch: %s", bi.State)
	}
	if bi := evalBackup("shop", []map[string]string{{"backup": "yes"}}, []veleroBackup{b}, nil, true, now, maxAge); bi.State != "ok" {
		t.Errorf("selector match: %s", bi.State)
	}
}
