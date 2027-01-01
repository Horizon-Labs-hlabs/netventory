package irisexport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"netventory/internal/iris"
	"netventory/internal/secretbox"
)

// Exporter runs the export on a schedule or on request, one run at a time.
type Exporter struct {
	db      *pgxpool.Pool
	box     *secretbox.Box
	baseURL string // public address of Netventory, for links
	gap     time.Duration
	backoff time.Duration

	busy     sync.Mutex // held during a run and while settings change
	mu       sync.Mutex
	progress *Progress
}

// Progress of the current run.
type Progress struct {
	Done  int `json:"done"`
	Total int `json:"total"`
}

func New(db *pgxpool.Pool, box *secretbox.Box, baseURL string) *Exporter {
	return &Exporter{db: db, box: box, baseURL: baseURL, gap: 50 * time.Millisecond, backoff: time.Second}
}

// SetPace changes the pause between requests and the first wait after an
// error (tests).
func (e *Exporter) SetPace(gap, backoff time.Duration) { e.gap, e.backoff = gap, backoff }

// ErrRunning is returned while another run is in progress.
var ErrRunning = errors.New("an export is running")

// Running returns the progress, nil when idle.
func (e *Exporter) Running() *Progress {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.progress == nil {
		return nil
	}
	p := *e.progress
	return &p
}

func (e *Exporter) setProgress(p *Progress) {
	e.mu.Lock()
	e.progress = p
	e.mu.Unlock()
}

// Exclusive runs fn while no export runs (ErrRunning otherwise).
func (e *Exporter) Exclusive(fn func() error) error {
	if !e.busy.TryLock() {
		return ErrRunning
	}
	defer e.busy.Unlock()
	return fn()
}

// Start runs the schedule until ctx is cancelled.
func (e *Exporter) Start(ctx context.Context) {
	// Runs that a restart cut off.
	if _, err := e.db.Exec(ctx, `UPDATE iris_runs SET finished_at=now(), ok=false, error='interrupted by a restart' WHERE finished_at IS NULL`); err != nil {
		slog.Warn("iris export", "err", err)
	}
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		var due bool
		err := e.db.QueryRow(ctx, `SELECT enabled AND (last_run_at IS NULL OR last_run_at < now() - make_interval(secs => interval_seconds)) FROM iris_export`).Scan(&due)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
			slog.Error("iris export schedule", "err", err)
		}
		if due {
			_, _ = e.Run(ctx, "")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Trigger starts a run in the background; false if one is in progress.
func (e *Exporter) Trigger(by string) bool {
	if !e.busy.TryLock() {
		return false
	}
	go func() {
		defer e.busy.Unlock()
		_, _ = e.runLocked(context.Background(), by)
	}()
	return true
}

// Stats of a run.
type Stats struct {
	Assets          int        `json:"assets"`
	Created         int        `json:"created"`
	Linked          int        `json:"linked"`
	Updated         int        `json:"updated"`
	Replaced        int        `json:"replaced"`
	Deactivated     int        `json:"deactivated"`
	Unchanged       int        `json:"unchanged"`
	Kept            int        `json:"kept"` // values of analysts that were left alone
	FindingsCreated int        `json:"findings_created"`
	FindingsUpdated int        `json:"findings_updated"`
	FindingsPatched int        `json:"findings_patched"`
	FindingsSkipped int        `json:"findings_skipped"` // identifiers IRIS does not accept
	Errors          int        `json:"errors"`
	Messages        []ErrorMsg `json:"messages,omitempty"`
}

type ErrorMsg struct {
	Asset string `json:"asset"`
	Error string `json:"error"`
}

const (
	maxMessages = 20
	maxInARow   = 5 // failures of the server in a row before a run gives up
	maxDuration = 6 * time.Hour
)

type run struct {
	e         *Exporter
	s         *Settings
	c         *iris.Client
	stats     *Stats
	catalogue map[string]int64
	inARow    int
	// Set when the key may not write findings: the assets still go through.
	noFindings bool
}

func (r *run) ok() { r.inARow = 0 }

// failed records an error of one entry. It returns an error when the whole
// run has to stop.
func (r *run) failed(name string, err error) error {
	r.stats.Errors++
	if len(r.stats.Messages) < maxMessages {
		r.stats.Messages = append(r.stats.Messages, ErrorMsg{Asset: clean(name, 100), Error: clean(err.Error(), 400)})
	}
	var ie *iris.Error
	switch {
	case iris.Fatal(err):
		return err
	case errors.As(err, &ie) && !iris.Unavailable(err):
		r.inARow = 0
		return nil
	}
	if r.inARow++; r.inARow >= maxInARow {
		return fmt.Errorf("stopped after %d failures in a row: %w", r.inARow, err)
	}
	return nil
}

// Run exports now. by is the user who asked for it, "" for the schedule.
func (e *Exporter) Run(ctx context.Context, by string) (*Stats, error) {
	if !e.busy.TryLock() {
		return nil, ErrRunning
	}
	defer e.busy.Unlock()
	return e.runLocked(ctx, by)
}

func (e *Exporter) runLocked(ctx context.Context, by string) (*Stats, error) {
	e.setProgress(&Progress{})
	defer e.setProgress(nil)
	var id int64
	if err := e.db.QueryRow(ctx, `INSERT INTO iris_runs(triggered_by) VALUES ($1) RETURNING id`, by).Scan(&id); err != nil {
		slog.Error("iris export", "err", err)
		return nil, err
	}
	stats := &Stats{}
	runCtx, cancel := context.WithTimeout(ctx, maxDuration)
	err := e.export(runCtx, stats)
	cancel()
	msg := ""
	if err != nil {
		msg = clean(err.Error(), 1000)
		slog.Warn("iris export failed", "err", err)
	} else {
		slog.Info("iris export finished", "created", stats.Created, "updated", stats.Updated, "deactivated", stats.Deactivated, "errors", stats.Errors)
	}
	js, _ := json.Marshal(stats)
	// The result is stored even when the server shuts down.
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, _ = e.db.Exec(end, `UPDATE iris_runs SET finished_at=now(), ok=$2, error=$3, stats=$4 WHERE id=$1`, id, err == nil && stats.Errors == 0, msg, js)
	_, _ = e.db.Exec(end, `UPDATE iris_export SET last_run_at=now(), last_error=$1`, msg)
	_, _ = e.db.Exec(end, `DELETE FROM iris_runs WHERE id NOT IN (SELECT id FROM iris_runs ORDER BY id DESC LIMIT 200)`)
	return stats, err
}

// prepare reads both sides and makes the plan. It changes nothing in IRIS.
// gone names the assets whose entry was deleted in IRIS.
func (e *Exporter) prepare(ctx context.Context, s *Settings, c *iris.Client) (acts []*action, gone []string, err error) {
	if s.CustomerID == nil {
		return nil, nil, errors.New("no customer chosen")
	}
	types, err := c.AssetTypes(ctx)
	if err != nil {
		return nil, nil, err
	}
	res, err := newTypeResolver(types, s.Options)
	if err != nil {
		return nil, nil, err
	}
	assets, err := e.loadAssets(ctx)
	if err != nil {
		return nil, nil, err
	}
	links, err := e.loadLinks(ctx)
	if err != nil {
		return nil, nil, err
	}
	listed, err := c.Assets(ctx, *s.CustomerID)
	if err != nil {
		return nil, nil, err
	}
	remote := make([]*iris.Asset, 0, len(listed))
	known := map[int64]bool{}
	for i := range listed {
		if listed[i].CustomerID == *s.CustomerID {
			remote = append(remote, &listed[i])
			known[listed[i].ID] = true
		}
	}
	// An entry that is missing from the list is asked for by ID, so that an
	// incomplete list never leads to a second entry.
	for _, l := range links {
		if l.RemoteID == 0 || known[l.RemoteID] {
			continue
		}
		r, err := c.Asset(ctx, l.RemoteID)
		switch {
		case iris.IsStatus(err, 404) || (err == nil && r.CustomerID != *s.CustomerID):
			l.RemoteID = 0
			gone = append(gone, l.AssetID)
			delete(l.Sent, fActive)
		case err != nil:
			return nil, nil, err
		default:
			known[r.ID] = true
			remote = append(remote, &r)
		}
	}
	p := &planner{types: res, opt: s.Options, baseURL: e.baseURL}
	return p.plan(assets, links, remote), gone, nil
}

func (e *Exporter) export(ctx context.Context, stats *Stats) error {
	s, err := e.Load(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("the export is not set up")
	}
	if err != nil {
		return err
	}
	c, err := e.client(s)
	if err != nil {
		return err
	}
	acts, gone, err := e.prepare(ctx, s, c)
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		if _, err := e.db.Exec(ctx, `UPDATE iris_assets SET remote_id=NULL, sent=sent - 'is_active' WHERE asset_id=ANY($1::text[]::uuid[])`, gone); err != nil {
			return err
		}
	}
	if _, err := e.db.Exec(ctx, `DELETE FROM iris_assets l WHERE l.remote_id IS NULL AND NOT EXISTS(SELECT 1 FROM assets a WHERE a.id=l.asset_id)`); err != nil {
		return err
	}
	r := &run{e: e, s: s, c: c, stats: stats, catalogue: map[string]int64{}}
	for i, act := range acts {
		e.setProgress(&Progress{Done: i, Total: len(acts)})
		name := ""
		if act.Asset != nil {
			name = act.Asset.Name
		} else if act.Remote != nil {
			name = act.Remote.Name
		}
		if act.Kind != actDeactivate && act.Asset != nil && s.Options.exported(act.Asset) {
			stats.Assets++
		}
		id, err := r.apply(ctx, act)
		if err == nil && id != 0 && act.Asset != nil && s.Options.exported(act.Asset) && s.Options.MaxFindings > 0 && !r.noFindings {
			err = r.syncFindings(ctx, act.Asset, id)
			var stop errStop
			if errors.As(err, &stop) {
				return stop.error
			}
			if iris.IsStatus(err, 403) {
				r.noFindings = true
				r.stats.Errors++
				r.stats.Messages = append(r.stats.Messages, ErrorMsg{Error: "findings were not sent: the user of the API key lacks vulnerabilities_read or vulnerabilities_create"})
				continue
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if stop := r.failed(name, err); stop != nil {
				return stop
			}
		}
	}
	return nil
}

// apply carries out one action and returns the ID of the entry.
func (r *run) apply(ctx context.Context, act *action) (int64, error) {
	l := act.Link
	assetID := ""
	if l != nil {
		assetID = l.AssetID
	} else {
		assetID = act.Asset.ID
	}
	if act.Old != nil && act.Old.Active && l.Sent[fActive] != "false" {
		// First, so that a failure later never leaves two active entries.
		if _, err := r.c.UpdateAsset(ctx, act.Old.ID, map[string]any{fActive: false}); err != nil {
			return 0, err
		}
		r.ok()
		sent := cloneMap(l.Sent)
		sent[fActive] = "false"
		if err := r.e.saveLink(ctx, assetID, act.Old.ID, l.TargetType, sent); err != nil {
			return 0, err
		}
		l.Sent = sent
	}
	var id int64
	if act.Remote == nil {
		a, err := r.create(ctx, act)
		if err != nil {
			return 0, err
		}
		r.ok()
		id = a.ID
	} else {
		id = act.Remote.ID
		if len(act.Write) > 0 {
			if _, err := r.c.UpdateAsset(ctx, id, act.Write); err != nil {
				return 0, err
			}
			r.ok()
		}
	}
	if l == nil || l.RemoteID != id || len(act.Write) > 0 || !sameMap(l.Sent, act.Sent) {
		if err := r.e.saveLink(ctx, assetID, id, act.Type, act.Sent); err != nil {
			return 0, err
		}
	}
	r.stats.Kept += len(act.Kept)
	switch act.Kind {
	case actCreate:
		r.stats.Created++
	case actLink:
		r.stats.Linked++
	case actReplace:
		r.stats.Replaced++
	case actUpdate:
		r.stats.Updated++
	case actDeactivate:
		r.stats.Deactivated++
	case actNone:
		r.stats.Unchanged++
	}
	return id, nil
}

// create adds an entry. IRIS registers assets from cases and alerts on its
// own, so the name can be taken since the list was read: then the asset gets
// its suffix now and the next run sorts it out.
func (r *run) create(ctx context.Context, act *action) (iris.Asset, error) {
	f := map[string]any{"client_id": *r.s.CustomerID, "asset_type_id": act.Type}
	for k, v := range act.Write {
		f[k] = v
	}
	a, err := r.c.CreateAsset(ctx, f)
	if !iris.IsDuplicate(err) {
		return a, err
	}
	name, _ := f[fName].(string)
	found, serr := r.c.SearchAssets(ctx, *r.s.CustomerID, name)
	if serr != nil {
		return a, serr
	}
	for i := range found {
		x := &found[i]
		if normName(x.Name) != normName(name) || x.TypeID != act.Type {
			continue
		}
		var taken bool
		if err := r.e.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iris_assets WHERE remote_id=$1)`, x.ID).Scan(&taken); err != nil {
			return a, err
		}
		if taken {
			break
		}
		// Fill the entry that appeared meanwhile, without overwriting it.
		w := map[string]any{}
		for _, k := range append(append([]string{}, scalarFields...), listFields...) {
			if v, ok := f[k]; ok && strings.TrimSpace(remoteField(x, k)) == "" {
				w[k] = v
			}
		}
		if block, ok := f[fDescription].(string); ok {
			if d, changed := mergeDescription(x.Description, block, false); changed {
				w[fDescription] = d
			}
		}
		if len(w) > 0 {
			_, err = r.c.UpdateAsset(ctx, x.ID, w)
			return *x, err
		}
		return *x, nil
	}
	f[fName] = suffixed(name, act.Asset.ID)
	act.Sent[fName] = suffixed(name, act.Asset.ID)
	return r.c.CreateAsset(ctx, f)
}

// ---------------------------------------------------------------- admin page

// TestResult is the answer of a connection test.
type TestResult struct {
	Version   string           `json:"version"`
	Customers []iris.Customer  `json:"customers"`
	Types     []iris.AssetType `json:"asset_types"`
	Warnings  []string         `json:"warnings"`
}

// Test checks the connection and returns what the settings page offers.
func (e *Exporter) Test(ctx context.Context) (*TestResult, error) {
	s, err := e.Load(ctx)
	if err != nil {
		return nil, err
	}
	c, err := e.client(s)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	v, err := c.Versions(ctx)
	if iris.IsStatus(err, 404) {
		return nil, errors.New("no IRIS 3 API at this address (DFIR-IRIS 3.0 or later is required)")
	}
	if err != nil {
		return nil, err
	}
	res := &TestResult{Version: v.IRIS, Customers: []iris.Customer{}, Types: []iris.AssetType{}, Warnings: []string{}}
	if res.Types, err = c.AssetTypes(ctx); err != nil {
		return nil, err
	}
	cust, err := c.Customers(ctx)
	switch {
	case iris.IsStatus(err, 403):
		res.Warnings = append(res.Warnings, "no_customers_read")
	case err != nil:
		return nil, err
	default:
		res.Customers = cust
	}
	if s.CustomerID != nil {
		err := c.ProbeRegistry(ctx, *s.CustomerID)
		if iris.IsStatus(err, 403) {
			res.Warnings = append(res.Warnings, "no_registry_read")
		} else if err != nil {
			return nil, err
		}
	}
	return res, nil
}

// Preview lists what a run would change.
type Preview struct {
	Counts   map[string]int `json:"counts"`
	Kept     int            `json:"kept"`
	Fallback map[string]int `json:"fallback"` // new entries with the fallback type, per Netventory type
	Items    []PreviewItem  `json:"items"`
}

type PreviewItem struct {
	Action string   `json:"action"`
	Name   string   `json:"name"`
	Type   int64    `json:"type_id"`
	Fields []string `json:"fields"`
}

const maxPreview = 200

func (e *Exporter) Preview(ctx context.Context) (*Preview, error) {
	s, err := e.Load(ctx)
	if err != nil {
		return nil, err
	}
	c, err := e.client(s)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	acts, _, err := e.prepare(ctx, s, c)
	if err != nil {
		return nil, err
	}
	p := &Preview{Counts: map[string]int{}, Fallback: map[string]int{}, Items: []PreviewItem{}}
	for _, act := range acts {
		p.Counts[act.Kind]++
		p.Kept += len(act.Kept)
		if act.Asset != nil && act.Kind == actCreate && act.Type == s.Options.FallbackType {
			p.Fallback[act.Asset.Type]++
		}
		if act.Kind == actNone || len(p.Items) >= maxPreview {
			continue
		}
		it := PreviewItem{Action: act.Kind, Type: act.Type, Fields: []string{}}
		if act.Remote != nil {
			it.Name = act.Remote.Name
		} else {
			it.Name, _ = act.Write[fName].(string)
		}
		if act.Kind != actCreate {
			for _, f := range []string{fName, fIP, fDomain, fOwner, fLocation, fCriticality, fEnvironment, fTags, fDescription, fActive} {
				if _, ok := act.Write[f]; ok {
					it.Fields = append(it.Fields, f)
				}
			}
		}
		p.Items = append(p.Items, it)
	}
	return p, nil
}
