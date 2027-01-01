package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/audit"
	"netventory/internal/engine"
	"netventory/internal/irisexport"
)

type irisRun struct {
	ID          int64           `json:"id" db:"id"`
	TriggeredBy string          `json:"triggered_by" db:"triggered_by"`
	StartedAt   time.Time       `json:"started_at" db:"started_at"`
	FinishedAt  *time.Time      `json:"finished_at" db:"finished_at"`
	OK          *bool           `json:"ok" db:"ok"`
	Error       string          `json:"error" db:"error"`
	Stats       json.RawMessage `json:"stats" db:"stats"`
}

type irisSettings struct {
	BaseURL      string             `json:"base_url"`
	VerifyTLS    bool               `json:"verify_tls"`
	CAPEM        string             `json:"ca_pem"`
	HasKey       bool               `json:"has_key"`
	Enabled      bool               `json:"enabled"`
	Interval     int                `json:"interval"`
	CustomerID   *int64             `json:"customer_id"`
	CustomerName string             `json:"customer_name"`
	Options      irisexport.Options `json:"options"`
	LastRunAt    *time.Time         `json:"last_run_at"`
	LastError    string             `json:"last_error"`
}

// GET /api/iris-export
func (s *Server) getIRISExport(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	out := map[string]any{"settings": nil, "progress": s.iris.Running(), "base_url_configured": s.cfg.BaseURL != nil, "defaults": irisexport.DefaultOptions()}
	c, err := s.iris.Load(ctx)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if c != nil {
		out["settings"] = irisSettings{BaseURL: c.BaseURL, VerifyTLS: c.VerifyTLS, CAPEM: c.CAPEM, HasKey: c.Secret != nil, Enabled: c.Enabled, Interval: c.Interval,
			CustomerID: c.CustomerID, CustomerName: c.CustomerName, Options: c.Options, LastRunAt: c.LastRunAt, LastError: c.LastError}
	}
	var linked int
	if err := s.db.QueryRow(ctx, `SELECT count(*)::int FROM iris_assets WHERE remote_id IS NOT NULL`).Scan(&linked); err != nil {
		return err
	}
	runs, err := list[irisRun](ctx, s.db, `SELECT id, triggered_by, started_at, finished_at, ok, error, stats FROM iris_runs ORDER BY id DESC LIMIT 30`)
	if err != nil {
		return err
	}
	out["linked"], out["runs"] = linked, runs
	writeJSON(w, 200, out)
	return nil
}

type irisInput struct {
	BaseURL      string             `json:"base_url"`
	VerifyTLS    bool               `json:"verify_tls"`
	CAPEM        string             `json:"ca_pem"`
	APIKey       string             `json:"api_key"` // write-only; empty keeps the stored key
	Enabled      bool               `json:"enabled"`
	Interval     int                `json:"interval"`
	CustomerID   *int64             `json:"customer_id"`
	CustomerName string             `json:"customer_name"`
	Options      irisexport.Options `json:"options"`
}

func (in *irisInput) validate() error {
	if _, err := connector.ParseBaseURL(in.BaseURL); err != nil || strings.ContainsAny(in.BaseURL, "?#") {
		return errBad("invalid_url", "base URL must be http(s)://host[:port] without credentials")
	}
	in.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	in.CAPEM = strings.TrimSpace(in.CAPEM)
	if len(in.CAPEM) > 64<<10 {
		return errBad("invalid_ca", "CA bundle too large")
	}
	if in.CAPEM != "" {
		if _, err := connector.HTTPClient(connector.Config{VerifyTLS: true, CAPEM: in.CAPEM}); err != nil {
			return errBad("invalid_ca", err.Error())
		}
	}
	in.APIKey = strings.TrimSpace(in.APIKey)
	if len(in.APIKey) > 512 || strings.ContainsFunc(in.APIKey, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errBad("invalid_secret", "the API key contains characters that are not allowed")
	}
	if in.Interval == 0 {
		in.Interval = 3600
	}
	if in.Interval < 300 || in.Interval > 30*86400 {
		return errBad("invalid_interval", "interval between 300 s and 30 days")
	}
	if in.CustomerID != nil && *in.CustomerID <= 0 {
		return errBad("invalid_customer", "invalid customer")
	}
	if len(in.CustomerName) > 200 {
		return errBad("invalid_customer", "customer name too long")
	}
	o := &in.Options
	for _, t := range o.AssetTypes {
		if !engine.ValidType(t) {
			return errBad("invalid_type", "unknown asset type "+t)
		}
	}
	for t, id := range o.TypeMap {
		if !engine.ValidType(t) || id <= 0 {
			return errBad("invalid_type", "invalid type mapping for "+t)
		}
	}
	if len(o.Tags) > 50 || slices.ContainsFunc(o.Tags, func(t string) bool { return strings.TrimSpace(t) == "" || len(t) > 100 }) {
		return errBad("invalid_tags", "at most 50 tags with up to 100 characters")
	}
	if !slices.Contains(irisexport.Severities, o.MinSeverity) {
		return errBad("invalid_severity", "unknown severity")
	}
	if o.MaxFindings < 0 || o.MaxFindings > 1000 {
		return errBad("invalid_limit", "between 0 and 1000 findings per asset")
	}
	if o.FallbackType < 0 {
		return errBad("invalid_type", "invalid fallback type")
	}
	if in.Enabled && (in.CustomerID == nil || o.FallbackType == 0) {
		return errBad("incomplete", "choose a customer and an asset type for everything else before you switch the export on")
	}
	return nil
}

// PUT /api/iris-export
func (s *Server) saveIRISExport(w http.ResponseWriter, r *http.Request) error {
	var in irisInput
	in.Options = irisexport.DefaultOptions()
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	err := s.iris.Exclusive(func() error { return s.storeIRISExport(r, &in) })
	if errors.Is(err, irisexport.ErrRunning) {
		return errConflict("running", "an export is running – try again in a moment")
	}
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) storeIRISExport(r *http.Request, in *irisInput) error {
	ctx := r.Context()
	old, err := s.iris.Load(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		old, err = nil, nil
	}
	if err != nil {
		return err
	}
	if in.APIKey == "" {
		if old == nil || old.Secret == nil {
			return errBad("credentials_required", "an API key is required")
		}
		// As with the data sources (checkSecretTarget): the stored key is
		// never sent to a new place without entering it again.
		if old.BaseURL != in.BaseURL || (old.VerifyTLS && !in.VerifyTLS) || (in.CAPEM != "" && in.CAPEM != old.CAPEM) {
			return errBad("credentials_required", "the export now points somewhere else: enter the API key again")
		}
	}
	var sealed []byte
	if in.APIKey != "" {
		if sealed, err = s.iris.SealKey(in.APIKey); err != nil {
			return err
		}
	}
	cfg, err := json.Marshal(in.Options)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO iris_export(base_url, verify_tls, ca_pem, secret, enabled, interval_seconds, customer_id, customer_name, config)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (id) DO UPDATE SET base_url=EXCLUDED.base_url, verify_tls=EXCLUDED.verify_tls, ca_pem=EXCLUDED.ca_pem, secret=COALESCE(EXCLUDED.secret, iris_export.secret),
			enabled=EXCLUDED.enabled, interval_seconds=EXCLUDED.interval_seconds, customer_id=EXCLUDED.customer_id, customer_name=EXCLUDED.customer_name, config=EXCLUDED.config, updated_at=now()`,
		in.BaseURL, in.VerifyTLS, in.CAPEM, sealed, in.Enabled, in.Interval, in.CustomerID, in.CustomerName, cfg); err != nil {
		return err
	}
	if old != nil && (old.BaseURL != in.BaseURL || !sameID(old.CustomerID, in.CustomerID)) {
		if err := unlinkIRIS(r, tx); err != nil {
			return err
		}
	}
	audit.Log(ctx, tx, actor(r), "iris_export.updated", "iris_export", "", in.BaseURL, map[string]any{"base_url": in.BaseURL, "verify_tls": in.VerifyTLS,
		"ca_changed": old == nil || old.CAPEM != in.CAPEM, "customer_id": in.CustomerID, "customer_name": in.CustomerName, "enabled": in.Enabled, "interval": in.Interval,
		"options": in.Options, "api_key_changed": in.APIKey != ""})
	return tx.Commit(ctx)
}

func sameID(a, b *int64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

// unlinkIRIS forgets which entry belongs to which asset: IDs of one server or
// customer mean something else on another. What was sent stays known, so
// entries found again by name keep the changes of analysts.
func unlinkIRIS(r *http.Request, q querier) error {
	if _, err := q.Exec(r.Context(), `UPDATE iris_assets SET remote_id=NULL`); err != nil {
		return err
	}
	_, err := q.Exec(r.Context(), `UPDATE iris_findings SET finding_id=NULL`)
	return err
}

// DELETE /api/iris-export – removes the connection; IRIS keeps its entries.
func (s *Server) deleteIRISExport(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	err := s.iris.Exclusive(func() error {
		tx, err := s.db.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var url string
		if err := tx.QueryRow(ctx, `DELETE FROM iris_export RETURNING base_url`).Scan(&url); err != nil {
			return err
		}
		if err := unlinkIRIS(r, tx); err != nil {
			return err
		}
		audit.Log(ctx, tx, actor(r), "iris_export.deleted", "iris_export", "", url, nil)
		return tx.Commit(ctx)
	})
	if errors.Is(err, irisexport.ErrRunning) {
		return errConflict("running", "an export is running – try again in a moment")
	}
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// POST /api/iris-export/test – checks the stored connection and returns the
// customers and asset types to choose from.
func (s *Server) testIRISExport(w http.ResponseWriter, r *http.Request) error {
	res, err := s.iris.Test(r.Context())
	return irisAnswer(w, res, err)
}

// POST /api/iris-export/preview – what a run would change; changes nothing.
func (s *Server) previewIRISExport(w http.ResponseWriter, r *http.Request) error {
	res, err := s.iris.Preview(r.Context())
	return irisAnswer(w, res, err)
}

func irisAnswer(w http.ResponseWriter, res any, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": truncate(err.Error(), 500)})
		return nil
	}
	writeJSON(w, 200, map[string]any{"ok": true, "result": res})
	return nil
}

// POST /api/iris-export/run
func (s *Server) runIRISExport(w http.ResponseWriter, r *http.Request) error {
	c, err := s.iris.Load(r.Context())
	if err != nil {
		return err
	}
	if c.CustomerID == nil || c.Options.FallbackType == 0 {
		return errBad("incomplete", "choose a customer and an asset type for everything else first")
	}
	a := actor(r)
	started := s.iris.Trigger(a.Username)
	if started {
		audit.Log(r.Context(), s.db, a, "iris_export.run_triggered", "iris_export", "", c.BaseURL, nil)
	}
	writeJSON(w, 202, map[string]bool{"started": started})
	return nil
}
