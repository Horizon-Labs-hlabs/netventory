package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"netventory/internal/audit"
	"netventory/internal/connector"
	"netventory/internal/engine"
)

// Allowed secret and option keys per kind (everything else is rejected).
var connectorSchema = map[string]struct{ secrets, options []string }{
	"proxmox": {[]string{"token_id", "token_secret"}, []string{"vrf_id"}},
	"vcenter": {[]string{"username", "password"}, []string{"vrf_id"}},
	"checkmk": {[]string{"username", "secret"}, []string{"vrf_id"}},
	"wazuh":   {[]string{"username", "password", "indexer_username", "indexer_password"}, []string{"vrf_id", "indexer_url", "dashboard_url"}},
	"pihole":  {[]string{"password"}, []string{"dns_server"}},
	"rancher": {[]string{"token"}, []string{"vrf_id", "clusters", "exclude_namespaces", "backup_check", "backup_max_age_hours"}},
}

type connectorRow struct {
	ID                string                 `json:"id" db:"id"`
	Name              string                 `json:"name" db:"name"`
	Kind              string                 `json:"kind" db:"kind"`
	BaseURL           string                 `json:"base_url" db:"base_url"`
	Config            engine.ConnectorConfig `json:"config" db:"config"`
	SecretKeys        []string               `json:"secret_keys" db:"-"`
	HasSecret         bool                   `json:"has_secret" db:"has_secret"`
	Enabled           bool                   `json:"enabled" db:"enabled"`
	InventoryInterval int                    `json:"inventory_interval" db:"inventory_interval"`
	StatusInterval    int                    `json:"status_interval" db:"status_interval"`
	LastInventoryAt   *time.Time             `json:"last_inventory_at" db:"last_inventory_at"`
	LastStatusAt      *time.Time             `json:"last_status_at" db:"last_status_at"`
	LastError         string                 `json:"last_error" db:"last_error"`
	Records           int                    `json:"records" db:"records"`
	Assets            int                    `json:"assets" db:"assets"`
	DNSRecords        int                    `json:"dns_records" db:"dns_records"`
	Running           bool                   `json:"running" db:"-"`
}

const connectorSelect = `SELECT id::text, name, kind, base_url, config, secret IS NOT NULL AS has_secret, enabled, inventory_interval, status_interval,
	last_inventory_at, last_status_at, last_error,
	(SELECT count(*) FROM source_records s WHERE s.connector_id=c.id AND NOT s.gone)::int AS records,
	(SELECT count(DISTINCT asset_id) FROM source_records s WHERE s.connector_id=c.id AND NOT s.gone)::int AS assets,
	(SELECT count(*) FROM dns_records d WHERE d.connector_id=c.id)::int AS dns_records
	FROM connectors c`

func (s *Server) listConnectors(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[connectorRow](r.Context(), s.db, connectorSelect+` ORDER BY name`)
	if err != nil {
		return err
	}
	for i := range rows {
		rows[i].Running = s.engine.IsRunning(rows[i].ID)
		rows[i].SecretKeys = connectorSchema[rows[i].Kind].secrets
	}
	writeJSON(w, 200, rows)
	return nil
}

func (s *Server) getConnector(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	c, err := one[connectorRow](ctx, s.db, connectorSelect+` WHERE id=$1`, r.PathValue("id"))
	if err != nil {
		return err
	}
	c.Running = s.engine.IsRunning(c.ID)
	c.SecretKeys = connectorSchema[c.Kind].secrets
	type run struct {
		ID         int64           `json:"id" db:"id"`
		Kind       string          `json:"kind" db:"kind"`
		StartedAt  time.Time       `json:"started_at" db:"started_at"`
		FinishedAt *time.Time      `json:"finished_at" db:"finished_at"`
		OK         *bool           `json:"ok" db:"ok"`
		Error      string          `json:"error" db:"error"`
		Stats      json.RawMessage `json:"stats" db:"stats"`
	}
	runs, err := list[run](ctx, s.db, `SELECT id, kind, started_at, finished_at, ok, error, stats FROM connector_runs WHERE connector_id=$1 ORDER BY id DESC LIMIT 30`, c.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"connector": c, "runs": runs})
	return nil
}

type connectorInput struct {
	Name              string            `json:"name"`
	Kind              string            `json:"kind"`
	BaseURL           string            `json:"base_url"`
	VerifyTLS         bool              `json:"verify_tls"`
	CAPEM             string            `json:"ca_pem"`
	Options           map[string]string `json:"options"`
	Secret            map[string]string `json:"secret"` // write-only; omitted keys keep their value
	Enabled           bool              `json:"enabled"`
	InventoryInterval int               `json:"inventory_interval"`
	StatusInterval    int               `json:"status_interval"`
}

func (in *connectorInput) validate() error {
	sch, ok := connectorSchema[in.Kind]
	if !ok {
		return errBad("invalid_kind", "unknown connector kind")
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 100 {
		return errBad("invalid_name", "name required (max 100)")
	}
	if _, err := connector.ParseBaseURL(in.BaseURL); err != nil {
		return errBad("invalid_url", err.Error())
	}
	in.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	for k := range in.Secret {
		if !contains(sch.secrets, k) {
			return errBad("invalid_secret", "unknown credential field "+k)
		}
	}
	for k, v := range in.Options {
		if !contains(sch.options, k) {
			return errBad("invalid_option", "unknown option "+k)
		}
		if (k == "indexer_url" || k == "dashboard_url") && v != "" {
			if _, err := connector.ParseBaseURL(v); err != nil {
				return errBad("invalid_url", k+": "+err.Error())
			}
		}
	}
	if len(in.CAPEM) > 64<<10 {
		return errBad("invalid_ca", "CA bundle too large")
	}
	if in.InventoryInterval == 0 {
		in.InventoryInterval = 3600
	}
	if in.StatusInterval == 0 {
		in.StatusInterval = 120
	}
	if in.InventoryInterval < 300 || in.StatusInterval < 60 {
		return errBad("invalid_interval", "inventory interval >= 300 s, status interval >= 60 s")
	}
	return nil
}

func (s *Server) saveConnector(w http.ResponseWriter, r *http.Request) error {
	var in connectorInput
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if id != "" {
		var kind string
		if err := s.db.QueryRow(ctx, `SELECT kind FROM connectors WHERE id=$1`, id).Scan(&kind); err != nil {
			return err
		}
		in.Kind = kind // kind is immutable
	}
	if err := in.validate(); err != nil {
		return err
	}
	cfg, _ := json.Marshal(engine.ConnectorConfig{VerifyTLS: in.VerifyTLS, CAPEM: in.CAPEM, Options: in.Options})
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	created := id == ""
	if created {
		if err := tx.QueryRow(ctx, `INSERT INTO connectors(name, kind, base_url, config, enabled, inventory_interval, status_interval) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id::text`,
			in.Name, in.Kind, in.BaseURL, cfg, in.Enabled, in.InventoryInterval, in.StatusInterval).Scan(&id); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `UPDATE connectors SET name=$2, base_url=$3, config=$4, enabled=$5, inventory_interval=$6, status_interval=$7, updated_at=now() WHERE id=$1`,
		id, in.Name, in.BaseURL, cfg, in.Enabled, in.InventoryInterval, in.StatusInterval); err != nil {
		return err
	}
	if len(in.Secret) > 0 {
		cur := map[string]string{}
		var sealed []byte
		_ = tx.QueryRow(ctx, `SELECT secret FROM connectors WHERE id=$1`, id).Scan(&sealed)
		if sealed != nil {
			if plain, err := s.box.Open(sealed, "connector:"+id); err == nil {
				_ = json.Unmarshal(plain, &cur)
			}
		}
		for k, v := range in.Secret {
			if v != "" {
				cur[k] = v
			}
		}
		plain, _ := json.Marshal(cur)
		if sealed, err = s.box.Seal(plain, "connector:"+id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE connectors SET secret=$2 WHERE id=$1`, id, sealed); err != nil {
			return err
		}
	}
	changedKeys := []string{}
	for k := range in.Secret {
		changedKeys = append(changedKeys, k)
	}
	action := "connector.updated"
	if created {
		action = "connector.created"
	}
	audit.Log(ctx, tx, actor(r), action, "connector", id, in.Name, map[string]any{"kind": in.Kind, "base_url": in.BaseURL, "verify_tls": in.VerifyTLS,
		"options": in.Options, "enabled": in.Enabled, "credentials_changed": changedKeys})
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, map[string]string{"id": id})
	return nil
}

func (s *Server) deleteConnector(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	ctx := r.Context()
	if s.engine.IsRunning(id) {
		return errConflict("running", "a sync is running – try again in a moment")
	}
	var name string
	if err := s.db.QueryRow(ctx, `DELETE FROM connectors WHERE id=$1 RETURNING name`, id).Scan(&name); err != nil {
		return err
	}
	// Assets that were only known through this source stay (manual cleanup), but lose their records.
	audit.Log(ctx, s.db, actor(r), "connector.deleted", "connector", id, name, nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) testConnector(w http.ResponseWriter, r *http.Request) error {
	res, err := s.engine.Test(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": truncate(err.Error(), 500)})
		return nil
	}
	writeJSON(w, 200, map[string]any{"ok": true, "result": res})
	return nil
}

func (s *Server) syncConnector(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var exists bool
	if err := s.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM connectors WHERE id=$1)`, id).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errNotFound()
	}
	started := s.engine.Trigger(id)
	audit.Log(r.Context(), s.db, actor(r), "connector.sync_triggered", "connector", id, "", nil)
	writeJSON(w, 202, map[string]bool{"started": started})
	return nil
}

// GET /api/records?connector=&q= – raw view of what a source reported.
func (s *Server) listRecords(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	rows, err := list[recordRow](r.Context(), s.db, recordSelect+` WHERE s.connector_id=$1::uuid AND ($2='' OR s.data->>'name' ILIKE '%'||$2||'%') AND (NOT s.gone OR $3)
		ORDER BY s.data->>'name' LIMIT 1000`, q.Get("connector"), escapeLike(q.Get("q")), q.Get("gone") == "1")
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}
