package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/audit"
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
	"hetzner": {[]string{"token", "s3_access_key", "s3_secret_key"}, []string{"vrf_id", "resources", "s3_locations", "s3_endpoint", "s3_price_base", "s3_price_tb", "bucket_max_objects"}},
	// Collected by a netventory-agent (see handlers_agents.go).
	"agent_netscan": {[]string{}, []string{"vrf_id", "targets", "prefix_ids", "exclude", "ports", "rate", "concurrency"}},
	"agent_snmp": {[]string{"community", "v3_user", "v3_auth_proto", "v3_auth_pass", "v3_priv_proto", "v3_priv_pass"},
		[]string{"vrf_id", "hosts", "port", "version", "profile", "custom_oids", "type", "vendor", "timeout", "retries"}},
	// Network vulnerability scan (netventory-vulnscan); no credentials.
	"agent_vulnscan": {[]string{}, []string{"targets", "prefix_ids", "asset_types", "tags", "severity", "templates", "rate", "scan_new_assets"}},
	// Attack surface scan (netventory-vulnscan 0.2.0 or later) of the marked
	// targets, see handlers_asm.go; no credentials.
	"agent_asm": {[]string{}, []string{"view", "ports", "rate", "vuln_days", "severity", "templates"}},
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
	AgentID           *string                `json:"agent_id" db:"agent_id"`
	AgentName         *string                `json:"agent_name" db:"agent_name"`
	AgentOnline       bool                   `json:"agent_online" db:"agent_online"`
	AgentBusy         bool                   `json:"-" db:"agent_busy"`
	Running           bool                   `json:"running" db:"-"`
}

const connectorSelect = `SELECT c.id::text AS id, c.name, c.kind, c.base_url, c.config, c.secret IS NOT NULL AS has_secret, c.enabled, c.inventory_interval, c.status_interval,
	c.last_inventory_at, c.last_status_at, c.last_error,
	(SELECT count(*) FROM source_records s WHERE s.connector_id=c.id AND NOT s.gone)::int AS records,
	(SELECT count(DISTINCT asset_id) FROM source_records s WHERE s.connector_id=c.id AND NOT s.gone)::int AS assets,
	(SELECT count(*) FROM dns_records d WHERE d.connector_id=c.id)::int AS dns_records,
	c.agent_id::text AS agent_id, a.name AS agent_name,
	COALESCE(a.enabled AND a.last_seen_at > now() - make_interval(secs => a.poll_interval * 3), false) AS agent_online,
	EXISTS(SELECT 1 FROM agent_jobs j WHERE j.connector_id=c.id AND j.type='run' AND j.state IN ('pending','running')) AS agent_busy
	FROM connectors c LEFT JOIN agents a ON a.id = c.agent_id`

func (s *Server) listConnectors(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[connectorRow](r.Context(), s.db, connectorSelect+` ORDER BY c.name`)
	if err != nil {
		return err
	}
	for i := range rows {
		rows[i].Running = s.engine.IsRunning(rows[i].ID) || rows[i].AgentBusy
		rows[i].SecretKeys = connectorSchema[rows[i].Kind].secrets
	}
	writeJSON(w, 200, rows)
	return nil
}

func (s *Server) getConnector(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	c, err := one[connectorRow](ctx, s.db, connectorSelect+` WHERE c.id=$1`, r.PathValue("id"))
	if err != nil {
		return err
	}
	c.Running = s.engine.IsRunning(c.ID) || c.AgentBusy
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
	// Required for agent_* kinds; optional for HTTP kinds (empty: the server
	// fetches the source itself).
	AgentID string `json:"agent_id"`
}

func (in *connectorInput) validate() error {
	sch, ok := connectorSchema[in.Kind]
	if !ok {
		return errBad("invalid_kind", "unknown connector kind")
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 100 {
		return errBad("invalid_name", "name required (max 100)")
	}
	if engine.IsAgentKind(in.Kind) {
		if !uuidRe.MatchString(in.AgentID) {
			return errBad("invalid_agent", "an agent is required for this source")
		}
		in.BaseURL = "agent:" + in.AgentID
		if err := validateAgentSource(in); err != nil {
			return err
		}
	} else {
		in.AgentID = strings.TrimSpace(in.AgentID)
		if in.AgentID != "" && !uuidRe.MatchString(in.AgentID) {
			return errBad("invalid_agent", "invalid agent")
		}
		if _, err := connector.ParseBaseURL(in.BaseURL); err != nil {
			return errBad("invalid_url", err.Error())
		}
		in.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	}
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
		if k == "s3_endpoint" && v != "" {
			if _, err := connector.ParseBaseURL(strings.ReplaceAll(v, "{location}", "fsn1")); err != nil || !strings.Contains(v, "{location}") {
				return errBad("invalid_url", "s3_endpoint: https://…{location}… expected")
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
	if in.AgentID != "" {
		if err := s.checkAgentSource(ctx, &in); err != nil {
			return err
		}
	}
	if id != "" {
		if err := s.checkSecretTarget(ctx, id, &in); err != nil {
			return err
		}
	}
	cfg, _ := json.Marshal(engine.ConnectorConfig{VerifyTLS: in.VerifyTLS, CAPEM: in.CAPEM, Options: in.Options})
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	created := id == ""
	if created {
		if err := tx.QueryRow(ctx, `INSERT INTO connectors(name, kind, base_url, config, enabled, inventory_interval, status_interval, agent_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`,
			in.Name, in.Kind, in.BaseURL, cfg, in.Enabled, in.InventoryInterval, in.StatusInterval, nullable(&in.AgentID)).Scan(&id); err != nil {
			return err
		}
	} else {
		if _, err := tx.Exec(ctx, `UPDATE connectors SET name=$2, base_url=$3, config=$4, enabled=$5, inventory_interval=$6, status_interval=$7, agent_id=$8, updated_at=now() WHERE id=$1`,
			id, in.Name, in.BaseURL, cfg, in.Enabled, in.InventoryInterval, in.StatusInterval, nullable(&in.AgentID)); err != nil {
			return err
		}
		// Open jobs of a previous assignment (another agent, or now the
		// server) are void: the old agent must not report for it any more.
		if _, err := tx.Exec(ctx, `UPDATE agent_jobs SET state='failed', error='the source was moved to another collector', finished_at=now()
			WHERE connector_id=$1 AND state IN ('pending','running') AND agent_id IS DISTINCT FROM $2::uuid`, id, nullable(&in.AgentID)); err != nil {
			return err
		}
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
		"options": in.Options, "enabled": in.Enabled, "agent_id": in.AgentID, "credentials_changed": changedKeys})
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
	if agent, err := s.isAgentSource(r.Context(), r.PathValue("id")); err != nil {
		return err
	} else if agent {
		// The agent runs the test; the UI polls GET /api/agent-jobs/{job_id}.
		jobID, _, err := s.enqueueAgentJob(r.Context(), r.PathValue("id"), "test")
		if err != nil {
			return err
		}
		writeJSON(w, 202, map[string]any{"ok": true, "pending": true, "job_id": jobID})
		return nil
	}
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
	agent, err := s.isAgentSource(r.Context(), id)
	if err != nil {
		return err
	}
	var started bool
	if agent {
		if _, started, err = s.enqueueAgentJob(r.Context(), id, "run"); err != nil {
			return err
		}
	} else {
		started = s.engine.Trigger(id)
	}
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

// isAgentSource returns whether the source is collected by an agent (404 if unknown).
func (s *Server) isAgentSource(ctx context.Context, id string) (bool, error) {
	var agent bool
	err := s.db.QueryRow(ctx, `SELECT agent_id IS NOT NULL FROM connectors WHERE id=$1`, id).Scan(&agent)
	return agent, err
}

// checkSecretTarget refuses to send stored credentials to a new place without
// entering them again. Otherwise anyone who can edit a source (or holds an
// admin session or token for a moment) could point it at their own host, or
// at an agent they control, and receive the plaintext credentials on the
// next test or sync. "New place" is a changed address (base URL, Wazuh
// indexer URL or S3 endpoint), another collector, TLS verification turned
// off or a new CA.
func (s *Server) checkSecretTarget(ctx context.Context, id string, in *connectorInput) error {
	var (
		baseURL, agentID string
		cfg              engine.ConnectorConfig
		sealed           []byte
	)
	if err := s.db.QueryRow(ctx, `SELECT base_url, config, COALESCE(agent_id::text, ''), secret FROM connectors WHERE id=$1`, id).
		Scan(&baseURL, &cfg, &agentID, &sealed); err != nil {
		return err
	}
	if sealed == nil {
		return nil
	}
	moved := baseURL != in.BaseURL || agentID != in.AgentID ||
		(cfg.VerifyTLS && !in.VerifyTLS) ||
		(in.CAPEM != "" && in.CAPEM != cfg.CAPEM) ||
		cfg.Options["indexer_url"] != in.Options["indexer_url"] ||
		cfg.Options["s3_endpoint"] != in.Options["s3_endpoint"]
	if !moved {
		return nil
	}
	stored := map[string]string{}
	if plain, err := s.box.Open(sealed, "connector:"+id); err == nil {
		_ = json.Unmarshal(plain, &stored)
	}
	var missing []string
	for k, v := range stored {
		if v != "" && in.Secret[k] == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return errBad("credentials_required", "the source now points somewhere else: enter the credentials again ("+strings.Join(missing, ", ")+")")
}
