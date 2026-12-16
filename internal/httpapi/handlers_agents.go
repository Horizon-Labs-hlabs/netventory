package httpapi

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/audit"
	"netventory/internal/auth"
	"netventory/internal/engine"
)

// AgentTokenPrefix marks agent credentials; they are never accepted as user API tokens.
const AgentTokenPrefix = "nva_"

// AgentProtocol is the agent API version this server speaks.
const AgentProtocol = 1

const (
	agentMaxBody    = 1 << 20
	agentMaxResults = 32 << 20 // decompressed size of one result upload
	agentMaxRecords = 100_000
	// HTTP sources upload more: a Wazuh inventory carries every CVE of
	// every host.
	agentMaxHTTPResults = 128 << 20
	agentMaxHTTPVulns   = 200_000
	agentJobStaleness   = 30 * time.Minute
	// A vulnerability scan may run for hours once the agent picked it up.
	agentScanStaleness = 24 * time.Hour
)

// agentCapabilities are the collectors an agent may announce on register:
// netscan, snmp and vulnscan run the source kind agent_<capability>, http
// runs the HTTP sources (Proxmox, vCenter, Checkmk, Wazuh, Rancher, Pi-hole)
// assigned to the agent.
var agentCapabilities = []string{"netscan", "snmp", "http", "vulnscan"}

// capabilityASM marks a scanner that runs agent_asm sources. Agents announce
// it as a feature, not as a capability: older servers refuse capabilities
// they do not know, but ignore unknown fields.
const capabilityASM = "asm"

// defaultAgentCapabilities is assumed for agents that announce none
// (netventory-agent before capabilities existed).
var defaultAgentCapabilities = []string{"netscan", "snmp"}

// parseCapabilities validates the capabilities an agent announced.
func parseCapabilities(in *[]string) ([]string, error) {
	if in == nil {
		return slices.Clone(defaultAgentCapabilities), nil
	}
	out := []string{}
	for _, c := range *in {
		c = strings.ToLower(strings.TrimSpace(c))
		if !slices.Contains(agentCapabilities, c) {
			return nil, errBad("invalid_capability", "unknown capability "+truncate(c, 40)+" (allowed: "+strings.Join(agentCapabilities, ", ")+")")
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, errBad("invalid_capability", "at least one capability required")
	}
	slices.Sort(out)
	return out, nil
}

// agentSupportsKind checks that an agent with these capabilities may run a
// source of the kind. A vulnerability scanner never runs inventory sources:
// it is deployed with a different trust model (see docs/agents.md).
func agentSupportsKind(caps []string, kind string) error {
	need := engine.AgentCapability(kind)
	if !slices.Contains(caps, need) {
		msg := "this agent cannot run " + need + " sources (capabilities: " + strings.Join(caps, ", ") + ")"
		if need == "http" {
			msg += "; HTTP sources need netventory-agent 0.2.0 or later"
		}
		if need == capabilityASM {
			msg += "; attack surface scans need netventory-vulnscan 0.2.0 or later"
		}
		return errBad("agent_capability", msg)
	}
	if need != "vulnscan" && need != capabilityASM && slices.Contains(caps, "vulnscan") {
		return errBad("agent_capability", "a vulnerability scanner agent cannot run "+need+" sources")
	}
	return nil
}

// ---------------------------------------------------------------- admin API

type agentRow struct {
	ID           string     `json:"id" db:"id"`
	Name         string     `json:"name" db:"name"`
	Prefix       string     `json:"token_prefix" db:"prefix"`
	Enabled      bool       `json:"enabled" db:"enabled"`
	PollInterval int        `json:"poll_interval" db:"poll_interval"`
	Hostname     string     `json:"hostname" db:"hostname"`
	Version      string     `json:"version" db:"version"`
	Arch         string     `json:"arch" db:"arch"`
	OS           string     `json:"os" db:"os"`
	IPs          []string   `json:"ips" db:"ips"`
	Capabilities []string   `json:"capabilities" db:"capabilities"`
	ScanAllow    []string   `json:"scan_allow" db:"scan_allow"` // networks a scanner may scan; null: not reported
	RemoteIP     string     `json:"remote_ip" db:"remote_ip"`
	RegisteredAt *time.Time `json:"registered_at" db:"registered_at"`
	LastSeenAt   *time.Time `json:"last_seen_at" db:"last_seen_at"`
	Online       bool       `json:"online" db:"online"`
	Sources      int        `json:"sources" db:"sources"`
	CreatedAt    time.Time  `json:"created_at" db:"created_at"`
}

const agentSelect = `SELECT id::text, name, prefix, enabled, poll_interval, hostname, version, arch, os, ips, capabilities, coalesce(scan_allow::text[], '{}') AS scan_allow, remote_ip,
	registered_at, last_seen_at,
	COALESCE(enabled AND last_seen_at > now() - make_interval(secs => poll_interval * 3), false) AS online,
	(SELECT count(*) FROM connectors c WHERE c.agent_id = a.id)::int AS sources,
	created_at
	FROM agents a`

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[agentRow](r.Context(), s.db, agentSelect+` ORDER BY name`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

type agentInput struct {
	Name         *string `json:"name"`
	Enabled      *bool   `json:"enabled"`
	PollInterval *int    `json:"poll_interval"`
}

func (in *agentInput) validate(create bool) error {
	if create && in.Name == nil {
		return errBad("invalid_name", "name required (max 100)")
	}
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if n == "" || len(n) > 100 {
			return errBad("invalid_name", "name required (max 100)")
		}
		in.Name = &n
	}
	if in.PollInterval != nil && (*in.PollInterval < 10 || *in.PollInterval > 600) {
		return errBad("invalid_interval", "poll interval must be between 10 and 600 s")
	}
	return nil
}

func newAgentToken() (token, prefix string) {
	token = AgentTokenPrefix + auth.RandomToken()
	return token, token[:len(AgentTokenPrefix)+6]
}

// POST /api/agents – the token is returned exactly once.
func (s *Server) createAgent(w http.ResponseWriter, r *http.Request) error {
	var in agentInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(true); err != nil {
		return err
	}
	poll := 30
	if in.PollInterval != nil {
		poll = *in.PollInterval
	}
	enabled := in.Enabled == nil || *in.Enabled
	tok, prefix := newAgentToken()
	ctx := r.Context()
	var id string
	if err := s.db.QueryRow(ctx, `INSERT INTO agents(name, token_hash, prefix, enabled, poll_interval) VALUES ($1,$2,$3,$4,$5) RETURNING id::text`,
		*in.Name, auth.HashToken(tok), prefix, enabled, poll).Scan(&id); err != nil {
		return err
	}
	audit.Log(ctx, s.db, actor(r), "agent.created", "agent", id, *in.Name, map[string]any{"poll_interval": poll, "enabled": enabled})
	writeJSON(w, 201, map[string]string{"id": id, "token": tok})
	return nil
}

func (s *Server) updateAgent(w http.ResponseWriter, r *http.Request) error {
	var in agentInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(false); err != nil {
		return err
	}
	ctx := r.Context()
	id := r.PathValue("id")
	var name string
	if err := s.db.QueryRow(ctx, `UPDATE agents SET name=COALESCE($2,name), enabled=COALESCE($3,enabled), poll_interval=COALESCE($4,poll_interval), updated_at=now()
		WHERE id=$1 RETURNING name`, id, in.Name, in.Enabled, in.PollInterval).Scan(&name); err != nil {
		return err
	}
	audit.Log(ctx, s.db, actor(r), "agent.updated", "agent", id, name, in)
	writeJSON(w, 200, map[string]string{"id": id})
	return nil
}

func (s *Server) rotateAgentToken(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id := r.PathValue("id")
	tok, prefix := newAgentToken()
	var name string
	if err := s.db.QueryRow(ctx, `UPDATE agents SET token_hash=$2, prefix=$3, updated_at=now() WHERE id=$1 RETURNING name`,
		id, auth.HashToken(tok), prefix).Scan(&name); err != nil {
		return err
	}
	audit.Log(ctx, s.db, actor(r), "agent.token_rotated", "agent", id, name, nil)
	writeJSON(w, 200, map[string]string{"id": id, "token": tok})
	return nil
}

// DELETE /api/agents/{id} – refused (409 in_use) while sources still use the agent.
func (s *Server) deleteAgent(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id := r.PathValue("id")
	var name string
	if err := s.db.QueryRow(ctx, `DELETE FROM agents WHERE id=$1 RETURNING name`, id).Scan(&name); err != nil {
		return err
	}
	audit.Log(ctx, s.db, actor(r), "agent.deleted", "agent", id, name, nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type agentJobRow struct {
	ID          string          `json:"id" db:"id"`
	AgentID     string          `json:"agent_id" db:"agent_id"`
	ConnectorID string          `json:"connector_id" db:"connector_id"`
	Type        string          `json:"type" db:"type"`
	Params      json.RawMessage `json:"params" db:"params"`
	State       string          `json:"state" db:"state"`
	Result      json.RawMessage `json:"result" db:"result"`
	Error       string          `json:"error" db:"error"`
	CreatedAt   time.Time       `json:"created_at" db:"created_at"`
	FinishedAt  *time.Time      `json:"finished_at" db:"finished_at"`
}

func (s *Server) getAgentJob(w http.ResponseWriter, r *http.Request) error {
	j, err := one[agentJobRow](r.Context(), s.db, `SELECT id::text, agent_id::text, connector_id::text, type, params, state, result, error, created_at, finished_at
		FROM agent_jobs WHERE id=$1`, r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, j)
	return nil
}

// enqueueAgentJob creates a job for an agent-backed source unless an
// identical one is still open. It returns the job id.
func (s *Server) enqueueAgentJob(ctx context.Context, connectorID, typ string) (string, bool, error) {
	if typ == "run" {
		s.expireAgentJobs(ctx)
		return s.engine.EnqueueAgentRun(ctx, connectorID, nil)
	}
	var agentID string
	if err := s.db.QueryRow(ctx, `SELECT agent_id::text FROM connectors WHERE id=$1 AND agent_id IS NOT NULL`, connectorID).Scan(&agentID); err != nil {
		return "", false, err
	}
	s.expireAgentJobs(ctx)
	var id string
	err := s.db.QueryRow(ctx, `SELECT id::text FROM agent_jobs WHERE connector_id=$1 AND type=$2 AND state IN ('pending','running') LIMIT 1`,
		connectorID, typ).Scan(&id)
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", false, err
	}
	err = s.db.QueryRow(ctx, `INSERT INTO agent_jobs(agent_id, connector_id, type) VALUES ($1,$2,$3) RETURNING id::text`, agentID, connectorID, typ).Scan(&id)
	return id, true, err
}

// expireAgentJobs fails jobs an agent never picked up or never finished.
func (s *Server) expireAgentJobs(ctx context.Context) {
	_, _ = s.db.Exec(ctx, `UPDATE agent_jobs j SET state='failed', error='agent did not complete the job in time', finished_at=now()
		WHERE j.state IN ('pending','running') AND CASE
			WHEN j.state='running' AND j.type='run' AND EXISTS(SELECT 1 FROM connectors c WHERE c.id=j.connector_id AND is_scanner_kind(c.kind))
			THEN coalesce(j.picked_at, j.created_at) < now() - make_interval(secs => $2)
			ELSE j.created_at < now() - make_interval(secs => $1) END`, agentJobStaleness.Seconds(), agentScanStaleness.Seconds())
	_, _ = s.db.Exec(ctx, `DELETE FROM agent_jobs WHERE finished_at < now() - interval '7 days'`)
}

// ------------------------------------------------------- agent-side API

type agentPrincipal struct {
	ID           string
	Name         string
	PollInterval int
}

type agentCtxKey struct{}

func agentFrom(r *http.Request) *agentPrincipal {
	a, _ := r.Context().Value(agentCtxKey{}).(*agentPrincipal)
	return a
}

func agentActor(r *http.Request) audit.Actor {
	a := agentFrom(r)
	return audit.Actor{Username: "agent:" + a.Name, IP: clientIPFrom(r)}
}

// agentHandle registers a route of the agent API. It is separate from
// handle(): agents authenticate with their own tokens and never get a user
// principal, so they cannot reach any other API.
func (s *Server) agentHandle(mux *http.ServeMux, pattern string, maxBody int64, fn handlerFunc) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if !s.apiLimiter.Allow(ip) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited", "message": "too many requests"})
			return
		}
		ctx := context.WithValue(r.Context(), ctxIP, ip)
		r = r.WithContext(ctx)
		a, err := s.authenticateAgent(r)
		if err != nil {
			writeErr(w, r, err)
			return
		}
		r = r.WithContext(context.WithValue(ctx, agentCtxKey{}, a))
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		if err := fn(w, r); err != nil {
			writeErr(w, r, err)
		}
	})
}

func (s *Server) authenticateAgent(r *http.Request) (*agentPrincipal, error) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(tok, AgentTokenPrefix) || len(tok) > 200 {
		return nil, &apiError{http.StatusUnauthorized, "unauthenticated", "agent token required"}
	}
	var a agentPrincipal
	var enabled bool
	var lastSeen *time.Time
	ctx := r.Context()
	err := s.db.QueryRow(ctx, `SELECT id::text, name, poll_interval, enabled, last_seen_at FROM agents WHERE token_hash=$1`,
		auth.HashToken(tok)).Scan(&a.ID, &a.Name, &a.PollInterval, &enabled, &lastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &apiError{http.StatusUnauthorized, "unauthenticated", "invalid agent token"}
	}
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, &apiError{http.StatusForbidden, "agent_disabled", "agent is disabled in netventory"}
	}
	if lastSeen == nil || time.Since(*lastSeen) > 5*time.Second {
		_, _ = s.db.Exec(ctx, `UPDATE agents SET last_seen_at=now(), remote_ip=$2 WHERE id=$1`, a.ID, clientIPFrom(r))
	}
	return &a, nil
}

// decodeAgent reads a JSON body, transparently gunzipping it. Unknown fields
// are ignored so newer agents keep working with older servers.
func decodeAgent(r *http.Request, limit int64, v any) error {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		return &apiError{http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json"}
	}
	var body io.Reader = r.Body
	switch strings.ToLower(r.Header.Get("Content-Encoding")) {
	case "":
	case "gzip":
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			return errBad("invalid_body", "invalid gzip body")
		}
		defer func() { _ = zr.Close() }()
		body = zr
	default:
		return &apiError{http.StatusUnsupportedMediaType, "unsupported_encoding", "only gzip is supported"}
	}
	// Limit the decompressed size too (zip bombs).
	lr := &io.LimitedReader{R: body, N: limit + 1}
	if err := json.NewDecoder(lr).Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) || lr.N <= 0 {
			return &apiError{http.StatusRequestEntityTooLarge, "too_large", "request body too large"}
		}
		return errBad("invalid_json", "invalid JSON: "+strings.TrimPrefix(err.Error(), "json: "))
	}
	if lr.N <= 0 {
		return &apiError{http.StatusRequestEntityTooLarge, "too_large", "request body too large"}
	}
	return nil
}

type agentRegisterInput struct {
	Name     string   `json:"name"`
	Hostname string   `json:"hostname"`
	Version  string   `json:"version"`
	Arch     string   `json:"arch"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
	Protocol int      `json:"protocol"`
	// Optional; missing means netscan and snmp (netventory-agent).
	Capabilities *[]string `json:"capabilities"`
	// Vulnerability scanners only: optional features ("asm") and their local
	// boundary (NV_SCAN_ALLOW), which netventory shows but cannot change.
	Features  []string `json:"features"`
	ScanAllow []string `json:"scan_allow"`
}

// scannerDetails validates what only a vulnerability scanner reports.
func (in *agentRegisterInput) scannerDetails(caps []string) ([]string, []netip.Prefix) {
	if !slices.Contains(caps, "vulnscan") {
		return caps, nil
	}
	if slices.Contains(in.Features, capabilityASM) {
		caps = append(slices.Clone(caps), capabilityASM)
		slices.Sort(caps)
	}
	var allow []netip.Prefix
	for _, s := range in.ScanAllow {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil && len(allow) < 256 {
			allow = append(allow, p.Masked())
		}
	}
	return caps, allow
}

// POST /api/agent/v1/register – idempotent; called on every agent start.
func (s *Server) agentRegister(w http.ResponseWriter, r *http.Request) error {
	var in agentRegisterInput
	if err := decodeAgent(r, agentMaxBody, &in); err != nil {
		return err
	}
	if in.Protocol != AgentProtocol {
		writeJSON(w, http.StatusUpgradeRequired, map[string]any{"error": "protocol_mismatch",
			"message": fmt.Sprintf("server speaks agent protocol %d", AgentProtocol), "protocol": AgentProtocol})
		return nil
	}
	caps, err := parseCapabilities(in.Capabilities)
	if err != nil {
		return err
	}
	caps, allow := in.scannerDetails(caps)
	ips := []string{}
	for _, ip := range in.IPs {
		if _, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil && len(ips) < 64 {
			ips = append(ips, strings.TrimSpace(ip))
		}
	}
	ipsJSON, _ := json.Marshal(ips)
	a := agentFrom(r)
	ctx := r.Context()
	if _, err := s.db.Exec(ctx, `UPDATE agents SET hostname=$2, version=$3, arch=$4, os=$5, ips=$6, registered_at=now(), last_seen_at=now(), remote_ip=$7,
		capabilities=$8, scan_allow=$9 WHERE id=$1`,
		a.ID, truncate(in.Hostname, 255), truncate(in.Version, 64), truncate(in.Arch, 32), truncate(in.OS, 32), ipsJSON, clientIPFrom(r), caps, allow); err != nil {
		return err
	}
	audit.Log(ctx, s.db, agentActor(r), "agent.registered", "agent", a.ID, a.Name,
		map[string]any{"hostname": in.Hostname, "version": in.Version, "arch": in.Arch, "capabilities": caps})
	cfg, err := s.buildAgentConfig(ctx, a.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"agent_id": a.ID, "name": a.Name, "poll_interval": a.PollInterval, "config_version": cfg.Version, "protocol": AgentProtocol,
		"capabilities": caps})
	return nil
}

type agentJob struct {
	ID          string          `json:"id" db:"id"`
	ConnectorID string          `json:"connector_id" db:"connector_id"`
	Type        string          `json:"type" db:"type"`
	Params      json.RawMessage `json:"params,omitempty" db:"params"`
}

// GET /api/agent/v1/poll – heartbeat; hands out pending jobs.
func (s *Server) agentPoll(w http.ResponseWriter, r *http.Request) error {
	a := agentFrom(r)
	ctx := r.Context()
	s.expireAgentJobs(ctx)
	// Only jobs of sources the agent can run (see buildAgentConfig).
	jobs, err := list[agentJob](ctx, s.db, `UPDATE agent_jobs j SET state='running', picked_at=now()
		WHERE j.agent_id=$1 AND j.state='pending' AND EXISTS(SELECT 1 FROM connectors c JOIN agents a ON a.id=c.agent_id
			WHERE c.id=j.connector_id AND agent_capability(c.kind) = ANY(a.capabilities))
		RETURNING j.id::text, j.connector_id::text, j.type, j.params`, a.ID)
	if err != nil {
		return err
	}
	cfg, err := s.buildAgentConfig(ctx, a.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"config_version": cfg.Version, "poll_interval": a.PollInterval, "jobs": jobs})
	return nil
}

type agentSource struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Kind              string            `json:"kind"`
	Enabled           bool              `json:"enabled"`
	InventoryInterval int               `json:"inventory_interval"`
	StatusInterval    int               `json:"status_interval"`
	Options           map[string]string `json:"options"`
	Secret            map[string]string `json:"secret"`
	Targets           []string          `json:"targets,omitempty"`
	// HTTP sources only: where and how the agent connects.
	BaseURL   string `json:"base_url,omitempty"`
	VerifyTLS bool   `json:"verify_tls,omitempty"`
	CAPEM     string `json:"ca_pem,omitempty"`
	// agent_vulnscan only: the assets of the scope, resolved server-side.
	ScanTargets *[]engine.ScanTarget `json:"scan_targets,omitempty"`
	// agent_asm only: what to scan, what never to touch, and what is known
	// about the hosts (which decides what needs a vulnerability scan).
	ASMTargets *[]engine.ASMTarget        `json:"asm_targets,omitempty"`
	ASMExclude []string                   `json:"asm_exclude,omitempty"`
	ASMKnown   map[string]engine.ASMKnown `json:"asm_known,omitempty"`
}

type agentConfig struct {
	Version string        `json:"config_version"`
	Sources []agentSource `json:"sources"`
}

// buildAgentConfig assembles everything an agent needs to run its sources.
// The version is a hash over the whole document, so any change (including
// credentials, a resized IPAM prefix or a new asset in a scan scope) makes
// the agent reload. Only sources whose kind the agent announced as
// capability are included.
func (s *Server) buildAgentConfig(ctx context.Context, agentID string) (*agentConfig, error) {
	rows, err := s.db.Query(ctx, `SELECT c.id::text, c.name, c.kind, c.base_url, c.enabled, c.inventory_interval, c.status_interval, c.config, c.secret
		FROM connectors c JOIN agents a ON a.id=c.agent_id
		WHERE c.agent_id=$1 AND agent_capability(c.kind) = ANY(a.capabilities) ORDER BY c.id`, agentID)
	if err != nil {
		return nil, err
	}
	type raw struct {
		src    agentSource
		sealed []byte
	}
	var raws []raw
	for rows.Next() {
		var x raw
		var cfg []byte
		var baseURL string
		if err := rows.Scan(&x.src.ID, &x.src.Name, &x.src.Kind, &baseURL, &x.src.Enabled, &x.src.InventoryInterval, &x.src.StatusInterval, &cfg, &x.sealed); err != nil {
			rows.Close()
			return nil, err
		}
		var cc engine.ConnectorConfig
		if err := json.Unmarshal(cfg, &cc); err != nil {
			rows.Close()
			return nil, err
		}
		x.src.Options = cc.Options
		if engine.IsHTTPKind(x.src.Kind) {
			x.src.BaseURL, x.src.VerifyTLS, x.src.CAPEM = baseURL, cc.VerifyTLS, cc.CAPEM
		}
		if x.src.Options == nil {
			x.src.Options = map[string]string{}
		}
		raws = append(raws, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := &agentConfig{Sources: []agentSource{}}
	for _, x := range raws {
		src := x.src
		sec, err := s.engine.OpenSecret(src.ID, x.sealed)
		if err != nil {
			return nil, err
		}
		src.Secret = sec
		delete(src.Options, "vrf_id") // server-side only
		switch src.Kind {
		case "agent_netscan":
			if src.Targets, err = s.resolveScanTargets(ctx, src.Options); err != nil {
				return nil, err
			}
			delete(src.Options, "targets")
			delete(src.Options, "prefix_ids")
		case engine.KindVulnscan:
			sc, err := engine.ResolveVulnScope(ctx, s.db, src.Options)
			if err != nil {
				return nil, err
			}
			ts, err := engine.ScopeTargets(ctx, s.db, sc, nil)
			if err != nil {
				return nil, err
			}
			src.ScanTargets = &ts
			src.Options = vulnscanAgentOptions(src.Options)
			src.Secret = map[string]string{}
			src.StatusInterval = 0 // no status runs
		case engine.KindASM:
			sc, err := engine.ResolveASM(ctx, s.db)
			if err != nil {
				return nil, err
			}
			src.ASMTargets = &sc.Targets
			for _, p := range sc.Exclude {
				src.ASMExclude = append(src.ASMExclude, p.String())
			}
			if src.ASMKnown, err = engine.ASMKnownHosts(ctx, s.db, src.ID, sc); err != nil {
				return nil, err
			}
			src.Options = asmAgentOptions(src.Options)
			src.Secret = map[string]string{}
			src.StatusInterval = 0
		}
		out.Sources = append(out.Sources, src)
	}
	b, _ := json.Marshal(out.Sources)
	sum := sha256.Sum256(b)
	out.Version = hex.EncodeToString(sum[:16])
	return out, nil
}

// resolveScanTargets merges literal targets and IPAM prefixes into CIDRs.
func (s *Server) resolveScanTargets(ctx context.Context, opts map[string]string) ([]string, error) {
	ps, err := engine.ResolveScanTargets(ctx, s.db, opts)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out, nil
}

// vulnscanAgentOptions returns the options the scanner needs, with defaults
// filled in; the scope and its filters stay server-side.
func vulnscanAgentOptions(o map[string]string) map[string]string {
	out := map[string]string{"severity": "medium", "templates": "", "rate": "50"}
	if v := o["severity"]; v != "" {
		out["severity"] = v
	}
	if v := o["rate"]; v != "" {
		out["rate"] = v
	}
	out["templates"] = strings.Join(engine.SplitList(strings.ToLower(o["templates"])), ",")
	return out
}

// asmAgentOptions returns the options of an attack surface scan with
// defaults. The view (internal, external) only matters for the assessment.
func asmAgentOptions(o map[string]string) map[string]string {
	out := vulnscanAgentOptions(o)
	out["ports"], out["vuln_days"] = "common", "7"
	if v := strings.Join(engine.SplitList(o["ports"]), ","); v != "" {
		out["ports"] = v
	}
	if v := o["vuln_days"]; v != "" {
		out["vuln_days"] = v
	}
	return out
}

// checkAgentSource runs the checks of an agent source that need the database:
// the agent must exist, and IPAM subnets picked for a scan must exist and be
// within the per-target size limit (resolveScanTargets would skip them).
func (s *Server) checkAgentSource(ctx context.Context, in *connectorInput) error {
	var caps []string
	err := s.db.QueryRow(ctx, `SELECT capabilities FROM agents WHERE id=$1`, in.AgentID).Scan(&caps)
	if errors.Is(err, pgx.ErrNoRows) {
		return errBad("agent_not_found", "agent not found")
	}
	if err != nil {
		return err
	}
	if err := agentSupportsKind(caps, in.Kind); err != nil {
		return err
	}
	if in.Kind != "agent_netscan" && in.Kind != engine.KindVulnscan {
		return nil
	}
	ids := splitList(in.Options["prefix_ids"])
	if len(ids) == 0 {
		return nil
	}
	rows, err := s.db.Query(ctx, `SELECT id::text, cidr::text FROM prefixes WHERE id::text = ANY($1)`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := map[string]bool{}
	for rows.Next() {
		var id, cidr string
		if err := rows.Scan(&id, &cidr); err != nil {
			return err
		}
		if _, err := parseTarget(cidr); err != nil {
			return errBad("prefix_too_large", "subnet "+err.Error())
		}
		found[id] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if !found[strings.ToLower(id)] {
			return errBad("prefix_not_found", "subnet not found: "+id)
		}
	}
	return nil
}

// scansUsingPrefix returns the names of agent network scans that scan the
// IPAM prefix; a subnet on the attack surface list counts as one.
func (s *Server) scansUsingPrefix(ctx context.Context, prefixID string) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT name FROM (SELECT name FROM connectors WHERE kind IN ('agent_netscan','agent_vulnscan')
		AND lower($1::text) = ANY(regexp_split_to_array(lower(COALESCE(config->'options'->>'prefix_ids','')), '[\s,;]+'))
		UNION ALL SELECT 'Attack Surface Management' FROM asm_targets WHERE prefix_id::text = lower($1::text)) x ORDER BY name`, prefixID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// DELETE /api/prefixes/{id} – refused while an agent network scan uses the subnet.
func (s *Server) deletePrefix(w http.ResponseWriter, r *http.Request) error {
	names, err := s.scansUsingPrefix(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	if len(names) > 0 {
		return errConflict("prefix_scanned", "subnet is scanned by agent source "+strings.Join(names, ", ")+" – remove it there first")
	}
	return s.deleteRow("prefixes", "prefix")(w, r)
}

// GET /api/agent/v1/config
func (s *Server) agentGetConfig(w http.ResponseWriter, r *http.Request) error {
	cfg, err := s.buildAgentConfig(r.Context(), agentFrom(r).ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, cfg)
	return nil
}

type agentResultInput struct {
	Type       string             `json:"type"`
	StartedAt  *time.Time         `json:"started_at"`
	FinishedAt *time.Time         `json:"finished_at"`
	Records    []connector.Record `json:"records"`
	Statuses   []connector.Status `json:"statuses"`
	Error      string             `json:"error"`
	// type "asm": one block of an attack surface scan (see docs/agents.md).
	Hosts []engine.ASMHost `json:"hosts"`
	Nets  []engine.ASMNet  `json:"nets"`
	Final bool             `json:"final"`

	// type "vulns": the assets fully scanned in this run and the findings.
	// HTTP sources also send vulns (and dns) with an inventory; null means
	// the source does not provide them or is not set up for them, so the
	// stored ones are kept.
	Scanned    []string               `json:"scanned"`
	Vulns      *[]connector.Vuln      `json:"vulns"`
	VulnsError string                 `json:"vulns_error"`
	DNS        *[]connector.DNSRecord `json:"dns"`
}

func (in *agentResultInput) vulns() []connector.Vuln {
	if in.Vulns == nil {
		return nil
	}
	return *in.Vulns
}

// POST /api/agent/v1/results/{id} – inventory or status of one source.
func (s *Server) agentResults(w http.ResponseWriter, r *http.Request) error {
	a := agentFrom(r)
	ctx := r.Context()
	id := r.PathValue("id")
	var enabled bool
	var kind string
	err := s.db.QueryRow(ctx, `SELECT c.enabled, c.kind FROM connectors c JOIN agents a ON a.id=c.agent_id
		WHERE c.id=$1 AND c.agent_id=$2 AND agent_capability(c.kind) = ANY(a.capabilities)`, id, a.ID).Scan(&enabled, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound() // also for sources of other agents or kinds it cannot run: no oracle
	}
	if err != nil {
		return err
	}
	if !enabled {
		return errConflict("source_disabled", "this source is disabled in netventory")
	}
	limit, maxVulns := int64(agentMaxResults), agentMaxRecords
	if engine.IsHTTPKind(kind) {
		limit, maxVulns = agentMaxHTTPResults, agentMaxHTTPVulns
	}
	var in agentResultInput
	if err := decodeAgent(r, limit, &in); err != nil {
		return err
	}
	if len(in.Records) > agentMaxRecords || len(in.Statuses) > agentMaxRecords || len(in.vulns()) > maxVulns ||
		len(in.Scanned) > agentMaxRecords || (in.DNS != nil && len(*in.DNS) > agentMaxRecords) {
		return &apiError{http.StatusRequestEntityTooLarge, "too_many_records", "too many records in one upload"}
	}
	if !engine.IsHTTPKind(kind) && in.Type == "inventory" && (in.Vulns != nil || in.DNS != nil) {
		return errBad("invalid_type", "only HTTP sources send vulns or dns with an inventory")
	}
	var runErr error
	if in.Error != "" {
		runErr = errors.New("agent: " + truncate(in.Error, 900))
	}
	switch {
	case kind == engine.KindVulnscan && in.Type == "vulns":
		err = s.engine.IngestVulns(ctx, id, in.Scanned, in.vulns(), runErr)
	case kind == engine.KindVulnscan:
		return errBad("invalid_type", "type must be vulns for this source")
	case kind == engine.KindASM && in.Type == "asm":
		if len(in.Hosts) > engine.MaxASMBlock || len(in.Nets) > engine.MaxASMBlock {
			return &apiError{http.StatusRequestEntityTooLarge, "too_many_records", "too many hosts in one upload"}
		}
		_, err = s.engine.IngestASM(ctx, id, engine.ASMResult{Hosts: in.Hosts, Nets: in.Nets, Vulns: in.vulns(), Final: in.Final, StartedAt: in.StartedAt}, runErr)
	case kind == engine.KindASM:
		return errBad("invalid_type", "type must be asm for this source")
	case in.Type == "inventory":
		err = s.engine.IngestInventory(ctx, id, in.Records, runErr, engine.InventoryExtras{DNS: in.DNS, Vulns: in.Vulns, VulnsError: in.VulnsError})
	case in.Type == "status":
		err = s.engine.IngestStatus(ctx, id, in.Statuses, runErr)
	default:
		return errBad("invalid_type", "type must be inventory or status")
	}
	switch {
	case err == nil:
	case errors.Is(err, engine.ErrRunning):
		return errConflict("running", "a run of this source is being stored – retry later")
	case runErr != nil && errors.Is(err, runErr):
		// recorded as a failed run; nothing else to report
	default:
		return err
	}
	if in.Type == "asm" {
		writeJSON(w, 200, map[string]any{"ok": true, "hosts": len(in.Hosts)})
		return nil
	}
	if in.Type == "vulns" {
		writeJSON(w, 200, map[string]any{"ok": true, "scanned": len(in.Scanned), "vulns": len(in.vulns())})
		return nil
	}
	writeJSON(w, 200, map[string]any{"ok": true, "records": len(in.Records), "statuses": len(in.Statuses)})
	return nil
}

type agentJobResultInput struct {
	OK    bool                  `json:"ok"`
	Error string                `json:"error"`
	Test  *connector.TestResult `json:"test"`
}

// POST /api/agent/v1/jobs/{id}/result
func (s *Server) agentJobResult(w http.ResponseWriter, r *http.Request) error {
	a := agentFrom(r)
	var in agentJobResultInput
	if err := decodeAgent(r, agentMaxBody, &in); err != nil {
		return err
	}
	state := "done"
	if !in.OK {
		state = "failed"
	}
	var res []byte
	if in.Test != nil {
		res, _ = json.Marshal(in.Test)
	}
	tag, err := s.db.Exec(r.Context(), `UPDATE agent_jobs SET state=$3, result=$4, error=$5, finished_at=now()
		WHERE id=$1 AND agent_id=$2 AND state IN ('pending','running')`, r.PathValue("id"), a.ID, state, res, truncate(in.Error, 1000))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound()
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// --------------------------------------------- validation of agent sources

var (
	oidRe      = regexp.MustCompile(`^\.?[0-2](\.[0-9]+)+$`)
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?$`)
)

var snmpProfiles = []string{"auto", "switch", "firewall", "synology", "qnap", "custom"}

// splitList splits comma, whitespace or newline separated option values.
func splitList(s string) []string { return engine.SplitList(s) }

// parseTarget accepts a CIDR or a single address; scans are limited to /16
// (IPv4) and /112 (IPv6) per target so a typo cannot start a huge sweep.
func parseTarget(t string) (netip.Prefix, error) { return engine.ParseScanTarget(t) }

func intOption(opts map[string]string, key string, lo, hi int) error {
	v, ok := opts[key]
	if !ok || v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return errBad("invalid_option", fmt.Sprintf("%s must be a number between %d and %d", key, lo, hi))
	}
	return nil
}

func validatePorts(v string) error {
	if v == "" || v == "common" {
		return nil
	}
	count := 0
	for _, part := range splitList(v) {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err1 := strconv.Atoi(lo)
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.Atoi(hi)
		}
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return errBad("invalid_option", "ports: invalid port or range "+part)
		}
		count += b - a + 1
	}
	if count > 1024 {
		return errBad("invalid_option", "ports: at most 1024 ports")
	}
	return nil
}

type customOID struct {
	Name string `json:"name"`
	OID  string `json:"oid"`
	Mode string `json:"mode"`
}

// validateTemplateOptions checks the options both scanner kinds share:
// minimum severity, template selection and rate.
func validateTemplateOptions(o map[string]string) error {
	if v := o["severity"]; v != "" && !slices.Contains(vulnSeverities, v) {
		return errBad("invalid_option", "severity must be one of "+strings.Join(vulnSeverities, ", "))
	}
	tpls := splitList(o["templates"])
	if len(tpls) > 50 {
		return errBad("invalid_option", "templates: at most 50 entries")
	}
	for _, t := range tpls {
		if len(t) > 100 || !templateRe.MatchString(t) {
			return errBad("invalid_option", "templates: invalid tag or template id "+truncate(t, 100))
		}
	}
	return intOption(o, "rate", 1, 500)
}

// validateAgentSource checks the options and credentials of agent kinds.
func validateAgentSource(in *connectorInput) error {
	o := in.Options
	if o == nil {
		o = map[string]string{}
		in.Options = o
	}
	switch in.Kind {
	case "agent_netscan":
		if err := validateScanScope(o); err != nil {
			return err
		}
		excl := splitList(o["exclude"])
		if len(excl) > 256 {
			return errBad("invalid_option", "exclude: at most 256 entries")
		}
		for _, t := range excl {
			if _, err := parseTarget(t); err != nil {
				return errBad("invalid_option", "exclude: "+err.Error())
			}
		}
		if err := validatePorts(o["ports"]); err != nil {
			return err
		}
		if err := intOption(o, "rate", 1, 10000); err != nil {
			return err
		}
		if err := intOption(o, "concurrency", 1, 1024); err != nil {
			return err
		}
	case engine.KindVulnscan:
		if err := validateScanScope(o); err != nil {
			return err
		}
		types := splitList(o["asset_types"])
		if len(types) > 20 {
			return errBad("invalid_option", "asset_types: at most 20 entries")
		}
		for _, t := range types {
			if !engine.ValidType(t) {
				return errBad("invalid_option", "asset_types: unknown asset type "+t)
			}
		}
		tags := engine.SplitTags(o["tags"])
		if len(tags) > 50 {
			return errBad("invalid_option", "tags: at most 50 entries")
		}
		for _, t := range tags {
			if len(t) > 100 {
				return errBad("invalid_option", "tags: tag too long")
			}
		}
		if err := validateTemplateOptions(o); err != nil {
			return err
		}
		if v := o["scan_new_assets"]; v != "" && v != "true" && v != "false" {
			return errBad("invalid_option", "scan_new_assets must be true or false")
		}
		// A full scan is heavy: at most once a day; there are no status runs.
		if in.InventoryInterval == 0 {
			in.InventoryInterval = 7 * 86400
		}
		if in.InventoryInterval < 86400 {
			return errBad("invalid_interval", "a vulnerability scan runs at most once a day (inventory interval >= 86400 s)")
		}
	case engine.KindASM:
		if err := validateTemplateOptions(o); err != nil {
			return err
		}
		if err := validatePorts(o["ports"]); err != nil {
			return err
		}
		if err := intOption(o, "vuln_days", 1, 90); err != nil {
			return err
		}
		if v := o["view"]; v != "" && v != "internal" && v != "external" {
			return errBad("invalid_option", "view must be internal or external")
		}
		if in.InventoryInterval == 0 {
			in.InventoryInterval = 86400
		}
		if in.InventoryInterval < 86400 {
			return errBad("invalid_interval", "an attack surface scan runs at most once a day (inventory interval >= 86400 s)")
		}
	case "agent_snmp":
		hosts := splitList(o["hosts"])
		if len(hosts) == 0 || len(hosts) > 256 {
			return errBad("invalid_option", "hosts: 1 to 256 entries required")
		}
		for _, h := range hosts {
			if _, err := netip.ParseAddr(h); err != nil && (!hostnameRe.MatchString(h) || len(h) > 253) {
				return errBad("invalid_option", "hosts: invalid host "+h)
			}
		}
		if err := intOption(o, "port", 1, 65535); err != nil {
			return err
		}
		if err := intOption(o, "timeout", 1, 60); err != nil {
			return err
		}
		if err := intOption(o, "retries", 0, 5); err != nil {
			return err
		}
		if v := o["version"]; v != "" && v != "2c" && v != "3" {
			return errBad("invalid_option", "version must be 2c or 3")
		}
		if v := o["profile"]; v != "" && !slices.Contains(snmpProfiles, v) {
			return errBad("invalid_option", "unknown SNMP profile "+v)
		}
		if v := o["type"]; v != "" && !engine.ValidType(v) {
			return errBad("invalid_option", "unknown asset type "+v)
		}
		if len(o["vendor"]) > 100 {
			return errBad("invalid_option", "vendor too long")
		}
		if v := o["custom_oids"]; v != "" {
			var oids []customOID
			if err := json.Unmarshal([]byte(v), &oids); err != nil {
				return errBad("invalid_option", "custom_oids must be a JSON list of {name, oid, mode}")
			}
			if len(oids) > 100 {
				return errBad("invalid_option", "custom_oids: at most 100 entries")
			}
			for _, c := range oids {
				if c.Name == "" || len(c.Name) > 64 || len(c.OID) > 400 || !oidRe.MatchString(c.OID) || (c.Mode != "get" && c.Mode != "walk") {
					return errBad("invalid_option", "custom_oids: invalid entry "+c.Name)
				}
			}
		}
		for k, v := range in.Secret {
			if v == "" {
				continue
			}
			switch k {
			case "v3_auth_proto":
				if !slices.Contains([]string{"MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"}, strings.ToUpper(v)) {
					return errBad("invalid_secret", "unknown SNMPv3 auth protocol")
				}
			case "v3_priv_proto":
				if !slices.Contains([]string{"DES", "AES", "AES192", "AES256", "AES192C", "AES256C"}, strings.ToUpper(v)) {
					return errBad("invalid_secret", "unknown SNMPv3 privacy protocol")
				}
			}
		}
	}
	return nil
}

var (
	vulnSeverities = []string{"info", "low", "medium", "high", "critical"}
	// templateRe matches a scanner template tag or template id.
	templateRe = regexp.MustCompile(`^[a-z0-9_-]+$`)
)

// validateScanScope checks the scope of a network scan: literal targets
// (at most /16 resp. /112 each) and/or IPAM subnets.
func validateScanScope(o map[string]string) error {
	if len(splitList(o["targets"])) == 0 && len(splitList(o["prefix_ids"])) == 0 {
		return errBad("invalid_option", "targets or prefixes required")
	}
	items := splitList(o["targets"])
	if len(items) > 256 {
		return errBad("invalid_option", "targets: at most 256 entries")
	}
	for _, t := range items {
		if _, err := parseTarget(t); err != nil {
			return errBad("invalid_option", "targets: "+err.Error())
		}
	}
	ids := splitList(o["prefix_ids"])
	if len(ids) > 256 {
		return errBad("invalid_option", "prefix_ids: at most 256 entries")
	}
	for _, id := range ids {
		if !uuidRe.MatchString(id) {
			return errBad("invalid_option", "prefix_ids: invalid id")
		}
	}
	return nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
