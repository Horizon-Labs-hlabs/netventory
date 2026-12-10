package httpapi

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"netventory/internal/audit"
	"netventory/internal/auth"
	"netventory/internal/reconcile"
)

type userRow struct {
	ID          string     `json:"id" db:"id"`
	Username    string     `json:"username" db:"username"`
	DisplayName string     `json:"display_name" db:"display_name"`
	Email       string     `json:"email" db:"email"`
	Role        string     `json:"role" db:"role"`
	Provider    *string    `json:"provider" db:"provider"`
	TOTPEnabled bool       `json:"totp_enabled" db:"totp_enabled"`
	Disabled    bool       `json:"disabled" db:"disabled"`
	LockedUntil *time.Time `json:"locked_until" db:"locked_until"`
	LastLoginAt *time.Time `json:"last_login_at" db:"last_login_at"`
	CreatedAt   time.Time  `json:"created_at" db:"created_at"`
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[userRow](r.Context(), s.db, `SELECT u.id::text, u.username, u.display_name, u.email, u.role, p.name AS provider,
		u.totp_enabled, u.disabled, u.locked_until, u.last_login_at, u.created_at
		FROM users u LEFT JOIN oidc_providers p ON p.id=u.oidc_provider_id ORDER BY lower(u.username)`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

func validRole(r string) bool { return r == "admin" || r == "editor" || r == "viewer" }

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Role        string `json:"role"`
		Password    string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := validUsername(in.Username); err != nil {
		return err
	}
	if !validRole(in.Role) {
		return errBad("invalid_role", "invalid role")
	}
	if err := auth.CheckPasswordPolicy(in.Password, in.Username); err != nil {
		return errBad("weak_password", err.Error())
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	var id string
	if err := s.db.QueryRow(r.Context(), `INSERT INTO users(username, display_name, email, role, password_hash) VALUES ($1,$2,$3,$4,$5) RETURNING id::text`,
		in.Username, in.DisplayName, in.Email, in.Role, hash).Scan(&id); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "user.created", "user", id, in.Username, map[string]any{"role": in.Role})
	writeJSON(w, 201, map[string]string{"id": id})
	return nil
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var in struct {
		DisplayName *string `json:"display_name"`
		Email       *string `json:"email"`
		Role        *string `json:"role"`
		Disabled    *bool   `json:"disabled"`
		Password    *string `json:"password"`
		Unlock      bool    `json:"unlock"`
		ResetTOTP   bool    `json:"reset_totp"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	me := principal(r)
	if id == me.UserID && ((in.Role != nil && *in.Role != "admin") || (in.Disabled != nil && *in.Disabled)) {
		return errBad("self_lockout", "you cannot demote or disable yourself")
	}
	// Your own password and second factor change only on /api/me, which asks
	// for the current password (and code): a stolen admin session or token
	// must not turn into a permanent takeover of the account.
	if id == me.UserID && (in.Password != nil || in.ResetTOTP) {
		return errBad("use_profile", "change your own password and two-factor authentication in your profile")
	}
	// An admin reset sets a local password; OIDC accounts have none.
	if in.Password != nil {
		var oidc bool
		if err := s.db.QueryRow(ctx, `SELECT oidc_provider_id IS NOT NULL FROM users WHERE id=$1`, id).Scan(&oidc); err == nil && oidc {
			return errBad("oidc_account", "this account signs in through OIDC and has no local password")
		}
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var username string
	if err := tx.QueryRow(ctx, `SELECT username FROM users WHERE id=$1 FOR UPDATE`, id).Scan(&username); err != nil {
		return err
	}
	changes := map[string]any{}
	if in.DisplayName != nil {
		_, err = tx.Exec(ctx, `UPDATE users SET display_name=$2 WHERE id=$1`, id, *in.DisplayName)
		changes["display_name"] = *in.DisplayName
	}
	if err == nil && in.Email != nil {
		_, err = tx.Exec(ctx, `UPDATE users SET email=$2 WHERE id=$1`, id, *in.Email)
		changes["email"] = *in.Email
	}
	if err == nil && in.Role != nil {
		if !validRole(*in.Role) {
			return errBad("invalid_role", "invalid role")
		}
		_, err = tx.Exec(ctx, `UPDATE users SET role=$2 WHERE id=$1`, id, *in.Role)
		changes["role"] = *in.Role
	}
	if err == nil && in.Disabled != nil {
		_, err = tx.Exec(ctx, `UPDATE users SET disabled=$2 WHERE id=$1`, id, *in.Disabled)
		changes["disabled"] = *in.Disabled
	}
	if err == nil && in.Password != nil {
		if perr := auth.CheckPasswordPolicy(*in.Password, username); perr != nil {
			return errBad("weak_password", perr.Error())
		}
		h, herr := auth.HashPassword(*in.Password)
		if herr != nil {
			return herr
		}
		_, err = tx.Exec(ctx, `UPDATE users SET password_hash=$2 WHERE id=$1 AND oidc_provider_id IS NULL`, id, h)
		changes["password"] = "changed"
	}
	if err == nil && in.Unlock {
		_, err = tx.Exec(ctx, `UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=$1`, id)
		changes["unlocked"] = true
	}
	if err == nil && in.ResetTOTP {
		_, err = tx.Exec(ctx, `UPDATE users SET totp_enabled=false, totp_secret=NULL WHERE id=$1`, id)
		changes["totp_reset"] = true
	}
	if err != nil {
		return err
	}
	// Any security-relevant change invalidates the user's sessions.
	if in.Role != nil || in.Disabled != nil || in.Password != nil || in.ResetTOTP {
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1 AND id_hash IS DISTINCT FROM $2`, id, me.SessionHash); err != nil {
			return err
		}
	}
	// A reset of the password or the second factor means the account may be
	// compromised: API tokens go too. Role and disabled state are read on
	// every request, so tokens follow those changes without a reset.
	if in.Password != nil || in.ResetTOTP {
		n, err := revokeTokens(ctx, tx, id)
		if err != nil {
			return err
		}
		changes["tokens_revoked"] = n
	}
	// Keep at least one active admin.
	var admins int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&admins); err != nil {
		return err
	}
	if admins == 0 {
		return errBad("last_admin", "at least one active admin is required")
	}
	_, _ = tx.Exec(ctx, `UPDATE users SET updated_at=now() WHERE id=$1`, id)
	audit.Log(ctx, tx, actor(r), "user.updated", "user", id, username, changes)
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if id == principal(r).UserID {
		return errBad("self_lockout", "you cannot delete yourself")
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var username string
	if err := tx.QueryRow(ctx, `DELETE FROM users WHERE id=$1 RETURNING username`, id).Scan(&username); err != nil {
		return err
	}
	var admins int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&admins)
	if admins == 0 {
		return errBad("last_admin", "at least one active admin is required")
	}
	audit.Log(ctx, tx, actor(r), "user.deleted", "user", id, username, nil)
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ------------------------------------------------------- OIDC providers

type providerRow struct {
	ID          string          `json:"id" db:"id"`
	Name        string          `json:"name" db:"name"`
	Issuer      string          `json:"issuer" db:"issuer"`
	ClientID    string          `json:"client_id" db:"client_id"`
	HasSecret   bool            `json:"has_secret" db:"has_secret"`
	Scopes      []string        `json:"scopes" db:"scopes"`
	GroupsClaim string          `json:"groups_claim" db:"groups_claim"`
	RoleMapping json.RawMessage `json:"role_mapping" db:"role_mapping"`
	DefaultRole *string         `json:"default_role" db:"default_role"`
	Enabled     bool            `json:"enabled" db:"enabled"`
	RedirectURI string          `json:"redirect_uri" db:"-"`
}

func (s *Server) listProviders(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[providerRow](r.Context(), s.db, `SELECT id::text, name, issuer, client_id, client_secret IS NOT NULL AS has_secret,
		scopes, groups_claim, role_mapping, default_role, enabled FROM oidc_providers ORDER BY name`)
	if err != nil {
		return err
	}
	for i := range rows {
		if s.cfg.BaseURL != nil {
			rows[i].RedirectURI = s.redirectURL(rows[i].ID)
		}
	}
	writeJSON(w, 200, map[string]any{"providers": rows, "base_url_configured": s.cfg.BaseURL != nil})
	return nil
}

type providerInput struct {
	Name         string              `json:"name"`
	Issuer       string              `json:"issuer"`
	ClientID     string              `json:"client_id"`
	ClientSecret *string             `json:"client_secret"`
	Scopes       []string            `json:"scopes"`
	GroupsClaim  string              `json:"groups_claim"`
	RoleMapping  map[string][]string `json:"role_mapping"`
	DefaultRole  string              `json:"default_role"`
	Enabled      bool                `json:"enabled"`
}

func (in *providerInput) validate() error {
	u, err := url.Parse(in.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errBad("invalid_issuer", "issuer must be an https URL")
	}
	if in.Name == "" || in.ClientID == "" {
		return errBad("invalid_input", "name and client_id are required")
	}
	if in.DefaultRole != "" && !validRole(in.DefaultRole) {
		return errBad("invalid_role", "invalid default role")
	}
	for k := range in.RoleMapping {
		if !validRole(k) {
			return errBad("invalid_role", "invalid role in mapping")
		}
	}
	if in.GroupsClaim == "" {
		in.GroupsClaim = "groups"
	}
	if len(in.Scopes) == 0 {
		in.Scopes = []string{"openid", "profile", "email"}
	}
	return nil
}

func (s *Server) createProvider(w http.ResponseWriter, r *http.Request) error {
	var in providerInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	ctx := r.Context()
	mapping, _ := json.Marshal(in.RoleMapping)
	var id string
	if err := s.db.QueryRow(ctx, `INSERT INTO oidc_providers(name, issuer, client_id, scopes, groups_claim, role_mapping, default_role, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`, in.Name, in.Issuer, in.ClientID, in.Scopes, in.GroupsClaim, mapping,
		nullable(&in.DefaultRole), in.Enabled).Scan(&id); err != nil {
		return err
	}
	if in.ClientSecret != nil && *in.ClientSecret != "" {
		sealed, err := s.box.Seal([]byte(*in.ClientSecret), "oidc:"+id)
		if err != nil {
			return err
		}
		if _, err := s.db.Exec(ctx, `UPDATE oidc_providers SET client_secret=$2 WHERE id=$1`, id, sealed); err != nil {
			return err
		}
	}
	audit.Log(ctx, s.db, actor(r), "oidc.created", "oidc_provider", id, in.Name, map[string]any{"issuer": in.Issuer})
	writeJSON(w, 201, map[string]string{"id": id})
	return nil
}

func (s *Server) updateProvider(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var in providerInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	ctx := r.Context()
	var oldIssuer string
	_ = s.db.QueryRow(ctx, `SELECT issuer FROM oidc_providers WHERE id=$1`, id).Scan(&oldIssuer)
	mapping, _ := json.Marshal(in.RoleMapping)
	tag, err := s.db.Exec(ctx, `UPDATE oidc_providers SET name=$2, issuer=$3, client_id=$4, scopes=$5, groups_claim=$6, role_mapping=$7,
		default_role=$8, enabled=$9, updated_at=now() WHERE id=$1`, id, in.Name, in.Issuer, in.ClientID, in.Scopes, in.GroupsClaim, mapping,
		nullable(&in.DefaultRole), in.Enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound()
	}
	if in.ClientSecret != nil {
		var sealed []byte
		if *in.ClientSecret != "" {
			if sealed, err = s.box.Seal([]byte(*in.ClientSecret), "oidc:"+id); err != nil {
				return err
			}
		}
		if _, err := s.db.Exec(ctx, `UPDATE oidc_providers SET client_secret=$2 WHERE id=$1`, id, sealed); err != nil {
			return err
		}
	}
	s.oidc.Forget(oldIssuer)
	s.oidc.Forget(in.Issuer)
	audit.Log(ctx, s.db, actor(r), "oidc.updated", "oidc_provider", id, in.Name, nil)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

func (s *Server) deleteProvider(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var name string
	if err := s.db.QueryRow(r.Context(), `DELETE FROM oidc_providers WHERE id=$1 RETURNING name`, id).Scan(&name); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "oidc.deleted", "oidc_provider", id, name, nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// --------------------------------------------------------------- settings

type Settings struct {
	LocalLoginEnabled bool                `json:"local_login_enabled"`
	EnforceAdminMFA   bool                `json:"enforce_admin_mfa"`
	StaleDays         int                 `json:"stale_days"`
	WarrantyWarnDays  int                 `json:"warranty_warn_days"`
	UtilizationWarn   int                 `json:"utilization_warn"`
	FieldPriorities   map[string][]string `json:"field_priorities"`
	DNSServer         string              `json:"dns_server"` // resolver for checks of manual DNS records
	// Cost planning: shown in the navigation (else only via search and the
	// settings), amounts with VAT, the VAT rate and the currency shown.
	CostsInNav    bool    `json:"costs_in_nav"`
	CostsGross    bool    `json:"costs_gross"`
	CostsVATRate  float64 `json:"costs_vat_rate"`
	CostsCurrency string  `json:"costs_currency"`
}

func (s *Server) loadSettings(r *http.Request) Settings {
	st := Settings{LocalLoginEnabled: true, StaleDays: 7, WarrantyWarnDays: 90, UtilizationWarn: 85, FieldPriorities: reconcile.DefaultPriorities,
		CostsVATRate: 19, CostsCurrency: "EUR"}
	ctx := r.Context()
	_ = s.getSetting(ctx, "local_login_enabled", &st.LocalLoginEnabled)
	_ = s.getSetting(ctx, "enforce_admin_mfa", &st.EnforceAdminMFA)
	_ = s.getSetting(ctx, "stale_days", &st.StaleDays)
	_ = s.getSetting(ctx, "warranty_warn_days", &st.WarrantyWarnDays)
	_ = s.getSetting(ctx, "utilization_warn", &st.UtilizationWarn)
	_ = s.getSetting(ctx, "field_priorities", &st.FieldPriorities)
	_ = s.getSetting(ctx, "dns_server", &st.DNSServer)
	_ = s.getSetting(ctx, "costs_in_nav", &st.CostsInNav)
	_ = s.getSetting(ctx, "costs_gross", &st.CostsGross)
	_ = s.getSetting(ctx, "costs_vat_rate", &st.CostsVATRate)
	_ = s.getSetting(ctx, "costs_currency", &st.CostsCurrency)
	return st
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, 200, s.loadSettings(r))
	return nil
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) error {
	var in Settings
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.StaleDays < 1 || in.StaleDays > 365 || in.WarrantyWarnDays < 1 || in.WarrantyWarnDays > 730 || in.UtilizationWarn < 1 || in.UtilizationWarn > 100 {
		return errBad("invalid_value", "value out of range")
	}
	in.DNSServer = strings.TrimSpace(in.DNSServer)
	if in.DNSServer != "" && !validHostPort(in.DNSServer) {
		return errBad("invalid_dns_server", "DNS server must be an IP or host name, optionally with :port")
	}
	in.CostsCurrency = strings.ToUpper(strings.TrimSpace(in.CostsCurrency))
	if in.CostsCurrency == "" {
		in.CostsCurrency = "EUR"
	}
	if in.CostsVATRate < 0 || in.CostsVATRate > 100 || !currencyRe.MatchString(in.CostsCurrency) {
		return errBad("invalid_value", "VAT rate 0–100, currency a three-letter code")
	}
	valid := map[string]bool{"vcenter": true, "proxmox": true, "wazuh": true, "checkmk": true, "rancher": true, "hetzner": true}
	for f, order := range in.FieldPriorities {
		if f != "*" && !contains(reconcile.ProjectedFields, f) {
			return errBad("invalid_value", "unknown field "+f)
		}
		for _, k := range order {
			if !valid[k] {
				return errBad("invalid_value", "unknown source kind "+k)
			}
		}
	}
	ctx := r.Context()
	before := s.loadSettings(r)
	for k, v := range map[string]any{"local_login_enabled": in.LocalLoginEnabled, "enforce_admin_mfa": in.EnforceAdminMFA, "stale_days": in.StaleDays,
		"warranty_warn_days": in.WarrantyWarnDays, "utilization_warn": in.UtilizationWarn, "field_priorities": in.FieldPriorities, "dns_server": in.DNSServer,
		"costs_in_nav": in.CostsInNav, "costs_gross": in.CostsGross, "costs_vat_rate": in.CostsVATRate, "costs_currency": in.CostsCurrency} {
		b, _ := json.Marshal(v)
		if _, err := s.db.Exec(ctx, `INSERT INTO settings(key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, k, b); err != nil {
			return err
		}
	}
	audit.Log(ctx, s.db, actor(r), "settings.updated", "settings", "", "", map[string]any{"before": before, "after": in})
	writeJSON(w, 200, in)
	return nil
}

var currencyRe = regexp.MustCompile(`^[A-Z]{3}$`)

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ audit

type auditRow struct {
	ID         int64           `json:"id" db:"id"`
	At         time.Time       `json:"at" db:"at"`
	Username   string          `json:"username" db:"username"`
	IP         string          `json:"ip" db:"ip"`
	Action     string          `json:"action" db:"action"`
	EntityType string          `json:"entity_type" db:"entity_type"`
	EntityID   string          `json:"entity_id" db:"entity_id"`
	Summary    string          `json:"summary" db:"summary"`
	Diff       json.RawMessage `json:"diff" db:"diff"`
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	if before <= 0 {
		before = 1 << 62
	}
	rows, err := list[auditRow](r.Context(), s.db, `SELECT id, at, username, ip, action, entity_type, entity_id, summary, diff FROM audit_log
		WHERE id < $1 AND ($2 = '' OR action ILIKE $2 || '%' OR username ILIKE '%' || $2 || '%' OR summary ILIKE '%' || $2 || '%')
		AND ($3 = '' OR entity_type = $3) AND ($4 = '' OR entity_id = $4)
		ORDER BY id DESC LIMIT $5`, before, q.Get("q"), q.Get("entity_type"), q.Get("entity_id"), limit)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

// validHostPort accepts "host", "ip", "host:port" and "[ipv6]:port".
func validHostPort(v string) bool {
	host, port := v, ""
	if h, p, err := net.SplitHostPort(v); err == nil {
		host, port = h, p
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return len(host) <= 253 && dnsNameRe.MatchString(strings.ToLower(host))
}
