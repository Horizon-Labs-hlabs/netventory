package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"netventory/internal/audit"
	"netventory/internal/auth"
)

func actor(r *http.Request) audit.Actor {
	a := audit.Actor{IP: clientIPFrom(r)}
	if p := principal(r); p != nil {
		a.UserID, a.Username = p.UserID, p.Username
	}
	return a
}

func (s *Server) getSetting(ctx context.Context, key string, out any) error {
	var raw []byte
	err := s.db.QueryRow(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func (s *Server) localLoginEnabled(ctx context.Context) bool {
	enabled := true
	_ = s.getSetting(ctx, "local_login_enabled", &enabled)
	return enabled
}

// GET /api/auth/config – public: what the login page should show.
func (s *Server) authConfig(w http.ResponseWriter, r *http.Request) error {
	type prov struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	rows, err := s.db.Query(r.Context(), `SELECT id::text, name FROM oidc_providers WHERE enabled ORDER BY name`)
	if err != nil {
		return err
	}
	provs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[prov])
	if err != nil {
		return err
	}
	if s.cfg.BaseURL == nil {
		provs = nil // OIDC needs NV_BASE_URL for the redirect URI
	}
	writeJSON(w, 200, map[string]any{
		"local_login":    s.localLoginEnabled(r.Context()),
		"providers":      provs,
		"setup_required": s.setupToken != "",
	})
	return nil
}

// POST /api/setup – create the first admin with the one-time token from the log.
func (s *Server) setup(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !s.loginLimiter.Allow("setup:" + auth.NetKey(clientIPFrom(r))) {
		return &apiError{http.StatusTooManyRequests, "rate_limited", "too many attempts"}
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if s.setupToken == "" || subtle.ConstantTimeCompare([]byte(in.Token), []byte(s.setupToken)) != 1 {
		return errBad("invalid_setup_token", "setup token invalid or setup already completed")
	}
	if err := validUsername(in.Username); err != nil {
		return err
	}
	if err := auth.CheckPasswordPolicy(in.Password, in.Username); err != nil {
		return errBad("weak_password", err.Error())
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	var n int
	if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		s.setupToken = ""
		return errBad("invalid_setup_token", "setup already completed")
	}
	var id string
	if err := tx.QueryRow(r.Context(), `INSERT INTO users(username, display_name, password_hash, role) VALUES ($1,$1,$2,'admin') RETURNING id::text`,
		in.Username, hash).Scan(&id); err != nil {
		return err
	}
	audit.Log(r.Context(), tx, audit.Actor{UserID: id, Username: in.Username, IP: clientIPFrom(r)}, "setup.admin_created", "user", id, "initial admin created", nil)
	if err := tx.Commit(r.Context()); err != nil {
		return err
	}
	s.setupToken = ""
	if err := s.createSession(r.Context(), w, r, id, false); err != nil {
		return err
	}
	writeJSON(w, 201, map[string]string{"status": "ok"})
	return nil
}

func validUsername(u string) error {
	if len(u) < 2 || len(u) > 64 {
		return errBad("invalid_username", "username must be 2–64 characters")
	}
	for _, c := range u {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-@", c)
		if !ok {
			return errBad("invalid_username", "username may contain letters, digits and . _ - @")
		}
	}
	return nil
}

var (
	errLogin     = &apiError{http.StatusUnauthorized, "invalid_credentials", "invalid username or password"}
	errLoginRate = &apiError{http.StatusTooManyRequests, "rate_limited", "too many login attempts, please wait"}
)

// POST /api/auth/login
//
// Wrong passwords are limited per account *and* client network, never per
// account alone: otherwise anybody who knows a username could lock its owner
// out, the break-glass admin included. Only wrong second-factor codes lock an
// account (see countAttempt), and those need the right password first.
func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	ip := clientIPFrom(r)
	network := auth.NetKey(ip)
	if !s.loginLimiter.Allow("login:" + network) {
		return errLoginRate
	}
	ctx := r.Context()
	var (
		id, role, hash string
		hashPtr        *string
		totp, disabled bool
		locked         bool
	)
	// The lock is compared with the database clock, the same clock that sets it.
	err := s.db.QueryRow(ctx, `SELECT id::text, role, password_hash, totp_enabled, disabled, COALESCE(locked_until > now(), false)
		FROM users WHERE lower(username) = lower($1) AND oidc_provider_id IS NULL`, in.Username).
		Scan(&id, &role, &hashPtr, &totp, &disabled, &locked)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	// The database decides which spellings of a name are the same account, so
	// a known account counts by its ID. Unknown names answer the same way.
	account := id
	if account == "" {
		account = strings.ToLower(truncate(in.Username, 64))
	}
	if !s.userLimiter.Allow(network + "|" + account) {
		return errLoginRate
	}
	if hashPtr != nil {
		hash = *hashPtr
	}
	ok := auth.VerifyPassword(hash, in.Password) // always runs argon2 (timing)
	if id == "" || disabled || locked {
		ok = false
	}
	if ok && !s.localLoginEnabled(ctx) && role != "admin" {
		ok = false // local login disabled: only break-glass admins
	}
	if !ok {
		if id != "" {
			audit.Log(ctx, s.db, audit.Actor{UserID: id, Username: in.Username, IP: ip}, "auth.login_failed", "user", id, "", nil)
		}
		return errLogin
	}
	if totp {
		// The counter of wrong codes is only reset by a correct code: a
		// known password must not reset it.
		if err := s.createSession(ctx, w, r, id, true); err != nil {
			return err
		}
		writeJSON(w, 200, map[string]any{"mfa_required": true})
		return nil
	}
	_, _ = s.db.Exec(ctx, `UPDATE users SET failed_logins=0, locked_until=NULL, last_login_at=now() WHERE id=$1`, id)
	audit.Log(ctx, s.db, audit.Actor{UserID: id, Username: in.Username, IP: ip}, "auth.login", "user", id, "local", nil)
	if err := s.createSession(ctx, w, r, id, false); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"mfa_required": false})
	return nil
}

// POST /api/auth/totp – second factor for a pending session.
func (s *Server) loginTOTP(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	if p == nil || !p.MFAPending {
		return &apiError{http.StatusUnauthorized, "unauthenticated", "no pending login"}
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !s.loginLimiter.Allow("totp:" + p.UserID) {
		return &apiError{http.StatusTooManyRequests, "rate_limited", "too many attempts"}
	}
	ctx := r.Context()
	// Every code is counted as a failure before it is checked, in the same
	// statement that tests the lock: parallel requests cannot get more codes
	// checked than the lock allows. A correct code resets the counter below.
	locked, claimed, err := s.countAttempt(ctx, p.UserID)
	if err != nil {
		return err
	}
	if !claimed {
		s.endPendingLogins(ctx, p.UserID)
		return errLocked
	}
	if !s.checkTOTP(ctx, p.UserID, in.Code) {
		audit.Log(ctx, s.db, actor(r), "auth.totp_failed", "user", p.UserID, "", nil)
		// Once the account is locked, every pending login ends: guessing
		// has to start over with the password after the lock.
		if locked {
			s.endPendingLogins(ctx, p.UserID)
			return errLocked
		}
		return &apiError{http.StatusUnauthorized, "invalid_code", "invalid code"}
	}
	// Rotate: drop the pending session, issue a full one.
	_, _ = s.db.Exec(ctx, `DELETE FROM sessions WHERE id_hash=$1`, p.SessionHash)
	_, _ = s.db.Exec(ctx, `UPDATE users SET failed_logins=0, locked_until=NULL, last_login_at=now() WHERE id=$1`, p.UserID)
	audit.Log(ctx, s.db, actor(r), "auth.login", "user", p.UserID, "local+totp", nil)
	if err := s.createSession(ctx, w, r, p.UserID, false); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

// errLocked ends a pending two-factor login; the client starts over at the
// password form, where the lock answers like a wrong password.
var errLocked = &apiError{http.StatusUnauthorized, "login_locked", "too many failed attempts, please sign in again later"}

// countAttempt counts a second-factor code for an account that is not locked
// and, from the fifth failure in a row, locks it for 1, 2, 4 … 64 minutes.
// Counter and lock change in one statement on the database clock, so
// parallel attempts can neither overwrite each other nor slip past a lock
// set by a sibling (Postgres re-checks the WHERE clause on the updated row).
// claimed is false when the account is locked already: attempts during a
// lock are refused without extending it. locked reports a lock set now.
func (s *Server) countAttempt(ctx context.Context, userID string) (locked, claimed bool, err error) {
	err = s.db.QueryRow(ctx, `UPDATE users SET failed_logins = failed_logins + 1,
			locked_until = CASE WHEN failed_logins + 1 >= 5
				THEN now() + make_interval(mins => 1 << least(failed_logins + 1 - 5, 6))
				ELSE locked_until END
		WHERE id=$1 AND COALESCE(locked_until <= now(), true)
		RETURNING failed_logins >= 5`, userID).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, false, nil
	}
	return locked, err == nil, err
}

// endPendingLogins deletes the user's sessions that still wait for the second factor.
func (s *Server) endPendingLogins(ctx context.Context, userID string) {
	_, _ = s.db.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1 AND mfa_pending`, userID)
}

func (s *Server) checkTOTP(ctx context.Context, userID, code string) bool {
	var sealed []byte
	var last int64
	if err := s.db.QueryRow(ctx, `SELECT totp_secret, totp_last_counter FROM users WHERE id=$1`, userID).Scan(&sealed, &last); err != nil || sealed == nil {
		return false
	}
	secret, err := s.box.Open(sealed, "totp:"+userID)
	if err != nil {
		return false
	}
	counter, ok := auth.VerifyTOTP(string(secret), code, time.Now(), last)
	if !ok {
		return false
	}
	tag, err := s.db.Exec(ctx, `UPDATE users SET totp_last_counter=$2 WHERE id=$1 AND totp_last_counter < $2`, userID, counter)
	return err == nil && tag.RowsAffected() == 1
}

// POST /api/auth/logout
func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	if p := principal(r); p != nil && p.SessionHash != nil {
		_, _ = s.db.Exec(r.Context(), `DELETE FROM sessions WHERE id_hash=$1`, p.SessionHash)
		audit.Log(r.Context(), s.db, actor(r), "auth.logout", "user", p.UserID, "", nil)
	}
	s.clearSessionCookie(w)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

// GET /api/auth/me
func (s *Server) me(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	if p == nil {
		return &apiError{http.StatusUnauthorized, "unauthenticated", "login required"}
	}
	out := map[string]any{
		"id": p.UserID, "username": p.Username, "display_name": p.DisplayName, "role": p.Role,
		"local": p.Local, "totp_enabled": p.TOTPEnabled, "mfa_pending": p.MFAPending, "must_enroll_totp": p.MustEnrollTOTP,
	}
	// The version only after full sign-in, not between password and code.
	if !p.MFAPending {
		out["version"] = s.version
	}
	writeJSON(w, 200, out)
	return nil
}

// ------------------------------------------------------------------ OIDC

func (s *Server) loadProvider(ctx context.Context, id string) (auth.OIDCProvider, error) {
	var p auth.OIDCProvider
	var sealed []byte
	var mapping []byte
	var def *string
	err := s.db.QueryRow(ctx, `SELECT id::text, name, issuer, client_id, client_secret, scopes, groups_claim, role_mapping, default_role
		FROM oidc_providers WHERE id=$1 AND enabled`, id).Scan(&p.ID, &p.Name, &p.Issuer, &p.ClientID, &sealed, &p.Scopes, &p.GroupsClaim, &mapping, &def)
	if err != nil {
		return p, err
	}
	if def != nil {
		p.DefaultRole = *def
	}
	_ = json.Unmarshal(mapping, &p.RoleMapping)
	if sealed != nil {
		sec, err := s.box.Open(sealed, "oidc:"+p.ID)
		if err != nil {
			return p, err
		}
		p.ClientSecret = string(sec)
	}
	return p, nil
}

func (s *Server) redirectURL(id string) string {
	return s.cfg.BaseURL.String() + "/api/auth/oidc/" + id + "/callback"
}

const oidcCookie = "nv_oidc"

// GET /api/auth/oidc/{id}/start
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) error {
	if s.cfg.BaseURL == nil {
		return errBad("oidc_unconfigured", "NV_BASE_URL is required for OIDC")
	}
	if !s.loginLimiter.Allow("oidc:" + auth.NetKey(clientIPFrom(r))) {
		return &apiError{http.StatusTooManyRequests, "rate_limited", "too many attempts"}
	}
	p, err := s.loadProvider(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	u, st, err := s.oidc.Start(r.Context(), p, s.redirectURL(p.ID))
	if err != nil {
		slog.Error("oidc start", "provider", p.Name, "err", err)
		http.Redirect(w, r, "/login?error=oidc", http.StatusFound)
		return nil
	}
	sealed, err := s.box.Seal(st.Marshal(), "oidc-state")
	if err != nil {
		return err
	}
	//nolint:gosec // G124: Secure follows NV_COOKIE_SECURE (off only for plain-HTTP dev setups)
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: base64.RawURLEncoding.EncodeToString(sealed), Path: "/api/auth/oidc/",
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	http.Redirect(w, r, u, http.StatusFound)
	return nil
}

// GET /api/auth/oidc/{id}/callback
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) error {
	fail := func(reason string, err error) error {
		slog.Warn("oidc login failed", "reason", reason, "err", err)
		http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/api/auth/oidc/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode}) //nolint:gosec // G124: Secure follows NV_COOKIE_SECURE (off only for plain-HTTP dev setups)
		code := "oidc"
		if reason == "no_role" {
			code = "oidc_no_role"
		}
		http.Redirect(w, r, "/login?error="+code, http.StatusFound)
		return nil
	}
	if s.cfg.BaseURL == nil {
		return fail("unconfigured", nil)
	}
	c, err := r.Cookie(oidcCookie)
	if err != nil {
		return fail("missing state cookie", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return fail("bad cookie", err)
	}
	plain, err := s.box.Open(raw, "oidc-state")
	if err != nil {
		return fail("bad cookie", err)
	}
	var st auth.OIDCState
	if err := json.Unmarshal(plain, &st); err != nil {
		return fail("bad cookie", err)
	}
	id := r.PathValue("id")
	if st.ProviderID != id || subtle.ConstantTimeCompare([]byte(st.State), []byte(r.URL.Query().Get("state"))) != 1 {
		return fail("state mismatch", nil)
	}
	if e := r.URL.Query().Get("error"); e != "" {
		return fail("idp error", errors.New(truncate(e, 100)))
	}
	p, err := s.loadProvider(r.Context(), id)
	if err != nil {
		return fail("provider", err)
	}
	ident, err := s.oidc.Finish(r.Context(), p, s.redirectURL(id), st, r.URL.Query().Get("code"))
	if err != nil {
		return fail("finish", err)
	}
	role := auth.MapRole(p, ident.Groups)
	ctx := r.Context()
	if role == "" {
		s.revokeOIDCAccess(ctx, r, p.ID, ident.Subject, ident.Username)
		return fail("no_role", errors.New("user "+ident.Username+" has no mapped group"))
	}
	var uid string
	err = s.db.QueryRow(ctx, `INSERT INTO users(username, display_name, email, role, oidc_provider_id, oidc_subject, last_login_at)
		VALUES ($1,$2,$3,$4,$5,$6, now())
		ON CONFLICT (oidc_provider_id, oidc_subject) DO UPDATE SET display_name=EXCLUDED.display_name, email=EXCLUDED.email,
			role=EXCLUDED.role, last_login_at=now(), updated_at=now()
		RETURNING id::text`, oidcUsername(p.Name, ident.Username), ident.DisplayName, ident.Email, role, p.ID, ident.Subject).Scan(&uid)
	if err != nil {
		return fail("user upsert", err)
	}
	var disabled bool
	_ = s.db.QueryRow(ctx, `SELECT disabled FROM users WHERE id=$1`, uid).Scan(&disabled)
	if disabled {
		return fail("disabled", nil)
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/api/auth/oidc/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode}) //nolint:gosec // G124: Secure follows NV_COOKIE_SECURE (off only for plain-HTTP dev setups)
	audit.Log(ctx, s.db, audit.Actor{UserID: uid, Username: ident.Username, IP: clientIPFrom(r)}, "auth.login", "user", uid, "oidc:"+p.Name, map[string]any{"role": role})
	if err := s.createSession(ctx, w, r, uid, false); err != nil {
		return err
	}
	http.Redirect(w, r, "/", http.StatusFound)
	return nil
}

// revokeOIDCAccess ends the sessions and API tokens of a known OIDC account
// whose groups no longer map to a role: leaving the IdP group must end the
// access that was granted through it, not only block the next login.
func (s *Server) revokeOIDCAccess(ctx context.Context, r *http.Request, providerID, subject, username string) {
	var uid string
	err := s.db.QueryRow(ctx, `SELECT id::text FROM users WHERE oidc_provider_id=$1 AND oidc_subject=$2`, providerID, subject).Scan(&uid)
	if err != nil {
		return // unknown account (or DB error): nothing was granted
	}
	sess, _ := s.db.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, uid)
	tokens, err := revokeTokens(ctx, s.db, uid)
	if err != nil {
		slog.Error("revoke api tokens", "err", err)
	}
	if sess.RowsAffected() > 0 || tokens > 0 {
		audit.Log(ctx, s.db, audit.Actor{UserID: uid, Username: username, IP: clientIPFrom(r)}, "auth.oidc_access_revoked", "user", uid,
			"no mapped group", map[string]any{"sessions_revoked": sess.RowsAffected(), "tokens_revoked": tokens})
	}
}

// OIDC usernames are namespaced so they can never collide with local accounts.
func oidcUsername(provider, user string) string {
	return truncate(strings.ToLower(user), 120) + "@" + strings.ToLower(strings.ReplaceAll(provider, " ", "-"))
}
