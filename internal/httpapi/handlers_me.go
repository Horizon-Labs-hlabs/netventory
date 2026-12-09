package httpapi

import (
	"context"
	"net/http"
	"time"

	"netventory/internal/audit"
	"netventory/internal/auth"
)

// POST /api/me/password
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	if !p.Local || p.TokenScope != "" {
		return errForbidden()
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !s.loginLimiter.Allow("pw:" + p.UserID) {
		return &apiError{http.StatusTooManyRequests, "rate_limited", "too many attempts"}
	}
	var hash *string
	if err := s.db.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id=$1`, p.UserID).Scan(&hash); err != nil {
		return err
	}
	if hash == nil || !auth.VerifyPassword(*hash, in.Current) {
		return errBad("invalid_credentials", "current password is wrong")
	}
	if err := auth.CheckPasswordPolicy(in.New, p.Username); err != nil {
		return errBad("weak_password", err.Error())
	}
	nh, err := auth.HashPassword(in.New)
	if err != nil {
		return err
	}
	ctx := r.Context()
	// One transaction: the password never changes without the revocation.
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1`, p.UserID, nh); err != nil {
		return err
	}
	// Invalidate all other sessions and every API token: a password change
	// is what users do when they think the account is compromised, and a
	// token minted by an intruder must not survive it.
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1 AND id_hash <> $2`, p.UserID, p.SessionHash); err != nil {
		return err
	}
	tokens, err := revokeTokens(ctx, tx, p.UserID)
	if err != nil {
		return err
	}
	audit.Log(ctx, tx, actor(r), "user.password_changed", "user", p.UserID, "", map[string]any{"tokens_revoked": tokens})
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "tokens_revoked": tokens})
	return nil
}

// POST /api/me/totp/setup – generates a new secret (not active until confirmed).
func (s *Server) totpSetup(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	if !p.Local || p.TokenScope != "" {
		return errForbidden()
	}
	if p.TOTPEnabled {
		return errConflict("totp_active", "two-factor authentication is already active")
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return err
	}
	sealed, err := s.box.Seal([]byte(secret), "totp:"+p.UserID)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(r.Context(), `UPDATE users SET totp_secret=$2, totp_enabled=false, totp_last_counter=0 WHERE id=$1`, p.UserID, sealed); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"secret": secret, "uri": auth.TOTPURI(secret, "Netventory", p.Username)})
	return nil
}

// POST /api/me/totp/enable {code}
func (s *Server) totpEnable(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	if !p.Local || p.TokenScope != "" {
		return errForbidden()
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
	if !s.checkTOTP(r.Context(), p.UserID, in.Code) {
		return errBad("invalid_code", "invalid code")
	}
	if _, err := s.db.Exec(r.Context(), `UPDATE users SET totp_enabled=true, updated_at=now() WHERE id=$1`, p.UserID); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "user.totp_enabled", "user", p.UserID, "", nil)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

// POST /api/me/totp/disable {password, code}
func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	if !p.Local || p.TokenScope != "" {
		return errForbidden()
	}
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !s.loginLimiter.Allow("totp:" + p.UserID) {
		return &apiError{http.StatusTooManyRequests, "rate_limited", "too many attempts"}
	}
	var hash *string
	_ = s.db.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id=$1`, p.UserID).Scan(&hash)
	if hash == nil || !auth.VerifyPassword(*hash, in.Password) || !s.checkTOTP(r.Context(), p.UserID, in.Code) {
		return errBad("invalid_credentials", "password or code wrong")
	}
	if _, err := s.db.Exec(r.Context(), `UPDATE users SET totp_enabled=false, totp_secret=NULL WHERE id=$1`, p.UserID); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "user.totp_disabled", "user", p.UserID, "", nil)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

// POST /api/me/sessions/revoke – log out everywhere else.
func (s *Server) revokeSessions(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	tag, err := s.db.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1 AND id_hash IS DISTINCT FROM $2`, p.UserID, p.SessionHash)
	if err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "user.sessions_revoked", "user", p.UserID, "", nil)
	writeJSON(w, 200, map[string]int64{"revoked": tag.RowsAffected()})
	return nil
}

// ------------------------------------------------------------- API tokens

// revokeTokens deletes all API tokens of a user and returns how many.
func revokeTokens(ctx context.Context, db audit.Execer, userID string) (int64, error) {
	tag, err := db.Exec(ctx, `DELETE FROM api_tokens WHERE user_id=$1`, userID)
	return tag.RowsAffected(), err
}

type tokenRow struct {
	ID         string     `json:"id" db:"id"`
	Name       string     `json:"name" db:"name"`
	Prefix     string     `json:"prefix" db:"prefix"`
	Scope      string     `json:"scope" db:"scope"`
	ExpiresAt  *time.Time `json:"expires_at" db:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at" db:"last_used_at"`
	CreatedAt  time.Time  `json:"created_at" db:"created_at"`
	Username   string     `json:"username" db:"username"`
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	rows, err := list[tokenRow](r.Context(), s.db, `SELECT t.id::text, t.name, t.prefix, t.scope, t.expires_at, t.last_used_at, t.created_at, u.username
		FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.user_id=$1 OR $2 ORDER BY t.created_at DESC`, p.UserID, p.Role == "admin")
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	if p.TokenScope != "" {
		return errForbidden() // tokens cannot mint tokens
	}
	var in struct {
		Name      string `json:"name"`
		Scope     string `json:"scope"`
		ExpiresIn int    `json:"expires_in_days"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Name == "" || len(in.Name) > 100 {
		return errBad("invalid_name", "name required (max 100 chars)")
	}
	if in.Scope != "read" && in.Scope != "write" {
		return errBad("invalid_scope", "scope must be read or write")
	}
	if in.Scope == "write" && roleLevel(p.Role) < roleEditor {
		return errForbidden()
	}
	if in.ExpiresIn <= 0 || in.ExpiresIn > 730 {
		in.ExpiresIn = 365
	}
	tok := auth.NewAPIToken()
	exp := time.Now().AddDate(0, 0, in.ExpiresIn)
	var id string
	if err := s.db.QueryRow(r.Context(), `INSERT INTO api_tokens(user_id, name, token_hash, prefix, scope, expires_at) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id::text`,
		p.UserID, in.Name, auth.HashToken(tok), tok[:10], in.Scope, exp).Scan(&id); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "token.created", "api_token", id, in.Name, map[string]any{"scope": in.Scope})
	writeJSON(w, 201, map[string]any{"id": id, "token": tok, "expires_at": exp})
	return nil
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request) error {
	p := principal(r)
	tag, err := s.db.Exec(r.Context(), `DELETE FROM api_tokens WHERE id=$1 AND (user_id=$2 OR $3)`, r.PathValue("id"), p.UserID, p.Role == "admin")
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound()
	}
	audit.Log(r.Context(), s.db, actor(r), "token.deleted", "api_token", r.PathValue("id"), "", nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}
