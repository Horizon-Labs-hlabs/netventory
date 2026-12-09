package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"netventory/internal/auth"
)

type ctxKey int

const (
	ctxPrincipal ctxKey = iota
	ctxIP
)

type Principal struct {
	UserID         string
	Username       string
	DisplayName    string
	Role           string
	Local          bool
	TOTPEnabled    bool
	MFAPending     bool
	MustEnrollTOTP bool
	TokenScope     string // "" for sessions
	SessionHash    []byte
}

func principal(r *http.Request) *Principal {
	p, _ := r.Context().Value(ctxPrincipal).(*Principal)
	return p
}

func clientIPFrom(r *http.Request) string {
	s, _ := r.Context().Value(ctxIP).(string)
	return s
}

func (s *Server) cookieName() string {
	if s.cfg.CookieSecure {
		return "__Host-nv_session"
	}
	return "nv_session"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, maxAge time.Duration) {
	//nolint:gosec // G124: Secure follows NV_COOKIE_SECURE (off only for plain-HTTP dev setups)
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: token, Path: "/", HttpOnly: true, Secure: s.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode, MaxAge: int(maxAge.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: "", Path: "/", HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode, MaxAge: -1}) //nolint:gosec // G124: see setSessionCookie
}

// createSession issues a fresh session (rotation: always a new ID on login).
func (s *Server) createSession(ctx context.Context, w http.ResponseWriter, r *http.Request, userID string, mfaPending bool) error {
	tok := auth.RandomToken()
	life := s.cfg.SessionMax
	if mfaPending {
		life = 5 * time.Minute
	}
	_, err := s.db.Exec(ctx, `INSERT INTO sessions(id_hash, user_id, mfa_pending, expires_at, ip, user_agent)
		VALUES ($1,$2,$3,$4,$5,$6)`, auth.HashToken(tok), userID, mfaPending, time.Now().Add(life),
		clientIPFrom(r), truncate(r.UserAgent(), 300))
	if err != nil {
		return err
	}
	s.setSessionCookie(w, tok, life)
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// authenticate resolves a session cookie or bearer API token.
func (s *Server) authenticate(r *http.Request) (*Principal, error) {
	ctx := r.Context()
	if h := r.Header.Get("Authorization"); h != "" {
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || !strings.HasPrefix(tok, auth.APITokenPrefix) {
			return nil, &apiError{http.StatusUnauthorized, "unauthenticated", "invalid authorization header"}
		}
		var p Principal
		var lastUsed *time.Time
		err := s.db.QueryRow(ctx, `SELECT u.id::text, u.username, u.display_name, u.role, t.scope, t.last_used_at,
				u.oidc_provider_id IS NULL, u.totp_enabled
			FROM api_tokens t JOIN users u ON u.id = t.user_id
			WHERE t.token_hash = $1 AND (t.expires_at IS NULL OR t.expires_at > now()) AND NOT u.disabled`,
			auth.HashToken(tok)).Scan(&p.UserID, &p.Username, &p.DisplayName, &p.Role, &p.TokenScope, &lastUsed, &p.Local, &p.TOTPEnabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, &apiError{http.StatusUnauthorized, "unauthenticated", "invalid or expired token"}
		}
		if err != nil {
			return nil, err
		}
		if lastUsed == nil || time.Since(*lastUsed) > time.Minute {
			_, _ = s.db.Exec(ctx, `UPDATE api_tokens SET last_used_at = now() WHERE token_hash = $1`, auth.HashToken(tok))
		}
		// The admin MFA policy covers tokens too: an admin without a second
		// factor must not keep admin access through a token.
		p.MustEnrollTOTP = s.mustEnrollTOTP(ctx, &p)
		p.Local = false // tokens never count as an interactive local login
		return &p, nil
	}
	c, err := r.Cookie(s.cookieName())
	if err != nil || c.Value == "" || len(c.Value) > 100 {
		return nil, nil
	}
	hash := auth.HashToken(c.Value)
	var p Principal
	var lastSeen time.Time
	var hasPassword bool
	err = s.db.QueryRow(ctx, `SELECT u.id::text, u.username, u.display_name, u.role, s.mfa_pending, s.last_seen_at,
			u.oidc_provider_id IS NULL, u.totp_enabled, u.password_hash IS NOT NULL
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.id_hash = $1 AND s.expires_at > now() AND s.last_seen_at > now() - make_interval(secs => $2) AND NOT u.disabled`,
		hash, s.cfg.SessionIdle.Seconds()).Scan(&p.UserID, &p.Username, &p.DisplayName, &p.Role, &p.MFAPending, &lastSeen, &p.Local, &p.TOTPEnabled, &hasPassword)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.SessionHash = hash
	if time.Since(lastSeen) > time.Minute {
		_, _ = s.db.Exec(ctx, `UPDATE sessions SET last_seen_at = now() WHERE id_hash = $1`, hash)
	}
	p.MustEnrollTOTP = s.mustEnrollTOTP(ctx, &p)
	return &p, nil
}

// mustEnrollTOTP reports whether the admin MFA policy blocks p: a local admin
// without a second factor while enforce_admin_mfa is on.
func (s *Server) mustEnrollTOTP(ctx context.Context, p *Principal) bool {
	if !p.Local || p.Role != "admin" || p.TOTPEnabled {
		return false
	}
	var enforce bool
	_ = s.getSetting(ctx, "enforce_admin_mfa", &enforce)
	return enforce
}
