// Package httpapi serves the REST API and the embedded single-page app.
package httpapi

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"netventory/internal/auth"
	"netventory/internal/config"
	"netventory/internal/engine"
	"netventory/internal/irisexport"
	"netventory/internal/secretbox"
)

type Server struct {
	cfg    *config.Config
	db     *pgxpool.Pool
	box    *secretbox.Box
	oidc   *auth.OIDCClient
	engine *engine.Engine
	iris   *irisexport.Exporter
	static fs.FS

	loginLimiter *auth.Limiter // per client network
	userLimiter  *auth.Limiter // passwords per account and client network
	apiLimiter   *auth.Limiter

	version string // build version, shown to signed-in users

	setupMu    sync.Mutex
	setupToken string
}

func New(cfg *config.Config, db *pgxpool.Pool, box *secretbox.Box, eng *engine.Engine, static fs.FS) *Server {
	public := ""
	if cfg.BaseURL != nil {
		public = cfg.BaseURL.String()
	}
	return &Server{
		cfg: cfg, db: db, box: box, engine: eng, static: static,
		oidc:         auth.NewOIDCClient(),
		iris:         irisexport.New(db, box, public),
		loginLimiter: auth.NewLimiter(6*time.Second, 10), // 10 burst, then 10/min
		userLimiter:  auth.NewLimiter(time.Minute, 5),    // 5 burst, then 1/min
		apiLimiter:   auth.NewLimiter(10*time.Millisecond, 300),
	}
}

// IRISExport is the export to DFIR-IRIS, for the scheduler.
func (s *Server) IRISExport() *irisexport.Exporter { return s.iris }

// SetVersion sets the build version that signed-in users see in the UI.
func (s *Server) SetVersion(v string) { s.version = v }

// PrepareSetup generates a one-time setup token when no user exists yet.
func (s *Server) PrepareSetup(ctx context.Context) error {
	var n int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		s.setupToken = auth.RandomToken()[:24]
		slog.Warn("no user exists yet – open the web UI and use this one-time setup token to create the first admin",
			"setup_token", s.setupToken)
	}
	return nil
}

type role int

const (
	rolePublic role = iota
	roleViewer
	roleEditor
	roleAdmin
)

func roleLevel(r string) role {
	switch r {
	case "admin":
		return roleAdmin
	case "editor":
		return roleEditor
	case "viewer":
		return roleViewer
	}
	return rolePublic
}

type handlerFunc func(w http.ResponseWriter, r *http.Request) error

// Handler builds the full middleware chain.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	mux.Handle("/", s.spa())

	var h http.Handler = mux
	h = http.NewCrossOriginProtection().Handler(h) // CSRF: Sec-Fetch-Site / Origin checks
	h = s.securityHeaders(h)
	h = s.recoverer(h)
	return h
}

// handle registers an API route requiring the given minimum role.
func (s *Server) handle(mux *http.ServeMux, pattern string, min role, fn handlerFunc) {
	maxBody := int64(1 << 20)
	if strings.Contains(pattern, "/import") {
		maxBody = 8 << 20
	}
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		ip := s.clientIP(r)
		if !s.apiLimiter.Allow(ip) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited", "message": "too many requests"})
			return
		}
		ctx := context.WithValue(r.Context(), ctxIP, ip)
		p, err := s.authenticate(r)
		if err != nil {
			writeErr(w, r, err)
			return
		}
		if p != nil {
			ctx = context.WithValue(ctx, ctxPrincipal, p)
		}
		r = r.WithContext(ctx)
		if min > rolePublic {
			if p == nil || p.MFAPending {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated", "message": "login required"})
				return
			}
			if roleLevel(p.Role) < min {
				writeErr(w, r, errForbidden())
				return
			}
			if p.TokenScope == "read" && r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeErr(w, r, errForbidden())
				return
			}
			if p.MustEnrollTOTP && !mfaEnrollPath(r.URL.Path, p.TokenScope != "") {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "totp_required", "message": "two-factor enrollment required"})
				return
			}
		}
		if err := fn(w, r); err != nil {
			writeErr(w, r, err)
		}
	})
}

// sessionOnly refuses API tokens for a handler.
func sessionOnly(fn handlerFunc) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if p := principal(r); p == nil || p.TokenScope != "" {
			return &apiError{http.StatusForbidden, "session_required", "this action needs a signed-in user, not an API token"}
		}
		return fn(w, r)
	}
}

// mfaEnrollPath lists what an admin who must enroll TOTP may still reach:
// the own account (to enroll) and sign-in/out. A token can enroll nothing,
// so it reaches only /api/auth/.
func mfaEnrollPath(path string, token bool) bool {
	if strings.HasPrefix(path, "/api/auth/") {
		return true
	}
	return !token && strings.HasPrefix(path, "/api/me/")
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	csp := strings.Join([]string{
		"default-src 'self'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:",
		"font-src 'self'", "connect-src 'self'", "worker-src 'self' blob:", "object-src 'none'",
		"base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'",
	}, "; ")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if s.cfg.CookieSecure {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				slog.Error("panic", "path", r.URL.Path, "panic", v)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal", "message": "internal error"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// clientIP honours X-Forwarded-For only from configured trusted proxies.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	remote = remote.Unmap()
	if !s.trusted(remote) {
		return remote.String()
	}
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break
		}
		a = a.Unmap()
		if !s.trusted(a) {
			return a.String()
		}
	}
	return remote.String()
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// spa serves embedded static files; unknown non-API paths get index.html.
func (s *Server) spa() http.Handler {
	files := http.FileServerFS(s.static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "message": "unknown endpoint"})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		if f, err := s.static.Open(p); err == nil {
			st, _ := f.Stat()
			_ = f.Close()
			if st != nil && !st.IsDir() {
				if strings.HasPrefix(p, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				files.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-cache")
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		files.ServeHTTP(w, r2)
	})
}
