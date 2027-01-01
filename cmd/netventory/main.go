// Command netventory is the Netventory server.
//
//	netventory serve         run the web server and scheduler (default)
//	netventory migrate       apply database migrations and exit
//	netventory healthcheck   exit 0 if the local server answers /healthz (for Docker)
//	netventory create-admin  create a local admin (password read from stdin)
//	netventory version
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"netventory/internal/audit"
	"netventory/internal/auth"
	"netventory/internal/config"
	"netventory/internal/db"
	"netventory/internal/engine"
	"netventory/internal/httpapi"
	"netventory/internal/secretbox"
	"netventory/web"

	_ "github.com/Horizon-Labs-hlabs/netventory/connector/all"
)

var version = "dev"

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "version":
		fmt.Println("netventory", version)
		return
	case "healthcheck":
		os.Exit(healthcheck())
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		os.Exit(2)
	}
	setupLogging(cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cmd, cfg); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func setupLogging(level string) {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l})))
}

func run(ctx context.Context, cmd string, cfg *config.Config) error {
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	box, err := secretbox.New(cfg.EncryptionKey)
	if err != nil {
		return err
	}
	switch cmd {
	case "migrate":
		return nil
	case "create-admin":
		return createAdmin(ctx, pool)
	case "serve":
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}

	eng := engine.New(pool, box)
	srv := httpapi.New(cfg, pool, box, eng, web.Dist())
	srv.SetVersion(version)
	if err := srv.PrepareSetup(ctx); err != nil {
		return err
	}
	if !cfg.DisableSched {
		go eng.Start(ctx)
		go srv.IRISExport().Start(ctx)
	}
	go cleanup(ctx, pool)

	hs := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errc := make(chan error, 1)
	go func() {
		slog.Info("netventory listening", "addr", cfg.ListenAddr, "version", version, "tls", cfg.TLSCertFile != "")
		if cfg.TLSCertFile != "" {
			errc <- hs.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			errc <- hs.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return hs.Shutdown(shutdown)
}

// cleanup removes expired sessions periodically.
func cleanup(ctx context.Context, pool *pgxpool.Pool) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		if _, err := pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now() OR last_seen_at < now() - interval '30 days'`); err != nil && ctx.Err() == nil {
			slog.Warn("session cleanup", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func healthcheck() int {
	addr := os.Getenv("NV_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	scheme := "http"
	c := &http.Client{Timeout: 3 * time.Second}
	if os.Getenv("NV_TLS_CERT_FILE") != "" {
		scheme = "https"
		c.Transport = insecureLocal()
	}
	resp, err := c.Get(scheme + "://" + addr + "/healthz") //nolint:gosec,noctx // G704: loopback self-check; client has a 3s timeout
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}

// createAdmin creates (or resets) a local admin. The password is read from
// stdin so it never appears in the process list or shell history.
func createAdmin(ctx context.Context, pool *pgxpool.Pool) error {
	if len(os.Args) < 3 {
		return errors.New("usage: netventory create-admin <username>   (password on stdin)")
	}
	username := os.Args[2]
	fmt.Fprint(os.Stderr, "password: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return err
	}
	pw := strings.TrimRight(line, "\r\n")
	if err := auth.CheckPasswordPolicy(pw, username); err != nil {
		return err
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// OIDC accounts are left alone: they have no local password.
	var id string
	var existed bool
	err = tx.QueryRow(ctx, `INSERT INTO users(username, display_name, password_hash, role) VALUES ($1,$1,$2,'admin')
		ON CONFLICT (lower(username)) DO UPDATE SET password_hash=EXCLUDED.password_hash, role='admin', disabled=false, failed_logins=0, locked_until=NULL
		WHERE users.oidc_provider_id IS NULL
		RETURNING id::text, xmax <> 0`, username, hash).Scan(&id, &existed)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%s is an OIDC account; reset it at the identity provider", username)
	}
	if err != nil {
		return err
	}
	if existed {
		// This is the break-glass reset for a locked or compromised account:
		// end every session and API token, like a password reset in the UI.
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE user_id=$1`, id); err != nil {
			return err
		}
	}
	action := "user.created"
	if existed {
		action = "user.reset"
	}
	audit.Log(ctx, tx, audit.Actor{Username: "create-admin (CLI)"}, action, "user", id, username, map[string]any{"role": "admin", "via": "cli"})
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if existed {
		fmt.Fprintln(os.Stderr, "admin", username, "reset; all sessions and API tokens of the account were revoked")
	} else {
		fmt.Fprintln(os.Stderr, "admin", username, "ready")
	}
	return nil
}

func insecureLocal() http.RoundTripper {
	// Only used for the container-internal healthcheck against 127.0.0.1.
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec
}
