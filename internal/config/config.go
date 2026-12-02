// Package config loads Netventory settings from environment variables.
// Every secret can alternatively be provided as a file via <NAME>_FILE
// (Docker secrets), which is the recommended way.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr     string
	BaseURL        *url.URL // public URL, required for OIDC
	DatabaseURL    string
	EncryptionKey  []byte // 32 bytes
	CookieSecure   bool
	TLSCertFile    string
	TLSKeyFile     string
	TrustedProxies []netip.Prefix
	SessionIdle    time.Duration
	SessionMax     time.Duration
	LogLevel       string
	DisableSched   bool
}

func Load() (*Config, error) {
	c := &Config{
		ListenAddr:   env("NV_LISTEN", ":8080"),
		CookieSecure: envBool("NV_COOKIE_SECURE", true),
		TLSCertFile:  env("NV_TLS_CERT_FILE", ""),
		TLSKeyFile:   env("NV_TLS_KEY_FILE", ""),
		SessionIdle:  envDur("NV_SESSION_IDLE", 8*time.Hour),
		SessionMax:   envDur("NV_SESSION_MAX", 7*24*time.Hour),
		LogLevel:     env("NV_LOG_LEVEL", "info"),
		DisableSched: envBool("NV_DISABLE_SCHEDULER", false),
	}
	var err error
	if c.DatabaseURL, err = secret("NV_DATABASE_URL"); err != nil {
		return nil, err
	}
	if c.DatabaseURL == "" {
		// Assemble from parts so the password can come from a Docker secret.
		pw, err := secret("NV_DB_PASSWORD")
		if err != nil {
			return nil, err
		}
		q := url.Values{"sslmode": {env("NV_DB_SSLMODE", "disable")}}
		if ca := env("NV_DB_SSLROOTCERT", ""); ca != "" {
			q.Set("sslrootcert", ca) // CA file for sslmode=verify-ca / verify-full
		}
		u := url.URL{
			Scheme:   "postgres",
			User:     url.UserPassword(env("NV_DB_USER", "netventory"), pw),
			Host:     env("NV_DB_HOST", "db") + ":" + env("NV_DB_PORT", "5432"),
			Path:     "/" + env("NV_DB_NAME", "netventory"),
			RawQuery: q.Encode(),
		}
		c.DatabaseURL = u.String()
	}
	keyB64, err := secret("NV_ENCRYPTION_KEY")
	if err != nil {
		return nil, err
	}
	if keyB64 == "" {
		return nil, errors.New("NV_ENCRYPTION_KEY or NV_ENCRYPTION_KEY_FILE is required (32 random bytes, base64) – e.g. `openssl rand -base64 32`")
	}
	c.EncryptionKey, err = base64.StdEncoding.DecodeString(strings.TrimSpace(keyB64))
	if err != nil || len(c.EncryptionKey) != 32 {
		return nil, errors.New("NV_ENCRYPTION_KEY must be exactly 32 bytes, base64 encoded")
	}
	if b := env("NV_BASE_URL", ""); b != "" {
		u, err := url.Parse(strings.TrimRight(b, "/"))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("NV_BASE_URL is not a valid http(s) URL")
		}
		c.BaseURL = u
	}
	for _, p := range strings.Split(env("NV_TRUSTED_PROXIES", ""), ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			a, err2 := netip.ParseAddr(p)
			if err2 != nil {
				return nil, fmt.Errorf("NV_TRUSTED_PROXIES: invalid entry %q", p)
			}
			pfx = netip.PrefixFrom(a, a.BitLen())
		}
		c.TrustedProxies = append(c.TrustedProxies, pfx.Masked())
	}
	return c, nil
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	v, err := strconv.ParseBool(env(k, strconv.FormatBool(def)))
	if err != nil {
		return def
	}
	return v
}

func envDur(k string, def time.Duration) time.Duration {
	v, err := time.ParseDuration(env(k, ""))
	if err != nil || v <= 0 {
		return def
	}
	return v
}

// secret reads NAME or the file referenced by NAME_FILE.
func secret(k string) (string, error) {
	if f := os.Getenv(k + "_FILE"); f != "" {
		b, err := os.ReadFile(f) //nolint:gosec // G304: path comes from the operator's own environment (Docker secrets)
		if err != nil {
			return "", fmt.Errorf("reading %s_FILE: %w", k, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return os.Getenv(k), nil
}
