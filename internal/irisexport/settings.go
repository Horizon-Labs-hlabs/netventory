// Package irisexport keeps the asset registry of DFIR-IRIS in step with the
// Netventory inventory. It only ever adds and updates entries: assets that
// are retired or deleted in Netventory are set inactive in IRIS, and values
// analysts changed in IRIS stay (three-way merge against what was sent last).
package irisexport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"netventory/internal/iris"
)

// Options is the part of the settings stored as JSON.
type Options struct {
	// Filters; empty = everything.
	AssetTypes []string `json:"asset_types"`
	Tags       []string `json:"tags"`
	// Netventory asset type -> IRIS asset type. Types that are not listed are
	// mapped by name (see autoType), else to FallbackType.
	TypeMap      map[string]int64 `json:"type_map"`
	FallbackType int64            `json:"fallback_type"`
	// Findings: lowest severity sent one by one, and how many per asset.
	MinSeverity string `json:"min_severity"`
	MaxFindings int    `json:"max_findings"`
}

// DefaultOptions are used until an admin changes them.
func DefaultOptions() Options {
	return Options{AssetTypes: []string{}, Tags: []string{}, TypeMap: map[string]int64{}, MinSeverity: "high", MaxFindings: 100}
}

// Severities in rising order.
var Severities = []string{"unknown", "low", "medium", "high", "critical"}

func sevRank(s string) int { return slices.Index(Severities, s) }

type Settings struct {
	BaseURL      string
	VerifyTLS    bool
	CAPEM        string
	Secret       []byte
	Enabled      bool
	Interval     int
	CustomerID   *int64
	CustomerName string
	Options      Options
	LastRunAt    *time.Time
	LastError    string
}

// Load returns the settings (pgx.ErrNoRows if the export is not set up).
func (e *Exporter) Load(ctx context.Context) (*Settings, error) {
	var s Settings
	var cfg []byte
	err := e.db.QueryRow(ctx, `SELECT base_url, verify_tls, ca_pem, secret, enabled, interval_seconds, customer_id, customer_name, config, last_run_at, last_error FROM iris_export`).
		Scan(&s.BaseURL, &s.VerifyTLS, &s.CAPEM, &s.Secret, &s.Enabled, &s.Interval, &s.CustomerID, &s.CustomerName, &cfg, &s.LastRunAt, &s.LastError)
	if err != nil {
		return nil, err
	}
	s.Options = DefaultOptions()
	if err := json.Unmarshal(cfg, &s.Options); err != nil {
		return nil, err
	}
	return &s, nil
}

const secretContext = "iris_export"

// SealKey encrypts the API key for storage.
func (e *Exporter) SealKey(key string) ([]byte, error) {
	return e.box.Seal([]byte(key), secretContext)
}

func (e *Exporter) client(s *Settings) (*iris.Client, error) {
	if s.Secret == nil {
		return nil, errors.New("no API key stored")
	}
	key, err := e.box.Open(s.Secret, secretContext)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt the API key (wrong NV_ENCRYPTION_KEY?): %w", err)
	}
	return iris.New(iris.Config{BaseURL: s.BaseURL, VerifyTLS: s.VerifyTLS, CAPEM: s.CAPEM, APIKey: string(key), MinInterval: e.gap, Backoff: e.backoff})
}
