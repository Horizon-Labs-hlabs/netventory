// Package iris is a small client for the REST API v2 of DFIR-IRIS 3. It
// covers what the inventory export needs: the asset registry, the findings
// of its entries, the vulnerability catalogue, customers and asset types.
package iris

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

const (
	maxBody  = 32 << 20
	pageSize = 100
	maxPages = 2000 // 200,000 entries; stops a server that never ends its pages
)

// Config describes one IRIS server.
type Config struct {
	BaseURL   string
	VerifyTLS bool
	CAPEM     string
	APIKey    string
	// MinInterval is the pause between two requests (0 = none).
	MinInterval time.Duration
	// Backoff is the first wait after a 429 or 5xx answer (default 1 s).
	Backoff time.Duration
}

type Client struct {
	base    string
	key     string
	http    *http.Client
	gap     time.Duration
	backoff time.Duration

	mu   sync.Mutex
	next time.Time
}

// New checks the configuration. Redirects are never followed, so the key
// only reaches the configured server.
func New(cfg Config) (*Client, error) {
	u, err := connector.ParseBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.APIKey == "" {
		return nil, errors.New("no API key stored")
	}
	hc, err := connector.HTTPClient(connector.Config{BaseURL: cfg.BaseURL, VerifyTLS: cfg.VerifyTLS, CAPEM: cfg.CAPEM})
	if err != nil {
		return nil, err
	}
	if cfg.Backoff == 0 {
		cfg.Backoff = time.Second
	}
	return &Client{base: strings.TrimRight(u.String(), "/"), key: cfg.APIKey, http: hc, gap: cfg.MinInterval, backoff: cfg.Backoff}, nil
}

// Error is an answer outside 2xx.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string {
	switch {
	case e.Status == http.StatusUnauthorized:
		return "IRIS refused the API key (HTTP 401)"
	case e.Status == http.StatusForbidden:
		return "IRIS: the user of the API key lacks a permission (HTTP 403)"
	case e.Status >= 300 && e.Status < 400:
		return fmt.Sprintf("IRIS answered with a redirect (HTTP %d) – check the address", e.Status)
	case e.Message != "":
		return fmt.Sprintf("IRIS: HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("IRIS: HTTP %d", e.Status)
}

// IsStatus reports whether err is an IRIS answer with this status.
func IsStatus(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}

// IsDuplicate reports whether IRIS refused an entry because it exists.
func IsDuplicate(err error) bool {
	var e *Error
	return errors.As(err, &e) && (e.Status == http.StatusBadRequest || e.Status == http.StatusConflict) && strings.Contains(e.Message, "already")
}

// Fatal reports whether an error concerns the whole run, not one entry.
func Fatal(err error) bool {
	var e *Error
	if errors.As(err, &e) {
		return e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden || (e.Status >= 300 && e.Status < 400)
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// Unavailable reports whether the server itself failed (no answer, 429, 5xx).
func Unavailable(err error) bool {
	var e *Error
	if errors.As(err, &e) {
		return e.Status == http.StatusTooManyRequests || e.Status >= 500
	}
	return err != nil
}

// wait keeps the configured distance between two requests.
func (c *Client) wait(ctx context.Context) error {
	c.mu.Lock()
	now := time.Now()
	at := c.next
	if at.Before(now) {
		at = now
	}
	c.next = at.Add(c.gap)
	c.mu.Unlock()
	return sleep(ctx, at.Sub(now))
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

const maxTries = 4

// do sends a request. 429 and 5xx answers are repeated with a growing pause.
// A POST is only repeated after 429 and 503, where nothing was created.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	pause := c.backoff
	for try := 1; ; try++ {
		if err := c.wait(ctx); err != nil {
			return err
		}
		after, err := c.once(ctx, method, target, payload, out)
		if err == nil || ctx.Err() != nil || try == maxTries || !retryable(method, err) {
			return err
		}
		if after > pause {
			pause = min(after, time.Minute)
		}
		if err := sleep(ctx, pause); err != nil {
			return err
		}
		pause *= 2
	}
}

func retryable(method string, err error) bool {
	var e *Error
	if !errors.As(err, &e) {
		return method != http.MethodPost
	}
	if e.Status == http.StatusTooManyRequests || e.Status == http.StatusServiceUnavailable {
		return true
	}
	return e.Status >= 500 && method != http.MethodPost
}

func (c *Client) once(ctx context.Context, method, target string, payload []byte, out any) (retryAfter time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("User-Agent", "netventory")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req) //nolint:gosec // G704: the address is configured by an admin; that is the purpose of the export
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	lr := io.LimitReader(resp.Body, maxBody)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(lr, 4096))
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return time.Duration(max(secs, 0)) * time.Second, &Error{Status: resp.StatusCode, Message: errorText(b)}
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, lr)
		return 0, nil
	}
	if err := json.NewDecoder(lr).Decode(out); err != nil {
		return 0, fmt.Errorf("unexpected answer from IRIS – is this the address of an IRIS 3 server? (%w)", err)
	}
	return 0, nil
}

// errorText takes the message of an error answer. Pages of a proxy (HTML)
// are not repeated.
func errorText(b []byte) string {
	var m struct {
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	s := m.Message
	if len(m.Data) > 0 && string(m.Data) != "null" {
		s += " " + string(m.Data)
	}
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}

func pages[T any](ctx context.Context, c *Client, path string, query url.Values) ([]T, error) {
	var all []T
	if query == nil {
		query = url.Values{}
	}
	query.Set("per_page", strconv.Itoa(pageSize))
	for page := 1; page <= maxPages; page++ {
		query.Set("page", strconv.Itoa(page))
		var p struct {
			Data     []T  `json:"data"`
			NextPage *int `json:"next_page"`
		}
		if err := c.do(ctx, http.MethodGet, path, query, nil, &p); err != nil {
			return nil, err
		}
		all = append(all, p.Data...)
		if p.NextPage == nil || len(p.Data) == 0 {
			return all, nil
		}
	}
	return nil, errors.New("IRIS returned too many pages")
}

// ---------------------------------------------------------------- server

type Versions struct {
	IRIS string `json:"iris_current"`
	API  string `json:"api_current"`
}

func (c *Client) Versions(ctx context.Context) (Versions, error) {
	var v Versions
	err := c.do(ctx, http.MethodGet, "/api/v2/versions", nil, nil, &v)
	return v, err
}

type Customer struct {
	ID   int64  `json:"customer_id"`
	Name string `json:"customer_name"`
}

func (c *Client) Customers(ctx context.Context) ([]Customer, error) {
	return pages[Customer](ctx, c, "/api/v2/manage/customers", nil)
}

type AssetType struct {
	ID   int64  `json:"asset_id"`
	Name string `json:"asset_name"`
}

func (c *Client) AssetTypes(ctx context.Context) ([]AssetType, error) {
	return pages[AssetType](ctx, c, "/api/v2/manage/case-objects/asset-types", nil)
}

// ---------------------------------------------------------------- registry

const assetsPath = "/api/v2/manage/managed-assets"

// Asset is an entry of the asset registry. Optional texts are null in IRIS
// when empty; here they are "".
type Asset struct {
	ID          int64  `json:"managed_asset_id"`
	CustomerID  int64  `json:"client_id"`
	TypeID      int64  `json:"asset_type_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Criticality string `json:"criticality"`
	Environment string `json:"environment"`
	Owner       string `json:"owner"`
	Location    string `json:"location"`
	Tags        string `json:"tags"`
	IP          string `json:"ip"`
	Domain      string `json:"domain"`
	Active      bool   `json:"is_active"`
}

func (c *Client) Assets(ctx context.Context, customer int64) ([]Asset, error) {
	return pages[Asset](ctx, c, assetsPath, url.Values{"client_id": {strconv.FormatInt(customer, 10)}})
}

// ProbeRegistry checks that the registry of a customer can be read.
func (c *Client) ProbeRegistry(ctx context.Context, customer int64) error {
	return c.do(ctx, http.MethodGet, assetsPath, url.Values{"client_id": {strconv.FormatInt(customer, 10)}, "page": {"1"}, "per_page": {"1"}}, nil, nil)
}

// SearchAssets finds entries whose name, description, address or domain
// contains text.
func (c *Client) SearchAssets(ctx context.Context, customer int64, text string) ([]Asset, error) {
	return pages[Asset](ctx, c, assetsPath, url.Values{"client_id": {strconv.FormatInt(customer, 10)}, "search": {text}})
}

func (c *Client) Asset(ctx context.Context, id int64) (Asset, error) {
	var a Asset
	err := c.do(ctx, http.MethodGet, assetPath(id), nil, nil, &a)
	return a, err
}

func (c *Client) CreateAsset(ctx context.Context, fields map[string]any) (Asset, error) {
	var a Asset
	err := c.do(ctx, http.MethodPost, assetsPath, nil, fields, &a)
	if err == nil && a.ID == 0 {
		err = errors.New("IRIS returned no ID for the new asset")
	}
	return a, err
}

// UpdateAsset changes only the given fields.
func (c *Client) UpdateAsset(ctx context.Context, id int64, fields map[string]any) (Asset, error) {
	var a Asset
	err := c.do(ctx, http.MethodPut, assetPath(id), nil, fields, &a)
	return a, err
}

func assetPath(id int64) string { return assetsPath + "/" + strconv.FormatInt(id, 10) }

// ---------------------------------------------------------------- findings

type Finding struct {
	ID            int64         `json:"finding_id"`
	Vulnerability Vulnerability `json:"vulnerability"`
	Status        string        `json:"remediation_status"`
	Component     string        `json:"component"`
	Installed     string        `json:"installed_version"`
	Fixed         string        `json:"fixed_version"`
}

type Vulnerability struct {
	ID         int64  `json:"vulnerability_id"`
	Identifier string `json:"identifier"`
}

func (c *Client) Findings(ctx context.Context, asset int64) ([]Finding, error) {
	var out struct {
		Findings []Finding `json:"findings"`
	}
	err := c.do(ctx, http.MethodGet, assetPath(asset)+"/vulnerabilities", nil, nil, &out)
	return out.Findings, err
}

func (c *Client) CreateFinding(ctx context.Context, asset int64, fields map[string]any) (Finding, error) {
	var f Finding
	err := c.do(ctx, http.MethodPost, assetPath(asset)+"/vulnerabilities", nil, fields, &f)
	if err == nil && f.ID == 0 {
		err = errors.New("IRIS returned no ID for the new finding")
	}
	return f, err
}

func (c *Client) UpdateFinding(ctx context.Context, asset, id int64, fields map[string]any) (Finding, error) {
	var f Finding
	err := c.do(ctx, http.MethodPut, assetPath(asset)+"/vulnerabilities/"+strconv.FormatInt(id, 10), nil, fields, &f)
	return f, err
}

// LookupVulnerability returns the catalogue entry of an identifier or alias,
// nil if there is none.
func (c *Client) LookupVulnerability(ctx context.Context, identifier string) (*Vulnerability, error) {
	var v *Vulnerability
	err := c.do(ctx, http.MethodGet, "/api/v2/manage/vulnerabilities/lookup", url.Values{"identifier": {identifier}}, nil, &v)
	return v, err
}

func (c *Client) CreateVulnerability(ctx context.Context, fields map[string]any) (Vulnerability, error) {
	var v Vulnerability
	err := c.do(ctx, http.MethodPost, "/api/v2/manage/vulnerabilities", nil, fields, &v)
	if err == nil && v.ID == 0 {
		err = errors.New("IRIS returned no ID for the new vulnerability")
	}
	return v, err
}
