package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCProvider is the stored configuration of one identity provider.
type OIDCProvider struct {
	ID           string
	Name         string
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string
	GroupsClaim  string
	RoleMapping  map[string][]string // role -> groups
	DefaultRole  string              // "" = deny users without matching group
}

// OIDCState travels in an encrypted, short-lived cookie between start and callback.
type OIDCState struct {
	ProviderID string `json:"p"`
	State      string `json:"s"`
	Nonce      string `json:"n"`
	Verifier   string `json:"v"`
	Expires    int64  `json:"e"`
}

type OIDCIdentity struct {
	Subject     string
	Username    string
	Email       string
	DisplayName string
	Groups      []string
}

type OIDCClient struct {
	mu    sync.Mutex
	cache map[string]*oidc.Provider // key: issuer
	http  *http.Client
}

func NewOIDCClient() *OIDCClient {
	return &OIDCClient{cache: map[string]*oidc.Provider{}, http: &http.Client{Timeout: 15 * time.Second}}
}

func (c *OIDCClient) provider(ctx context.Context, issuer string) (*oidc.Provider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p, ok := c.cache[issuer]; ok {
		return p, nil
	}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, c.http), issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery failed: %w", err)
	}
	c.cache[issuer] = p
	return p, nil
}

// Forget drops the cached discovery document (after config changes).
func (c *OIDCClient) Forget(issuer string) {
	c.mu.Lock()
	delete(c.cache, issuer)
	c.mu.Unlock()
}

func (c *OIDCClient) oauthConfig(ctx context.Context, p OIDCProvider, redirectURL string) (*oauth2.Config, *oidc.Provider, error) {
	prov, err := c.provider(ctx, p.Issuer)
	if err != nil {
		return nil, nil, err
	}
	scopes := p.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	return &oauth2.Config{
		ClientID:     p.ClientID,
		ClientSecret: p.ClientSecret,
		Endpoint:     prov.Endpoint(),
		RedirectURL:  redirectURL,
		Scopes:       scopes,
	}, prov, nil
}

// Start returns the authorization URL and the state to persist (PKCE S256 + nonce).
func (c *OIDCClient) Start(ctx context.Context, p OIDCProvider, redirectURL string) (string, OIDCState, error) {
	cfg, _, err := c.oauthConfig(ctx, p, redirectURL)
	if err != nil {
		return "", OIDCState{}, err
	}
	st := OIDCState{
		ProviderID: p.ID,
		State:      RandomToken(),
		Nonce:      RandomToken(),
		Verifier:   oauth2.GenerateVerifier(),
		Expires:    time.Now().Add(10 * time.Minute).Unix(),
	}
	u := cfg.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier))
	return u, st, nil
}

// Finish exchanges the code and validates the ID token (issuer, audience,
// expiry, signature, nonce).
func (c *OIDCClient) Finish(ctx context.Context, p OIDCProvider, redirectURL string, st OIDCState, code string) (*OIDCIdentity, error) {
	if time.Now().Unix() > st.Expires {
		return nil, errors.New("login took too long, please retry")
	}
	cfg, prov, err := c.oauthConfig(ctx, p, redirectURL)
	if err != nil {
		return nil, err
	}
	ctx = oidc.ClientContext(ctx, c.http)
	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return nil, fmt.Errorf("token exchange failed: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return nil, errors.New("no id_token in token response")
	}
	idt, err := prov.Verifier(&oidc.Config{ClientID: p.ClientID}).Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("id_token invalid: %w", err)
	}
	if idt.Nonce != st.Nonce {
		return nil, errors.New("nonce mismatch")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, err
	}
	// Group claims are often only present in userinfo; merge if available.
	gc := p.GroupsClaim
	if gc == "" {
		gc = "groups"
	}
	if _, has := claims[gc]; !has {
		if ui, err := prov.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil {
			var uc map[string]any
			if ui.Subject == idt.Subject && ui.Claims(&uc) == nil {
				if v, ok := uc[gc]; ok {
					claims[gc] = v
				}
			}
		}
	}
	id := &OIDCIdentity{Subject: idt.Subject}
	id.Username = str(claims["preferred_username"])
	id.Email = str(claims["email"])
	id.DisplayName = str(claims["name"])
	if id.Username == "" {
		id.Username = id.Email
	}
	if id.Username == "" {
		id.Username = idt.Subject
	}
	switch g := claims[gc].(type) {
	case []any:
		for _, v := range g {
			if s, ok := v.(string); ok {
				id.Groups = append(id.Groups, s)
			}
		}
	case string:
		id.Groups = []string{g}
	}
	return id, nil
}

// MapRole returns the highest role granted by the user's groups.
func MapRole(p OIDCProvider, groups []string) string {
	has := map[string]bool{}
	for _, g := range groups {
		has[g] = true
	}
	for _, role := range []string{"admin", "editor", "viewer"} {
		for _, g := range p.RoleMapping[role] {
			if has[g] {
				return role
			}
		}
	}
	return p.DefaultRole
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func (s OIDCState) Marshal() []byte { b, _ := json.Marshal(s); return b }
