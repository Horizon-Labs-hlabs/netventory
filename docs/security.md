# Netventory – Security architecture

## Runtime
- Single static Go binary in `gcr.io/distroless/static-debian13:nonroot`: no shell, no package manager, UID 65532.
- Compose runs both containers `read_only`, `cap_drop: [ALL]`, `no-new-privileges`; Postgres runs as UID 70 on an `internal` network that is not reachable from outside.
- Secrets only via files (`*_FILE`, Docker secrets). Connector and OIDC client secrets are encrypted with AES-256-GCM (key from `NV_ENCRYPTION_KEY_FILE`, per-record context binding) and are never returned by the API.

## Authentication & sessions
- Local accounts: argon2id (64 MiB, t=3, p=2), password policy (≥ 12 chars, common-password list, no username), lockout + rate limits per account and IP, no user enumeration (constant work for unknown users).
- TOTP (RFC 6238) with replay protection; can be enforced for local admins.
- OIDC: discovery, PKCE S256, state + nonce in an encrypted short-lived cookie, issuer/audience/expiry checks, group → role mapping, local login can be disabled (admins keep break-glass access).
- Sessions server-side, only the SHA-256 hash of the 256-bit token is stored; cookie `__Host-nv_session` (HttpOnly, Secure, SameSite=Strict); idle and absolute timeouts; all other sessions are revoked on password change.
- API tokens `nv_…` (256 bit), hashed, scope read/write, expiry; tokens cannot mint tokens.
- First admin: one-time setup token printed to the container log.

## HTTP
- Strict CSP (`default-src 'self'`, no inline scripts or styles), HSTS, `frame-ancestors 'none'`, `nosniff`, COOP/CORP, Referrer- and Permissions-Policy.
- CSRF protection via Go's `http.CrossOriginProtection` plus SameSite=Strict.
- Body size limits, server timeouts (Slowloris), panic recovery, trusted-proxy list for `X-Forwarded-For`.
- RBAC (viewer/editor/admin), default deny – every route declares its minimum role.

## Data
- Parameterised queries only (pgx extended protocol). Strict JSON decoding (unknown fields rejected).
- Append-only audit log (DB trigger blocks UPDATE/DELETE), with before/after diff.
- CSV export neutralises formula injection (`=`, `+`, `-`, `@`, tab, CR).

## Connectors
- Read-only credentials recommended per system (PVEAuditor, vCenter read-only role, Checkmk read-only automation user, Wazuh read-only policy).
- TLS verification on by default, custom CA per connector, no redirects followed, response bodies capped at 64 MiB, timeouts per call.
- The browser never talks to the source systems; the UI only shows cached data.

## Supply chain
See [SECURITY.md](../SECURITY.md) and `web/pnpm-workspace.yaml`.
