# Netventory – Security architecture

## Runtime
- Single static Go binary in `gcr.io/distroless/static-debian13:nonroot`: no shell, no package manager, UID 65532.
- Compose runs both containers `read_only`, `cap_drop: [ALL]`, `no-new-privileges`; Postgres runs as UID 70 on an `internal` network that is not reachable from outside.
- Secrets only via files (`*_FILE`, Docker secrets). Connector and OIDC client secrets are encrypted with AES-256-GCM (key from `NV_ENCRYPTION_KEY_FILE`, per-record context binding) and are never returned by the API. Changing where a source sends them (base URL, Wazuh indexer URL, collector, TLS verification off, another CA) requires entering them again.

## Authentication & sessions
- Local accounts: argon2id (64 MiB, t=3, p=2), password policy (≥ 12 chars, common-password list, no username), wrong passwords limited per account and client network (IPv6 per /64; 5 attempts, then one a minute), so that nobody can lock somebody else out by knowing a username. Behind reverse proxies this needs the real client address: list every proxy of the chain in `NV_TRUSTED_PROXIES` and let each pass on `X-Forwarded-For`; otherwise all clients count as one network. Wrong TOTP codes, which need the right password first, lock the account from the fifth on for 1 minute, doubling up to 64 minutes. No user enumeration (constant work for unknown users).
- TOTP (RFC 6238) with replay protection; can be enforced for local admins.
- OIDC: discovery, PKCE S256, state + nonce in an encrypted short-lived cookie, issuer/audience/expiry checks, group → role mapping (a known user whose groups no longer map to a role loses sessions and API tokens at the next sign-in attempt), local login can be disabled (admins keep break-glass access).
- Sessions server-side, only the SHA-256 hash of the 256-bit token is stored; cookie `__Host-nv_session` (HttpOnly, Secure, SameSite=Strict); idle and absolute timeouts; all other sessions and all API tokens of the user are revoked on password change (also when an admin resets the password or the second factor, and when `netventory create-admin` resets an existing account).
- API tokens `nv_…` (256 bit), hashed, scope read/write, expiry; tokens cannot mint tokens and cannot change users, OIDC providers or settings (that needs a signed-in admin). *Require 2FA for admins* applies to tokens of local admins as well.
- Your own password and second factor change only in the profile, with the current password (and code); admins cannot reset their own through the user administration.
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
- The DNS service check (manual records and records from sources or agents) never connects to loopback, link-local (cloud metadata) or multicast addresses; records from sources are validated before they are stored.
- Read-only credentials recommended per system (PVEAuditor, vCenter read-only role, Checkmk read-only automation user, Wazuh read-only policy).
- TLS verification on by default, custom CA per connector, no redirects followed, response bodies capped at 64 MiB, timeouts per call.
- The browser never talks to the source systems; the UI only shows cached data.

## Export to DFIR-IRIS
- The only part of Netventory that writes to another system, off until an admin sets it up. Setting it up needs a signed-in admin, not an API token, and is in the audit log.
- The API key is stored encrypted and never returned. A new address, TLS verification off or another CA requires entering it again; redirects are not followed.
- Texts from data sources are made inert before they are sent (control and invisible characters, HTML, Markdown links, foreign addresses). See [iris.md](iris.md).

## Agents
- Separate credentials: agent tokens `nva_…` (256 bit, only the SHA-256 hash is stored, shown once, rotatable) only work on `/api/agent/v1`; user sessions and `nv_` API tokens never work there, and agent tokens never work on the rest of the API.
- An agent only reads its own configuration and only writes results for its own sources; requests for other sources answer 404 (no oracle). Disabling an agent or rotating its token takes effect on the next request.
- Agent API requests are rate-limited per IP; uploads are capped at 32 MiB after gzip decompression and 100 000 records; scan targets are limited to /16 (IPv4) or /112 (IPv6) each, also for IPAM subnets.
- Credentials of agent sources (SNMP community, v3 user) are stored encrypted like every connector secret and delivered to the agent only over the agent's HTTPS connection; the agent keeps them in memory only.
- Trust model: results of an agent go through the normal reconcile pipeline, so a record with a matching serial number or MAC is merged into an existing asset. Treat an agent like any other data source with write access to the inventory – run it on a trusted host and rotate its token if the host is compromised.
- The agent container itself: distroless, non-root, read-only root file system, `cap_drop: [ALL]` (+ `NET_RAW` only for ICMP), outbound connections only. See the [agent's SECURITY.md](https://github.com/Horizon-Labs-hlabs/netventory-agent/blob/main/SECURITY.md).
- HTTP sources (Proxmox, vCenter, Checkmk, Wazuh, Rancher, Pi-hole) can be fetched by an agent with the capability `http` instead of the server. That agent then receives their base URL and decrypted credentials over its HTTPS connection and keeps them in memory only. Choose this only for agents on trusted hosts, and limit their reach with `NV_HTTP_ALLOW` on the agent: Netventory cannot widen that list.
- Agents announce capabilities (`netscan`, `snmp`, `http`, `vulnscan`); unknown ones are refused. Configuration, jobs and result uploads are limited to source kinds the agent announced, and a vulnerability scanner can never be assigned inventory sources (nor a netventory-agent a vulnerability scan).

## Vulnerability scanner (netventory-vulnscan)
- The scan boundary is `NV_SCAN_ALLOW` on the scanner host: a mandatory CIDR list the scanner enforces itself (also after DNS and on redirects). Netventory cannot change or widen it; its own scope only narrows the scan further.
- Netventory only hands out known assets of the source's scope (`scan_targets`), template tags/IDs (validated `[a-z0-9_-]`, max. 50), a minimum severity and a rate (1–500/s). It cannot send templates, code or commands; the scanner only runs the signed templates baked into its image, without code/JavaScript/headless templates and without out-of-band callbacks.
- Scanner sources hold no credentials. The scanner container needs no host network and no capabilities (`--cap-drop ALL`, read-only, `no-new-privileges`, `noexec` tmpfs, PID and memory limits); on top of Docker's default seccomp profile the scanner installs its own in-process seccomp filter at start (no `execve`, `ptrace`, namespaces, `bpf`, `io_uring`) and refuses to start without it.
- Scanner results can only replace findings of assets that exist and lie in the source's scope; they never create, link, move or describe assets (no reconcile, no field values, no duplicate detection).
- Attack surface scans (`agent_asm`) only cover targets an admin marked. Exclusions always win, and the scanner checks both, like its own boundary, again for every resolved address. It reports `NV_SCAN_ALLOW` for display only.
- Everything an attack surface scan returns (titles, headers, banners, certificates) comes from systems that may be hostile. The server drops hosts that are not marked, limits sizes and counts, removes control characters and stores plain text; the UI never renders it as HTML. Cookie values are not collected.
- The server side adds no dependencies.

## Supply chain
See [SECURITY.md](../SECURITY.md) and `web/pnpm-workspace.yaml`.
