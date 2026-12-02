<p align="center"><img src="docs/logo-lockup.jpg" alt="Netventory" width="420"></p>

**Netventory** is an open-source asset management and IPAM tool by [Horizon Labs](https://hlabs.biz).
One place for everything in your environment – servers, VMs, clients, switches, access points, firewalls,
cloud resources – with their IP addresses, subnets, VLANs and how they depend on each other.
Business applications sit in the same model – with dependencies on clusters and hosts, health and vulnerabilities.
Data stays current automatically through connectors to Proxmox VE, VMware vCenter, Checkmk, Wazuh and Rancher.

## Highlights

- **Needs-attention dashboard** – IP conflicts, IPs outside any subnet, nearly full subnets, warranty / EOL,
  stale assets, missing owner/site, connector errors, servers without Checkmk monitoring or Wazuh agent.
- **Assets** – list with filters, columns, CSV import/export; detail page with network, relations,
  **monitoring & security** (Checkmk services/problems, Wazuh agent, SCA score, vulnerabilities), sources and history.
- **Applications** – business applications as assets of their own: created by hand or read from Rancher/Kubernetes
  (grouped by `app.kubernetes.io/part-of`, then `app.kubernetes.io/name`, otherwise per namespace), with environment, URL,
  workloads, readiness and `runs_on` relations to their cluster and its nodes.
- **Vulnerabilities** – every CVE from Wazuh (hosts) and the Trivy Operator (container images) in one view: by severity,
  affected assets, fix availability; per-asset tab; risk acceptance with reason (audited).
- **DNS inventory** – local DNS records (A/AAAA/CNAME) from Pi-hole plus your own additions; every 5 minutes each name is
  resolved (against its Pi-hole) and the service behind it probed (TCP 443/80/22 or a fixed port, HTTP status, certificate expiry).
  Every name is linked to its address and subnet (CNAMEs via their target), to the application (Rancher ingress host or
  app URL) and to the machine (address owner or host name/FQDN) – or pinned manually to any asset or application.
  Asset pages and IP lists show the DNS names pointing at them.
- **IPAM** – subnet tree with utilisation, address grid, *next free IP*, DHCP/reserved ranges, VLANs, VRFs, IPv4 + IPv6.
- **Duplicate detection** – the same machine reported by vCenter, Checkmk and Wazuh becomes **one** asset
  (serial / BIOS UUID incl. VMware serial ↔ UUID, MAC, FQDN, hostname, IP). Uncertain matches land in a merge queue;
  every merge can be split again. Per-field source priority; manual edits are locked against overwrites.
- **Map** – topology graph grouped by site or subnet, coloured by health; click an asset for impact analysis.
- **Heatmap** – every subnet as a tile: health, utilisation, vulnerabilities, monitoring/agent coverage, stale assets.
- **⌘K search** for IPs, MACs, hostnames, serials, CIDRs. German & English UI, light & dark mode.
- **Login** with local accounts (argon2id + TOTP) and OIDC (Entra ID, Keycloak, authentik, …). Roles: viewer, editor, admin.

## Quick start

```sh
cd deploy
./gen-secrets.sh
docker compose up -d --build
docker compose logs app | grep setup_token
```

Open <http://127.0.0.1:8080>, enter the setup token and create the first admin.
For production put a TLS reverse proxy in front and set `NV_BASE_URL` (required for OIDC) and `NV_TRUSTED_PROXIES`.

Kubernetes: Helm chart with CloudNativePG and continuous deployment via Rancher Fleet – see [docs/kubernetes.md](docs/kubernetes.md).

| Variable | Default | Purpose |
|---|---|---|
| `NV_DATABASE_URL` / `NV_DB_HOST`, `NV_DB_PORT`, `NV_DB_USER`, `NV_DB_NAME`, `NV_DB_PASSWORD_FILE`, `NV_DB_SSLMODE`, `NV_DB_SSLROOTCERT` | db / 5432 / netventory | PostgreSQL 18 |
| `NV_ENCRYPTION_KEY_FILE` | – (required) | 32 random bytes, base64 – encrypts stored credentials. **Back it up.** |
| `NV_BASE_URL` | – | External URL, e.g. `https://netventory.example.com` |
| `NV_TRUSTED_PROXIES` | – | Comma-separated IPs/CIDRs of reverse proxies |
| `NV_TLS_CERT_FILE`, `NV_TLS_KEY_FILE` | – | Serve TLS directly |
| `NV_COOKIE_SECURE` | `true` | Only disable for plain-HTTP tests on non-localhost hosts |
| `NV_SESSION_IDLE`, `NV_SESSION_MAX` | `8h`, `168h` | Session timeouts |
| `NV_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

CLI: `netventory serve | migrate | healthcheck | create-admin <user> (password on stdin) | version`.

## Connectors

| Source | Access (read-only) | Inventory | Status |
|---|---|---|---|
| Proxmox VE 8/9 | API token, role `PVEAuditor` | nodes, QEMU VMs, LXC, guest-agent IPs, SMBIOS UUID, runs-on | power state, CPU/RAM |
| VMware vCenter 7.0U2+ | user with read-only role (REST API) | clusters, ESXi hosts, VMs, BIOS UUID, guest IPs | power / connection state |
| Checkmk 2.4+ | automation user, read-only role | hosts, addresses, labels | host state, service counts, open problems, ack/downtime |
| Wazuh 4.x | API user with read-only policy (+ optional indexer user) | agents, hardware serial, OS, interfaces/IPs, CVE findings (indexer) | agent state, keepalive, SCA score, vulnerabilities |
| Rancher 2.7+ | API token of a user with read-only access to the clusters | clusters, nodes (system UUID, IPs), applications, Trivy `VulnerabilityReports` | cluster state, node readiness, workload readiness |
| Pi-hole v6 (v5 legacy) | web or app password (v5: API token) | local DNS records → DNS inventory | – |

Rancher: platform namespaces (`kube-*`, `cattle-*`, `fleet-*`, `cert-manager`, `ingress-nginx`, …) are skipped by default – override with
the *exclude namespaces* option. Findings of skipped workloads are attached to the cluster asset.
If Velero runs in a cluster, every application is checked against the Velero `Backup` objects that cover its namespace
(and label selector): a failed newest backup turns the app critical, a partial or older-than-26 h backup a warning.
By default a backup is only *required* for apps with a StatefulSet (`backup_check`: `stateful` | `all` | `off`).
The read-only role needs `get`/`list` on `velero.io` `backups` and `schedules`.

## Development

Only Docker is needed. `docker build .` runs vet, tests and both builds.
Backend: Go (stdlib `net/http`, pgx, go-oidc). Frontend: React 19, TypeScript, Vite, Tailwind, TanStack Query, Cytoscape + ELK.

## License

[AGPL-3.0](LICENSE) © 2026 Horizon Labs
