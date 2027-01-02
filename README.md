<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo.svg" alt="Netventory" width="420">
  </picture>
</p>

<p align="center">
  <b>Security observability for your whole IT. Self-hosted,<br>and kept up to date automatically by the tools you already run.</b>
</p>

<p align="center">
  <a href="https://github.com/Horizon-Labs-hlabs/netventory/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Horizon-Labs-hlabs/netventory/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Horizon-Labs-hlabs/netventory/releases"><img alt="Latest version" src="https://img.shields.io/github/v/tag/Horizon-Labs-hlabs/netventory?sort=semver&label=version"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <a href="https://github.com/Horizon-Labs-hlabs/netventory/pkgs/container/netventory"><img alt="Container image on ghcr.io" src="https://img.shields.io/badge/image-ghcr.io-2496ED?logo=docker&logoColor=white"></a>
  <img alt="Go 1.27" src="https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white">
  <img alt="PostgreSQL 18" src="https://img.shields.io/badge/PostgreSQL-18-4169E1?logo=postgresql&logoColor=white">
</p>

**Netventory** is an open-source **security observability** tool. It connects your **attack surface**, **vulnerabilities**,
**monitoring** and **backup status** with every server, IP address and application you run. Asset management, IPAM and DNS
are built in: they give each finding its context. It is made for admins, homelabs and small to mid-sized IT teams and
answers the everyday questions in one place:

- *What can be reached from outside, and what does it reveal?*
- *Which systems are vulnerable, unmonitored or without a working backup?*
- *What runs in my environment?* – servers, VMs, containers, clients, switches, access points, firewalls, cloud resources,
  Kubernetes clusters and business applications.
- *Which IP addresses are in use, which are free, and which subnet and VLAN do they belong to?*
- *How does everything depend on each other – and what breaks if this host goes down?*

Instead of yet another spreadsheet that is outdated after a week, Netventory **pulls its data from the systems you already
run** – Proxmox VE, VMware vCenter, Checkmk, Wazuh, Rancher/Kubernetes, Pi-hole and Hetzner Cloud – merges duplicates
into one asset and shows what needs attention. Where no API exists, a small **agent** scans the network and polls switches, firewalls and NAS
devices over SNMP – also in branch offices and segments the server cannot reach. An optional **scanner** watches your attack
surface and checks devices without a security agent for known CVEs. It ships as a single ~30 MB container next to PostgreSQL.

**Website:** [hlabs.biz/netventory.html](https://hlabs.biz/netventory.html) · made by [Horizon Labs](https://hlabs.biz) · licensed under the [AGPL-3.0](LICENSE).

---

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Why Netventory?](#why-netventory)
- [Quick start (Docker Compose)](#quick-start-docker-compose)
- [Kubernetes / Helm](#kubernetes--helm)
- [Configuration](#configuration)
- [Connectors (data sources)](#connectors-data-sources)
- [Security](#security)
- [Tech stack and development](#tech-stack-and-development)
- [FAQ](#faq)
- [Contributing](#contributing) · [Changelog](CHANGELOG.md) · [License](#license)

## Features

### Security, monitoring and backup status
- **Attack Surface Management**: mark public addresses, names, wildcards and subnets, and the scanner collects open ports,
  software and versions, telling HTTP headers, certificates and vulnerabilities. Every critical change raises an alert.
- **Monitoring & security** per asset: Checkmk host and service state, Wazuh agent state and SCA score.
- **Vulnerability management**: every CVE from Wazuh (hosts), the Trivy Operator (container images) and the network
  vulnerability scanner (devices without an agent) in one view – by severity, affected assets and fix availability, with
  audited risk acceptance. CVEs reported by Wazuh and confirmed by the scanner are marked *Confirmed (network)*.
- **Velero backup check** for Kubernetes applications: failed, partial or outdated backups are flagged.
- **Coverage gaps**: servers without monitoring, systems without a security agent, assets no source reports any more.
- **Cloud hygiene** for Hetzner: servers without firewall, admin ports open to the world, unused IPs and volumes,
  orphaned snapshots, expiring certificates, unhealthy load-balancer targets and publicly readable buckets.

### IPAM – IP address management
- Subnet tree for IPv4 and IPv6 with utilisation bars, VRFs (overlapping address spaces) and VLANs.
- Address grid per subnet, **next free IP**, DHCP and reserved ranges.
- Automatic checks: **IP conflicts**, addresses outside any subnet, network/broadcast addresses in use, nearly full subnets.
- **Primary internal and external IP** per asset – addresses are classified automatically (RFC 1918, CGNAT, link-local, ULA …).
- Hide or ignore noise such as Docker bridge networks.

### IT asset inventory and CMDB
- Assets of every kind with type, status, owner, site hierarchy, criticality, tags, warranty and end-of-life dates and notes.
- **Relations** (`runs_on`, `depends_on`, `connected_to`, `member_of`, `protected_by`, `uplink`) with **impact analysis**:
  *what is affected if this switch or hypervisor fails?*
- **Business applications** as first-class assets – created by hand or discovered from Kubernetes, with environment,
  URL, workloads and dependencies on clusters and nodes.
- CSV import and export, full **change history** (audit log) per asset.

### Automatic discovery and duplicate detection
- Read-only connectors keep the inventory current – see [Connectors](#connectors-data-sources).
- **Agents** for networks the server cannot reach: a small container (also on a Raspberry Pi) runs a **network scan**
  (ping, TCP ports, MAC + vendor, reverse DNS) and **SNMP** collection on site and pushes the results – no inbound ports.
  It can also fetch **API sources** (Proxmox, vCenter, Checkmk, Wazuh, Rancher, Pi-hole) the server cannot reach.
  A separate, locked-down **vulnerability scanner** (netventory-vulnscan) checks known assets for CVEs over the network.
- The same machine reported by vCenter, Checkmk and Wazuh becomes **one asset**: matching by serial number,
  SMBIOS/BIOS UUID (including VMware serial ↔ UUID), MAC, FQDN, host name and IP.
- Uncertain matches land in a **merge queue** with a side-by-side comparison; every merge can be split again.
- Per-field source priority; manual edits are locked against being overwritten by a sync.

### Costs and cost planning
- **Cost per resource** from Hetzner list prices: per month and accrued so far, per asset and in the asset list.
- An **own price** per asset overrides the list price (for older contracts).
- **Cost planning** (hidden by default, open it from ⌘K or *Settings*): budgets per year and category (hardware,
  software, cloud, subscriptions, other), fixed and variable cost items assigned to assets with a share, and a
  monthly view of planned and actual costs. Net by default, gross with VAT on request.

### DNS inventory
- Local DNS records (A, AAAA, CNAME) from **Pi-hole** plus your own entries.
- Every 5 minutes each name is resolved and the service behind it probed (TCP, HTTP status, TLS certificate expiry).
- Every DNS name is linked to its **IP address, subnet, application and asset** – automatically or pinned by hand.

### Export to DFIR-IRIS
- Keeps the **asset registry of DFIR-IRIS 3** in step with the inventory: addresses, DNS names, owner, site, criticality,
  tags and the most severe open CVEs per asset, with a link back. Only changes are sent, values analysts changed in
  IRIS stay, nothing is deleted there. With a preview and a history – see [docs/iris.md](docs/iris.md).

### Visualisation and daily work
- **Alerts page** instead of vanity numbers: conflicts, full subnets, expiring warranties, EOL systems, missing owners,
  stale assets, connector errors, vulnerabilities, attack surface changes, DNS and backup problems. Filter, search, work them off or ignore
  them. The dashboard shows the summary.
- **Dependency map per asset**: what it depends on, what depends on it, its subnets and DNS names, all clickable.
- **Network map** (topology graph grouped by site or subnet, coloured by health) and a **heatmap** of all subnets.
- **⌘K / Ctrl+K search** for IPs, MACs, host names, serial numbers, CIDRs and DNS names.
- German and English UI, light and dark mode.

### Authentication and roles
- Local accounts with **argon2id** password hashing and **TOTP two-factor authentication**.
- **OIDC single sign-on** (Microsoft Entra ID, Keycloak, authentik, …) with group-to-role mapping.
- Roles *viewer*, *editor* and *admin*; **API tokens** with read/write scope and expiry; every change goes to an audit log.

## Screenshots

<p align="center"><img src="docs/screenshots/dashboard.png" alt="Netventory dashboard: assets, subnets and a list of everything that needs attention – IP conflicts, critical systems, CVEs, full subnets" width="100%"></p>

| | |
|---|---|
| <img src="docs/screenshots/asset.png" alt="Asset detail with its dependency map, IP addresses and merged sources"> | <img src="docs/screenshots/subnet.png" alt="Subnet detail with address grid, free ranges and next free IP (dark mode)"> |
| **Asset detail** – one asset from several sources, with its dependencies | **Subnet grid** – every address at a glance, next free IP (dark mode) |
| <img src="docs/screenshots/dns.png" alt="DNS inventory with resolution and service checks, linked to applications, assets and subnets"> | <img src="docs/screenshots/vulnerabilities.png" alt="Vulnerabilities from Wazuh and the Trivy Operator by severity (dark mode)"> |
| **DNS inventory** – resolution, service and certificate checks | **Vulnerabilities** – CVEs from Wazuh and Trivy (dark mode) |
| <img src="docs/screenshots/alerts.png" alt="Alerts page: IP conflicts, critical systems and CVEs with search, severity filters and an ignore button"> | <img src="docs/screenshots/attack-surface.png" alt="Attack Surface Management: marked names with their asset, open ports, detected software and vulnerabilities (dark mode)"> |
| **Alerts** – everything that needs attention, worked off in one list | **Attack Surface Management** – what your names and addresses reveal (dark mode) |
| <img src="docs/screenshots/monitoring.png" alt="Monitoring and security tab of an asset: Checkmk services and open problems, Wazuh agent, CVEs and CIS hardening score, Proxmox state"> | <img src="docs/screenshots/sources.png" alt="Data sources: Checkmk, Pi-hole, Proxmox VE, Rancher, Wazuh and VMware vCenter (dark mode)"> |
| **Monitoring & security** – Checkmk, Wazuh and hypervisor status per asset | **Data sources** – API connectors and agent sources (dark mode) |
| <img src="docs/screenshots/heatmap.png" alt="Heatmap of subnets per site, coloured by health"> | <img src="docs/screenshots/agents.png" alt="Agents page: remote collectors with status, host, version and architecture"> |
| **Heatmap** – health, utilisation, CVEs and coverage per subnet | **Agents** – remote collectors for network scan and SNMP |

All screenshots show the fictional demo environment – see [Try it with demo data](#try-it-with-demo-data).

## Why Netventory?

| | Netventory | Typical IPAM or inventory tool | Typical vulnerability scanner | Typical monitoring |
|---|:---:|:---:|:---:|:---:|
| Attack surface: open ports, software, certificates | ✅ | – | partly | partly |
| Vulnerabilities (CVEs) per asset | ✅ | – | ✅ | – |
| Monitoring and backup status per asset | ✅ from your systems | – | – | ✅ |
| Gaps: servers without monitoring or security agent | ✅ | – | – | – |
| Dependencies and impact analysis | ✅ | partly | – | partly |
| IP addresses, subnets, VLANs, VRFs | ✅ | ✅ | – | – |
| Servers, VMs, network devices, applications | ✅ | ✅ | partly | partly |
| Duplicate detection across sources | ✅ | – | – | – |
| Footprint | 1 container + PostgreSQL | varies | varies | varies |

Netventory deliberately stays **lightweight**: no Redis, no worker cluster, no plugin zoo. If you need a full data-centre
infrastructure management (DCIM) suite with cabling and power modelling, a tool such as NetBox may suit you better –
Netventory focuses on *knowing what you have, what is exposed and whether it is healthy* with minimal effort.

It does not replace your monitoring or a SIEM: it collects no logs and no metrics, but shows their results next to each asset.

## Quick start (Docker Compose)

Requirements: Docker with the Compose plugin.

```sh
git clone https://github.com/Horizon-Labs-hlabs/netventory.git
cd netventory/deploy
./gen-secrets.sh                      # creates the encryption key and the database password
docker compose up -d --build
docker compose logs app | grep setup_token
```

Open <http://127.0.0.1:8080>, enter the one-time setup token and create the first admin.

For production, put a TLS reverse proxy (Traefik, Caddy, nginx, …) in front and set `NV_BASE_URL` (required for OIDC)
and `NV_TRUSTED_PROXIES`. Release images are published to `ghcr.io/horizon-labs-hlabs/netventory` for `linux/amd64` and
`linux/arm64` and are signed with cosign.

### Try it with demo data

`cmd/netventory-demo` fills an empty database with a fictional company (three sites, ~120 assets, Proxmox, vCenter,
Rancher, Checkmk, Wazuh and Pi-hole data, agents with network scan and SNMP results, CVEs, DNS checks and an attack surface). It runs as a separate stack on port 8090:

```bash
cd deploy && ./gen-secrets.sh   # once
docker compose -p netventory-demo -f docker-compose.yml -f docker-compose.demo.yml up -d
docker compose -p netventory-demo -f docker-compose.yml -f docker-compose.demo.yml run --rm seed
docker compose -p netventory-demo -f docker-compose.yml -f docker-compose.demo.yml exec -T app /netventory create-admin admin < my-password-file
docker compose -p netventory-demo restart app
```

Then open http://127.0.0.1:8090. Remove it again with `docker compose -p netventory-demo down -v`.

## Kubernetes / Helm

A Helm chart with a [CloudNativePG](https://cloudnative-pg.io/) database, network policies and optional continuous
deployment via Rancher Fleet is included – see [docs/kubernetes.md](docs/kubernetes.md).

## Configuration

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

## Connectors (data sources)

All connectors are **read-only** and only make outgoing connections. Credentials are stored encrypted (AES-256-GCM) and
are never returned by the API. The UI never queries the source systems live – it reads the synchronised state.

| Source | Access (read-only) | Inventory | Status |
|---|---|---|---|
| Proxmox VE 8/9 | API token, role `PVEAuditor` | nodes, QEMU VMs, LXC, guest-agent IPs, SMBIOS UUID, runs-on | power state, CPU/RAM |
| VMware vCenter 7.0U2+ | user with read-only role (REST API) | clusters, ESXi hosts, VMs, BIOS UUID, guest IPs | power / connection state |
| Checkmk 2.4+ | automation user, read-only role | hosts, addresses, labels | host state, service counts, open problems, ack/downtime |
| Wazuh 4.x | API user with read-only policy (+ optional indexer user) | agents, hardware serial, OS, interfaces/IPs, CVE findings (indexer) | agent state, keepalive, SCA score, vulnerabilities |
| Rancher 2.7+ / Kubernetes | API token of a user with a custom cluster role (`get`, `list`, see below) | clusters, nodes (system UUID, IPs), applications, Trivy `VulnerabilityReports` | cluster state, node readiness, workload readiness, Velero backups |
| Hetzner Cloud | API token with *Read* permission (+ optional S3 keys for buckets) | servers (IPv4/IPv6, primary and floating IPs, private networks, firewalls), volumes, load balancers, networks, firewalls, certificates, snapshots, Storage Boxes, DNS zones → DNS inventory, Object Storage buckets with usage; list prices per resource | power state, rescue mode, firewall rules, backups, traffic, certificate expiry, load-balancer health, public buckets |
| Pi-hole v6 (v5 legacy) | web or app password (v5: API token) | local DNS records → DNS inventory | name resolution, service probe |
| Network scan (via agent) | none – a [netventory-agent](https://github.com/Horizon-Labs-hlabs/netventory-agent) inside the network | live hosts, MAC + vendor, reverse DNS, open TCP ports | host up/down |
| SNMP (via agent) | SNMP v2c community or v3 user (read-only) | switches, firewalls, Synology/QNAP NAS, custom OIDs: model, serial, firmware, interfaces, LLDP neighbours | reachability, ports, disks/RAID |
| Vulnerability scan (via agent) | none – a [netventory-vulnscan](https://github.com/Horizon-Labs-hlabs/netventory-vulnscan) inside the network, limited by its local `NV_SCAN_ALLOW` | findings (CVE or template ID, host:port) of known assets in scope; never creates assets | – |
| Attack surface (via agent) | none – the same scanner (0.2.0 or later), inside or outside the network | open ports, services, software, headers, certificates and findings of the targets marked as attack surface; never creates assets | – |

**Rancher:** create a cluster role (*Users & Authentication → Role Templates → Cluster*) and add the user with it as a
member of every cluster Netventory should read. The role needs `get` and `list` on:

| API group | Resources | Needed for |
|---|---|---|
| core (empty) | `nodes` | nodes |
| `apps` | `deployments`, `statefulsets`, `daemonsets` | applications |
| `networking.k8s.io` | `ingresses` | URLs of applications |
| `aquasecurity.github.io` | `vulnerabilityreports` | container vulnerabilities, only with the Trivy Operator |
| `velero.io` | `backups`, `schedules` | backup check, only with Velero |

The built-in roles *Read-only* (applies to single projects) and *View Cluster Members* (shows only who is a member) are
not sufficient.

Platform namespaces (`kube-*`, `cattle-*`, `fleet-*`, `cert-manager`, `ingress-nginx`, …) are skipped by
default – override with the *exclude namespaces* option. Findings of skipped workloads are attached to the cluster asset.
If Velero runs in a cluster, every application is checked against the Velero `Backup` objects that cover its namespace
(and label selector): a failed newest backup turns the app critical, a partial or older-than-26 h backup a warning.
By default a backup is only *required* for apps with a StatefulSet (`backup_check`: `stateful` | `all` | `off`).

**Hetzner Cloud:** create one API token per project with the **Read** permission only (Cloud Console → project →
Security → API tokens); Netventory never needs *Read & Write*. The same token also reads Storage Boxes from
`api.hetzner.com`. Object Storage has no API of its own: for bucket sizes add S3 credentials (Object Storage → S3
credentials) – they are optional, kept encrypted like the token and should be keys made only for Netventory. The
*resources* option limits what is read (servers always). Costs are **list prices** from `/pricing` and the server
types (hourly, capped at the monthly price); Object Storage uses €6.49 per month including 1 TB plus €6.47 per
further TB (options `s3_price_base`, `s3_price_tb`). Months before Netventory first saw a resource are estimated from
its creation date. Older contracts may be cheaper – set an own price on the asset.

### Agents

Networks the server cannot reach – branch offices, OT/IoT segments, a home lab behind NAT – are covered by
**[netventory-agent](https://github.com/Horizon-Labs-hlabs/netventory-agent)**, a small container for amd64 and arm64
(e.g. a Raspberry Pi). The agent only gets the Netventory URL and its token; it polls Netventory over HTTPS for its
configuration and jobs and pushes results back – no inbound ports. Agents, their data sources and the ranges to scan are
managed under *Data sources → Agents*; any IPAM subnet can be scanned with *Scan with agent*.

The API sources above are fetched by the server by default. If it cannot reach a system, set *Fetched by* in the source
to an agent (0.2.0 or later): the agent runs the same connector code and uploads the results, and its local
`NV_HTTP_ALLOW` limits which systems it may contact with the credentials it receives.
Details: [docs/agents.md](docs/agents.md#http-sources-via-the-agent).

A separate scanner image, **[netventory-vulnscan](https://github.com/Horizon-Labs-hlabs/netventory-vulnscan)**, checks
known assets for vulnerabilities over the network with signed, built-in templates. It only scans inside the networks its
operator allows locally (`NV_SCAN_ALLOW` – Netventory cannot widen that), can scan new assets as soon as an inventory
reports them, and marks CVEs that Wazuh reports and the network scan confirms as *Confirmed (network)*.
See [docs/agents.md](docs/agents.md#vulnerability-scanner).

The same scanner watches your **attack surface**: admins mark what is theirs, and only that is scanned. For the view of
an attacker, run it on a server outside your network. See
[docs/agents.md](docs/agents.md#attack-surface-agent_asm).

## Security

Security is a design goal, not an afterthought:

- Hardened container: distroless, non-root (UID 65532), no shell, runs with a read-only root filesystem.
- Server-side sessions with `__Host-` cookies, CSRF protection, a strict Content Security Policy, rate limiting and
  limits for failed sign-ins; secrets are read from files (`*_FILE`, Docker/Kubernetes secrets).
- Supply chain: few, pinned dependencies, daily `govulncheck`, `pnpm audit` and Trivy scans,
  SBOM, SLSA provenance and a keyless **cosign** signature on every release image.
- Agents use their own hashed `nva_` tokens that only work on the agent API, see only their own data sources and
  never open a port; uploads are size-limited. See [docs/agents.md](docs/agents.md#security).
- The vulnerability scanner's scan boundary (`NV_SCAN_ALLOW`) is enforced on the scanner itself; Netventory can only
  narrow it, never widen it. See [docs/agents.md](docs/agents.md#trust-model).

Read more in [docs/security.md](docs/security.md). Please report vulnerabilities privately – see [SECURITY.md](SECURITY.md).

## Tech stack and development

- **Backend:** Go (standard library `net/http`, pgx, go-oidc), PostgreSQL 18, embedded migrations.
- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS, TanStack Query, Cytoscape.js + ELK – embedded into the binary.

Only Docker is needed to build: `docker build .` runs `go vet`, the tests and both builds. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow.

## FAQ

**Is Netventory free?**
Yes. It is open source under the AGPL-3.0 and you can self-host it for any purpose. If you offer a modified version as a
network service, you must publish your changes under the same license.

**Is it a NetBox, phpIPAM or Snipe-IT alternative?**
It covers the overlap of the three for most small and mid-sized environments – IPAM, infrastructure assets and their
relations – and adds automatic discovery from the tools you already use. It does not model cabling, power or racks in
DCIM depth.

**Does Netventory change anything in my systems?**
No. All connectors only read. Netventory never writes to Proxmox, vCenter, Checkmk, Wazuh, Rancher, Pi-hole or Hetzner, and SNMP is
only used for GET/GETNEXT/GETBULK. The one exception is the optional [export to DFIR-IRIS](docs/iris.md), which an admin
has to set up. Note that a **network scan** actively sends ICMP echo requests and TCP connection
attempts to the configured ranges, and the **vulnerability scanner** sends real requests that probe for known CVEs –
tell your security team before the first scan, as an IDS will likely flag it.

**Can Netventory scan my network?**
Yes, through an [agent](docs/agents.md) running in that network. You choose the ranges (or IPAM subnets, at most /16 per
target), ports and rate in Netventory; the agent only scans what is configured there. No scan runs without an agent.
For vulnerabilities, [netventory-vulnscan](docs/agents.md#vulnerability-scanner) checks the known assets in a scope you
choose – and never leaves the networks its operator allows locally in `NV_SCAN_ALLOW`.

**Does it need internet access or send telemetry?**
No telemetry. It only connects to the data sources, the identity provider and the DFIR-IRIS server you configure.

**Which database is required?**
PostgreSQL 18 – Netventory uses native `uuidv7()`, the `inet`/`cidr` types and GiST indexes.

**Can I run it in a homelab?**
Yes – it needs little memory and CPU, and images are built for both amd64 and arm64.

## Contributing

Issues, ideas and pull requests are welcome – please read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md) first. For security issues use [private reporting](SECURITY.md).

## License

Netventory is licensed under the [GNU Affero General Public License v3.0](LICENSE). © 2026 Horizon Labs – see [NOTICE](NOTICE).
