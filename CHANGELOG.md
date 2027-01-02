# Changelog

All notable changes to Netventory are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Database migrations run automatically on start.

## [Unreleased]

### Fixed
- The form for Rancher sources recommended built-in roles that are not sufficient. It now asks for a custom cluster role
  that may read nodes, workloads and ingresses. The README lists the exact permissions, including Trivy and Velero.

## [0.14.0] – 2027-01-01

### Added
- **Export to DFIR-IRIS 3** (*Administration → DFIR-IRIS*). Netventory keeps the asset registry of IRIS in step with the
  inventory: name, type, IP addresses, DNS names, operating system, owner, site, criticality, environment, tags, the
  number of open vulnerabilities and the most severe CVEs as findings, with a link back to the asset. Only changes are
  sent. Values analysts changed in IRIS stay, and nothing is deleted there: retired and deleted assets become inactive.
  Filters, type mapping, schedule, preview and a history of runs are included. It is off until an admin sets it up. See
  `docs/iris.md`. The API is `/api/iris-export`.

## [0.13.0] – 2026-12-29

### Changed
- **Fleet: your settings now come from the Secret `netventory-values`**, so the public URL (`config.baseURL`, required
  for OIDC) and the trusted proxies no longer have to be written into the public `fleet.yaml`. If you deploy with the
  `fleet.yaml` of this repository, create the Secret before you update: without it Fleet stops the rollout. Plain
  `helm install` and Docker Compose are not affected. See `docs/kubernetes.md`.
- Updated Go modules (`golang.org/x/crypto` 0.62.0, `golang.org/x/text` 0.45.0, `go-oidc` 3.22.0), web packages
  (React Router 8.5.5, Vite 8.4.4, TypeScript 7.1.2 and others) and build tools. None of them fixes a vulnerability
  known in 0.12.1.

### Security
- Newer builds of the pinned PostgreSQL 18.7 images with fixes in OpenSSL, glibc and other system libraries. The
  database restarts once when the new image is rolled out.
- The daily CI run also scans the pinned PostgreSQL images and fails when a fix is available for the Kubernetes image.
- Knowing a username is no longer enough to block the local sign-in of an account, the break-glass admin included.
  Wrong passwords used to lock the account for everybody, for up to 64 minutes at a time. They now count per account
  and client network (IPv6 per /64): five attempts, then one a minute. Wrong two-factor codes still lock the account,
  because they need the right password first. Behind reverse proxies this needs the real client address: list every
  proxy of the chain in `NV_TRUSTED_PROXIES` and let each pass on `X-Forwarded-For`. Otherwise all clients count as
  one network. The audit log shows which address arrives.
- A flood of client addresses can no longer fill the table of the rate limiter and make it refuse everybody new.

## [0.12.1] – 2026-12-20

### Changed
- The line below the logo now reads *Security observability*.

## [0.12.0] – 2026-12-16

### Added
- **Alerts** have their own page (`/alerts`) with every entry, filters by severity and kind, and a search. Entries can
  be ignored and restored as before; a second tab lists what is ignored. The menu shows the number of open critical
  alerts and warnings. The API is `GET /api/alerts?severity=&code=&q=&limit=`.
- **Dependency map per asset** on the asset overview: what the asset depends on is on the left, what depends on it on
  the right, with its subnets and DNS names. A second level can be switched on, and every box leads to its page. The
  API is `GET /api/assets/{id}/graph?depth=1|2`.
- **Attack Surface Management** (`/asm`). Admins mark public addresses, DNS names, wildcards (`*.example.com`) and
  IPAM subnets as attack surface, or exclude single targets. A netventory-vulnscan 0.2.0 or later scans exactly these
  targets: open TCP ports, services, software and versions, HTTP headers, cookies, banners, TLS, certificates and
  vulnerabilities. The page shows targets, ports, software and headers, certificates, vulnerabilities, a history of
  changes and the marks with their coverage. Each target has a page with its findings and the dependency map of its
  asset. See `docs/agents.md`.
- **Alerts from the attack surface**: critical to medium vulnerabilities, administration and database ports, unknown
  and new systems, new ports, expired or expiring certificates, outdated TLS, lost security headers, names that moved,
  targets outside the scanner's boundary and overdue scans. Changes are worked off with *Done*. Adding an unknown
  system to the inventory closes its alert.
- New source kind *Attack surface (agent)* (`agent_asm`). The source states whether the scanner stands inside or
  outside the network, because an open port means something different in each case.
- The agents page shows the scan boundary (`NV_SCAN_ALLOW`) a scanner reports, and the mark dialog says when a target
  lies outside. Netventory cannot change the boundary.

### Changed
- The dashboard shows a short summary of the alerts, worst first, that leads to the new page.

### Fixed
- DNS entries in the needs-attention list linked to an asset that does not exist. They now open the DNS inventory.
- Tab bars showed a needless vertical scrollbar in browsers with classic scrollbars.

### Security
- Release images carry a GitHub build provenance attestation, like the agent and the scanner. Verify it with
  `gh attestation verify` (see `SECURITY.md`).

## [0.11.1] – 2026-12-13

### Security
- Built with Go 1.27.5, which fixes six denial-of-service and connection-pooling vulnerabilities in the standard
  library (GO-2026-7037, -7038, -7039, -7049, -7051, -7052).
- CI runs fixed versions of govulncheck and golangci-lint instead of `latest`.

## [0.11.0] – 2026-12-10

### Added
- **Hetzner Cloud data source.** Reads servers with IPv4/IPv6, primary and floating IPs, location, type, image,
  private networks and firewalls, plus volumes, load balancers, networks, firewalls, certificates, snapshots, Storage
  Boxes, DNS zones (into the DNS inventory) and – with optional S3 credentials – Object Storage buckets with their
  size. The *resources* option chooses what is read. Use a token with the *Read* permission only.
- **Hetzner alerts** on the dashboard and per asset: servers without firewall, admin ports (SSH, RDP, databases …)
  open to the world, firewalls not applied, powered-off servers, rescue mode, missing backups, deprecated types or
  images, traffic above 80 %, detached volumes, unassigned IPs, orphaned snapshots, expiring or expired certificates,
  unhealthy load-balancer targets and publicly readable buckets. The asset list filters by finding (`?finding=`).
- **Costs per resource.** Sources can report list prices; Hetzner does so for servers (with backups, IPs and
  snapshots), volumes, load balancers, IPs, Storage Boxes and buckets. Netventory books them per month (hourly up to
  the monthly price) and shows the monthly and accrued cost in a new *Costs* tab of the asset and as an optional
  column in the asset list (sortable, filter `?costs=1`). Editors can set an own monthly price per asset.
- **Cost planning** at `/costs`: budgets per year and category, fixed and variable cost items (monthly, quarterly,
  yearly or one-off) assigned to assets with a share, a monthly chart of planned and actual costs and a list of all
  priced cloud resources. It is not in the menu by default – open it from ⌘K or *Settings*, or switch on *Show cost
  planning in the menu*. Settings also choose net or gross display, the VAT rate and the currency. Viewers can read,
  editors can change.

## [0.10.1] – 2026-12-09

### Added
- The footer shows the installed Netventory version once you are signed in (also in `GET /api/auth/me` as
  `version`). It is not shown on the sign-in page or between password and second factor.

## [0.10.0] – 2026-12-09

### Security
- Wrong two-factor codes now count toward the account lock like wrong passwords. From the fifth failure in a row the
  account is locked (1 minute, doubling up to 64 minutes) and every pending two-factor login ends. A correct password
  no longer resets the counter before the second factor is checked. Before, a known password allowed unlimited code
  guessing at the rate limit of about ten codes a minute.
- Counter and lock change in one SQL statement on the database clock, so parallel attempts can no longer overwrite
  each other or get more codes checked than the lock allows. Attempts during a lock are refused without extending it.
- Changing your own password deletes all your API tokens as well as your other sessions. An admin resetting a user's
  password or two-factor authentication deletes that user's API tokens too, and so does `netventory create-admin`
  when it resets an existing account (it also ends the account's sessions and now refuses OIDC accounts).
- An OIDC user whose groups no longer map to a role loses their sessions and API tokens at the next sign-in attempt,
  not only the new sign-in.
- An admin can no longer set their own password or reset their own two-factor authentication through the user
  administration; that needs the profile, which asks for the current password (and code). An admin password reset for
  an OIDC account is refused instead of being logged as done.
- *Require 2FA for admins* covers API tokens too: a local admin without two-factor authentication cannot use the API
  with a token while the setting is on. The exemption for enrolling no longer lets `/api/merge-candidates` through.
- Creating, changing or deleting users and OIDC providers and changing settings needs a signed-in admin; API tokens
  are refused (`session_required`). Before, an admin token could create a new admin with a password.
- Stored credentials of a data source are not sent to a new place without entering them again: changing the base URL,
  the Wazuh indexer URL or the collector, turning TLS verification off or setting another CA needs all stored
  credentials again (`credentials_required`).
- DNS records from data sources and agents are validated like manual ones (name, address family, CNAME target). The
  DNS service check no longer connects to loopback, link-local (cloud metadata) or multicast addresses, also when a
  name resolves to one; such records show the service check as skipped.
- Only admins can change the network of a subnet that an agent scan source uses: the scan follows the subnet, so an
  editor could otherwise move it to another network.
- Data source errors no longer contain the query string of the request URL. Pi-hole v5 takes the API token as a query
  parameter, so a timeout or connection error put the token into logs and the run history.

## [0.9.0] – 2026-12-08

### Added
- Vulnerability scan sources show **Scanned systems** instead of the raw record list: every system in the scope with
  the time of its last complete scan and its result (open findings by severity, *no findings* or *not scanned yet*),
  filters for findings, no findings, not scanned and stale (no complete scan for two intervals), a marker for systems
  in a queued scan and a link to their findings. New endpoint `GET /api/connectors/{id}/scan-status`.

### Changed
- The run list of a vulnerability scan source shows how many systems were fully scanned instead of the generic
  inventory counters.
- *Not seen anymore* (dashboard, asset filter, map and heatmap) leaves out assets whose addresses are all dynamic:
  inside a DHCP range of their subnet or marked as DHCP. Assets with at least one static address, and assets without
  any address, are still reported.

## [0.8.1] – 2026-12-05

### Changed
- Web dependencies: elkjs 0.12.2, i18next 27.2.10, lucide-react 1.83.0, Vite 8.4.0.
- README: API sources can be fetched by an agent (*Fetched by*, `NV_HTTP_ALLOW`).

## [0.8.0] – 2026-12-05

### Added
- HTTP sources (Proxmox VE, vCenter, Checkmk, Wazuh, Rancher, Pi-hole) can be fetched by a netventory-agent (0.2.0 or
  later, capability `http`) instead of the server: new field *Fetched by* in the source. The agent uploads inventory,
  status, DNS records and vulnerabilities; *Test* and *Sync now* run as agent jobs.

### Changed
- The connectors are a separate Go module, `github.com/Horizon-Labs-hlabs/netventory/connector` (tags `connector/vX.Y.Z`),
  shared by server and agent. It must stay free of dependencies (checked in CI).
- The hint on the data sources page no longer claims that Netventory only reads: API connectors read, agent network
  and vulnerability scans actively probe the configured networks.
- Documentation: the vulnerability scanner in the README (overview, features, FAQ).

## [0.7.0] – 2026-12-05

### Added
- Vulnerability scanner agent ([netventory-vulnscan](https://github.com/Horizon-Labs-hlabs/netventory-vulnscan)): new
  source kind *Vulnerability scan (agent)* (`agent_vulnscan`) with scope (ranges and/or IPAM subnets, asset types, tags),
  minimum severity, template tags/IDs, rate and *scan new assets*. Netventory resolves the scope to known assets
  (`scan_targets`, incl. open ports from network scans) and stores the findings per scanned asset; scanner records never
  create or change assets.
- New assets and new addresses reported by any inventory trigger a partial scan (`run` job with `params.asset_ids`) of
  scanner sources whose scope contains them; pending jobs absorb further assets.
- Agent capabilities: agents announce `netscan`, `snmp` and/or `vulnscan` on register (default `netscan`,`snmp`); sources,
  configuration, jobs and uploads are limited to supported kinds. Capabilities are shown on the agents page, which also
  offers a hardened `docker run`/Compose snippet for the scanner with the mandatory `NV_SCAN_ALLOW`.
- Vulnerability list and asset tab show the sources of each CVE and the badges *Confirmed (network)* (Wazuh and the
  network scan agree) and *Network finding* (scanner only); findings show the matching template.

### Changed
- Agent protocol 1 (backwards compatible): `capabilities` on register, `params` on jobs, `scan_targets` in the
  configuration of scanner sources, result type `vulns`. Database migration `0010_vulnscan`.

## [0.6.3] – 2026-12-04

### Added
- CI check that prepares every SQL statement in the Go code against a freshly migrated PostgreSQL database.

### Fixed
- CSV asset import with a `vlan` column failed with "internal error" (untyped SQL parameter).

## [0.6.2] – 2026-12-04

### Fixed
- Marking an IP address as primary (star on the asset's network tab) failed with "internal error".

## [0.6.1] – 2026-12-04

### Changed
- Documentation: agents in the README (overview, FAQ on network scans, security) and in `docs/security.md`, including
  the trust model of agent results. Helm chart 0.1.1 with `snmp` and `network-scanner` keywords.
- Demo data now includes agents with network scan and SNMP results; README screenshot of the agents page.

### Fixed
- Merging assets (manually or from a suggestion) failed with "internal error".
- Validation errors in long forms (e.g. a new SNMP agent source) were shown off-screen, so Save seemed to do nothing.

## [0.6.0] – 2026-12-04

### Added
- Agents: remote collectors ([netventory-agent](https://github.com/Horizon-Labs-hlabs/netventory-agent)) for networks the
  server cannot reach. Agents register with a per-agent token, poll for configuration and jobs and push their results.
- Agent-backed data sources: *Network scan* (ping, TCP ports, MAC/vendor, reverse DNS; ranges or IPAM subnets) and
  *SNMP* (v2c/v3; switches, firewalls, Synology and QNAP NAS, custom OIDs).
- *Scan with agent* on subnets, agent management page with one-time token and ready-made `docker run`/Compose snippets.
- Agent protocol 1, supported by netventory-agent 0.1.0 and later.

## [0.5.2] – 2026-12-03

### Added
- Community files: contributing guide, code of conduct, issue and pull request templates.
- GitHub releases with notes and SBOM are created automatically for every version tag.
- Demo environment: `cmd/netventory-demo` and `deploy/docker-compose.demo.yml` fill a separate stack with fictional sample data.
- Screenshots in the README.

### Changed
- README rewritten; `LICENSE` now contains the full AGPL-3.0 text (copyright notice moved to `NOTICE`).

### Fixed
- Subnet grid marked addresses as conflicts when one asset reported the same IP through several data sources.
- Asset overview listed a subnet once per data source instead of once.

## [0.5.1] – 2026-12-03

### Fixed
- Labels of the primary internal/external IP in the asset list no longer overlap the address.

## [0.5.0] – 2026-12-03

### Added
- Primary **internal and external IP** per asset; addresses are classified automatically (private, CGNAT, link-local,
  ULA and other special ranges count as internal). Starring an address replaces only the primary of the same class.
- Search finds DNS names; searching an IP also lists the DNS names pointing to it.

### Fixed
- Double focus ring in the search palette; missing pages (applications, vulnerabilities, DNS) in the palette.

## [0.4.0] – 2026-12-03

### Added
- DNS names are linked to their IP address, subnet (CNAMEs via their target), application (Rancher ingress host or URL)
  and asset – automatically or pinned by hand.
- DNS names on asset and application pages and in all IP lists.

## [0.3.1] – 2026-12-03

### Fixed
- Pi-hole data sources show the number of DNS records instead of "0 objects".

## [0.3.0] – 2026-12-03

### Added
- **DNS inventory** with a Pi-hole v6/v5 connector, manual records, resolution checks and service probes
  (TCP, HTTP status, certificate expiry), dashboard check for DNS problems.

## [0.2.2] – 2026-12-03

### Added
- **Velero backup check** for Kubernetes applications.

## [0.2.0] – 2026-12-02

### Added
- **Business applications** as assets, the **Rancher/Kubernetes connector** and **vulnerability management**
  (Wazuh indexer and Trivy Operator) with risk acceptance.

## [0.1.5] – 2026-12-02

### Fixed
- Blank page for top-level prefixes.

## [0.1.4] – 2026-12-02

### Added
- Dismissing dashboard issues, IP actions in the address list and an IP ignore list.

## [0.1.3] – 2026-12-02

### Added
- Hide asset IPs and choose the primary IP; example URLs and clearer errors per connector.

## [0.1.2] – 2026-12-02

### Changed
- Checkmk inventory is read from the monitoring host list.

## [0.1.0] – 2026-12-02

### Added
- First release: IPAM, asset inventory, relations and impact analysis, duplicate detection, dashboard, map, heatmap,
  local and OIDC login, connectors for Proxmox VE, VMware vCenter, Checkmk and Wazuh, Docker Compose and Helm deployment.

[Unreleased]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.14.0...HEAD
[0.14.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.12.1...v0.13.0
[0.12.1]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.6.3...v0.7.0
[0.6.3]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.2.0...v0.2.2
[0.2.0]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.1.5...v0.2.0
[0.1.5]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Horizon-Labs-hlabs/netventory/compare/v0.1.0...v0.1.2
[0.1.0]: https://github.com/Horizon-Labs-hlabs/netventory/releases/tag/v0.1.0
