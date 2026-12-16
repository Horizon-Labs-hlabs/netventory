# Agents

Netventory pulls data from APIs it can reach. Networks it cannot reach – branch offices, OT/IoT segments, a lab behind
NAT – are covered by **[netventory-agent](https://github.com/Horizon-Labs-hlabs/netventory-agent)**: a small, stateless
container (linux/amd64 and linux/arm64, e.g. a Raspberry Pi 4/5) that collects data on site and sends it to Netventory.

A second, separate agent image, **[netventory-vulnscan](https://github.com/Horizon-Labs-hlabs/netventory-vulnscan)**,
checks known assets for vulnerabilities over the network (see [Vulnerability scanner](#vulnerability-scanner-agent_vulnscan))
and scans the [attack surface](#attack-surface-agent_asm).
It speaks the same protocol but has its own, stricter trust model.

## How it works

```
 site network                                   Netventory
┌──────────────────────────┐   HTTPS (outbound)  ┌──────────────────────┐
│ netventory-agent         │ ─── register ─────▶ │ /api/agent/v1        │
│  · network scan          │ ─── poll ─────────▶ │  config + jobs       │
│  · SNMP (switch, FW, NAS)│ ─── results ──────▶ │  → reconcile → assets│
└──────────────────────────┘                     └──────────────────────┘
```

- The agent gets **only** `NV_URL` and `NV_TOKEN`. Everything else – which sources it runs, ranges, devices,
  credentials, intervals – is configured in Netventory under *Data sources* and *Agents*.
- The agent polls (default every 30 s). It never listens on a port, so it works behind NAT and firewalls.
- Results go through the same pipeline as every other data source: records, duplicate detection, merge suggestions,
  field priorities, run history and audit log.
- *Sync now* and *Test connection* on an agent source create a job that the agent picks up on its next poll.

## Set up an agent

1. *Data sources → Agents → Add agent*. The token is shown **once** (Netventory only stores its SHA-256 hash), together
   with a ready-made `docker run` command and Compose file.
2. Start the container in the network to be scanned:

   ```sh
   docker run -d --name netventory-agent --restart unless-stopped \
     --network host --read-only --tmpfs /tmp:size=1m \
     --cap-drop ALL --cap-add NET_RAW \
     --security-opt no-new-privileges:true \
     -e NV_URL=https://netventory.example.com \
     -e NV_TOKEN=nva_… \
     ghcr.io/horizon-labs-hlabs/netventory-agent:latest
   ```

   `--network host` lets the agent see MAC addresses of hosts in its own layer-2 segment; `NET_RAW` allows ICMP ping
   (without it the agent falls back to TCP probes). The small `/tmp` tmpfs holds the health-check file. Optional: `NV_CA_FILE` for a private CA.
3. The agent appears as *Online*. Add data sources of kind *Network scan (agent)* or *SNMP (agent)* and pick the agent –
   or open a subnet in IPAM and click *Scan with agent*.

## Source kinds

### Network scan (`agent_netscan`)

| Option | Meaning |
|---|---|
| Ranges | CIDRs or single addresses, at most /16 (IPv4) or /112 (IPv6) per range |
| Subnets from IPAM | IPAM prefixes, same size limit (checked when the source is saved; while a scan uses a subnet it cannot be deleted or enlarged beyond the limit); their current CIDR is resolved each time the agent loads its configuration |
| Exclude | addresses or CIDRs to skip |
| TCP ports | `common` (a small default list), a list such as `22,80,443,8000-8010` (max. 1024 ports) or empty for ping only |
| Packets per second / parallel probes | throttle the scan |

Each live host becomes a record (external ID: MAC address, otherwise the IP) with IPs, MAC vendor, reverse-DNS name and
open ports. Status runs report hosts as up or down.

### SNMP (`agent_snmp`)

| Option | Meaning |
|---|---|
| Devices | IP addresses or host names (one source can hold many devices; LLDP neighbours between them become relations) |
| Version | `2c` (community) or `3` (user, auth SHA/SHA-2/MD5, privacy AES/DES) |
| Profile | `auto`, `switch`, `firewall`, `synology`, `qnap`, `custom` |
| Custom OIDs | JSON list `[{"name":"temperature","oid":"1.3.6.1.4.1.…","mode":"get"}]` (`get` or `walk`), stored as attributes |
| Asset type / vendor | override the detection |

All SNMP access is read-only; use a read-only community or view.

### HTTP sources via the agent

Proxmox VE, vCenter, Checkmk, Wazuh, Rancher (incl. Velero) and Pi-hole are fetched by the server by default. If the
server cannot reach such a system, set **Fetched by** in the source to an agent (netventory-agent 0.2.0 or later, which
announces the capability `http`). The agent then runs exactly the same connector code as the server – both use the Go
module `github.com/Horizon-Labs-hlabs/netventory/connector` – and uploads inventory, status, DNS records (Pi-hole) and
vulnerabilities (Wazuh, Rancher). *Test connection* and *Sync now* become agent jobs; switching back to *Server (direct)*
voids open jobs of the agent.

The agent receives the base URL, TLS settings and the decrypted credentials of these sources. Limit what it may reach
with `NV_HTTP_ALLOW` on the agent (host names, `*.domain` wildcards or CIDRs): sources whose URL is outside are refused,
even if Netventory asks for them, and with CIDRs every connection is checked after DNS resolution.

### Vulnerability scanner (`agent_vulnscan`)

Run by **netventory-vulnscan**, never by netventory-agent. The scanner wraps Nuclei as a hardened library: only the
signed templates baked into its image, no code/JavaScript/headless templates, no out-of-band (interactsh) callbacks.

| Option | Meaning |
|---|---|
| Scan ranges / subnets from IPAM | the scope, same limits as the network scan (/16 resp. /112 per range) |
| Asset types / tags | only assets of these types / with one of these tags (empty = all) |
| Minimum severity | `info`, `low`, `medium` (default), `high`, `critical` |
| Templates | comma list of template tags or IDs (`[a-z0-9_-]`, max. 50); empty = all built-in templates |
| Requests per second | 1–500, default 50 (the scanner's local `NV_SCAN_MAX_RATE` caps it further) |
| Scan new assets right away | default on: see below |
| Inventory interval | full scan at most once a day (minimum 86 400 s, default weekly); there are no status runs |

- The scanner never discovers anything: Netventory resolves the scope to **known assets** (`scan_targets` in the agent
  configuration: asset ID, name, in-scope addresses, host name and the open ports a network scan reported). Decommissioned
  assets are skipped.
- Findings are attached to the scanned asset through a scanner record (`link_reason = vulnscan`). These records never
  create, move or describe assets: they are not used for duplicate detection, field values, *last seen* or the
  *source* filter, and they cannot be split off. Only the findings of the assets reported as fully scanned are replaced;
  assets that are unknown or outside the scope are ignored.
- **Scanned systems:** the source page lists every system in the scope with the time of its last complete scan and
  the open findings of this scanner (accepted CVEs excluded). *Not scanned yet* means the scanner never reported it as
  fully scanned; *stale* means the last complete scan is older than two inventory intervals, e.g. because the system
  was unreachable, or, with a scanner before 0.2.0, a redirect outside `NV_SCAN_ALLOW` stopped its scan. *Scan queued* marks systems covered by a
  pending or running `run` job. The same data is available from `GET /api/connectors/{id}/scan-status`
  (`?q=` name or IP, `?state=findings|clean|never|stale`, at most 1000 systems per answer).
- **Scan new assets:** when any inventory (API source or agent) creates an asset or gives one a new address inside the
  scope, Netventory queues a partial `run` job with `params.asset_ids` for that asset. While such a job is still pending,
  further assets are added to it instead of creating another job. This happens after the inventory is stored, in its own
  transaction; a failure never fails the inventory.
- Findings without a CVE are stored as `NUCLEI-<template-id>`. In the vulnerability views a CVE that Wazuh reports and
  the scanner confirms on the same asset is marked *Confirmed (network)*; one that only the scanner reports is a
  *Network finding*.

### Attack surface (`agent_asm`)

Run by **netventory-vulnscan 0.2.0 or later**. It scans what admins marked as attack surface, and nothing else.

**Targets.** Mark addresses, DNS names, wildcards and IPAM subnets on *Attack Surface Management → Marks*, or with the
crosshair button in the DNS inventory, the address list, a subnet and the network tab of an asset.

- Only admins mark targets. Editors start scans of marked targets and work off alerts. Viewers read.
- A wildcard such as `*.example.com` stands for every matching name Netventory knows from the DNS inventory, asset host
  names and application URLs. The scanner does not guess names. Matching names found in certificates are suggested.
- Small subnets (up to /22, 1024 addresses) are scanned address by address, so unknown systems show up. From larger
  ones only the addresses Netventory knows are scanned.
- *Exclude* takes an address, name or subnet out of every scan, also when a marked name points to an excluded address.

| Option | Meaning |
|---|---|
| Location of the scanner | *inside* or *outside* the network; sets how open administration ports are rated |
| TCP ports | `common` (about 150 ports, default) or a list, at most 1024 |
| Connections per second | 1–500, default 50 (capped by `NV_SCAN_MAX_RATE`) |
| Check for vulnerabilities every | days, default 7; new ports are checked right away |
| Minimum severity, templates | as for the vulnerability scan |
| Inventory interval | at most once a day (default daily) |

**What a scan collects.** For each open port: the service, page title, status and redirect, greeting banners, software
with its version, HTTP headers outside a list of standard ones, cookie names, TLS versions and the certificate. Names are scanned
with their own SNI and `Host` header, so virtual hosts on one address are told apart. Known templates then check the
open ports for vulnerabilities.

**What an internal scan says.** A scanner inside the network shows what is reachable from there. That can be more than
the internet sees, and it does not test the rules of the internet connection (NAT, firewall, reverse proxy). For the
view from outside, run a second scanner on a server outside the network, with your public addresses in its
`NV_SCAN_ALLOW`.

**Boundary.** `NV_SCAN_ALLOW` applies to every connection, also after a name is resolved and on redirects. Targets
outside are not contacted. They are shown as *Outside the boundary*, with what the scanner reports as allowed. Only the
operator of the scanner can extend it.

**Alerts.**

| Severity | Raised for |
|---|---|
| critical | critical and high vulnerabilities; administration or database ports reachable from outside; expired certificates; unknown systems in a marked subnet |
| warning | medium vulnerabilities; administration ports reachable from inside; certificates that expire soon; TLS 1.0/1.1; new ports; new systems that are in the inventory; names that point to other addresses; lost security headers; targets outside the boundary; overdue scans |

The first scan of a target is the baseline: it reports findings, but no changes. A port, header or software counts as
gone after two scans without it. Changes stay open until somebody marks them as *Done*; other alerts end with their
cause or can be ignored. Version and header changes that are no risk by themselves are in the history only.

**Records.** Scanned hosts are linked to the asset that owns the name or address. They never create or change assets.

## Vulnerability scanner

Create the agent like any other (*Data sources → Agents → Add agent*) and choose *Vulnerability scanner* in the token
dialog for the matching snippet:

```sh
docker run -d --name netventory-vulnscan --restart unless-stopped \
  --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --tmpfs /tmp:size=64m,noexec,nosuid,nodev \
  --pids-limit 256 --memory 512m \
  -e NV_URL=https://netventory.example.com \
  -e NV_TOKEN=nva_… \
  -e NV_SCAN_ALLOW=192.168.10.0/24,10.20.0.0/16 \
  ghcr.io/horizon-labs-hlabs/netventory-vulnscan:latest
```

No host network and no capabilities are needed: the scanner only opens outgoing TCP connections. No seccomp profile
file is needed either: on top of Docker's default profile, the scanner installs its own seccomp filter in-process at
start (no `execve`, `ptrace`, namespaces, `bpf`, `io_uring` and more) and refuses to start if it cannot.

Start the scanner before you add its source: an agent that has not registered yet counts as a netventory-agent and is
not offered for *Vulnerability scan (agent)*. The scanner registers with `capabilities: ["vulnscan"]`. Netventory only lets it run *Vulnerability scan (agent)* and,
from version 0.2.0, *Attack surface (agent)* sources – and never lets a netventory-agent run them – both when a source is saved and when the configuration and jobs
are handed out.

### Trust model

- **`NV_SCAN_ALLOW` is the boundary, and it is local.** It is a mandatory, comma-separated CIDR list set on the scanner
  host. The scanner refuses every target outside it – also after DNS resolution and on redirects. Netventory has no way to
  change or widen it: a compromised or misconfigured Netventory can at most ask for scans *inside* what the scanner's
  operator allowed. Keep the list as small as the networks you actually want scanned.
- The scope in Netventory narrows the scan further (which assets, types, tags, templates, severity, rate); it never
  widens `NV_SCAN_ALLOW`.
- Templates are fixed in the image and signed; Netventory can only pick from them by tag or ID. It cannot send templates,
  code or commands.
- The scanner sends no credentials and gets none (`secret` is always empty).
- Its results can only add or remove findings of assets in the source's scope and of marked attack surface targets.
  They cannot create or change assets.
- Since 0.2.0 the scanner reports the contents of `NV_SCAN_ALLOW`. This is for display only.
- A vulnerability scan sends real attack-like requests. Agree on scope, time window (`NV_SCAN_WINDOW`) and rate with
  whoever runs the systems and the IDS before the first scan.

## Security

- Agent tokens (`nva_…`) only work on `/api/agent/v1` and user tokens never work there. An agent only sees and writes
  its own sources. Disabling an agent or rotating its token takes effect immediately.
- Credentials of agent sources are stored encrypted like all connector secrets. They are sent to the agent over TLS when
  it loads its configuration and are only kept in its memory – use HTTPS for `NV_URL`.
- Uploads are limited (32 MiB after decompression, 100 000 records per upload); scan ranges are limited per target.
- An agent that still has data sources cannot be deleted; delete or move its sources first.
- Results are reconciled like those of any other source: a record with a matching serial number or MAC is merged into
  the existing asset. Run agents on hosts you trust and rotate the token if such a host is compromised.
- A network scan actively sends ICMP echo requests and TCP connection attempts. Agree on the ranges with whoever runs
  the IDS/firewall before the first scan.

## Agent API (protocol 1)

All endpoints take `Authorization: Bearer nva_…` and JSON (uploads may be gzip-compressed).

| Endpoint | Purpose |
|---|---|
| `POST /api/agent/v1/register` | hello with hostname, version, arch, IPs, `protocol`, optional `capabilities` → `agent_id`, `poll_interval`, `config_version`, `capabilities` (426 if the protocol does not match) |
| `GET /api/agent/v1/poll` | heartbeat → `config_version`, `poll_interval`, `jobs[]` (`run` or `test`, optional `params`) |
| `GET /api/agent/v1/config` | the sources of the agent whose kind it supports, incl. credentials and resolved scan targets |
| `POST /api/agent/v1/results/{source}` | `{"type":"inventory","records":[…]}` (HTTP sources optionally with `dns`, `vulns`, `vulns_error`), `{"type":"status","statuses":[…]}` or (scanner) `{"type":"vulns","scanned":[…],"vulns":[…]}` or `{"type":"asm",…}`, optional `error` |
| `POST /api/agent/v1/jobs/{id}/result` | `{"ok":true,"error":"","test":{…}}` |

**Capabilities.** `capabilities` is a list of `netscan`, `snmp`, `http`, `vulnscan`; unknown values are refused (400).
`features: ["asm"]` adds `asm` to a scanner; unknown features are ignored, and so is the field by older servers.
A scanner may also send `scan_allow`, its boundary as a list of CIDRs, for display.
An agent that sends none is a netventory-agent before 0.2.0 (`["netscan","snmp"]`). An agent runs sources of kind
`agent_<capability>`, and with `http` the HTTP sources assigned to it; `/config`, `/poll` and `/results` ignore sources
of other kinds (404 for results).

**HTTP sources.** In `/config` they keep their kind (`proxmox`, `vcenter`, `checkmk`, `wazuh`, `rancher`, `pihole`) and
carry `base_url`, `verify_tls`, `ca_pem`, `options` and `secret`. Their inventory upload may add `dns` (list of
`{"name","type","value"}`) and `vulns` (as the server-side connectors produce them); `null` or a missing field means
the source does not provide them and stored ones are kept, `vulns_error` records a failed vulnerability fetch without
failing the inventory. Limits: 128 MiB decompressed, 200 000 vulnerabilities.

**Scanner configuration.** An `agent_vulnscan` source has `options` `severity`, `templates` and `rate` (defaults filled
in), an empty `secret`, `status_interval` 0 and
`scan_targets: [{"asset_id", "name", "ips": [...], "hostname", "ports": [int]}]`.

**Jobs.** `{"id", "connector_id", "type": "run", "params": {"asset_ids": [...]}}` scans only these assets; a `run`
without `params` scans all `scan_targets`. A `test` job is answered with `{"version", "message": "<n> templates loaded"}`.
A running scan job expires after 24 h (other jobs after 30 min).

**Scanner results.** `scanned` lists the asset IDs fully scanned in this run (also those without findings); `vulns` are
`{"external_id": "<asset id>", "cve": "CVE-…" | "NUCLEI-<template-id>", "severity", "cvss", "title",
"target": "host:port", "template_id"}`. Limits as for inventories (gzip, 32 MiB, 100 000 entries). With `error` set the
run is recorded as failed, but findings of the assets listed in `scanned` are still stored.

**Attack surface.** An `agent_asm` source has `options` `ports`, `rate`, `vuln_days`, `severity` and `templates`,
`asm_targets: [{"key", "kind": "ip"|"dns"|"net", "address"|"name"|"cidr"}]`, `asm_exclude` (CIDRs never to contact) and
`asm_known` (per key: `ports` open at the last scan, `extra` ports from a network scan, `vulns_at`). `run` jobs may name
targets in `params.asm_keys`. Results arrive in blocks of up to 64 hosts:
`{"type":"asm", "started_at", "finished_at", "final", "hosts": [...], "nets": [...], "vulns": [...], "error"}`, the last
with `final: true`. A host has `key`, `state` (`ok`, `unreachable`, `outside`, `excluded`, `unresolved`), `resolved`,
`services` with `facts`, `vuln_ports` and `vuln_complete`. Netventory ignores hosts that are not marked and answers 409
`running` while it stores another block; the scanner then tries again.
