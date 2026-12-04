# Agents

Netventory pulls data from APIs it can reach. Networks it cannot reach – branch offices, OT/IoT segments, a lab behind
NAT – are covered by **[netventory-agent](https://github.com/Horizon-Labs-hlabs/netventory-agent)**: a small, stateless
container (linux/amd64 and linux/arm64, e.g. a Raspberry Pi 4/5) that collects data on site and sends it to Netventory.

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
| `POST /api/agent/v1/register` | hello with hostname, version, arch, IPs, `protocol` → `agent_id`, `poll_interval`, `config_version` (426 if the protocol does not match) |
| `GET /api/agent/v1/poll` | heartbeat → `config_version`, `poll_interval`, `jobs[]` (`run` or `test`) |
| `GET /api/agent/v1/config` | all sources of the agent incl. credentials and resolved scan targets |
| `POST /api/agent/v1/results/{source}` | `{"type":"inventory","records":[…]}` or `{"type":"status","statuses":[…]}`, optional `error` |
| `POST /api/agent/v1/jobs/{id}/result` | `{"ok":true,"error":"","test":{…}}` |
