import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ASM, ApiError, VULNSCAN, agentCanRun, get, isAgentKind, isScannerKind, post, put, type Agent, type Connector, type Prefix, type VRF } from "../lib/api";
import { errMsg } from "../lib/util";
import { Button, ErrorBox, Field, Modal, Toggle, toast } from "./ui";

export const SCHEMA: Record<string, { secrets: string[]; options: string[] }> = {
  proxmox: { secrets: ["token_id", "token_secret"], options: ["vrf_id"] },
  vcenter: { secrets: ["username", "password"], options: ["vrf_id"] },
  checkmk: { secrets: ["username", "secret"], options: ["vrf_id"] },
  wazuh: { secrets: ["username", "password", "indexer_username", "indexer_password"], options: ["vrf_id", "indexer_url", "dashboard_url"] },
  pihole: { secrets: ["password"], options: ["dns_server"] },
  rancher: { secrets: ["token"], options: ["vrf_id", "clusters", "exclude_namespaces", "backup_check", "backup_max_age_hours"] },
  hetzner: { secrets: ["token", "s3_access_key", "s3_secret_key"], options: ["resources", "vrf_id", "s3_locations", "s3_endpoint", "s3_price_base", "s3_price_tb", "bucket_max_objects"] },
  agent_netscan: { secrets: [], options: ["targets", "prefix_ids", "exclude", "ports", "rate", "concurrency", "vrf_id"] },
  agent_snmp: { secrets: ["community", "v3_user", "v3_auth_proto", "v3_auth_pass", "v3_priv_proto", "v3_priv_pass"],
    options: ["hosts", "version", "profile", "port", "timeout", "retries", "type", "vendor", "custom_oids", "vrf_id"] },
  agent_vulnscan: { secrets: [], options: ["targets", "prefix_ids", "asset_types", "tags", "severity", "templates", "rate", "scan_new_assets"] },
  agent_asm: { secrets: [], options: ["view", "ports", "rate", "vuln_days", "severity", "templates"] },
};
const VULN_SEVERITIES = ["info", "low", "medium", "high", "critical"];
// CVE checks run weekly, attack surface scans daily, everything else hourly.
const defaultInterval = (kind?: string) => (kind === VULNSCAN ? 7 * 86400 : kind === ASM ? 86400 : 3600);
// Hetzner resource groups besides servers (empty option = all of them).
const HETZNER_RESOURCES = ["volumes", "load_balancers", "networks", "firewalls", "ips", "certificates", "snapshots", "storage_boxes", "buckets", "dns"];
const HETZNER_URL = "https://api.hetzner.cloud/v1";
const SNMP_PROFILES = ["auto", "switch", "firewall", "synology", "qnap", "custom"];
const AUTH_PROTOS = ["SHA", "SHA256", "SHA512", "SHA224", "SHA384", "MD5"];
const PRIV_PROTOS = ["AES", "AES256", "AES192", "AES256C", "AES192C", "DES"];
const ASSET_TYPES = ["server", "vm", "client", "switch", "router", "firewall", "access_point", "storage", "printer", "iot", "phone", "other"];
// Asset types a vulnerability scan can be limited to (all types that have network addresses).
const SCAN_TYPES = ["server", "vm", "hypervisor", "client", "switch", "router", "firewall", "access_point", "storage", "printer", "iot", "phone", "container", "cloud_resource", "other"];
// Multi-line options are edited in a textarea; the server accepts comma, space or newline separators.
const MULTILINE = new Set(["targets", "exclude", "hosts", "custom_oids"]);
const PLACEHOLDER: Record<string, string> = {
  targets: "192.168.10.0/24\n10.0.5.0/26", exclude: "192.168.10.1", ports: "common | 22,80,443,8000-8010", rate: "500", concurrency: "128",
  templates: "cve, default-login, exposure", vuln_days: "7", tags: "dmz, prod",
  hosts: "10.0.0.2\nsw-core.example.lan", port: "161", timeout: "5", retries: "1", vendor: "",
  custom_oids: '[{"name":"temperature","oid":"1.3.6.1.4.1.99.1.0","mode":"get"}]',
  s3_locations: "fsn1, nbg1, hel1", s3_endpoint: "https://{location}.your-objectstorage.com", s3_price_base: "6.49", s3_price_tb: "6.47", bucket_max_objects: "1000000",
};
// Example base URLs – the most common mistake is the Wazuh dashboard instead of its API.
const URL_EXAMPLE: Record<string, string> = {
  proxmox: "https://pve.example.com:8006",
  vcenter: "https://vcenter.example.com",
  checkmk: "https://monitoring.example.com/mysite",
  wazuh: "https://wazuh-manager.example.com:55000",
  rancher: "https://rancher.example.com",
  pihole: "https://pihole.example.com",
  hetzner: HETZNER_URL,
};
const SECRET_PLAIN = new Set(["token_id", "username", "indexer_username", "v3_user", "s3_access_key"]);

export type ConnectorPreset = { kind: string; name?: string; options?: Record<string, string> };

export function ConnectorForm({ open, onClose, connector, onSaved, preset }: { open: boolean; onClose: () => void; connector?: Connector; onSaved?: (id: string) => void; preset?: ConnectorPreset }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const vrfs = useQuery({ queryKey: ["vrfs"], queryFn: () => get<VRF[]>("/vrfs"), enabled: open });
  const [kind, setKindRaw] = useState(connector?.kind ?? preset?.kind ?? "proxmox");
  const agentKind = isAgentKind(kind);
  const vulnscan = kind === VULNSCAN;
  const scanner = isScannerKind(kind);
  const agents = useQuery({ queryKey: ["agents"], queryFn: () => get<Agent[]>("/agents"), enabled: open });
  const prefixes = useQuery({ queryKey: ["prefixes"], queryFn: () => get<Prefix[]>("/prefixes"), enabled: open && (kind === "agent_netscan" || vulnscan) });
  const [f, setF] = useState({
    name: connector?.name ?? preset?.name ?? "", base_url: connector?.base_url ?? (preset?.kind === "hetzner" ? HETZNER_URL : ""), verify_tls: connector?.config.verify_tls ?? true, ca_pem: connector?.config.ca_pem ?? "",
    enabled: connector?.enabled ?? true, inventory_interval: connector?.inventory_interval ?? defaultInterval(preset?.kind),
    status_interval: connector?.status_interval ?? (preset?.kind === "agent_netscan" ? 600 : 120),
    agent_id: connector?.agent_id ?? "",
  });
  const [opts, setOpts] = useState<Record<string, string>>(connector?.config.options ?? preset?.options ?? {});
  const [secret, setSecret] = useState<Record<string, string>>({});
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // A vulnerability scan runs at most daily (weekly by default); switching kinds adjusts the interval.
  const setKind = (k: string) => {
    setKindRaw(k);
    if (f.inventory_interval === defaultInterval(kind) || (isScannerKind(k) && f.inventory_interval < 86400)) setF({ ...f, inventory_interval: defaultInterval(k) });
    // Hetzner: the public API and a status run every 5 minutes (3600 requests per hour are allowed).
    if (k === "hetzner") setF((p) => ({ ...p, base_url: p.base_url || HETZNER_URL, status_interval: p.status_interval === 120 ? 300 : p.status_interval }));
    if (k !== "hetzner" && kind === "hetzner") setF((p) => ({ ...p, base_url: p.base_url === HETZNER_URL ? "" : p.base_url, status_interval: p.status_interval === 300 ? 120 : p.status_interval }));
  };
  const pickedResources = opts.resources ? opts.resources.split(/[\s,;]+/).filter(Boolean) : HETZNER_RESOURCES;
  const toggleResource = (r: string) => {
    const next = pickedResources.includes(r) ? pickedResources.filter((x) => x !== r) : [...pickedResources, r];
    setOpts({ ...opts, resources: HETZNER_RESOURCES.every((x) => next.includes(x)) ? "" : HETZNER_RESOURCES.filter((x) => next.includes(x)).join(",") || "none" });
  };
  const sch = SCHEMA[kind];
  // Only agents that announced the capability for this kind (and the agent already set, so an edit never loses it).
  const capable = agents.data?.filter((a) => agentCanRun(a, kind) || a.id === connector?.agent_id);
  const agentID = f.agent_id || (agentKind && capable?.length === 1 ? capable[0].id : "");
  const pickedTypes = (opts.asset_types ?? "").split(/[\s,;]+/).filter(Boolean);
  const toggleType = (ty: string) => {
    const next = pickedTypes.includes(ty) ? pickedTypes.filter((x) => x !== ty) : [...pickedTypes, ty];
    setOpts({ ...opts, asset_types: next.join(",") });
  };
  const optLabel = (k: string) => (kind === ASM && (k === "ports" || k === "rate") ? t(`asm.option.${k}`) : vulnscan && (k === "targets" || k === "rate") ? t(`sources.optionVulnscan.${k}`) : t(`sources.option.${k}`));
  const snmpV3 = kind === "agent_snmp" && opts.version === "3";
  const visibleSecrets = kind === "agent_snmp" ? sch.secrets.filter((k) => (snmpV3 ? k !== "community" : k === "community")) : sch.secrets;
  const selectedPrefixes = (opts.prefix_ids ?? "").split(/[\s,;]+/).filter(Boolean);
  const togglePrefix = (id: string) => {
    const next = selectedPrefixes.includes(id) ? selectedPrefixes.filter((x) => x !== id) : [...selectedPrefixes, id];
    setOpts({ ...opts, prefix_ids: next.join(",") });
  };

  const save = async () => {
    setErr(null); setBusy(true);
    const sec = Object.fromEntries(Object.entries(secret).filter(([, v]) => v !== ""));
    const body = { ...f, kind, agent_id: agentID, base_url: agentKind ? "" : f.base_url,
      options: Object.fromEntries(Object.entries(opts).filter(([k, v]) => sch.options.includes(k) && v !== "")), secret: sec,
      inventory_interval: Number(f.inventory_interval), status_interval: Number(f.status_interval) };
    try {
      const r = connector ? await put<{ id: string }>(`/connectors/${connector.id}`, body) : await post<{ id: string }>("/connectors", body);
      await qc.invalidateQueries({ queryKey: ["connectors"] });
      await qc.invalidateQueries({ queryKey: ["connector", r.id] });
      toast.ok(t("common.saved")); setSecret({}); onSaved?.(r.id); onClose();
    } catch (e) {
      setErr(e instanceof ApiError && e.code === "credentials_required" ? t("sources.credentialsRequired") : errMsg(e));
    } finally { setBusy(false); }
  };

  return (
    <Modal open={open} onClose={onClose} wide title={connector ? connector.name : t("sources.new")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" loading={busy} onClick={save}>{t("common.save")}</Button></>}>
      <div className="grid gap-4">
        <ErrorBox error={err} />
        {!connector && (
          <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
            {Object.keys(SCHEMA).map((k) => (
              <button key={k} type="button" onClick={() => setKind(k)}
                className={"rounded-xl border px-3 py-3 text-left " + (kind === k ? "border-brand bg-brand/8" : "border-line hover:border-brand/50")}>
                <div className="font-head text-[13.5px] font-bold">{t(`sources.kinds.${k}`)}</div>
              </button>
            ))}
          </div>
        )}
        <p className="m-0 rounded-lg bg-soft px-3 py-2 text-[12.5px] text-fg-soft">{t(`sources.kindHint.${kind}`)}</p>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={t("common.name")}><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          {agentKind ? (
            <Field label={t("agents.agent")} hint={agents.data?.length === 0 ? t("agents.noneYet") : capable?.length === 0 ? t("agents.noneCapable") : undefined}>
              <select className="input" value={agentID} onChange={(e) => setF({ ...f, agent_id: e.target.value })}>
                <option value="" disabled>{t("agents.pick")}</option>
                {capable?.map((a) => <option key={a.id} value={a.id}>{a.name}{a.online ? "" : ` (${t("agents.offline")})`}</option>)}
              </select>
            </Field>
          ) : <>
            <Field label={t("sources.url")}><input className="input font-mono" placeholder={URL_EXAMPLE[kind] ?? "https://"} value={f.base_url} onChange={(e) => setF({ ...f, base_url: e.target.value })} /></Field>
            <Field label={t("sources.fetchedBy")} hint={agentID ? t("sources.fetchedByAgentHint") : capable?.length === 0 ? t("sources.fetchedByNoAgent") : undefined}>
              <select className="input" value={agentID} onChange={(e) => setF({ ...f, agent_id: e.target.value })}>
                <option value="">{t("sources.fetchedByServer")}</option>
                {capable?.map((a) => <option key={a.id} value={a.id}>{t("sources.fetchedByAgent", { name: a.name })}{a.online ? "" : ` (${t("agents.offline")})`}</option>)}
              </select>
            </Field>
          </>}
          {visibleSecrets.map((k) => (
            <Field key={k} label={kind === "hetzner" ? t(`sources.secretHetzner.${k}`) : t(`sources.secret.${k}`)} hint={connector?.has_secret ? t("sources.secretSet") : undefined}>
              {k === "v3_auth_proto" || k === "v3_priv_proto" ? (
                <select className="input" value={secret[k] ?? ""} onChange={(e) => setSecret({ ...secret, [k]: e.target.value })}>
                  <option value="">{connector?.has_secret ? t("sources.keep") : "–"}</option>
                  {(k === "v3_auth_proto" ? AUTH_PROTOS : PRIV_PROTOS).map((p) => <option key={p} value={p}>{p}</option>)}
                </select>
              ) : (
                <input className="input" type={SECRET_PLAIN.has(k) ? "text" : "password"} autoComplete="off" value={secret[k] ?? ""}
                  onChange={(e) => setSecret({ ...secret, [k]: e.target.value })} placeholder={connector?.has_secret ? "••••••" : ""} />
              )}
            </Field>
          ))}
          {sch.options.map((k) => (
            <Field key={k} label={optLabel(k)} hint={k === "scan_new_assets" ? t("sources.scanNewHint") : kind === ASM && (k === "view" || k === "vuln_days") ? t(`asm.optionHint.${k}`) : undefined}
              className={MULTILINE.has(k) || k === "prefix_ids" || k === "asset_types" || k === "resources" ? "md:col-span-2" : undefined}>
              {k === "resources" ? (
                <div className="flex flex-wrap gap-x-4 gap-y-1 rounded-lg border border-line p-2">
                  <label className="flex items-center gap-1.5 text-[12.5px] text-fg-soft"><input type="checkbox" checked disabled />{t("sources.hetznerRes.servers")}</label>
                  {HETZNER_RESOURCES.map((r) => (
                    <label key={r} className="flex cursor-pointer items-center gap-1.5 text-[12.5px]">
                      <input type="checkbox" checked={pickedResources.includes(r)} onChange={() => toggleResource(r)} />{t(`sources.hetznerRes.${r}`)}
                    </label>
                  ))}
                </div>
              ) : k === "asset_types" ? (
                <div className="flex flex-wrap gap-x-4 gap-y-1 rounded-lg border border-line p-2">
                  {SCAN_TYPES.map((ty) => (
                    <label key={ty} className="flex cursor-pointer items-center gap-1.5 text-[12.5px]">
                      <input type="checkbox" checked={pickedTypes.includes(ty)} onChange={() => toggleType(ty)} />{t(`assetType.${ty}`)}
                    </label>
                  ))}
                </div>
              ) : k === "view" ? (
                <select className="input" value={opts[k] ?? "internal"} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })}>
                  <option value="internal">{t("asm.view.internal")}</option><option value="external">{t("asm.view.external")}</option>
                </select>
              ) : k === "severity" ? (
                <select className="input" value={opts[k] ?? "medium"} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })}>
                  {VULN_SEVERITIES.map((sv) => <option key={sv} value={sv}>{t(`sources.severities.${sv}`)}</option>)}
                </select>
              ) : k === "scan_new_assets" ? (
                <select className="input" value={opts[k] ?? "true"} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })}>
                  <option value="true">{t("common.yes")}</option><option value="false">{t("common.no")}</option>
                </select>
              ) : k === "vrf_id" ? (
                <select className="input" value={opts[k] ?? ""} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })}>
                  <option value="">{t("common.global")}</option>{vrfs.data?.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
                </select>
              ) : k === "prefix_ids" ? (
                <div className="max-h-40 overflow-y-auto rounded-lg border border-line p-2 scroll-thin">
                  {prefixes.data?.length ? prefixes.data.map((p) => (
                    <label key={p.id} className="flex cursor-pointer items-center gap-2 py-0.5 text-[12.5px]">
                      <input type="checkbox" checked={selectedPrefixes.includes(p.id)} onChange={() => togglePrefix(p.id)} />
                      <span className="font-mono">{p.cidr}</span><span className="truncate text-fg-soft">{[p.vrf_name, p.description].filter(Boolean).join(" · ")}</span>
                    </label>
                  )) : <span className="text-[12.5px] text-fg-soft">{t("common.noData")}</span>}
                </div>
              ) : k === "version" ? (
                <select className="input" value={opts[k] ?? "2c"} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })}>
                  <option value="2c">SNMP v2c</option><option value="3">SNMP v3</option>
                </select>
              ) : k === "profile" ? (
                <select className="input" value={opts[k] ?? "auto"} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })}>
                  {SNMP_PROFILES.map((p) => <option key={p} value={p}>{t(`agents.profiles.${p}`)}</option>)}
                </select>
              ) : k === "type" ? (
                <select className="input" value={opts[k] ?? ""} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })}>
                  <option value="">{t("agents.typeAuto")}</option>{ASSET_TYPES.map((a) => <option key={a} value={a}>{t(`assetType.${a}`)}</option>)}
                </select>
              ) : MULTILINE.has(k) ? (
                <textarea className="input min-h-16 font-mono text-[12px]" placeholder={PLACEHOLDER[k]} value={opts[k] ?? ""} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })} />
              ) : <input className="input font-mono" placeholder={scanner && k === "rate" ? "50" : kind === ASM && k === "ports" ? "common" : PLACEHOLDER[k]} value={opts[k] ?? ""} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })} />}
            </Field>
          ))}
          <Field label={t("sources.invInterval")} hint={vulnscan ? t("sources.vulnIntervalHint") : kind === ASM ? t("asm.intervalHint") : undefined}>
            <input className="input" type="number" min={scanner ? 86400 : 300} value={f.inventory_interval} onChange={(e) => setF({ ...f, inventory_interval: Number(e.target.value) })} />
          </Field>
          {!scanner && <Field label={t("sources.statusInterval")}><input className="input" type="number" min={60} value={f.status_interval} onChange={(e) => setF({ ...f, status_interval: Number(e.target.value) })} /></Field>}
        </div>
        {!agentKind && <>
          <Toggle checked={f.verify_tls} onChange={(v) => setF({ ...f, verify_tls: v })} label={t("sources.verifyTLS")} />
          {!f.verify_tls && <p className="m-0 text-[12.5px] text-warn">{t("sources.verifyTLSOff")}</p>}
          <Field label={t("sources.ca") + ` (${t("common.optional")})`}>
            <textarea className="input min-h-20 font-mono text-[11.5px]" placeholder="-----BEGIN CERTIFICATE-----" value={f.ca_pem} onChange={(e) => setF({ ...f, ca_pem: e.target.value })} />
          </Field>
        </>}
        <Toggle checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label={t("common.enabled")} />
      </div>
    </Modal>
  );
}
