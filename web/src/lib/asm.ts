import { parseCidr, v4ToInt } from "./ip";
import type { Severity } from "./api";

export type ASMSource = {
  id: string; name: string; enabled: boolean; view: "internal" | "external"; agent_id: string; agent_name: string; agent_online: boolean; agent_version: string;
  supported: boolean; scan_allow: string[]; last_run_at: string | null; last_error: string; queued: boolean;
};
export type Counts4 = [number, number, number, number];
export type ASMSummary = {
  counts: { targets: number; hosts: number; hosts_open: number; services: number; risky: number; software: number; vulns: Counts4; changes: number };
  sources: ASMSource[]; alerts: { crit: number; warn: number };
};
export type ASMHost = {
  id: string; key: string; kind: "ip" | "dns"; value: string; resolved: string[]; state: string; detail: string; scanned_at: string | null; vuln_scanned_at: string | null;
  first_seen_at: string; source_id: string; source_name: string; view: "internal" | "external"; asset_id: string | null; asset_name: string | null; asset_type: string | null;
  ports: { port: number; name: string; tls: boolean; risk: string | null }[]; software: string[]; vulns: Counts4;
};
export type ASMFact = { kind: string; name: string; value: string; first_seen_at: string; changed_at: string };
export type ASMService = {
  id: string; port: number; name: string; tls: boolean; title: string; http_status: number | null; redirect: string; risk: string | null;
  closed_at: string | null; first_seen_at: string; last_seen_at: string; facts: ASMFact[];
};
export type ASMVuln = {
  host_id: string; host: string; source_name: string; asset_id: string | null; asset_name: string | null; asset_type: string | null; cve: string; severity: Severity;
  cvss: number | null; title: string; target: string; first_seen_at: string; accepted: boolean;
};
export type ASMEvent = {
  id: number; at: string; code: string; severity: "crit" | "warn" | "info"; port: number | null; subject: string; old_value: string; new_value: string;
  resolved_at: string | null; done_at: string | null; done_by: string; done_note: string; host_id: string; host: string; source_name: string; asset_id: string | null; asset_name: string | null;
};
export type ASMPort = { port: number; names: string[]; risk: string | null; count: number; hosts: { id: string; value: string; asset: string | null }[] };
export type ASMFactRow = { kind: string; name: string; value: string; count: number; changed_at: string; hosts: { id: string; value: string; port: number }[] };
export type ASMCert = {
  host_id: string; host: string; port: number; version: string; legacy: string; subject: string; issuer: string; names: string; self_signed: boolean; not_after: string | null;
};
export type ASMCoverage = { source_id: string; state: "ok" | "partial" | "outside" | "unresolved" | "never" | "error" | "empty"; scanned_at: string | null };
export type ASMTarget = {
  id: string; kind: "ip" | "dns" | "wildcard" | "prefix"; value: string; prefix_id: string | null; description: string; excluded: boolean; note: string;
  created_by: string; created_at: string; keys: number; every_ip: boolean; hosts_open: number; coverage: ASMCoverage[];
};
export type ASMTargets = { items: ASMTarget[]; sources: ASMSource[]; truncated: boolean; suggested: { name: string; seen_on: string }[] };
export type ASMPreview = {
  kind: ASMTarget["kind"]; value: string; names: { name: string; origin: string }[]; count: number; every_ip: boolean; exists: boolean; coverage: ASMCoverage[];
};

/** Alerts that stay open until somebody checked the change; their entry id is "<host>:<event>". */
export const EVENT_ALERTS = ["asm_host_unknown", "asm_host_new", "asm_port_new", "asm_dns_moved", "asm_header_lost"];

export const isOpenEvent = (e: Pick<ASMEvent, "code" | "severity" | "resolved_at" | "done_at">) =>
  EVENT_ALERTS.includes(e.code) && e.severity !== "info" && !e.resolved_at && !e.done_at;

/** The mark that covers an address or name: the same value, a wildcard or a subnet. An exclusion wins, like on the server. */
export function markOf(targets: ASMTarget[] | undefined, value: string): ASMTarget | undefined {
  const v = value.trim().toLowerCase().replace(/\.$/, "");
  const ip = v4ToInt(v);
  const hits = (targets ?? []).filter((m) => {
    if (m.kind === "ip" || m.kind === "dns") return m.value === v;
    if (m.kind === "wildcard") return ip === null && v.endsWith(m.value.slice(1)) && v.length > m.value.length - 1;
    const c = parseCidr(m.value);
    return ip !== null && c !== null && Math.floor(ip / 2 ** (32 - c.bits)) === Math.floor(c.base / 2 ** (32 - c.bits));
  });
  return hits.find((m) => m.excluded) ?? hits.find((m) => m.value === v) ?? hits[0];
}

/** Whole days until a date; negative once it has passed. */
export const daysUntil = (iso: string, now = Date.now()) => Math.floor((new Date(iso).getTime() - now) / 864e5);
