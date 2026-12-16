// Thin, typed fetch wrapper. Same-origin only; the session cookie is HttpOnly.

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

type Opts = { method?: string; body?: unknown; raw?: BodyInit; contentType?: string; signal?: AbortSignal };

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

export async function api<T = unknown>(path: string, opts: Opts = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  let body: BodyInit | undefined;
  if (opts.raw !== undefined) {
    body = opts.raw;
    headers["Content-Type"] = opts.contentType ?? "text/csv";
  } else if (opts.body !== undefined) {
    body = JSON.stringify(opts.body);
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch("/api" + path, {
    method: opts.method ?? (body ? "POST" : "GET"),
    headers,
    body,
    credentials: "same-origin",
    signal: opts.signal,
  });
  if (res.status === 204) return undefined as T;
  const ct = res.headers.get("Content-Type") ?? "";
  const data = ct.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const code = typeof data === "object" && data ? (data as { error?: string }).error ?? "error" : "error";
    const msg = typeof data === "object" && data ? (data as { message?: string }).message ?? res.statusText : res.statusText;
    if (res.status === 401 && code === "unauthenticated" && !path.startsWith("/auth/")) onUnauthorized();
    throw new ApiError(res.status, code, msg);
  }
  return data as T;
}

export const get = <T>(p: string) => api<T>(p);
export const post = <T>(p: string, body?: unknown) => api<T>(p, { method: "POST", body: body ?? {} });
export const put = <T>(p: string, body: unknown) => api<T>(p, { method: "PUT", body });
export const patch = <T>(p: string, body: unknown) => api<T>(p, { method: "PATCH", body });
export const del = (p: string) => api<void>(p, { method: "DELETE" });

// ---------------------------------------------------------------- types

export type Role = "admin" | "editor" | "viewer";
export type Health = "ok" | "warn" | "crit" | "unknown" | "off";

export interface Me {
  id: string; username: string; display_name: string; role: Role; local: boolean;
  totp_enabled: boolean; mfa_pending: boolean; must_enroll_totp: boolean; version?: string;
}

export interface AuthConfig { local_login: boolean; providers: { id: string; name: string }[] | null; setup_required: boolean }

export interface Asset {
  id: string; name: string; type: string; status: string; hostname: string; fqdn: string; vendor: string; model: string;
  serial: string; os: string; os_version: string; site_id: string | null; site_name: string | null; owner: string;
  criticality: string; tags: string[]; custom: Record<string, string>; notes: string; purchase_date: string | null;
  warranty_end: string | null; eol_date: string | null; locked_fields: string[]; last_seen_at: string | null;
  created_at: string; updated_at: string; primary_ip: string | null; primary_internal_ip: string | null; primary_external_ip: string | null; health: Health | null; sources: string[];
  environment: string; url: string; vulns: [number, number, number, number] | null;
  /** Net monthly cost (own price or from sources, plus assigned cost items); null if unknown. */
  cost_monthly: number | null; cost_override: number | null;
}

export type Severity = "critical" | "high" | "medium" | "low" | "unknown";
export interface VulnGroup {
  cve: string; severity: Severity; cvss: number | null; title: string; assets: number; packages: string[] | null;
  fixable: boolean; first_seen: string; accepted: boolean;
  /** Source kinds reporting the CVE; confirmed: Wazuh and the network scanner agree on one asset. */
  sources: string[] | null; confirmed: boolean;
}
export interface VulnSummary { critical: number; high: number; medium: number; low: number; unknown: number; assets: number; fixable: number; accepted: number }
export interface VulnFinding {
  asset_id: string; asset_name: string; asset_type: string; cve: string; severity: Severity; cvss: number | null; title: string;
  package: string; version: string; fixed_version: string; target: string; template_id: string; source: string; connector_name: string;
  first_seen_at: string; last_seen_at: string; accepted: boolean;
}

export interface Iface { id: string; name: string; mac: string | null; description: string; source: string | null }
export interface IP {
  id: string; address: string; vrf_id: string | null; asset_id: string | null; asset_name: string | null; asset_type: string | null;
  interface: string | null; mac: string | null; status: string; dns_name: string; is_primary: boolean; public: boolean; description: string;
  source: string | null; conflict: boolean; dns_names: string[] | null;
}
export interface Relation {
  id: string; direction: "in" | "out"; type: string; other_id: string; other_name: string; other_type: string;
  other_health: Health | null; origin: string; description: string;
}
export interface SourceRecord {
  id: string; connector_id: string; connector_name: string; kind: string; external_id: string; asset_id: string | null;
  data: Record<string, unknown> & { name?: string; url?: string; attributes?: Record<string, string> };
  link_reason: string; manual_link: boolean; gone: boolean; first_seen_at: string; last_seen_at: string;
  status_state: Health | null; status_summary: string; status_details: Record<string, unknown> | null; status_at: string | null;
}
export interface Prefix {
  id: string; cidr: string; vrf_id: string | null; vrf_name: string | null; vlan_id: string | null; vlan_vid: number | null;
  vlan_name: string | null; site_id: string | null; site_name: string | null; purpose: string; gateway: string | null;
  status: string; is_pool: boolean; description: string; used: number; parent_id: string; depth: number; children: number;
  size: string; usable: string; utilization: number;
}
export interface AssetDetail {
  asset: Asset; interfaces: Iface[]; ips: IP[]; relations: Relation[]; records: SourceRecord[];
  subnets: { ip: string; prefix: Prefix | null }[]; merge_candidates: number;
  hidden_ips: { network: string; created_by: string; created_at: string }[];
}
export interface Site { id: string; parent_id: string | null; name: string; kind: string; description: string; assets: number; prefixes: number }
export interface VLAN { id: string; vid: number; name: string; site_id: string | null; site_name: string | null; description: string; prefixes: number }
export interface VRF { id: string; name: string; rd: string; description: string; prefixes: number }
export interface Connector {
  id: string; name: string; kind: string; base_url: string;
  config: { verify_tls: boolean; ca_pem?: string; options?: Record<string, string> };
  secret_keys: string[]; has_secret: boolean; enabled: boolean; inventory_interval: number; status_interval: number;
  last_inventory_at: string | null; last_status_at: string | null; last_error: string; records: number; assets: number; dns_records: number; running: boolean;
  agent_id: string | null; agent_name: string | null; agent_online: boolean;
}
export interface Agent {
  id: string; name: string; token_prefix: string; enabled: boolean; poll_interval: number; hostname: string; version: string; arch: string; os: string;
  ips: string[]; capabilities: string[]; scan_allow: string[]; remote_ip: string; registered_at: string | null; last_seen_at: string | null; online: boolean; sources: number; created_at: string;
}
export interface AgentJob {
  id: string; agent_id: string; connector_id: string; type: "run" | "test"; state: "pending" | "running" | "done" | "failed";
  result: { version: string; message: string; warnings: string[] | null } | null; error: string; created_at: string; finished_at: string | null;
}
export const isAgentKind = (kind: string) => kind.startsWith("agent_");
export const VULNSCAN = "agent_vulnscan";
export const ASM = "agent_asm";
/** Both run on netventory-vulnscan and report findings, not inventory. */
export const isScannerKind = (kind: string) => kind === VULNSCAN || kind === ASM;
/** Mirrors the server: an agent runs agent_<capability> sources and, with "http", the HTTP sources; a scanner never runs inventory sources. */
export const agentCanRun = (a: Agent, kind: string) => {
  const need = isAgentKind(kind) ? kind.replace(/^agent_/, "") : "http";
  const caps = a.capabilities ?? [];
  return caps.includes(need) && (isScannerKind(kind) || !caps.includes("vulnscan"));
};
export interface AuditEntry {
  id: number; at: string; username: string; ip: string; action: string; entity_type: string; entity_id: string; summary: string; diff: unknown;
}
export interface Settings {
  local_login_enabled: boolean; enforce_admin_mfa: boolean; stale_days: number; warranty_warn_days: number;
  utilization_warn: number; field_priorities: Record<string, string[]>; dns_server?: string;
  costs_in_nav: boolean; costs_gross: boolean; costs_vat_rate: number; costs_currency: string;
}

// ---------------------------------------------------------------- costs

export const COST_CATEGORIES = ["hardware", "software", "cloud", "subscription", "other"] as const;
export const COST_INTERVALS = ["month", "quarter", "year", "once"] as const;
export interface CostLine { kind: string; detail?: string; monthly_net: number; hourly_net?: number }
export interface SourceCost { currency: string; monthly_net: number; since?: string; items?: CostLine[] }
export interface CostItem {
  id: string; name: string; category: string; kind: "fixed" | "variable"; amount: number; interval: string;
  start_date: string; end_date: string | null; vendor: string; notes: string;
  assets: { asset_id: string; name?: string; share: number }[]; monthly: number; year_total: number;
}
export interface CostCategoryRow { category: string; budget: number | null; budget_notes: string; planned: number[]; sources: number[]; total: number }
export interface CostOverview {
  year: number; current_month: number; currency: string; gross: boolean; vat_rate: number;
  categories: CostCategoryRow[]; sources: { id: string; name: string; kind: string; resources: number; monthly: number; year_actual: number }[];
  monthly_sources: number; total: number; budget_total: number;
}
export interface CostResource {
  record_id: string; asset_id: string | null; asset_name: string | null; name: string; model: string; source: string; kind: string;
  monthly: number; cost_override: number | null; accrued: number; cost: SourceCost;
}
export interface AssetCosts {
  cost_override: number | null; source_monthly: number | null; monthly: number | null; accrued: number | null;
  records: { record_id: string; source: string; kind: string; name: string; cost: SourceCost }[];
  months: { month: string; amount: number; estimated: boolean }[];
  items: { id: string; name: string; category: string; amount: number; interval: string; share: number; monthly: number; start_date: string; end_date: string | null; running: boolean }[];
}

export interface DNSRecord {
  id: string; name: string; type: "A" | "AAAA" | "CNAME"; value: string; connector_id: string | null; connector_name: string | null;
  source: string | null; description: string; check_port: number | null; created_by: string; last_seen_at: string;
  check_at: string | null; resolve_state: "ok" | "mismatch" | "nxdomain" | "error" | null; resolved: string[]; resolve_error: string;
  service_state: "up" | "warn" | "down" | "skipped" | null; service_port: number | null; service_detail: string; cert_expires: string | null;
  target_ip: string | null; ip_id: string | null; prefix_id: string | null; prefix_cidr: string | null; manual_asset_id: string | null;
  asset_id: string | null; asset_name: string | null; asset_type: string | null; asset_link: "manual" | "ip" | "name" | null;
  app_id: string | null; app_name: string | null; app_link: "manual" | "ingress" | "url" | null; duplicate: boolean;
}

export const ASSET_TYPES = ["server", "vm", "hypervisor", "client", "switch", "router", "firewall", "access_point", "storage", "printer", "iot", "phone", "container", "cloud_resource", "cluster", "other"] as const;
export const ALL_ASSET_TYPES = [...ASSET_TYPES, "application"] as const;
export const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const;
export const ASSET_STATUS = ["planned", "active", "maintenance", "decommissioned"] as const;
export const CRITICALITY = ["low", "medium", "high", "critical"] as const;
export const RELATION_TYPES = ["runs_on", "connected_to", "uplink", "depends_on", "member_of", "protected_by"] as const;
export const PURPOSES = ["", "mgmt", "server", "client", "dmz", "guest", "storage", "voice", "transfer", "iot", "other"] as const;
