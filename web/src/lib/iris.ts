// Settings of the export to DFIR-IRIS, as the API and the form see them.

export const ASSET_TYPES = ["server", "vm", "hypervisor", "client", "switch", "router", "firewall", "access_point", "storage", "printer", "iot", "phone", "container", "cloud_resource", "cluster", "application", "other"];

export interface IrisDefaults { asset_types: string[]; tags: string[]; type_map: Record<string, number>; fallback_type: number; min_severity: string; max_findings: number }
export interface IrisSettings {
  base_url: string; verify_tls: boolean; ca_pem: string; has_key: boolean; enabled: boolean; interval: number; customer_id: number | null; customer_name: string;
  options: IrisDefaults; last_run_at: string | null; last_error: string;
}
export interface IrisOptions { version: string; customers: { customer_id: number; customer_name: string }[]; asset_types: { asset_id: number; asset_name: string }[]; warnings: string[] }
export interface IrisStats {
  assets: number; created: number; linked: number; updated: number; replaced: number; deactivated: number; unchanged: number; kept: number;
  findings_created: number; findings_updated: number; findings_patched: number; findings_skipped: number; errors: number; messages?: { asset: string; error: string }[];
}
export interface IrisForm {
  base_url: string; api_key: string; verify_tls: boolean; ca_pem: string; enabled: boolean; minutes: string; customer_id: number | null;
  asset_types: string[]; tags: string; type_map: Record<string, number>; fallback_type: number; min_severity: string; max_findings: string;
}

export function formOf(s: IrisSettings | null, defaults: IrisDefaults): IrisForm {
  const o = s?.options ?? defaults;
  return {
    base_url: s?.base_url ?? "", api_key: "", verify_tls: s?.verify_tls ?? true, ca_pem: s?.ca_pem ?? "", enabled: s?.enabled ?? false, minutes: String((s?.interval ?? 3600) / 60),
    customer_id: s?.customer_id ?? null, asset_types: o.asset_types ?? [], tags: (o.tags ?? []).join(", "), type_map: o.type_map ?? {}, fallback_type: o.fallback_type,
    min_severity: o.min_severity, max_findings: String(o.max_findings),
  };
}

const trimUrl = (u: string) => u.trim().replace(/\/+$/, "");

/** The server wants the key again when it would go to a new place. */
export function needsKey(f: IrisForm, s: IrisSettings | null): boolean {
  if (f.api_key || !s?.has_key) return false;
  const ca = f.ca_pem.trim();
  return trimUrl(f.base_url) !== s.base_url || (s.verify_tls && !f.verify_tls) || (ca !== "" && ca !== s.ca_pem);
}

export function body(f: IrisForm, options?: IrisOptions) {
  return {
    base_url: trimUrl(f.base_url), api_key: f.api_key.trim(), verify_tls: f.verify_tls, ca_pem: f.ca_pem, enabled: f.enabled, interval: Math.round(Number(f.minutes) * 60),
    customer_id: f.customer_id, customer_name: options?.customers.find((c) => c.customer_id === f.customer_id)?.customer_name ?? "",
    options: {
      asset_types: f.asset_types, tags: f.tags.split(",").map((x) => x.trim()).filter(Boolean), type_map: Object.fromEntries(Object.entries(f.type_map).filter(([, v]) => v > 0)),
      fallback_type: f.fallback_type, min_severity: f.min_severity, max_findings: Math.round(Number(f.max_findings)),
    },
  };
}

const COUNTS = ["created", "linked", "updated", "replaced", "deactivated", "findings_created", "findings_updated", "findings_patched", "findings_skipped", "kept", "errors"] as const;
/** What a run did, without the zeros. Kept values, skipped ones and errors are no changes. */
export function runCounts(s: IrisStats): { changed: boolean; counts: [string, number][] } {
  const counts = COUNTS.filter((k) => s[k] > 0).map((k): [string, number] => [k, s[k]]);
  return { changed: counts.some(([k]) => !["kept", "findings_skipped", "errors"].includes(k)), counts };
}
