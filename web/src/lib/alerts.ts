import { EVENT_ALERTS } from "./asm";

export type AlertSeverity = "crit" | "warn" | "info";
export type AlertItem = { id: string; label: string; sub: string; key: string };
export type AlertGroup = { code: string; severity: AlertSeverity; count: number; link: string; items: AlertItem[]; dismissed: number };
export type Alerts = { alerts: AlertGroup[]; counts: Record<AlertSeverity, number> };
export type DismissedAlert = { code: string; key: string; label: string; created_by: string; created_at: string };

/** Page that shows one entry; null if there is none. What an id means depends on the kind of alert. */
export function alertItemLink(code: string, it: Pick<AlertItem, "id" | "label">): string | null {
  if (code === "dns_problem") return `/dns?q=${encodeURIComponent(it.label)}`;
  if (code === "ip_conflict" || (code === "ip_orphan" && !it.id)) return `/ipam/addresses?q=${encodeURIComponent(it.label)}`;
  if (!it.id) return null;
  if (code === "asm_not_covered") return "/asm?tab=targets";
  if (code === "asm_stale") return `/sources/${it.id}`;
  if (code.startsWith("asm_")) return `/asm/hosts/${it.id.split(":")[0]}`;
  if (code === "prefix_full") return `/ipam/prefixes/${it.id}`;
  if (code === "merge_open") return "/merge";
  if (code === "connector_error") return `/sources/${it.id}`;
  return `/assets/${it.id}`;
}

/** Id of the change behind an entry ("<host>:<event>"); those are closed with "done" instead of being ignored. */
export function alertEventId(code: string, it: Pick<AlertItem, "id">): string | null {
  return EVENT_ALERTS.includes(code) ? it.id.split(":")[1] || null : null;
}

/** Open alerts for the menu badge: critical and warnings, hints are left out. */
export function openAlerts(groups: Pick<AlertGroup, "severity" | "count">[] | undefined): number {
  return (groups ?? []).reduce((n, g) => (g.severity === "info" ? n : n + g.count), 0);
}
