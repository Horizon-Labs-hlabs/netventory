import { Fragment } from "react";
import { useTranslation } from "react-i18next";
import { Activity, Archive, ExternalLink, ShieldCheck, Wrench } from "lucide-react";
import type { SourceRecord } from "../lib/api";
import { ago, cx, fmtDate } from "../lib/util";
import { Badge, HealthBadge, HealthDot, SourceChip } from "./ui";

type CmkDetails = {
  host_state?: string; host_output?: string; last_check?: number; acknowledged?: boolean; in_downtime?: boolean; url?: string;
  services?: { ok: number; warn: number; crit: number; unknown: number; pending: number };
  problems?: { service: string; state: string; output: string; acknowledged: boolean; downtime: boolean }[];
};
type WzDetails = {
  agent_status?: string; last_keepalive?: string; agent_version?: string; url?: string; sca_score?: number;
  sca?: { policy_id: string; name: string; score: number; pass: number; fail: number }[];
  vulnerabilities?: { critical: number; high: number; medium: number; low: number }; vulnerabilities_error?: string;
};

const stateTone = (s: string) => (s === "CRIT" || s === "DOWN" ? "crit" : s === "WARN" || s === "UNREACH" || s === "UNKNOWN" ? "warn" : "neutral") as "crit" | "warn" | "neutral";

function Head({ r, icon }: { r: SourceRecord; icon: React.ReactNode }) {
  const { t } = useTranslation();
  const url = (r.status_details as { url?: string } | null)?.url || r.data.url;
  return (
    <header className="flex items-center gap-3 border-b border-line px-4 py-3">
      <span className="text-brand">{icon}</span>
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2"><span className="font-head text-[14px] font-bold">{r.connector_name}</span><SourceChip kind={r.kind} /></div>
        <div className="text-[11.5px] text-fg-soft">{t("asset.stateAt", { t: ago(r.status_at) })}</div>
      </div>
      <HealthBadge h={r.status_state} />
      {url && <a href={url} target="_blank" rel="noreferrer noopener" title={t("asset.openIn", { source: r.connector_name })} className="rounded-md p-1.5 text-fg-soft hover:bg-brand/10 hover:text-brand"><ExternalLink size={15} /></a>}
    </header>
  );
}

export function CheckmkPanel({ r }: { r: SourceRecord }) {
  const { t } = useTranslation();
  const d = (r.status_details ?? {}) as CmkDetails;
  const s = d.services ?? { ok: 0, warn: 0, crit: 0, unknown: 0, pending: 0 };
  const total = s.ok + s.warn + s.crit + s.unknown + s.pending || 1;
  return (
    <section className="card overflow-hidden">
      <Head r={r} icon={<Activity size={18} />} />
      <div className="grid gap-4 p-4">
        <div className="flex flex-wrap items-center gap-2 text-[13px]">
          <span className="text-fg-soft">{t("mon.host")}:</span>
          <Badge tone={stateTone(d.host_state ?? "")}>{d.host_state ?? "?"}</Badge>
          {d.in_downtime && <Badge tone="warn"><Wrench size={11} /> {t("mon.downtime")}</Badge>}
          {d.acknowledged && <Badge>{t("mon.ack")}</Badge>}
          {d.last_check ? <span className="ml-auto text-[12px] text-fg-soft">{t("mon.lastCheck")}: {ago(new Date(d.last_check * 1000).toISOString())}</span> : null}
        </div>
        {d.host_output && <div className="rounded-md bg-soft px-2.5 py-1.5 font-mono text-[11.5px] text-fg-soft">{d.host_output}</div>}
        <div>
          <div className="mb-1.5 flex justify-between text-[12px] text-fg-soft"><span>{t("mon.services")}</span><span className="font-mono">{total}</span></div>
          <div className="flex h-2.5 overflow-hidden rounded-full bg-sand-2 dark:bg-dark-3">
            {([["crit", s.crit], ["warn", s.warn], ["unknown", s.unknown], ["ok", s.ok]] as const).map(([k, n]) => n > 0 && <div key={k} style={{ width: `${(n / total) * 100}%`, background: `var(--color-${k})` }} />)}
          </div>
          <div className="mt-2 flex flex-wrap gap-3 text-[12.5px]">
            {([["ok", s.ok], ["warn", s.warn], ["crit", s.crit], ["unknown", s.unknown]] as const).map(([k, n]) => (
              <span key={k} className="flex items-center gap-1.5"><HealthDot h={k} pulse={false} size={8} /> {n} {t(`health.${k}`)}</span>
            ))}
          </div>
        </div>
        <div>
          <div className="kicker mb-2 text-[10px] text-fg-soft">{t("mon.problems")}</div>
          {(d.problems ?? []).length === 0 ? <div className="text-[13px] text-fg-soft">{t("mon.noProblems")}</div> : (
            <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
              {d.problems!.map((p, i) => (
                <li key={i} className="rounded-lg border border-line px-3 py-2">
                  <div className="flex items-center gap-2 text-[13px]">
                    <Badge tone={stateTone(p.state)}>{p.state}</Badge>
                    <span className="flex-1 truncate font-semibold">{p.service}</span>
                    {p.acknowledged && <Badge>{t("mon.ack")}</Badge>}
                    {p.downtime && <Badge tone="warn">{t("mon.downtime")}</Badge>}
                  </div>
                  {p.output && <div className="mt-1 truncate font-mono text-[11.5px] text-fg-soft" title={p.output}>{p.output}</div>}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}

export function WazuhPanel({ r }: { r: SourceRecord }) {
  const { t } = useTranslation();
  const d = (r.status_details ?? {}) as WzDetails;
  const v = d.vulnerabilities;
  const sevs = [["critical", "crit"], ["high", "warn"], ["medium", "unknown"], ["low", "off"]] as const;
  return (
    <section className="card overflow-hidden">
      <Head r={r} icon={<ShieldCheck size={18} />} />
      <div className="grid gap-4 p-4">
        <dl className="m-0 grid grid-cols-3 gap-3 text-[13px]">
          <div><dt className="text-[11.5px] text-fg-soft">{t("mon.agent")}</dt><dd className="m-0 font-semibold">{d.agent_status ?? "?"}</dd></div>
          <div><dt className="text-[11.5px] text-fg-soft">{t("mon.keepalive")}</dt><dd className="m-0">{d.last_keepalive ? ago(d.last_keepalive) : "–"}</dd></div>
          <div><dt className="text-[11.5px] text-fg-soft">{t("mon.version")}</dt><dd className="m-0 font-mono text-[12px]">{d.agent_version ?? "–"}</dd></div>
        </dl>
        <div>
          <div className="kicker mb-2 text-[10px] text-fg-soft">{t("mon.vulns")}</div>
          {v ? (
            <div className="grid grid-cols-4 gap-2">
              {sevs.map(([k, c]) => (
                <div key={k} className={cx("rounded-lg border px-3 py-2", v[k] > 0 && (k === "critical" || k === "high") ? "border-transparent" : "border-line")}
                  style={v[k] > 0 && (k === "critical" || k === "high") ? { background: `color-mix(in srgb, var(--color-${c}) 14%, transparent)` } : undefined}>
                  <div className="font-head text-[22px] font-extrabold leading-none">{v[k]}</div>
                  <div className="mt-1 text-[11.5px] text-fg-soft">{t(`mon.${k}`)}</div>
                </div>
              ))}
            </div>
          ) : <div className="text-[13px] text-fg-soft">{d.vulnerabilities_error ?? t("mon.vulnsNA")}</div>}
        </div>
        {d.sca && d.sca.length > 0 && (
          <div>
            <div className="kicker mb-2 text-[10px] text-fg-soft">{t("mon.sca")}</div>
            <ul className="m-0 flex list-none flex-col gap-2 p-0">
              {d.sca.map((p) => (
                <li key={p.policy_id} className="text-[13px]">
                  <div className="mb-1 flex justify-between gap-3"><span className="truncate">{p.name}</span><span className="font-mono text-[12px] text-fg-soft">{p.pass}/{p.pass + p.fail} · {p.score}%</span></div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-sand-2 dark:bg-dark-3">
                    <div className="h-full rounded-full" style={{ width: `${p.score}%`, background: p.score < 50 ? "var(--color-crit)" : p.score < 75 ? "var(--color-warn)" : "var(--color-ok)" }} />
                  </div>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </section>
  );
}

export function GenericStatusPanel({ r }: { r: SourceRecord }) {
  const { t } = useTranslation();
  const d = (r.status_details ?? {}) as Record<string, unknown>;
  return (
    <section className="card overflow-hidden">
      <Head r={r} icon={<Activity size={18} />} />
      <dl className="m-0 grid grid-cols-2 gap-3 p-4 text-[13px]">
        <div><dt className="text-[11.5px] text-fg-soft">{t("mon.power")}</dt><dd className="m-0 font-semibold">{r.status_summary || "–"}</dd></div>
        {typeof d.cpu === "number" && <div><dt className="text-[11.5px] text-fg-soft">CPU</dt><dd className="m-0">{(d.cpu * 100).toFixed(0)} %</dd></div>}
        {typeof d.mem_total === "number" && d.mem_total > 0 && <div><dt className="text-[11.5px] text-fg-soft">RAM</dt><dd className="m-0">{((Number(d.mem_used) / d.mem_total) * 100).toFixed(0)} % · {(d.mem_total / 2 ** 30).toFixed(1)} GiB</dd></div>}
        {typeof d.uptime === "number" && d.uptime > 0 && <div><dt className="text-[11.5px] text-fg-soft">Uptime</dt><dd className="m-0">{(d.uptime / 86400).toFixed(1)} d</dd></div>}
        {typeof d.connection_state === "string" && <div><dt className="text-[11.5px] text-fg-soft">Connection</dt><dd className="m-0">{d.connection_state}</dd></div>}
      </dl>
    </section>
  );
}

type Backup = {
  state: "ok" | "partial" | "failed" | "stale" | "missing" | "running"; alert: boolean; last_success?: string; last_name?: string;
  last_phase?: string; last_at?: string; errors?: number; warnings?: number; reason?: string; schedules?: string[]; max_age_hours: number;
};
type RancherDetails = {
  workloads?: { kind: string; name: string; desired: number; ready: number }[]; backup?: Backup;
  state?: string; nodes?: number; applications?: number; velero?: boolean; velero_error?: string;
};

export function RancherPanel({ r }: { r: SourceRecord }) {
  const { t } = useTranslation();
  const d = (r.status_details ?? {}) as RancherDetails;
  const b = d.backup;
  const bTone = !b ? "neutral" : b.state === "failed" ? "crit" : b.alert ? "warn" : b.state === "ok" ? "brand" : "neutral";
  return (
    <section className="card overflow-hidden">
      <Head r={r} icon={<Activity size={18} />} />
      <div className="grid gap-4 p-4 text-[13px]">
        <div className="font-semibold">{r.status_summary || "–"}</div>
        {d.workloads && d.workloads.length > 0 && (
          <table className="data">
            <thead><tr><th>Workload</th><th className="text-right">{t("apps.attr.replicas")}</th></tr></thead>
            <tbody>{d.workloads.map((w) => (
              <tr key={w.kind + w.name}>
                <td><span className="text-fg-soft">{w.kind}/</span>{w.name}</td>
                <td className={cx("text-right font-mono", w.ready < w.desired && (w.ready === 0 ? "text-crit" : "text-warn"))}>{w.ready}/{w.desired}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
        {b && (
          <div className="rounded-xl border border-line p-3">
            <div className="mb-2 flex items-center gap-2">
              <Archive size={15} className="text-fg-soft" /><span className="font-head text-[13px] font-bold">{t("backup.title")}</span>
              <Badge tone={bTone} className="ml-auto">{t(`backup.state.${b.state}`)}</Badge>
            </div>
            <dl className="m-0 grid grid-cols-2 gap-x-4 gap-y-1.5 text-[12.5px]">
              <dt className="text-fg-soft">{t("backup.lastSuccess")}</dt><dd className="m-0">{b.last_success ? `${fmtDate(b.last_success, true)} (${ago(b.last_success)})` : "–"}</dd>
              {b.last_name && <><dt className="text-fg-soft">{t("backup.lastRun")}</dt><dd className="m-0 font-mono text-[12px]">{b.last_name} · {b.last_phase}{b.errors ? ` · ${b.errors} errors` : ""}{b.warnings ? ` · ${b.warnings} warnings` : ""}</dd></>}
              {b.reason && <><dt className="text-fg-soft">{t("backup.reason")}</dt><dd className="m-0 text-crit">{b.reason}</dd></>}
              <dt className="text-fg-soft">{t("backup.schedules")}</dt><dd className="m-0 font-mono text-[12px]">{b.schedules?.join(", ") || "–"}</dd>
              <dt className="text-fg-soft">{t("backup.maxAge")}</dt><dd className="m-0">{b.max_age_hours} h</dd>
            </dl>
          </div>
        )}
        {d.velero_error && <div className="text-[12px] text-warn">Velero: {d.velero_error}</div>}
      </div>
    </section>
  );
}

type Finding = { code: string; severity: "crit" | "warn" | "info"; message: string };

/** Rules a resource violates (e.g. Hetzner: server without firewall), worst first. */
export function Findings({ list }: { list: Finding[] }) {
  const { t } = useTranslation();
  const order = { crit: 0, warn: 1, info: 2 };
  return (
    <ul className="m-0 grid list-none gap-1.5 p-0">
      {[...list].sort((a, b) => order[a.severity] - order[b.severity]).map((f, i) => (
        <li key={f.code + i} className="flex items-start gap-2 text-[12.5px]">
          <Badge tone={f.severity === "crit" ? "crit" : f.severity === "warn" ? "warn" : "neutral"} className="shrink-0">{t(`finding.severity.${f.severity}`)}</Badge>
          <span><span className="font-semibold">{t(`dashboard.issue.${f.code}`, { defaultValue: f.code })}</span><span className="text-fg-soft"> – {f.message}</span></span>
        </li>
      ))}
    </ul>
  );
}

export function HetznerPanel({ r }: { r: SourceRecord }) {
  const { t } = useTranslation();
  const d = (r.status_details ?? {}) as { findings?: Finding[]; firewalls?: string[]; traffic_pct?: number };
  const attrs = r.data.attributes ?? {};
  const facts: [string, string | undefined][] = [
    [t("hetzner.location"), [attrs.location, attrs.city].filter(Boolean).join(" · ")], [t("hetzner.serverType"), attrs.server_type],
    [t("hetzner.specs"), attrs.cores ? `${attrs.cores} vCPU · ${attrs.memory_gb} GB RAM · ${attrs.disk_gb} GB` : undefined],
    [t("hetzner.firewalls"), d.firewalls?.join(", ") || attrs.firewalls], [t("hetzner.networks"), attrs.networks], [t("hetzner.volumes"), attrs.volumes],
    [t("hetzner.backups"), attrs.backups === undefined ? undefined : attrs.backups === "true" ? attrs.backup_window || t("common.yes") : t("common.no")],
    [t("hetzner.traffic"), d.traffic_pct !== undefined ? `${d.traffic_pct.toFixed(1)} %` : undefined],
    [t("hetzner.rules"), attrs.rule_list], [t("hetzner.ipRange"), attrs.ip_range], [t("hetzner.subnets"), attrs.subnets],
    [t("hetzner.size"), attrs.size_gb ? `${attrs.size_gb} GB` : undefined], [t("hetzner.domains"), attrs.domains],
  ];
  return (
    <section className="card overflow-hidden">
      <Head r={r} icon={<ShieldCheck size={18} />} />
      <div className="grid gap-4 p-4 text-[13px]">
        <div className="font-semibold">{r.status_summary || "–"}</div>
        {d.findings && d.findings.length > 0 && <Findings list={d.findings} />}
        <dl className="m-0 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[12.5px]">
          {facts.filter(([, v]) => v).map(([k, v]) => <Fragment key={k}><dt className="text-fg-soft">{k}</dt><dd className="m-0 break-words">{v}</dd></Fragment>)}
        </dl>
      </div>
    </section>
  );
}

export function StatusPanel({ r }: { r: SourceRecord }) {
  if (r.kind === "hetzner") return <HetznerPanel r={r} />;
  if (r.kind === "rancher") return <RancherPanel r={r} />;
  if (r.kind === "checkmk") return <CheckmkPanel r={r} />;
  if (r.kind === "wazuh") return <WazuhPanel r={r} />;
  return <GenericStatusPanel r={r} />;
}
