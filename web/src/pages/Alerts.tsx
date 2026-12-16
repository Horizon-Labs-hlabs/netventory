import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Check, CheckCircle2, CircleAlert, EyeOff, Info, RotateCcw, Search, X } from "lucide-react";
import { del, get, post } from "../lib/api";
import { alertEventId, alertItemLink, type AlertGroup, type AlertItem, type Alerts, type AlertSeverity, type DismissedAlert } from "../lib/alerts";
import { useAuth } from "../lib/auth";
import { ago, cx, errMsg } from "../lib/util";
import { Button, Empty, ErrorBox, PageHeader, Spinner, Tabs, toast } from "../components/ui";

const SEVERITIES: AlertSeverity[] = ["crit", "warn", "info"];
const PREVIEW = 10; // entries per group before "show all"
const MAX = 2000;

const sevIcon = { crit: CircleAlert, warn: AlertTriangle, info: Info };
const sevText = { crit: "text-crit", warn: "text-warn", info: "text-brand" };
const sevPill = {
  crit: "bg-crit/14 text-[#c2412a] dark:text-crit", warn: "bg-warn/15 text-[#9a6a00] dark:text-warn", info: "bg-brand/12 text-brand-deep dark:text-brand-lite",
};

export function SeverityIcon({ s, size = 18 }: { s: AlertSeverity; size?: number }) {
  const { t } = useTranslation();
  const I = sevIcon[s];
  return <I size={size} className={cx("shrink-0", sevText[s])} aria-label={t(`alerts.sev.${s}`)} />;
}

export function CountPill({ s, n }: { s: AlertSeverity; n: number }) {
  return <span className={cx("rounded-full px-2.5 py-0.5 font-head text-[12px] font-extrabold", sevPill[s])}>{n}</span>;
}

export function AlertsPage() {
  const { t } = useTranslation();
  const [sp, setSp] = useSearchParams();
  const ignored = sp.get("view") === "ignored";
  const severity = SEVERITIES.find((s) => s === sp.get("severity")) ?? "";
  const code = sp.get("code") ?? "";
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [dq, setDq] = useState(q);
  useEffect(() => { const h = setTimeout(() => setDq(q.trim()), 220); return () => clearTimeout(h); }, [q]);
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); };

  const params = new URLSearchParams({ severity, code, q: dq, limit: String(PREVIEW) });
  const list = useQuery({
    queryKey: ["alerts", "open", severity, code, dq], queryFn: () => get<Alerts>(`/alerts?${params}`), refetchInterval: 60_000, placeholderData: keepPreviousData,
  });
  const dismissed = useQuery({ queryKey: ["alerts", "dismissed"], queryFn: () => get<DismissedAlert[]>("/dashboard/dismissed") });
  const counts = list.data?.counts ?? { crit: 0, warn: 0, info: 0 };
  const total = counts.crit + counts.warn + counts.info;
  const filtered = !!(severity || code || dq);

  const chip = (active: boolean) => cx("inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-[12.5px] font-semibold",
    active ? "border-brand bg-brand/10 text-brand-deep dark:text-brand-lite" : "border-line hover:border-brand");
  return (
    <>
      <PageHeader kicker={t("alerts.kicker")} title={t("alerts.title")}>
        <p className="mb-0 mt-1 max-w-[760px] text-[13px] text-fg-soft">{t("alerts.hint")}</p>
      </PageHeader>
      <Tabs value={ignored ? "ignored" : "open"} onChange={(v) => set("view", v === "ignored" ? v : "")} tabs={[
        { id: "open", label: t("alerts.open"), badge: <Count n={total} /> },
        { id: "ignored", label: t("alerts.ignored"), badge: <Count n={dismissed.data?.length ?? 0} /> },
      ]} />
      {ignored ? <IgnoredList q={dismissed} /> : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <div className="relative min-w-[240px] flex-1">
              <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-soft" />
              <input className="input !pl-9" placeholder={t("alerts.search")} aria-label={t("alerts.search")} value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <button className={chip(!severity)} aria-pressed={!severity} onClick={() => set("severity", "")}>{t("common.all")}<span className="font-mono text-fg-soft">{total}</span></button>
            {SEVERITIES.map((s) => (
              <button key={s} className={chip(severity === s)} aria-pressed={severity === s} onClick={() => set("severity", severity === s ? "" : s)}>
                <SeverityIcon s={s} size={14} />{t(`alerts.sev.${s}`)}<span className="font-mono text-fg-soft">{counts[s]}</span>
              </button>
            ))}
            {code && (
              <button className={chip(true)} onClick={() => set("code", "")} title={t("assets.clearFilters")}>{t(`dashboard.issue.${code}`, { defaultValue: code })}<X size={13} /></button>
            )}
          </div>
          <ErrorBox error={list.error} />
          {list.isLoading ? <Spinner /> : !list.data?.alerts.length ? !list.error && (
            <div className="card"><Empty icon={<CheckCircle2 size={36} />}>{filtered ? t("alerts.noMatch") : t("dashboard.allGood")}</Empty></div>
          ) : (
            <div className="flex flex-col gap-4">{list.data.alerts.map((g) => <Group key={g.code} g={g} q={dq} />)}</div>
          )}
        </>
      )}
    </>
  );
}

const Count = ({ n }: { n: number }) => n > 0 ? <span className="rounded-full bg-soft px-1.5 text-[10.5px] text-fg-soft">{n}</span> : null;

function Group({ g, q }: { g: AlertGroup; q: string }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [all, setAll] = useState(false);
  const [busy, setBusy] = useState("");
  const full = useQuery({
    queryKey: ["alerts", "group", g.code, q], enabled: all && g.count > g.items.length,
    queryFn: () => get<Alerts>(`/alerts?${new URLSearchParams({ code: g.code, q, limit: String(MAX) })}`),
  });
  const items = (all && full.data?.alerts[0]?.items) || g.items;
  const close = async (it: AlertItem) => {
    setBusy(it.key);
    const event = alertEventId(g.code, it);
    try {
      if (event) { await post(`/asm/events/${event}/done`, {}); toast.ok(t("asm.doneToast")); }
      else await post("/dashboard/dismissed", { code: g.code, key: it.key, label: it.sub ? `${it.label} · ${it.sub}` : it.label });
      await Promise.all(["alerts", "dashboard", "asm"].map((k) => qc.invalidateQueries({ queryKey: [k] })));
    } catch (e) { toast.err(errMsg(e)); } finally { setBusy(""); }
  };
  return (
    <section className="card">
      <header className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3">
        <SeverityIcon s={g.severity} />
        <h2 className="m-0 text-[14.5px] font-bold">{t(`dashboard.issue.${g.code}`, { defaultValue: g.code })}</h2>
        <CountPill s={g.severity} n={g.count} />
        <span className="flex-1" />
        <Link to={g.link} className="text-[12px] text-brand">{t("alerts.openList")} →</Link>
      </header>
      <ul className="m-0 list-none divide-y divide-[var(--line)] p-0">
        {items.map((it) => {
          const to = alertItemLink(g.code, it);
          const event = !!alertEventId(g.code, it);
          const action = t(event ? "asm.done" : "alerts.ignore");
          // Reasons come as state names of the scanner.
          const sub = g.code === "asm_not_covered" ? it.sub.split(", ").map((x) => t(`asm.hostState.${x}`, { defaultValue: x })).join(", ") : it.sub;
          return (
            <li key={it.key} className="flex items-center gap-3 py-1.5 pl-5 pr-3 text-[13px]">
              <span className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-3">
                {to ? <Link to={to} className="max-w-full truncate font-semibold hover:text-brand">{it.label}</Link> : <span className="max-w-full truncate font-semibold">{it.label}</span>}
                {sub && <span className="min-w-0 max-w-full truncate text-[12.5px] text-fg-soft" title={sub}>{sub}</span>}
              </span>
              {can("editor") && <Button size="sm" variant="ghost" icon={event ? <Check size={13} /> : <EyeOff size={13} />} loading={busy === it.key} aria-label={`${action}: ${it.label}`} onClick={() => close(it)}>{action}</Button>}
            </li>
          );
        })}
      </ul>
      {g.count > PREVIEW && (
        <button className="w-full border-t border-line px-5 py-2.5 text-left text-[12.5px] font-semibold text-brand hover:bg-brand/6" onClick={() => setAll(!all)}>
          {all && full.isLoading ? t("common.loading") : all ? t("alerts.showLess") : t("alerts.showAll", { n: g.count })}
        </button>
      )}
      {all && g.count > MAX && <p className="m-0 border-t border-line px-5 py-2.5 text-[12.5px] text-fg-soft">{t("alerts.capped", { n: MAX })}</p>}
      <ErrorBox error={full.error} />
    </section>
  );
}

function IgnoredList({ q }: { q: { data?: DismissedAlert[]; isLoading: boolean; error: unknown } }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const restore = async (d: DismissedAlert) => {
    try {
      await del(`/dashboard/dismissed?code=${encodeURIComponent(d.code)}&key=${encodeURIComponent(d.key)}`);
      await Promise.all([qc.invalidateQueries({ queryKey: ["alerts"] }), qc.invalidateQueries({ queryKey: ["dashboard"] })]);
    } catch (e) { toast.err(errMsg(e)); }
  };
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  if (!q.data?.length) return <div className="card"><Empty icon={<EyeOff size={32} />}>{t("alerts.noneIgnored")}</Empty></div>;
  return (
    <div className="card overflow-x-auto scroll-thin">
      <table className="data">
        <thead><tr><th>{t("alerts.entry")}</th><th>{t("alerts.kind")}</th><th>{t("alerts.ignoredBy")}</th><th /></tr></thead>
        <tbody>
          {q.data.map((d) => (
            <tr key={d.code + d.key}>
              <td className="text-[13px] font-medium">{d.label || d.key}</td>
              <td className="text-[12.5px] text-fg-soft">{t(`dashboard.issue.${d.code}`, { defaultValue: d.code })}</td>
              <td className="whitespace-nowrap text-[12px] text-fg-soft">{d.created_by} · {ago(d.created_at)}</td>
              <td className="text-right">{can("editor") && <Button size="sm" variant="ghost" icon={<RotateCcw size={13} />} onClick={() => restore(d)}>{t("dashboard.restore")}</Button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
