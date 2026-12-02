import { useState } from "react";
import { Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AlertTriangle, ArrowRight, CheckCircle2, CircleAlert, Eye, Info, X } from "lucide-react";
import { del, get, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, cx, errMsg } from "../lib/util";
import { Button, Card, Empty, ErrorBox, HealthDot, Modal, PageHeader, Spinner, TypeIcon, healthColor, toast } from "../components/ui";

type IssueItem = { id: string; label: string; sub: string; key: string };
type Issue = { code: string; severity: "crit" | "warn" | "info"; count: number; link: string; items: IssueItem[]; dismissed: number };
type Dismissed = { code: string; key: string; label: string; created_by: string; created_at: string };
type Dash = {
  counts: { assets: number; prefixes: number; ips: number; vlans: number; sites: number; connectors: number; candidates: number };
  by_type: { key: string; count: number }[];
  by_health: { key: string; count: number }[];
  issues: Issue[];
  recent: { at: string; username: string; action: string; entity_type: string; entity_id: string; summary: string }[];
};

function itemLink(code: string, id: string): string | null {
  if (!id) return null;
  if (code === "prefix_full") return `/ipam/prefixes/${id}`;
  if (code === "merge_open") return "/merge";
  if (code === "connector_error") return `/sources/${id}`;
  return `/assets/${id}`;
}

export function Dashboard() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [showDismissed, setShowDismissed] = useState(false);
  const q = useQuery({ queryKey: ["dashboard"], queryFn: () => get<Dash>("/dashboard"), refetchInterval: 60_000 });
  const dismissed = useQuery({ queryKey: ["dashboard", "dismissed"], queryFn: () => get<Dismissed[]>("/dashboard/dismissed") });
  const refresh = () => void qc.invalidateQueries({ queryKey: ["dashboard"] });
  const dismiss = async (code: string, it: IssueItem) => {
    try { await post("/dashboard/dismissed", { code, key: it.key, label: it.sub ? `${it.label} · ${it.sub}` : it.label }); refresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const restore = async (d: Dismissed) => {
    try { await del(`/dashboard/dismissed?code=${encodeURIComponent(d.code)}&key=${encodeURIComponent(d.key)}`); refresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const nDismissed = dismissed.data?.length ?? 0;
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data!;
  const healthTotal = d.by_health.reduce((s, x) => s + x.count, 0) || 1;
  const order = ["crit", "warn", "unknown", "off", "ok", "none"];
  const health = [...d.by_health].sort((a, b) => order.indexOf(a.key) - order.indexOf(b.key));
  const maxType = Math.max(1, ...d.by_type.map((x) => x.count));

  const stats = [
    { label: t("dashboard.assets"), value: d.counts.assets, to: "/assets" },
    { label: t("dashboard.prefixes"), value: d.counts.prefixes, to: "/ipam" },
    { label: t("dashboard.ips"), value: d.counts.ips, to: "/ipam/addresses" },
    { label: t("dashboard.vlans"), value: d.counts.vlans, to: "/ipam/vlans" },
    { label: t("dashboard.sources"), value: d.counts.connectors, to: "/sources" },
  ];

  return (
    <>
      <PageHeader kicker={t("dashboard.kicker")} title={t("dashboard.title")} />
      <div className="mb-6 grid grid-cols-2 gap-3 md:grid-cols-5">
        {stats.map((s) => (
          <Link key={s.to} to={s.to} className="card group px-4 py-3.5 transition-colors hover:border-brand">
            <div className="kicker text-[10px] text-fg-soft">{s.label}</div>
            <div className="mt-1 flex items-baseline justify-between">
              <span className="font-head text-[28px] font-extrabold leading-none">{s.value.toLocaleString()}</span>
              <ArrowRight size={15} className="text-fg-soft opacity-0 transition-opacity group-hover:opacity-100" />
            </div>
          </Link>
        ))}
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.6fr_1fr]">
        <Card title={t("dashboard.attention")} pad={false}>
          {d.issues.length === 0 ? (
            <div className="flex items-center gap-3 px-5 py-10 text-fg-soft"><CheckCircle2 className="text-brand" /> {t("dashboard.allGood")}</div>
          ) : (
            <ul className="m-0 list-none divide-y divide-[var(--line)] p-0">
              {d.issues.map((is) => {
                const Icon = is.severity === "crit" ? CircleAlert : is.severity === "warn" ? AlertTriangle : Info;
                const color = is.severity === "crit" ? "text-crit" : is.severity === "warn" ? "text-warn" : "text-brand";
                return (
                  <li key={is.code} className="px-5 py-3.5">
                    <div className="flex items-center gap-3">
                      <Icon size={18} className={color} />
                      <Link to={is.link} className="flex-1 font-semibold hover:text-brand">{t(`dashboard.issue.${is.code}`)}</Link>
                      <span className={cx("rounded-full px-2.5 py-0.5 font-head text-[12px] font-extrabold",
                        is.severity === "crit" ? "bg-crit/14 text-[#c2412a] dark:text-crit" : is.severity === "warn" ? "bg-warn/15 text-[#9a6a00] dark:text-warn" : "bg-brand/12 text-brand-deep dark:text-brand-lite")}>
                        {is.count}
                      </span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1.5 pl-[30px]">
                      {is.items.map((it) => {
                        const to = itemLink(is.code, it.id);
                        const body = <><span className="font-medium">{it.label}</span>{it.sub && <span className="text-fg-soft"> · {it.sub}</span>}</>;
                        return (
                          <span key={it.key} className="group inline-flex max-w-[340px] items-center rounded-md border border-line text-[12px] hover:border-brand">
                            {to ? <Link to={to} className="truncate px-2 py-0.5">{body}</Link> : <span className="truncate px-2 py-0.5">{body}</span>}
                            {can("editor") && (
                              <button className="-ml-1 mr-0.5 rounded p-0.5 text-fg-soft opacity-60 hover:bg-soft hover:text-fg group-hover:opacity-100"
                                title={t("dashboard.ignore")} aria-label={t("dashboard.ignore")} onClick={() => dismiss(is.code, it)}><X size={12} /></button>
                            )}
                          </span>
                        );
                      })}
                      {is.count > is.items.length && <Link to={is.link} className="px-1 py-0.5 text-[12px] text-brand">+{is.count - is.items.length} {t("common.more")}</Link>}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
          {nDismissed > 0 && (
            <button className="flex w-full items-center gap-2 border-t border-line px-5 py-2.5 text-left text-[12.5px] text-fg-soft hover:text-brand" onClick={() => setShowDismissed(true)}>
              <Eye size={13} /> {t("dashboard.ignoredCount", { n: nDismissed })}
            </button>
          )}
        </Card>

        <div className="flex flex-col gap-5">
          <Card title={t("dashboard.health")}>
            <div className="flex h-3 overflow-hidden rounded-full bg-sand-2 dark:bg-dark-3">
              {health.map((h) => <div key={h.key} title={`${t(`health.${h.key}`)}: ${h.count}`} style={{ width: `${(h.count / healthTotal) * 100}%`, background: h.key === "none" ? "var(--line)" : healthColor[h.key] }} />)}
            </div>
            <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1.5">
              {health.map((h) => (
                <Link key={h.key} to={h.key === "none" ? "/assets" : `/assets?health=${h.key}`} className="flex items-center gap-2 text-[13px] hover:text-brand">
                  <HealthDot h={h.key} pulse={false} /> <span className="flex-1">{t(`health.${h.key}`)}</span>
                  <span className="font-mono text-fg-soft">{h.count}</span>
                </Link>
              ))}
            </div>
          </Card>
          <Card title={t("dashboard.byType")}>
            <div className="flex flex-col gap-2">
              {d.by_type.map((x) => (
                <Link key={x.key} to={`/assets?type=${x.key}`} className="group grid grid-cols-[20px_110px_1fr_36px] items-center gap-2 text-[13px]">
                  <TypeIcon type={x.key} size={15} className="text-fg-soft group-hover:text-brand" />
                  <span className="truncate group-hover:text-brand">{t(`assetType.${x.key}`)}</span>
                  <span className="h-1.5 rounded-full bg-brand/70" style={{ width: `${(x.count / maxType) * 100}%` }} />
                  <span className="text-right font-mono text-fg-soft">{x.count}</span>
                </Link>
              ))}
              {d.by_type.length === 0 && <span className="text-fg-soft">{t("common.noData")}</span>}
            </div>
          </Card>
          <Card title={t("dashboard.recent")} pad={false}>
            <ul className="m-0 list-none divide-y divide-[var(--line)] p-0">
              {d.recent.map((r, i) => (
                <li key={i} className="px-4 py-2.5 text-[13px]">
                  <div className="flex justify-between gap-3">
                    {r.entity_type === "asset" && r.entity_id ? <Link to={`/assets/${r.entity_id}`} className="truncate font-medium hover:text-brand">{r.summary || r.action}</Link>
                      : <span className="truncate font-medium">{r.summary || r.action}</span>}
                    <span className="shrink-0 text-[12px] text-fg-soft">{ago(r.at)}</span>
                  </div>
                  <div className="text-[11.5px] text-fg-soft"><span className="font-mono">{r.action}</span> · {r.username}</div>
                </li>
              ))}
              {d.recent.length === 0 && <li className="px-4 py-4 text-fg-soft">{t("common.noData")}</li>}
            </ul>
          </Card>
        </div>
      </div>
      <Modal open={showDismissed} onClose={() => setShowDismissed(false)} title={t("dashboard.ignoredTitle")} wide>
        {!dismissed.data?.length ? <Empty>{t("common.noData")}</Empty> : (
          <table className="data">
            <tbody>
              {dismissed.data.map((d) => (
                <tr key={d.code + d.key}>
                  <td className="text-[12.5px] text-fg-soft">{t(`dashboard.issue.${d.code}`)}</td>
                  <td className="text-[13px] font-medium">{d.label || d.key}</td>
                  <td className="whitespace-nowrap text-[12px] text-fg-soft">{d.created_by} · {ago(d.created_at)}</td>
                  <td className="text-right">{can("editor") && <Button size="sm" variant="ghost" onClick={() => restore(d)}>{t("dashboard.restore")}</Button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Modal>
    </>
  );
}
