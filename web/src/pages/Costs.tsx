import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ChevronLeft, ChevronRight, Pencil, Plus, Trash2, Wallet, X } from "lucide-react";
import { COST_CATEGORIES, COST_INTERVALS, del, get, post, put, type Asset, type CostItem, type CostOverview, type CostResource } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useMoney, type MoneyFormat } from "../lib/costs";
import { cx, errMsg } from "../lib/util";
import { AssetPicker } from "../components/AssetPicker";
import { Badge, Button, Card, Empty, ErrorBox, Field, Modal, PageHeader, SourceChip, Spinner, Tabs, toast, useConfirm } from "../components/ui";

type Tab = "overview" | "items" | "resources";

const sum = (a: number[]) => a.reduce((x, y) => x + y, 0);

export function CostsPage() {
  const { t } = useTranslation();
  const [sp, setSp] = useSearchParams();
  const tab = (["overview", "items", "resources"].includes(sp.get("tab") ?? "") ? sp.get("tab") : "overview") as Tab;
  const year = Number(sp.get("year")) || new Date().getFullYear();
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); n.set(k, v); setSp(n, { replace: true }); };
  return (
    <>
      <PageHeader kicker={t("costs.kicker")} title={t("costs.title")}
        actions={tab !== "resources" && (
          <div className="flex items-center gap-1">
            <Button size="sm" icon={<ChevronLeft size={15} />} onClick={() => set("year", String(year - 1))} aria-label={t("costs.prevYear")} />
            <span className="w-14 text-center font-head text-[15px] font-bold">{year}</span>
            <Button size="sm" icon={<ChevronRight size={15} />} onClick={() => set("year", String(year + 1))} aria-label={t("costs.nextYear")} />
          </div>
        )}>
        <p className="mb-0 mt-1 max-w-3xl text-[13px] text-fg-soft">{t("costs.hint")}</p>
      </PageHeader>
      <Tabs value={tab} onChange={(v) => set("tab", v)} tabs={[
        { id: "overview", label: t("costs.overview") }, { id: "items", label: t("costs.items") }, { id: "resources", label: t("costs.resources") },
      ]} />
      {tab === "overview" && <Overview year={year} />}
      {tab === "items" && <Items year={year} />}
      {tab === "resources" && <Resources />}
    </>
  );
}

// ---------------------------------------------------------------- overview

function Overview({ year }: { year: number }) {
  const { t, i18n } = useTranslation();
  const { can } = useAuth();
  const money = useMoney();
  const [budgets, setBudgets] = useState(false);
  const q = useQuery({ queryKey: ["costs", year], queryFn: () => get<CostOverview>(`/costs?year=${year}`) });
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data!;
  const months = Array.from({ length: 12 }, (_, m) => new Date(year, m, 1).toLocaleDateString(i18n.language, { month: "short" }));
  const planned = months.map((_, m) => sum(d.categories.map((c) => c.planned[m])));
  const sources = months.map((_, m) => sum(d.categories.map((c) => c.sources[m])));
  const max = Math.max(...planned.map((p, m) => p + sources[m]), 0.01);
  const fixed = d.categories.length > 0;
  return (
    <div className="grid gap-5">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi label={t("costs.yearTotal", { year })} value={money(d.total, 0)} />
        <Kpi label={t("costs.budgetTotal")} value={d.budget_total > 0 ? money(d.budget_total, 0) : "–"}
          tone={d.budget_total > 0 && d.total > d.budget_total ? "crit" : undefined}
          hint={d.budget_total > 0 ? t(d.total > d.budget_total ? "costs.overBudget" : "costs.leftInBudget", { v: money(Math.abs(d.budget_total - d.total), 0) }) : undefined} />
        <Kpi label={t("costs.cloudNow")} value={money(d.monthly_sources)} hint={t("costs.perMonthLower")} />
        <Kpi label={t("costs.plannedMonthly")} value={money(sum(planned) / 12)} hint={t("costs.average")} />
      </div>

      <Card title={t("costs.byMonth")}>
        <div className="flex h-44 items-end gap-1.5">
          {months.map((label, m) => (
            <div key={m} className="flex h-full flex-1 flex-col items-center justify-end gap-1" title={`${label}: ${money(planned[m] + sources[m])}`}>
              <div className={cx("flex w-full flex-col justify-end overflow-hidden rounded-t-md", d.current_month > 0 && m + 1 > d.current_month && "opacity-55")} style={{ height: `${((planned[m] + sources[m]) / max) * 100}%` }}>
                <div style={{ height: `${(sources[m] / (planned[m] + sources[m] || 1)) * 100}%`, background: "var(--color-net-blue)" }} />
                <div style={{ height: `${(planned[m] / (planned[m] + sources[m] || 1)) * 100}%`, background: "var(--color-brand)" }} />
              </div>
              <span className={cx("text-[10.5px] text-fg-soft", d.current_month === m + 1 && "font-bold text-fg")}>{label}</span>
            </div>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap gap-4 text-[12px] text-fg-soft">
          <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: "var(--color-brand)" }} />{t("costs.planned")}</span>
          <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: "var(--color-net-blue)" }} />{t("costs.fromSourcesLegend")}</span>
          {d.current_month > 0 && <span>{t("costs.forecastHint")}</span>}
        </div>
      </Card>

      <Card title={t("costs.byCategory")} pad={false} actions={can("editor") && <Button size="sm" icon={<Pencil size={13} />} onClick={() => setBudgets(true)}>{t("costs.editBudgets")}</Button>}>
        <div className="overflow-x-auto scroll-thin">
          <table className="data">
            <thead><tr>
              <th>{t("costs.category")}</th><th className="text-right">{t("costs.budget")}</th><th className="text-right">{t("costs.planned")}</th>
              <th className="text-right">{t("costs.fromSourcesLegend")}</th><th className="text-right">{t("common.total")}</th><th className="w-48">{t("costs.usage")}</th>
            </tr></thead>
            <tbody>
              {fixed && d.categories.map((c) => {
                const pct = c.budget ? (c.total / c.budget) * 100 : null;
                return (
                  <tr key={c.category}>
                    <td className="font-semibold">{t(`costs.categories.${c.category}`)}{c.budget_notes && <div className="text-[11.5px] font-normal text-fg-soft">{c.budget_notes}</div>}</td>
                    <td className="text-right font-mono">{c.budget != null ? money(c.budget, 0) : "–"}</td>
                    <td className="text-right font-mono">{money(sum(c.planned))}</td>
                    <td className="text-right font-mono">{c.category === "cloud" ? money(sum(c.sources)) : "–"}</td>
                    <td className="text-right font-mono font-semibold">{money(c.total)}</td>
                    <td>{pct != null ? <Bar pct={pct} /> : <span className="text-[12px] text-fg-soft">{t("costs.noBudget")}</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>

      {d.sources.length > 0 && (
        <Card title={t("costs.cloudSources")} pad={false} actions={<Link to="/costs?tab=resources" className="text-[12px] text-brand">{t("costs.resources")} →</Link>}>
          <table className="data">
            <thead><tr><th>{t("nav.sources")}</th><th className="text-right">{t("costs.resourceCount")}</th><th className="text-right">{t("costs.perMonth")}</th><th className="text-right">{t("costs.actualYear", { year })}</th></tr></thead>
            <tbody>{d.sources.map((s) => (
              <tr key={s.id}>
                <td><Link to={`/sources/${s.id}`} className="flex items-center gap-2 font-semibold hover:text-brand"><SourceChip kind={s.kind} />{s.name}</Link></td>
                <td className="text-right font-mono">{s.resources}</td>
                <td className="text-right font-mono">{money(s.monthly)}</td>
                <td className="text-right font-mono">{money(s.year_actual)}</td>
              </tr>
            ))}</tbody>
          </table>
          <p className="m-0 border-t border-line px-4 py-2.5 text-[12px] text-fg-soft">{t("costs.listPriceHint")}</p>
        </Card>
      )}
      <BudgetDialog open={budgets} onClose={() => setBudgets(false)} overview={d} money={money} />
    </div>
  );
}

function Bar({ pct }: { pct: number }) {
  const c = pct > 100 ? "var(--color-crit)" : pct > 90 ? "var(--color-warn)" : "var(--color-brand)";
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-sand-2 dark:bg-dark-3"><div className="h-full rounded-full" style={{ width: `${Math.min(100, pct)}%`, background: c }} /></div>
      <span className={cx("w-12 shrink-0 text-right font-mono text-[11.5px]", pct > 100 ? "text-crit" : "text-fg-soft")}>{pct.toFixed(0)} %</span>
    </div>
  );
}

function Kpi({ label, value, hint, tone }: { label: string; value: string; hint?: string; tone?: "crit" }) {
  return (
    <div className="card px-4 py-3">
      <div className="text-[11px] font-semibold uppercase tracking-wider text-fg-soft">{label}</div>
      <div className={cx("mt-1 font-head text-[22px] font-bold", tone === "crit" && "text-crit")}>{value}</div>
      {hint && <div className={cx("text-[11.5px]", tone === "crit" ? "text-crit" : "text-fg-soft")}>{hint}</div>}
    </div>
  );
}

function parseAmount(s: string): number | null {
  const n = Number(s.trim().replace(/\s/g, "").replace(",", "."));
  return s.trim() !== "" && Number.isFinite(n) && n >= 0 ? n : null;
}

function BudgetDialog({ open, onClose, overview, money }: { open: boolean; onClose: () => void; overview: CostOverview; money: MoneyFormat }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const init = () => Object.fromEntries(overview.categories.map((c) => [c.category, { amount: c.budget != null ? String(Math.round(money.shown(c.budget) * 100) / 100) : "", notes: c.budget_notes }]));
  const [rows, setRows] = useState<Record<string, { amount: string; notes: string }>>(init);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [openedFor, setOpenedFor] = useState<number | null>(null);
  if (open && openedFor !== overview.year) { setOpenedFor(overview.year); setRows(init()); }
  if (!open && openedFor !== null) setOpenedFor(null);
  const save = async () => {
    setErr(null);
    const budgets = [];
    for (const c of COST_CATEGORIES) {
      const r = rows[c];
      if (!r || r.amount.trim() === "") continue;
      const v = parseAmount(r.amount);
      if (v == null) { setErr(t("costs.invalidAmount")); return; }
      budgets.push({ category: c, amount: Math.round(money.toNet(v) * 100) / 100, notes: r.notes });
    }
    setBusy(true);
    try {
      await put("/budgets", { year: overview.year, budgets });
      await qc.invalidateQueries({ queryKey: ["costs"] });
      toast.ok(t("common.saved")); onClose();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };
  return (
    <Modal open={open} onClose={onClose} title={t("costs.budgetsFor", { year: overview.year })}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" loading={busy} onClick={save}>{t("common.save")}</Button></>}>
      <div className="grid gap-3">
        <ErrorBox error={err} />
        <p className="m-0 text-[12.5px] text-fg-soft">{t("costs.budgetHint", { mode: money.gross ? t("costs.gross") : t("costs.net"), currency: money.currency })}</p>
        {COST_CATEGORIES.map((c) => (
          <div key={c} className="grid grid-cols-[140px_140px_1fr] items-center gap-3">
            <span className="font-semibold">{t(`costs.categories.${c}`)}</span>
            <input className="input font-mono" inputMode="decimal" placeholder="–" value={rows[c]?.amount ?? ""} onChange={(e) => setRows({ ...rows, [c]: { ...rows[c], amount: e.target.value } })} />
            <input className="input" placeholder={t("costs.notes")} value={rows[c]?.notes ?? ""} onChange={(e) => setRows({ ...rows, [c]: { ...rows[c], notes: e.target.value } })} />
          </div>
        ))}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- items

function Items({ year }: { year: number }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const money = useMoney();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const [cat, setCat] = useState("");
  const [form, setForm] = useState<CostItem | "new" | null>(null);
  const q = useQuery({ queryKey: ["cost-items", year], queryFn: () => get<CostItem[]>(`/cost-items?year=${year}`) });
  const items = (q.data ?? []).filter((i) => !cat || i.category === cat);
  const remove = async (it: CostItem) => {
    if (!(await confirm.ask(t("costs.deleteItem", { name: it.name })))) return;
    try { await del(`/cost-items/${it.id}`); await qc.invalidateQueries({ queryKey: ["cost-items"] }); await qc.invalidateQueries({ queryKey: ["costs"] }); } catch (e) { toast.err(errMsg(e)); }
  };
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <select className="input !w-auto" value={cat} onChange={(e) => setCat(e.target.value)}>
          <option value="">{t("costs.category")}: {t("common.all")}</option>
          {COST_CATEGORIES.map((c) => <option key={c} value={c}>{t(`costs.categories.${c}`)}</option>)}
        </select>
        <div className="flex-1" />
        {can("editor") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setForm("new")}>{t("costs.newItem")}</Button>}
      </div>
      <ErrorBox error={q.error} />
      <div className="card overflow-hidden">
        {q.isLoading ? <Spinner /> : items.length === 0 ? <Empty icon={<Wallet size={34} />}>{t("costs.itemsEmpty")}</Empty> : (
          <div className="overflow-x-auto scroll-thin">
            <table className="data">
              <thead><tr>
                <th>{t("common.name")}</th><th>{t("costs.category")}</th><th>{t("costs.kind")}</th><th className="text-right">{t("costs.amount")}</th>
                <th>{t("costs.period")}</th><th>{t("costs.assets")}</th><th className="text-right">{t("costs.perMonth")}</th><th className="text-right">{t("costs.inYear", { year })}</th>{can("editor") && <th />}
              </tr></thead>
              <tbody>
                {items.map((it) => (
                  <tr key={it.id}>
                    <td className="max-w-[260px]"><div className="truncate font-semibold">{it.name}</div>{it.vendor && <div className="truncate text-[12px] text-fg-soft">{it.vendor}</div>}</td>
                    <td>{t(`costs.categories.${it.category}`)}</td>
                    <td><Badge tone={it.kind === "variable" ? "warn" : "neutral"}>{t(`costs.kinds.${it.kind}`)}</Badge></td>
                    <td className="whitespace-nowrap text-right font-mono">{money(it.amount)} <span className="text-fg-soft">/ {t(`costs.intervals.${it.interval}`)}</span></td>
                    <td className="whitespace-nowrap text-[12.5px] text-fg-soft">{it.start_date}{it.end_date ? ` – ${it.end_date}` : " –"}</td>
                    <td className="max-w-[220px]"><span className="flex flex-wrap gap-1">{it.assets.map((a) => <Link key={a.asset_id} to={`/assets/${a.asset_id}`}><Badge>{a.name}{a.share < 100 ? ` · ${a.share} %` : ""}</Badge></Link>)}</span></td>
                    <td className="text-right font-mono">{it.interval === "once" ? "–" : money(it.monthly)}</td>
                    <td className="text-right font-mono font-semibold">{money(it.year_total)}</td>
                    {can("editor") && <td className="whitespace-nowrap text-right">
                      <button className="rounded-md p-1.5 text-fg-soft hover:text-brand" onClick={() => setForm(it)} aria-label={t("common.edit")}><Pencil size={14} /></button>
                      <button className="rounded-md p-1.5 text-fg-soft hover:text-crit" onClick={() => remove(it)} aria-label={t("common.delete")}><Trash2 size={14} /></button>
                    </td>}
                  </tr>
                ))}
              </tbody>
              <tfoot><tr>
                <td colSpan={6} className="font-semibold">{t("common.total")}</td>
                <td className="text-right font-mono">{money(sum(items.map((i) => i.monthly)))}</td>
                <td className="text-right font-mono font-semibold">{money(sum(items.map((i) => i.year_total)))}</td>
                {can("editor") && <td />}
              </tr></tfoot>
            </table>
          </div>
        )}
      </div>
      <ItemForm key={form === null ? "closed" : form === "new" ? "new" : form.id} open={form !== null} item={form === "new" ? undefined : form ?? undefined} onClose={() => setForm(null)} />
      {confirm.node}
    </>
  );
}

function ItemForm({ open, item, onClose }: { open: boolean; item?: CostItem; onClose: () => void }) {
  const { t } = useTranslation();
  const money = useMoney();
  const qc = useQueryClient();
  const today = new Date().toISOString().slice(0, 10);
  const [f, setF] = useState({
    name: item?.name ?? "", category: item?.category ?? "software", kind: item?.kind ?? "fixed",
    amount: item ? String(money.shown(item.amount)) : "", interval: item?.interval ?? "month",
    start_date: item?.start_date ?? today, end_date: item?.end_date ?? "", vendor: item?.vendor ?? "", notes: item?.notes ?? "",
  });
  const [assets, setAssets] = useState<{ asset_id: string; name?: string; share: number }[]>(item?.assets ?? []);
  const [pick, setPick] = useState<Asset | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const addAsset = (a: Asset | null) => {
    setPick(null);
    if (a && !assets.some((x) => x.asset_id === a.id)) setAssets([...assets, { asset_id: a.id, name: a.name, share: 100 }]);
  };
  const save = async () => {
    setErr(null);
    const amount = parseAmount(f.amount);
    if (amount == null) { setErr(t("costs.invalidAmount")); return; }
    setBusy(true);
    const body = { ...f, amount: Math.round(money.toNet(amount) * 10000) / 10000, end_date: f.end_date || null, assets: assets.map((a) => ({ asset_id: a.asset_id, share: a.share })) };
    try {
      if (item) await put(`/cost-items/${item.id}`, body); else await post("/cost-items", body);
      await qc.invalidateQueries({ queryKey: ["cost-items"] });
      await qc.invalidateQueries({ queryKey: ["costs"] });
      await qc.invalidateQueries({ queryKey: ["asset-costs"] });
      toast.ok(t("common.saved")); onClose();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };
  return (
    <Modal open={open} onClose={onClose} wide title={item ? item.name : t("costs.newItem")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" loading={busy} onClick={save}>{t("common.save")}</Button></>}>
      <div className="grid gap-4">
        <ErrorBox error={err} />
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={t("common.name")}><input className="input" autoFocus value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder={t("costs.namePlaceholder")} /></Field>
          <Field label={t("costs.vendor")}><input className="input" value={f.vendor} onChange={(e) => setF({ ...f, vendor: e.target.value })} /></Field>
          <Field label={t("costs.category")}>
            <select className="input" value={f.category} onChange={(e) => setF({ ...f, category: e.target.value })}>
              {COST_CATEGORIES.map((c) => <option key={c} value={c}>{t(`costs.categories.${c}`)}</option>)}
            </select>
          </Field>
          <Field label={t("costs.kind")} hint={t("costs.kindHint")}>
            <select className="input" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value as "fixed" | "variable" })}>
              <option value="fixed">{t("costs.kinds.fixed")}</option><option value="variable">{t("costs.kinds.variable")}</option>
            </select>
          </Field>
          <Field label={`${t("costs.amount")} (${money.currency}, ${money.gross ? t("costs.gross") : t("costs.net")})`}>
            <input className="input font-mono" inputMode="decimal" value={f.amount} onChange={(e) => setF({ ...f, amount: e.target.value })} placeholder="0,00" />
          </Field>
          <Field label={t("costs.interval")}>
            <select className="input" value={f.interval} onChange={(e) => setF({ ...f, interval: e.target.value })}>
              {COST_INTERVALS.map((i) => <option key={i} value={i}>{t(`costs.intervalsLong.${i}`)}</option>)}
            </select>
          </Field>
          <Field label={f.interval === "once" ? t("costs.date") : t("costs.start")}><input className="input" type="date" value={f.start_date} onChange={(e) => setF({ ...f, start_date: e.target.value })} /></Field>
          {f.interval !== "once" && <Field label={`${t("costs.end")} (${t("common.optional")})`}><input className="input" type="date" value={f.end_date} onChange={(e) => setF({ ...f, end_date: e.target.value })} /></Field>}
        </div>
        <Field label={t("costs.assets")} hint={t("costs.assetsHint")}>
          <div className="grid gap-2">
            {assets.map((a, i) => (
              <div key={a.asset_id} className="flex items-center gap-2">
                <Link to={`/assets/${a.asset_id}`} className="flex-1 truncate font-semibold hover:text-brand">{a.name ?? a.asset_id}</Link>
                <input className="input !w-24 text-right font-mono" type="number" min={1} max={100} value={a.share}
                  onChange={(e) => setAssets(assets.map((x, j) => (j === i ? { ...x, share: Number(e.target.value) } : x)))} />
                <span className="text-fg-soft">%</span>
                <button type="button" className="rounded-md p-1 text-fg-soft hover:text-crit" onClick={() => setAssets(assets.filter((_, j) => j !== i))} aria-label={t("common.delete")}><X size={15} /></button>
              </div>
            ))}
            <AssetPicker value={pick} onChange={addAsset} />
          </div>
        </Field>
        <Field label={t("costs.notes")}><textarea className="input min-h-16" value={f.notes} onChange={(e) => setF({ ...f, notes: e.target.value })} /></Field>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- resources

function Resources() {
  const { t } = useTranslation();
  const money = useMoney();
  const [q, setQ] = useState("");
  const r = useQuery({ queryKey: ["cost-resources"], queryFn: () => get<CostResource[]>("/costs/resources") });
  const rows = useMemo(() => (r.data ?? []).filter((x) => !q || `${x.name} ${x.asset_name ?? ""} ${x.model} ${x.source}`.toLowerCase().includes(q.toLowerCase())), [r.data, q]);
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <input className="input max-w-sm" placeholder={t("common.search")} value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="text-[13px] text-fg-soft">{t("costs.resourcesSum", { n: rows.length, v: money(sum(rows.map((x) => x.monthly))) })}</span>
      </div>
      <ErrorBox error={r.error} />
      <div className="card overflow-hidden">
        {r.isLoading ? <Spinner /> : rows.length === 0 ? <Empty icon={<Wallet size={34} />}>{t("costs.resourcesEmpty")}</Empty> : (
          <div className="overflow-x-auto scroll-thin">
            <table className="data">
              <thead><tr><th>{t("common.name")}</th><th>{t("field.model")}</th><th>{t("nav.sources")}</th><th>{t("costs.parts")}</th><th className="text-right">{t("costs.perMonth")}</th><th className="text-right">{t("costs.accrued")}</th></tr></thead>
              <tbody>{rows.map((x) => (
                <tr key={x.record_id}>
                  <td className="max-w-[260px]">{x.asset_id ? <Link to={`/assets/${x.asset_id}`} className="truncate font-semibold hover:text-brand">{x.asset_name ?? x.name}</Link> : <span className="font-semibold">{x.name}</span>}</td>
                  <td className="text-[12.5px] text-fg-soft">{x.model}</td>
                  <td><span className="flex items-center gap-1.5"><SourceChip kind={x.kind} />{x.source}</span></td>
                  <td className="text-[12px] text-fg-soft">{(x.cost.items ?? []).map((it) => t(`costs.kinds.${it.kind}`, { defaultValue: it.kind })).join(", ")}</td>
                  <td className="whitespace-nowrap text-right font-mono">{money(x.monthly)}{x.cost_override != null && <span title={t("costs.ownPrice")}>*</span>}</td>
                  <td className="whitespace-nowrap text-right font-mono text-fg-soft">{money(x.accrued)}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </div>
      <p className="mt-3 text-[12px] text-fg-soft">{t("costs.listPriceHint")}</p>
    </>
  );
}
