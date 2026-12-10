import { useState } from "react";
import { Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Pencil, Wallet } from "lucide-react";
import { get, put, type AssetCosts } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useMoney } from "../lib/costs";
import { cx, errMsg, fmtDate } from "../lib/util";
import { Badge, Button, Card, Empty, ErrorBox, Field, Modal, SourceChip, Spinner, toast } from "./ui";

export function AssetCostsTab({ assetId }: { assetId: string }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const money = useMoney();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["asset-costs", assetId], queryFn: () => get<AssetCosts>(`/assets/${assetId}/costs`) });
  const [edit, setEdit] = useState(false);
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const c = q.data!;
  const empty = c.monthly == null && c.records.length === 0 && c.items.length === 0;
  const maxMonth = Math.max(...c.months.map((m) => m.amount), 0.01);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["asset-costs", assetId] });
    void qc.invalidateQueries({ queryKey: ["asset", assetId] });
    void qc.invalidateQueries({ queryKey: ["assets"] });
  };

  return (
    <div className="grid gap-5">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi label={t("costs.perMonth")} value={money(c.monthly)} hint={money.gross ? t("costs.gross") : t("costs.net")} />
        <Kpi label={t("costs.listPrice")} value={money(c.source_monthly)} hint={c.records.length ? t("costs.fromSources", { n: c.records.length }) : undefined} />
        <Kpi label={t("costs.ownPrice")} value={c.cost_override != null ? money(c.cost_override) : "–"}
          action={can("editor") && <button className="text-fg-soft hover:text-brand" onClick={() => setEdit(true)} aria-label={t("common.edit")}><Pencil size={13} /></button>} />
        <Kpi label={t("costs.accrued")} value={money(c.accrued)} hint={c.months.some((m) => m.estimated) ? t("costs.partlyEstimated") : undefined} />
      </div>
      {empty ? <div className="card"><Empty icon={<Wallet size={32} />}>{t("costs.assetEmpty")}</Empty></div> : <>
        {c.records.length > 0 && (
          <Card title={t("costs.breakdown")} pad={false}>
            <table className="data">
              <thead><tr><th>{t("costs.part")}</th><th>{t("common.details")}</th><th className="text-right">{t("costs.perMonth")}</th></tr></thead>
              <tbody>
                {c.records.flatMap((r) => (r.cost.items ?? []).map((it, i) => (
                  <tr key={r.record_id + i}>
                    <td><span className="flex items-center gap-2"><SourceChip kind={r.kind} />{t(`costs.kinds.${it.kind}`, { defaultValue: it.kind })}</span></td>
                    <td className="font-mono text-[12px] text-fg-soft">{it.detail ?? ""}{c.records.length > 1 ? ` · ${r.name}` : ""}</td>
                    <td className="text-right font-mono">{money(it.monthly_net)}</td>
                  </tr>
                )))}
              </tbody>
            </table>
            <p className="m-0 border-t border-line px-4 py-2.5 text-[12px] text-fg-soft">{t("costs.listPriceHint")}</p>
          </Card>
        )}
        {c.months.length > 0 && (
          <Card title={t("costs.history")}>
            <div className="grid gap-1.5">
              {c.months.slice(0, 12).map((m) => (
                <div key={m.month} className="grid grid-cols-[70px_1fr_100px] items-center gap-3 text-[12.5px]">
                  <span className="font-mono text-fg-soft">{m.month}</span>
                  <div className="h-2 overflow-hidden rounded-full bg-sand-2 dark:bg-dark-3">
                    <div className={cx("h-full rounded-full", m.estimated ? "bg-brand/40" : "bg-brand")} style={{ width: `${(m.amount / maxMonth) * 100}%` }} />
                  </div>
                  <span className="text-right font-mono">{money(m.amount)}{m.estimated && <span className="text-fg-soft" title={t("costs.estimated")}>*</span>}</span>
                </div>
              ))}
            </div>
            {c.months.some((m) => m.estimated) && <p className="mb-0 mt-3 text-[12px] text-fg-soft">* {t("costs.estimatedHint")}</p>}
          </Card>
        )}
        <Card title={t("costs.assignedItems")} actions={<Link to="/costs?tab=items" className="text-[12px] text-brand">{t("costs.title")} →</Link>} pad={c.items.length === 0}>
          {c.items.length === 0 ? <p className="m-0 text-[13px] text-fg-soft">{t("costs.noAssignedItems")}</p> : (
            <table className="data">
              <thead><tr><th>{t("common.name")}</th><th>{t("costs.category")}</th><th>{t("costs.amount")}</th><th>{t("costs.share")}</th><th className="text-right">{t("costs.perMonth")}</th></tr></thead>
              <tbody>{c.items.map((it) => (
                <tr key={it.id} className={cx(!it.running && "opacity-60")}>
                  <td>{it.name}{!it.running && <Badge className="ml-2">{t("costs.notRunning")}</Badge>}</td>
                  <td>{t(`costs.categories.${it.category}`)}</td>
                  <td className="font-mono">{money(it.amount)} / {t(`costs.intervals.${it.interval}`)}</td>
                  <td className="font-mono">{it.share} %</td>
                  <td className="text-right font-mono">{it.interval === "once" ? `${fmtDate(it.start_date)}` : money(it.monthly)}</td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </Card>
      </>}
      <OverrideDialog open={edit} onClose={() => setEdit(false)} assetId={assetId} current={c.cost_override} listPrice={c.source_monthly} onSaved={refresh} />
    </div>
  );
}

function Kpi({ label, value, hint, action }: { label: string; value: string; hint?: string; action?: React.ReactNode }) {
  return (
    <div className="card px-4 py-3">
      <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-fg-soft">{label}{action}</div>
      <div className="mt-1 font-head text-[20px] font-bold">{value}</div>
      {hint && <div className="text-[11.5px] text-fg-soft">{hint}</div>}
    </div>
  );
}

function OverrideDialog({ open, onClose, assetId, current, listPrice, onSaved }: {
  open: boolean; onClose: () => void; assetId: string; current: number | null; listPrice: number | null; onSaved: () => void;
}) {
  const { t } = useTranslation();
  const money = useMoney();
  const [v, setV] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const save = async (value: number | null) => {
    setErr(null); setBusy(true);
    try {
      await put(`/assets/${assetId}/cost-override`, { cost_override: value });
      toast.ok(t("common.saved")); onSaved(); onClose();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };
  const parsed = Number(v.replace(",", "."));
  return (
    <Modal open={open} onClose={onClose} title={t("costs.ownPrice")}
      footer={<>
        {current != null && <Button onClick={() => save(null)} loading={busy}>{t("costs.useListPrice")}</Button>}
        <Button onClick={onClose}>{t("common.cancel")}</Button>
        <Button variant="primary" loading={busy} disabled={v.trim() === "" || !Number.isFinite(parsed) || parsed < 0} onClick={() => save(money.toNet(parsed))}>{t("common.save")}</Button>
      </>}>
      <div className="grid gap-3">
        <ErrorBox error={err} />
        <p className="m-0 text-[13px] text-fg-soft">{t("costs.ownPriceHint", { list: money(listPrice) })}</p>
        <Field label={`${t("costs.perMonth")} (${money.currency}, ${money.gross ? t("costs.gross") : t("costs.net")})`}>
          <input className="input font-mono" inputMode="decimal" autoFocus placeholder={current != null ? String(money.shown(current)) : ""} value={v} onChange={(e) => setV(e.target.value)} />
        </Field>
      </div>
    </Modal>
  );
}
