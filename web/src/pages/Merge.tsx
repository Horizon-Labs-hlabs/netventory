import { useState } from "react";
import { Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AlertTriangle, ArrowLeft, ArrowRight, Ban, CheckCircle2, Clock } from "lucide-react";
import { get, post, type Asset } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cx, errMsg } from "../lib/util";
import { Badge, Button, Empty, ErrorBox, HealthBadge, PageHeader, SourceChip, Spinner, TypeIcon, toast } from "../components/ui";

type Cand = { id: string; score: number; reasons: string[] | null; conflict: boolean; status: string; created_at: string; asset_a: string; asset_b: string; a: Asset; b: Asset };
const FIELDS = ["type", "hostname", "fqdn", "serial", "vendor", "model", "os", "os_version", "primary_ip", "site_name", "owner"] as const;

export function MergePage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [status, setStatus] = useState<"open" | "deferred" | "rejected">("open");
  const q = useQuery({ queryKey: ["candidates", status], queryFn: () => get<Cand[]>(`/merge-candidates?status=${status}`) });
  const [busy, setBusy] = useState<string | null>(null);

  const decide = async (c: Cand, action: "merge" | "reject" | "defer", keep?: string) => {
    setBusy(c.id + action + (keep ?? ""));
    try {
      await post(`/merge-candidates/${c.id}`, { action, keep });
      toast.ok("✓");
      await qc.invalidateQueries({ queryKey: ["candidates"] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      void qc.invalidateQueries({ queryKey: ["assets"] });
    } catch (e) { toast.err(errMsg(e)); } finally { setBusy(null); }
  };

  const val = (a: Asset, f: (typeof FIELDS)[number]) => {
    const v = (a as unknown as Record<string, unknown>)[f];
    if (f === "type") return t(`assetType.${a.type}`);
    return v ? String(v) : "";
  };

  return (
    <>
      <PageHeader kicker={t("merge.kicker")} title={t("merge.title")}
        actions={
          <div className="flex rounded-[9px] border border-line bg-surface p-0.5">
            {(["open", "deferred", "rejected"] as const).map((s) => (
              <button key={s} onClick={() => setStatus(s)} className={cx("rounded-[7px] px-2.5 py-1 font-head text-[11.5px] font-bold", status === s ? "bg-brand text-white" : "text-fg-soft hover:text-fg")}>
                {s === "open" ? t("merge.merge") : s === "deferred" ? t("merge.later") : t("merge.reject")}
              </button>
            ))}
          </div>
        }>
        <p className="mb-0 mt-1 text-[13px] text-fg-soft">{t("merge.hint")}</p>
      </PageHeader>
      <ErrorBox error={q.error} />
      {q.isLoading ? <Spinner /> : !q.data?.length ? (
        <div className="card"><Empty icon={<CheckCircle2 size={36} />}>{t("merge.empty")}</Empty></div>
      ) : (
        <div className="flex flex-col gap-5">
          {q.data.map((c) => (
            <section key={c.id} className={cx("card overflow-hidden", c.conflict && "border-crit/50")}>
              <header className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3">
                <span className={cx("rounded-full px-2.5 py-0.5 font-head text-[12px] font-extrabold", c.score >= 80 ? "bg-brand/14 text-brand-deep dark:text-brand-lite" : "bg-warn/15 text-[#9a6a00] dark:text-warn")}>
                  {t("merge.score")} {c.score} %
                </span>
                {(c.reasons ?? []).map((r) => <Badge key={r} tone={r === "serial_conflict" ? "crit" : "neutral"}>{t(`merge.reasons.${r}`, { defaultValue: r })}</Badge>)}
                {c.conflict && <span className="inline-flex items-center gap-1 text-[12.5px] font-semibold text-crit"><AlertTriangle size={14} /> {t("merge.conflict")}</span>}
              </header>
              <div className="overflow-x-auto scroll-thin">
                <table className="data">
                  <thead>
                    <tr>
                      <th className="w-[150px]" />
                      {[c.a, c.b].map((a) => (
                        <th key={a.id} className="!normal-case !tracking-normal">
                          <Link to={`/assets/${a.id}`} className="inline-flex items-center gap-2 font-head text-[14px] font-bold text-fg hover:text-brand"><TypeIcon type={a.type} />{a.name}</Link>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5">{a.sources.map((s) => <SourceChip key={s} kind={s} />)}<HealthBadge h={a.health} /></div>
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {FIELDS.map((f) => {
                      const x = val(c.a, f), y = val(c.b, f);
                      if (!x && !y) return null;
                      const same = x.toLowerCase() === y.toLowerCase();
                      return (
                        <tr key={f}>
                          <td className="text-[12.5px] text-fg-soft">{f === "primary_ip" ? t("field.primary_ip") : f === "site_name" ? t("field.site") : t(`field.${f}`)}</td>
                          {[x, y].map((v, i) => (
                            <td key={i} className={cx("text-[13px]", ["serial", "primary_ip", "fqdn"].includes(f) && "font-mono text-[12.5px]", same ? "text-brand-deep dark:text-brand-lite" : v && "text-[#9a6a00] dark:text-warn")}>
                              {v || <span className="text-fg-soft">–</span>}
                            </td>
                          ))}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              {can("editor") && (
                <footer className="flex flex-wrap items-center gap-2 border-t border-line px-5 py-3">
                  <Button variant="primary" icon={<ArrowLeft size={14} />} loading={busy === c.id + "merge" + c.a.id} onClick={() => decide(c, "merge", c.a.id)}>{t("merge.keepLeft")}</Button>
                  <Button variant="primary" icon={<ArrowRight size={14} />} loading={busy === c.id + "merge" + c.b.id} onClick={() => decide(c, "merge", c.b.id)}>{t("merge.keepRight")}</Button>
                  <span className="flex-1" />
                  {status !== "deferred" && <Button icon={<Clock size={14} />} onClick={() => decide(c, "defer")}>{t("merge.later")}</Button>}
                  {status !== "rejected" && <Button variant="danger" icon={<Ban size={14} />} onClick={() => decide(c, "reject")}>{t("merge.reject")}</Button>}
                </footer>
              )}
            </section>
          ))}
        </div>
      )}
    </>
  );
}
