import { useState } from "react";
import { Link } from "react-router";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { CheckCircle2, Clock, Search, ShieldAlert } from "lucide-react";
import { get } from "../lib/api";
import { ago, cx, fmtDate } from "../lib/util";
import { Badge, Card, ErrorBox, VulnCounts } from "./ui";

type ScanState = "findings" | "clean" | "never";
interface ScanItem {
  asset_id: string; name: string; type: string; ips: string[]; scanned_at: string | null;
  vulns: [number, number, number, number]; state: ScanState; stale: boolean; queued: boolean;
}
interface ScanSummary { in_scope: number; scanned: number; findings: number; clean: number; never: number; stale: number; queued: number }
interface ScanResp { summary: ScanSummary; items: ScanItem[]; total: number }

const filters = ["", "findings", "clean", "never", "stale"] as const;

// Systems in the scope of a vulnerability scan source: was each one scanned,
// when, and what did the last complete scan find.
export function ScanStatus({ id }: { id: string }) {
  const { t } = useTranslation();
  const [q, setQ] = useState("");
  const [state, setState] = useState<(typeof filters)[number]>("");
  const res = useQuery({
    queryKey: ["scan-status", id, q, state],
    queryFn: () => get<ScanResp>(`/connectors/${id}/scan-status?q=${encodeURIComponent(q)}&state=${state}`),
    placeholderData: keepPreviousData, refetchInterval: 30_000,
  });
  const s = res.data?.summary;
  const count = (f: (typeof filters)[number]) => !s ? 0 : f === "" ? s.in_scope : f === "findings" ? s.findings : f === "clean" ? s.clean : f === "never" ? s.never : s.stale;

  return (
    <Card title={t("scan.title")} pad={false} actions={
      <div className="relative w-56"><Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-soft" /><input className="input !py-1 !pl-7 text-[12.5px]" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("scan.search")} /></div>
    }>
      <ErrorBox error={res.error} />
      <div className="flex flex-wrap items-center gap-1.5 border-b border-line px-4 py-2.5">
        {filters.map((f) => (
          <button key={f || "all"} onClick={() => setState(f)}
            className={cx("rounded-full border px-2.5 py-0.5 text-[12px] transition-colors", state === f ? "border-brand bg-brand/10 font-semibold text-brand" : "border-line text-fg-soft hover:border-brand")}>
            {t(`scan.filter.${f || "all"}`)} <span className="font-mono">{count(f)}</span>
          </button>
        ))}
        {s && s.queued > 0 && <span className="ml-auto inline-flex items-center gap-1 text-[12px] text-fg-soft"><Clock size={13} />{t("scan.queuedCount", { n: s.queued })}</span>}
      </div>
      <div className="max-h-[560px] overflow-y-auto scroll-thin">
        <table className="data">
          <thead><tr><th>{t("scan.system")}</th><th>{t("common.type")}</th><th>{t("scan.result")}</th><th>{t("scan.lastScan")}</th><th /></tr></thead>
          <tbody>
            {res.data?.items.map((it) => (
              <tr key={it.asset_id}>
                <td>
                  <Link to={`/assets/${it.asset_id}`} className="font-medium hover:text-brand">{it.name}</Link>
                  <div className="font-mono text-[11px] text-fg-soft">{it.ips.slice(0, 3).join(", ")}{it.ips.length > 3 ? " …" : ""}</div>
                </td>
                <td className="text-[12.5px]">{it.type ? t(`assetType.${it.type}`, { defaultValue: it.type }) : "–"}</td>
                <td>
                  {it.state === "findings" && <span className="inline-flex items-center gap-2"><ShieldAlert size={14} className="text-crit" /><VulnCounts v={it.vulns} /></span>}
                  {it.state === "clean" && <span className="inline-flex items-center gap-1.5 text-[12.5px] text-brand"><CheckCircle2 size={14} />{t("scan.clean")}</span>}
                  {it.state === "never" && <span className="text-[12.5px] text-fg-soft">{t("scan.never")}</span>}
                  {it.queued && <Badge className="ml-2">{t("scan.queued")}</Badge>}
                </td>
                <td className="whitespace-nowrap text-[12px]" title={fmtDate(it.scanned_at, true)}>
                  {it.scanned_at
                    ? <span className={it.stale ? "text-warn" : "text-fg-soft"}>{ago(it.scanned_at)}{it.stale && ` · ${t("scan.stale")}`}</span>
                    : <span className="text-fg-soft">–</span>}
                </td>
                <td className="text-right">
                  {it.state === "findings" && <Link to={`/vulnerabilities?asset=${it.asset_id}`} className="whitespace-nowrap text-[12.5px] font-semibold text-brand hover:underline">{t("scan.showFindings")} →</Link>}
                </td>
              </tr>
            ))}
            {res.data && res.data.items.length === 0 && <tr><td colSpan={5} className="text-fg-soft">{s?.in_scope === 0 ? t("scan.emptyScope") : t("common.noData")}</td></tr>}
          </tbody>
        </table>
        {res.data && res.data.total > res.data.items.length && <div className="px-4 py-2 text-[12px] text-fg-soft">{t("scan.more", { shown: res.data.items.length, total: res.data.total })}</div>}
      </div>
    </Card>
  );
}
