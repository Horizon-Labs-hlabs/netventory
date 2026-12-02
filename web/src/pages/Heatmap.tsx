import { useMemo, useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { Grid3x3 } from "lucide-react";
import { get } from "../lib/api";
import { cx } from "../lib/util";
import { Empty, ErrorBox, PageHeader, Spinner } from "../components/ui";

type Tile = {
  prefix_id: string; cidr: string; description: string; site_id: string | null; site_name: string | null; vlan: number | null; purpose: string;
  utilization: number; used: number; assets: number; health: Record<string, number>; vuln_critical: number; vuln_high: number; monitored: number; agents: number; stale: number;
};
type Data = { tiles: Tile[]; has_checkmk: boolean; has_wazuh: boolean };
type Metric = "utilization" | "health" | "vulns" | "monitoring" | "agents" | "stale";

// 0 = good … 1 = bad
function score(tl: Tile, m: Metric): number | null {
  const n = tl.assets;
  switch (m) {
    case "utilization": return tl.prefix_id ? tl.utilization / 100 : null;
    case "health": {
      const h = tl.health;
      if (!n || (h.none ?? 0) === n) return null; // no source reports a status here
      return Math.min(1, ((h.crit ?? 0) * 1 + (h.warn ?? 0) * 0.5 + (h.unknown ?? 0) * 0.3) / n * 1.6);
    }
    case "vulns": return n ? Math.min(1, (tl.vuln_critical * 3 + tl.vuln_high) / Math.max(1, n * 4)) : null;
    case "monitoring": return n ? 1 - tl.monitored / n : null;
    case "agents": return n ? 1 - tl.agents / n : null;
    case "stale": return n ? tl.stale / n : null;
  }
}

// teal → amber → coral
function ramp(v: number): string {
  const stops = [[18, 165, 148], [232, 163, 23], [255, 106, 77]];
  const x = Math.max(0, Math.min(1, v)) * 2;
  const i = Math.min(1, Math.floor(x));
  const f = x - i;
  const c = stops[i].map((s, k) => Math.round(s + (stops[i + 1][k] - s) * f));
  return `rgb(${c.join(",")})`;
}

function value(tl: Tile, m: Metric, t: TFunction): string {
  switch (m) {
    case "utilization": return tl.prefix_id ? `${tl.utilization.toFixed(0)} %` : "–";
    case "health": return (tl.health.none ?? 0) === tl.assets ? t("health.none") : `${(tl.health.crit ?? 0) + (tl.health.warn ?? 0)}/${tl.assets - (tl.health.none ?? 0)}`;
    case "vulns": return `${tl.vuln_critical} C · ${tl.vuln_high} H`;
    case "monitoring": return `${tl.monitored}/${tl.assets}`;
    case "agents": return `${tl.agents}/${tl.assets}`;
    case "stale": return `${tl.stale}/${tl.assets}`;
  }
}

export function HeatmapPage() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: ["heatmap"], queryFn: () => get<Data>("/heatmap"), refetchInterval: 120_000 });
  const [metric, setMetric] = useState<Metric>("health");
  const metrics: [Metric, string][] = useMemo(() => {
    const m: [Metric, string][] = [["health", t("heatmap.health")], ["utilization", t("heatmap.utilization")]];
    if (q.data?.has_wazuh) m.push(["vulns", t("heatmap.vulns")], ["agents", t("heatmap.agents")]);
    if (q.data?.has_checkmk) m.push(["monitoring", t("heatmap.monitoring")]);
    m.push(["stale", t("heatmap.stale")]);
    return m;
  }, [q.data, t]);

  const groups = useMemo(() => {
    const g = new Map<string, { name: string; tiles: Tile[] }>();
    for (const tl of q.data?.tiles ?? []) {
      const k = tl.prefix_id ? tl.site_id ?? "" : "~";
      const name = tl.prefix_id ? tl.site_name ?? t("heatmap.noSite") : t("heatmap.unaddressed");
      if (!g.has(k)) g.set(k, { name, tiles: [] });
      g.get(k)!.tiles.push(tl);
    }
    return [...g.entries()].sort(([a, x], [b, y]) => (a === "~" ? 1 : b === "~" ? -1 : a === "" ? 1 : b === "" ? -1 : x.name.localeCompare(y.name))).map(([, v]) => v);
  }, [q.data, t]);

  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;

  return (
    <>
      <PageHeader kicker={t("heatmap.kicker")} title={t("heatmap.title")}
        actions={
          <div className="flex flex-wrap rounded-[9px] border border-line bg-surface p-0.5">
            {metrics.map(([k, l]) => (
              <button key={k} onClick={() => setMetric(k)} className={cx("rounded-[7px] px-2.5 py-1 font-head text-[11.5px] font-bold", metric === k ? "bg-brand text-white" : "text-fg-soft hover:text-fg")}>{l}</button>
            ))}
          </div>
        } />
      <div className="mb-5 flex items-center gap-3 text-[11.5px] text-fg-soft">
        {t("heatmap.low")}
        <span className="h-2 w-40 rounded-full" style={{ background: `linear-gradient(90deg, ${ramp(0)}, ${ramp(0.5)}, ${ramp(1)})` }} />
        {t("heatmap.high")}
      </div>
      {groups.length === 0 ? <div className="card"><Empty icon={<Grid3x3 size={36} />}>{t("heatmap.empty")}</Empty></div> : (
        <div className="flex flex-col gap-6">
          {groups.map((g) => (
            <section key={g.name}>
              <h2 className="kicker mb-2.5 text-fg-soft">{g.name}</h2>
              <div className="grid grid-cols-[repeat(auto-fill,minmax(170px,1fr))] gap-2.5">
                {g.tiles.map((tl) => {
                  const s = score(tl, metric);
                  const bg = s === null ? undefined : ramp(s);
                  const to = tl.prefix_id ? `/ipam/prefixes/${tl.prefix_id}` : "/ipam/addresses?issue=orphan";
                  const assetsTo = tl.prefix_id ? `/assets?prefix=${tl.prefix_id}` : undefined;
                  return (
                    <Link key={tl.prefix_id || "none"} to={metric === "utilization" || !assetsTo ? to : assetsTo}
                      className={cx("group relative overflow-hidden rounded-xl border p-3 transition-transform hover:-translate-y-0.5", s === null ? "border-dashed border-line" : "border-transparent text-white")}
                      style={bg ? { background: bg } : undefined}
                      title={`${tl.cidr || t("heatmap.unaddressed")} · ${tl.description}`}>
                      <div className="font-mono text-[12.5px] font-semibold">{tl.cidr || "∅"}</div>
                      <div className={cx("truncate text-[11.5px]", s === null ? "text-fg-soft" : "text-white/85")}>
                        {[tl.vlan != null && `VLAN ${tl.vlan}`, tl.description].filter(Boolean).join(" · ") || " "}
                      </div>
                      <div className="mt-3 flex items-end justify-between">
                        <span className="font-head text-[17px] font-extrabold leading-none">{value(tl, metric, t)}</span>
                        <span className={cx("text-[11px]", s === null ? "text-fg-soft" : "text-white/85")}>{t("heatmap.assets", { n: tl.assets })}</span>
                      </div>
                    </Link>
                  );
                })}
              </div>
            </section>
          ))}
        </div>
      )}
    </>
  );
}
