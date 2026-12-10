import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { ArrowDown, ArrowUp, Boxes, Columns3, Download, Plus, Search, Upload, X } from "lucide-react";
import { ASSET_STATUS, ASSET_TYPES, get, type Asset } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, cx } from "../lib/util";
import { useMoney, type MoneyFormat } from "../lib/costs";
import { AssetForm, SiteSelect } from "../components/AssetForm";
import { CsvImport } from "../components/CsvImport";
import { Badge, Button, Empty, ErrorBox, HealthBadge, PageHeader, SourceChip, Spinner, TypeIcon, VulnCounts, PrimaryIPs } from "../components/ui";

const ALL_COLS = ["health", "type", "ip", "os", "site", "owner", "criticality", "vulns", "cost", "sources", "status", "last_seen", "serial", "vendor", "tags", "warranty"] as const;
type Col = (typeof ALL_COLS)[number];
const DEFAULT_COLS: Col[] = ["health", "type", "ip", "os", "site", "owner", "sources", "last_seen"];
const PAGE = 100;

export function AssetsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [cols, setCols] = useState<Col[]>(() => {
    try { const c = JSON.parse(localStorage.getItem("nv.assetCols") ?? "null"); if (Array.isArray(c)) return c.filter((x) => (ALL_COLS as readonly string[]).includes(x)); } catch { /* ignore */ }
    return DEFAULT_COLS;
  });
  const [colMenu, setColMenu] = useState(false);
  const [form, setForm] = useState(false);
  const [imp, setImp] = useState(false);
  const money = useMoney();

  useEffect(() => { localStorage.setItem("nv.assetCols", JSON.stringify(cols)); }, [cols]);
  useEffect(() => {
    const h = setTimeout(() => {
      if ((sp.get("q") ?? "") !== q) { const n = new URLSearchParams(sp); if (q) n.set("q", q); else n.delete("q"); n.delete("offset"); setSp(n, { replace: true }); }
    }, 250);
    return () => clearTimeout(h);
  }, [q, sp, setSp]);

  const params = sp.toString();
  const list = useQuery({
    queryKey: ["assets", params],
    queryFn: () => get<{ total: number; items: Asset[] }>(`/assets?limit=${PAGE}${sp.get("type") ? "" : "&class=infrastructure"}&${params}`),
    placeholderData: keepPreviousData,
  });

  const setParam = (k: string, v: string | null) => {
    const n = new URLSearchParams(sp);
    if (v) n.set(k, v); else n.delete(k);
    n.delete("offset");
    setSp(n);
  };
  const sort = sp.get("sort") ?? "name";
  const dir = sp.get("dir") ?? "asc";
  const toggleSort = (c: string) => {
    const n = new URLSearchParams(sp);
    if (sort === c) n.set("dir", dir === "asc" ? "desc" : "asc"); else { n.set("sort", c); n.set("dir", "asc"); }
    setSp(n);
  };
  const offset = Number(sp.get("offset") ?? 0);
  const filtersActive = ["type", "status", "health", "site", "source", "missing_source", "issue", "finding", "costs", "tag", "prefix", "q"].some((k) => sp.get(k));

  const sortable: Partial<Record<Col | "name", string>> = { health: "health", type: "type", ip: "ip", os: "os", site: "site", owner: "owner", criticality: "criticality", vulns: "vulns", cost: "cost", status: "status", last_seen: "last_seen", warranty: "warranty" };
  const header = (c: Col | "name", label: string) => {
    const s = sortable[c] ?? (c === "name" ? "name" : undefined);
    if (!s) return <th key={c}>{label}</th>;
    return (
      <th key={c}>
        <button className="inline-flex items-center gap-1 uppercase hover:text-fg" onClick={() => toggleSort(s)}>
          {label}{sort === s && (dir === "asc" ? <ArrowUp size={11} /> : <ArrowDown size={11} />)}
        </button>
      </th>
    );
  };
  const colLabel = (c: Col) => c === "ip" ? t("field.primary_ip") : c === "warranty" ? t("field.warranty_end") : c === "vulns" ? t("nav.vulns") : c === "cost" ? t("costs.perMonth") : t(`field.${c}`);

  const chips = useMemo(() => {
    const out: { k: string; label: string }[] = [];
    const issue = sp.get("issue"); if (issue) out.push({ k: "issue", label: t(`dashboard.issue.${issue}`, { defaultValue: issue }) });
    const ms = sp.get("missing_source"); if (ms) out.push({ k: "missing_source", label: t(ms === "checkmk" ? "dashboard.issue.no_monitoring" : "dashboard.issue.no_agent") });
    const finding = sp.get("finding"); if (finding) out.push({ k: "finding", label: t(`dashboard.issue.${finding}`, { defaultValue: finding }) });
    if (sp.get("costs")) out.push({ k: "costs", label: t("costs.withCosts") });
    const tag = sp.get("tag"); if (tag) out.push({ k: "tag", label: "#" + tag });
    const pf = sp.get("prefix"); if (pf) out.push({ k: "prefix", label: t("asset.subnet") });
    return out;
  }, [sp, t]);

  return (
    <>
      <PageHeader kicker={t("assets.kicker")} title={t("assets.title")}
        actions={<>
          <a href="/api/assets/export.csv" className="inline-flex"><Button icon={<Download size={15} />}>{t("common.export")}</Button></a>
          {can("editor") && <Button icon={<Upload size={15} />} onClick={() => setImp(true)}>{t("common.import")}</Button>}
          {can("editor") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setForm(true)}>{t("assets.new")}</Button>}
        </>}>
        {list.data && <div className="mt-1 text-[13px] text-fg-soft">{t("common.items", { n: list.data.total })}</div>}
      </PageHeader>

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[240px] flex-1">
          <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-soft" />
          <input className="input !pl-9" placeholder={t("nav.searchHint")} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <select className="input !w-auto" value={sp.get("type") ?? ""} onChange={(e) => setParam("type", e.target.value)}>
          <option value="">{t("assets.filterType")}: {t("common.all")}</option>
          {ASSET_TYPES.map((x) => <option key={x} value={x}>{t(`assetType.${x}`)}</option>)}
        </select>
        <select className="input !w-auto" value={sp.get("health") ?? ""} onChange={(e) => setParam("health", e.target.value)}>
          <option value="">{t("assets.filterHealth")}: {t("common.all")}</option>
          {["crit", "warn", "unknown", "off", "ok", "none"].map((x) => <option key={x} value={x}>{t(`health.${x}`)}</option>)}
          {!["", "crit", "warn", "unknown", "off", "ok", "none"].includes(sp.get("health") ?? "") && <option value={sp.get("health")!}>{sp.get("health")}</option>}
        </select>
        <select className="input !w-auto" value={sp.get("status") ?? ""} onChange={(e) => setParam("status", e.target.value)}>
          <option value="">{t("assets.filterStatus")}: {t("common.all")}</option>
          {ASSET_STATUS.map((x) => <option key={x} value={x}>{t(`assetStatus.${x}`)}</option>)}
        </select>
        <select className="input !w-auto" value={sp.get("source") ?? ""} onChange={(e) => setParam("source", e.target.value)}>
          <option value="">{t("assets.filterSource")}: {t("common.all")}</option>
          {["proxmox", "vcenter", "checkmk", "wazuh", "rancher", "hetzner"].map((x) => <option key={x} value={x}>{t(`sources.kinds.${x}`)}</option>)}
          <option value="manual">{t("assets.manual")}</option>
        </select>
        <div className="w-[190px]"><SiteSelect value={sp.get("site")} onChange={(v) => setParam("site", v)} /></div>
        <div className="relative">
          <Button icon={<Columns3 size={15} />} onClick={() => setColMenu(!colMenu)}>{t("assets.columns")}</Button>
          {colMenu && (
            <div className="card absolute right-0 z-20 mt-1 w-56 p-2 shadow-xl" onMouseLeave={() => setColMenu(false)}>
              {ALL_COLS.map((c) => (
                <label key={c} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-[13px] hover:bg-brand/8">
                  <input type="checkbox" className="accent-[var(--color-brand)]" checked={cols.includes(c)}
                    onChange={() => setCols(cols.includes(c) ? cols.filter((x) => x !== c) : ALL_COLS.filter((x) => cols.includes(x) || x === c))} />
                  {colLabel(c)}
                </label>
              ))}
            </div>
          )}
        </div>
      </div>
      {(chips.length > 0 || filtersActive) && (
        <div className="mb-3 flex flex-wrap items-center gap-2">
          {chips.map((c) => (
            <button key={c.k} onClick={() => setParam(c.k, null)} className="inline-flex items-center gap-1 rounded-full bg-brand/12 px-2.5 py-1 text-[12px] font-semibold text-brand-deep dark:text-brand-lite">
              {c.label} <X size={12} />
            </button>
          ))}
          {filtersActive && <button className="text-[12px] text-fg-soft hover:text-brand" onClick={() => { setQ(""); setSp(new URLSearchParams()); }}>{t("assets.clearFilters")}</button>}
        </div>
      )}

      <ErrorBox error={list.error} />
      <div className="card overflow-hidden">
        {list.isLoading ? <Spinner /> : list.data && list.data.items.length === 0 ? (
          <Empty icon={<Boxes size={36} />}>{filtersActive ? t("common.noData") : t("assets.empty")}</Empty>
        ) : (
          <div className="overflow-x-auto scroll-thin">
            <table className={cx("data", list.isFetching && "opacity-70")}>
              <thead><tr>{header("name", t("field.name"))}{cols.map((c) => header(c, colLabel(c)))}</tr></thead>
              <tbody>
                {list.data?.items.map((a) => (
                  <tr key={a.id} className="cursor-pointer" onClick={(e) => { if (!(e.target as HTMLElement).closest("a,button")) nav(`/assets/${a.id}`); }}>
                    <td className="max-w-[280px]">
                      <Link to={`/assets/${a.id}`} className="flex items-center gap-2.5 font-semibold hover:text-brand">
                        <TypeIcon type={a.type} className="shrink-0 text-fg-soft" />
                        <span className="truncate">{a.name}</span>
                      </Link>
                      {a.hostname && a.hostname !== a.name && <div className="truncate pl-[26px] text-[12px] text-fg-soft">{a.fqdn || a.hostname}</div>}
                    </td>
                    {cols.map((c) => <td key={c}>{cell(a, c, t, money)}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {list.data && list.data.total > PAGE && (
        <div className="mt-3 flex items-center justify-end gap-2 text-[13px] text-fg-soft">
          {offset + 1}–{Math.min(offset + PAGE, list.data.total)} / {list.data.total}
          <Button size="sm" disabled={offset === 0} onClick={() => setParam("offset", String(Math.max(0, offset - PAGE)) || null)}>{t("common.back")}</Button>
          <Button size="sm" disabled={offset + PAGE >= list.data.total} onClick={() => { const n = new URLSearchParams(sp); n.set("offset", String(offset + PAGE)); setSp(n); }}>{t("common.next")}</Button>
        </div>
      )}

      <AssetForm open={form} onClose={() => setForm(false)} onSaved={(id) => nav(`/assets/${id}`)} />
      <CsvImport open={imp} onClose={() => setImp(false)} endpoint="/assets/import" title={t("assets.importTitle")} hint={t("assets.importHint")} invalidate={["assets", "dashboard"]} />
    </>
  );
}

function cell(a: Asset, c: Col, t: TFunction, money: MoneyFormat) {
  switch (c) {
    case "health": return <HealthBadge h={a.health} />;
    case "type": return <span className="text-fg-soft">{t(`assetType.${a.type}`)}</span>;
    case "ip": return <PrimaryIPs internal={a.primary_internal_ip} external={a.primary_external_ip} />;
    case "os": return <span className="whitespace-nowrap">{[a.os, a.os_version].filter(Boolean).join(" ") || "–"}</span>;
    case "site": return a.site_name ?? <span className="text-fg-soft">–</span>;
    case "owner": return a.owner || <span className="text-fg-soft">–</span>;
    case "criticality": return <Badge tone={a.criticality === "critical" ? "crit" : a.criticality === "high" ? "warn" : "neutral"}>{t(`criticality.${a.criticality}`)}</Badge>;
    case "sources": return <span className="flex flex-wrap gap-1">{a.sources.length ? a.sources.map((s) => <SourceChip key={s} kind={s} />) : <span className="text-[12px] text-fg-soft">{t("rel.manual")}</span>}</span>;
    case "vulns": return <VulnCounts v={a.vulns} />;
    case "cost": return a.cost_monthly == null ? <span className="text-fg-soft">–</span>
      : <span className="whitespace-nowrap font-mono text-[12.5px]" title={a.cost_override != null ? t("costs.ownPrice") : undefined}>{money(a.cost_monthly)}{a.cost_override != null && "*"}</span>;
    case "status": return <Badge tone={a.status === "active" ? "brand" : "neutral"}>{t(`assetStatus.${a.status}`)}</Badge>;
    case "last_seen": return <span className="whitespace-nowrap text-[12.5px] text-fg-soft">{a.last_seen_at ? ago(a.last_seen_at) : "–"}</span>;
    case "serial": return <span className="font-mono text-[12px]">{a.serial || "–"}</span>;
    case "vendor": return [a.vendor, a.model].filter(Boolean).join(" ") || "–";
    case "tags": return <span className="flex flex-wrap gap-1">{a.tags.map((x) => <Link key={x} to={`/assets?tag=${encodeURIComponent(x)}`}><Badge>#{x}</Badge></Link>)}</span>;
    case "warranty": return a.warranty_end ? <span className={cx("text-[12.5px]", new Date(a.warranty_end) < new Date() && "text-crit")}>{a.warranty_end.slice(0, 10)}</span> : "–";
  }
}
