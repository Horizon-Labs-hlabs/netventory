import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AppWindow, ArrowDown, ArrowUp, ExternalLink, Plus, Search } from "lucide-react";
import { get, type Asset } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cx } from "../lib/util";
import { AssetForm } from "../components/AssetForm";
import { Badge, Button, Empty, ErrorBox, HealthBadge, PageHeader, SourceChip, Spinner, TypeIcon, VulnCounts } from "../components/ui";

const PAGE = 200;

export function ApplicationsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [form, setForm] = useState(false);
  useEffect(() => {
    const h = setTimeout(() => {
      if ((sp.get("q") ?? "") !== q) { const n = new URLSearchParams(sp); if (q) n.set("q", q); else n.delete("q"); setSp(n, { replace: true }); }
    }, 250);
    return () => clearTimeout(h);
  }, [q, sp, setSp]);

  const params = sp.toString();
  const list = useQuery({
    queryKey: ["assets", "apps", params],
    queryFn: () => get<{ total: number; items: Asset[] }>(`/assets?class=application&limit=${PAGE}&${params}`),
    placeholderData: keepPreviousData,
  });
  // Environments for the filter come from the unfiltered list.
  const envs = useQuery({
    queryKey: ["assets", "apps", "envs"],
    queryFn: () => get<{ items: Asset[] }>(`/assets?class=application&limit=1000`),
    select: (d) => [...new Set(d.items.map((a) => a.environment).filter(Boolean))].sort(),
  });
  const setParam = (k: string, v: string | null) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n); };
  const sort = sp.get("sort") ?? "name";
  const dir = sp.get("dir") ?? "asc";
  const toggleSort = (c: string) => {
    const n = new URLSearchParams(sp);
    if (sort === c) n.set("dir", dir === "asc" ? "desc" : "asc"); else { n.set("sort", c); n.set("dir", c === "vulns" ? "desc" : "asc"); }
    setSp(n);
  };
  const th = (c: string | null, label: string) => !c ? <th>{label}</th> : (
    <th><button className="inline-flex items-center gap-1 uppercase hover:text-fg" onClick={() => toggleSort(c)}>
      {label}{sort === c && (dir === "asc" ? <ArrowUp size={11} /> : <ArrowDown size={11} />)}
    </button></th>
  );

  return (
    <>
      <PageHeader kicker={t("apps.kicker")} title={t("apps.title")}
        actions={can("editor") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setForm(true)}>{t("apps.new")}</Button>}>
        <div className="mt-1 max-w-2xl text-[13px] text-fg-soft">{t("apps.hint")}</div>
      </PageHeader>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[240px] flex-1">
          <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-soft" />
          <input className="input !pl-9" placeholder={t("apps.search")} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <select className="input !w-auto" value={sp.get("environment") ?? ""} onChange={(e) => setParam("environment", e.target.value)}>
          <option value="">{t("field.environment")}: {t("common.all")}</option>
          {envs.data?.map((x) => <option key={x} value={x}>{x}</option>)}
        </select>
        <select className="input !w-auto" value={sp.get("health") ?? ""} onChange={(e) => setParam("health", e.target.value)}>
          <option value="">{t("assets.filterHealth")}: {t("common.all")}</option>
          {["crit", "warn", "unknown", "off", "ok", "none"].map((x) => <option key={x} value={x}>{t(`health.${x}`)}</option>)}
        </select>
        <select className="input !w-auto" value={sp.get("vulns") ?? ""} onChange={(e) => setParam("vulns", e.target.value)}>
          <option value="">{t("nav.vulns")}: {t("common.all")}</option>
          <option value="any">{t("apps.withVulns")}</option>
          <option value="critical">{t("vuln.sev.critical")}</option>
          <option value="high">{t("vuln.sev.high")}</option>
        </select>
      </div>
      <ErrorBox error={list.error} />
      <div className="card overflow-hidden">
        {list.isLoading ? <Spinner /> : !list.data?.items.length ? (
          <Empty icon={<AppWindow size={36} />}>{params ? t("common.noData") : t("apps.empty")}</Empty>
        ) : (
          <div className="overflow-x-auto scroll-thin">
            <table className={cx("data", list.isFetching && "opacity-70")}>
              <thead><tr>
                {th("name", t("field.name"))}{th("health", t("field.health"))}{th("environment", t("field.environment"))}{th(null, t("field.url"))}
                {th("owner", t("field.owner"))}{th("criticality", t("field.criticality"))}{th("vulns", t("nav.vulns"))}{th(null, t("field.sources"))}
              </tr></thead>
              <tbody>
                {list.data.items.map((a) => (
                  <tr key={a.id} className="cursor-pointer" onClick={(e) => { if (!(e.target as HTMLElement).closest("a,button")) nav(`/assets/${a.id}`); }}>
                    <td className="max-w-[280px]">
                      <Link to={`/assets/${a.id}`} className="flex items-center gap-2.5 font-semibold hover:text-brand">
                        <TypeIcon type={a.type} className="shrink-0 text-fg-soft" /><span className="truncate">{a.name}</span>
                      </Link>
                    </td>
                    <td><HealthBadge h={a.health} /></td>
                    <td>{a.environment ? <Badge>{a.environment}</Badge> : <span className="text-fg-soft">–</span>}</td>
                    <td className="max-w-[260px]">{a.url ? (
                      <a href={a.url} target="_blank" rel="noopener noreferrer" className="inline-flex max-w-full items-center gap-1 truncate text-[12.5px] hover:text-brand">
                        <span className="truncate">{a.url.replace(/^https?:\/\//, "")}</span><ExternalLink size={11} className="shrink-0" />
                      </a>
                    ) : <span className="text-fg-soft">–</span>}</td>
                    <td>{a.owner || <span className="text-fg-soft">–</span>}</td>
                    <td><Badge tone={a.criticality === "critical" ? "crit" : a.criticality === "high" ? "warn" : "neutral"}>{t(`criticality.${a.criticality}`)}</Badge></td>
                    <td><VulnCounts v={a.vulns} /></td>
                    <td><span className="flex flex-wrap gap-1">{a.sources.length ? a.sources.map((s) => <SourceChip key={s} kind={s} />) : <span className="text-[12px] text-fg-soft">{t("rel.manual")}</span>}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <AssetForm open={form} onClose={() => setForm(false)} defaultType="application" onSaved={(id) => nav(`/assets/${id}`)} />
    </>
  );
}
