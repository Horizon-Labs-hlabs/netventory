import { useMemo, useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ChevronDown, ChevronRight, Network, Plus, Search, Upload } from "lucide-react";
import { get, type Prefix, type Settings } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cx } from "../lib/util";
import { CsvImport } from "../components/CsvImport";
import { PrefixForm } from "../components/PrefixForm";
import { Badge, Button, Empty, ErrorBox, PageHeader, Spinner, UtilBar } from "../components/ui";

export function PrefixesPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["prefixes"], queryFn: () => get<Prefix[]>("/prefixes") });
  const settings = useQuery({ queryKey: ["settings"], queryFn: () => get<Settings>("/settings"), staleTime: 300_000 });
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState("");
  const [form, setForm] = useState(false);
  const [imp, setImp] = useState(false);

  const rows = useMemo(() => {
    const all = q.data ?? [];
    if (filter.trim()) {
      const f = filter.trim().toLowerCase();
      return all.filter((p) => p.cidr.includes(f) || p.description.toLowerCase().includes(f) || (p.vlan_name ?? "").toLowerCase().includes(f) || String(p.vlan_vid ?? "") === f || (p.site_name ?? "").toLowerCase().includes(f));
    }
    const byId = new Map(all.map((p) => [p.id, p]));
    return all.filter((p) => { for (let pid = p.parent_id; pid; pid = byId.get(pid)?.parent_id ?? "") if (collapsed.has(pid)) return false; return true; });
  }, [q.data, collapsed, filter]);

  const toggle = (id: string) => setCollapsed((c) => { const n = new Set(c); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const warn = settings.data?.utilization_warn ?? 85;

  return (
    <>
      <PageHeader kicker={t("ipam.kicker")} title={t("ipam.title")}
        actions={can("editor") && <>
          <Button icon={<Upload size={15} />} onClick={() => setImp(true)}>{t("common.import")}</Button>
          <Button variant="primary" icon={<Plus size={15} />} onClick={() => setForm(true)}>{t("ipam.newPrefix")}</Button>
        </>} />
      <div className="relative mb-4 max-w-md">
        <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-soft" />
        <input className="input !pl-9" placeholder={`${t("ipam.cidr")}, VLAN, ${t("common.site")} …`} value={filter} onChange={(e) => setFilter(e.target.value)} />
      </div>
      <ErrorBox error={q.error} />
      <div className="card overflow-hidden">
        {q.isLoading ? <Spinner /> : rows.length === 0 ? <Empty icon={<Network size={36} />}>{filter ? t("common.noData") : t("ipam.empty")}</Empty> : (
          <div className="overflow-x-auto scroll-thin">
            <table className="data">
              <thead><tr><th>{t("ipam.cidr")}</th><th>{t("common.description")}</th><th>{t("common.vlan")}</th><th>{t("common.site")}</th><th>{t("ipam.purpose")}</th><th className="w-[220px]">{t("ipam.utilization")}</th><th className="text-right">{t("ipam.used")}</th></tr></thead>
              <tbody>
                {rows.map((p) => (
                  <tr key={p.id}>
                    <td className="whitespace-nowrap">
                      <div className="flex items-center gap-1" style={{ paddingLeft: filter ? 0 : p.depth * 20 }}>
                        {p.children > 0 && !filter ? (
                          <button className="rounded p-0.5 text-fg-soft hover:text-brand" onClick={() => toggle(p.id)}>{collapsed.has(p.id) ? <ChevronRight size={14} /> : <ChevronDown size={14} />}</button>
                        ) : <span className="inline-block w-[18px]" />}
                        <Link to={`/ipam/prefixes/${p.id}`} className={cx("font-mono text-[13px] hover:text-brand", p.depth === 0 ? "font-bold" : "font-semibold")}>{p.cidr}</Link>
                        {p.vrf_name && <Badge className="ml-1">{p.vrf_name}</Badge>}
                        {p.is_pool && <Badge className="ml-1">{t("ipam.pool")}</Badge>}
                      </div>
                    </td>
                    <td className="max-w-[300px] truncate">{p.description || <span className="text-fg-soft">–</span>}</td>
                    <td className="whitespace-nowrap text-[12.5px]">{p.vlan_vid != null ? <><b>{p.vlan_vid}</b> <span className="text-fg-soft">{p.vlan_name}</span></> : "–"}</td>
                    <td className="text-[12.5px]">{p.site_name ?? "–"}</td>
                    <td className="text-[12.5px]">{p.purpose ? t(`ipam.purposes.${p.purpose}`) : "–"}</td>
                    <td><UtilBar pct={p.utilization} warn={warn} /></td>
                    <td className="whitespace-nowrap text-right font-mono text-[12px] text-fg-soft">{p.used} / {p.usable}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <PrefixForm open={form} onClose={() => setForm(false)} />
      <CsvImport open={imp} onClose={() => setImp(false)} endpoint="/prefixes/import" title={t("ipam.importPrefixes")} hint={t("ipam.importHint")} invalidate={["prefixes", "dashboard"]} />
    </>
  );
}
