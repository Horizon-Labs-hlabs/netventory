import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { EyeOff, Globe, Plus, Search, Star, Trash2 } from "lucide-react";
import { del, get, patch, type IP } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cx, errMsg } from "../lib/util";
import { Badge, Button, Copy, Empty, ErrorBox, PageHeader, SourceChip, Spinner, TypeIcon, toast, useConfirm, IpScopeBadge } from "../components/ui";
import { AsmMark } from "../components/AsmMark";
import { IpDnsCell } from "../components/DnsLinks";
import { AssignIP, HideIP } from "./AssetDetail";

export function AddressesPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [dq, setDq] = useState(q);
  const [reserve, setReserve] = useState(false);
  const [hide, setHide] = useState<IP | null>(null);
  const issue = sp.get("issue") ?? "";
  useEffect(() => { const h = setTimeout(() => setDq(q), 220); return () => clearTimeout(h); }, [q]);
  const list = useQuery({ queryKey: ["ips", issue, dq], queryFn: () => get<IP[]>(`/ips?issue=${issue}&q=${encodeURIComponent(dq)}`) });
  const setIssue = (v: string) => { const n = new URLSearchParams(sp); if (v) n.set("issue", v); else n.delete("issue"); setSp(n); };
  const remove = async (ip: IP) => {
    if (!(await confirm.ask(t("common.confirmDelete")))) return;
    try { await del(`/ips/${ip.id}`); void qc.invalidateQueries({ queryKey: ["ips"] }); } catch (e) { toast.err(errMsg(e)); }
  };
  const refresh = () => void qc.invalidateQueries({ queryKey: ["ips"] });
  const togglePrimary = async (ip: IP, on: boolean) => {
    try { await patch(`/ips/${ip.id}`, { is_primary: on }); toast.ok(t(on ? "asset.primarySet" : "asset.primaryUnset")); refresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const iconBtn = "rounded p-1 text-fg-soft hover:bg-soft";
  return (
    <>
      <PageHeader kicker={t("ipam.kicker")} title={t("ipam.addressesTitle")}
        actions={can("editor") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setReserve(true)}>{t("ipam.reserve")}</Button>} />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[260px] flex-1">
          <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-soft" />
          <input className="input !pl-9" placeholder="IP, DNS, Asset …" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {[["", t("common.all")], ["conflict", t("ipam.issueConflict")], ["orphan", t("ipam.issueOrphan")], ["reserved_addr", t("ipam.issueReserved")]].map(([k, l]) => (
          <button key={k} onClick={() => setIssue(k)} className={cx("rounded-full border px-3 py-1.5 text-[12.5px] font-semibold", issue === k ? "border-brand bg-brand/10 text-brand-deep dark:text-brand-lite" : "border-line hover:border-brand")}>{l}</button>
        ))}
      </div>
      <ErrorBox error={list.error} />
      <div className="card overflow-hidden">
        {list.isLoading ? <Spinner /> : !list.data?.length ? <Empty icon={<Globe size={36} />}>{t("common.noData")}</Empty> : (
          <div className="overflow-x-auto scroll-thin">
            <table className="data">
              <thead><tr><th>IP</th><th>Asset</th><th>{t("field.interface")}</th><th>{t("field.dns_name")}</th><th>{t("common.status")}</th><th>{t("field.sources")}</th><th /></tr></thead>
              <tbody>
                {list.data.map((ip) => (
                  <tr key={ip.id}>
                    <td className="whitespace-nowrap font-mono text-[12.5px]"><Copy text={ip.address} />{ip.asset_id && <IpScopeBadge isPrimary={ip.is_primary} isPublic={ip.public} />}{ip.conflict && <Badge tone="crit" className="ml-2">{t("asset.conflict")}</Badge>}</td>
                    <td>{ip.asset_id ? <Link to={`/assets/${ip.asset_id}`} className="inline-flex items-center gap-2 font-medium hover:text-brand"><TypeIcon type={ip.asset_type ?? "other"} size={14} className="text-fg-soft" />{ip.asset_name}</Link> : <span className="text-fg-soft">{ip.description || "–"}</span>}</td>
                    <td className="text-[12.5px]">{ip.interface ?? "–"}</td>
                    <td><IpDnsCell dnsName={ip.dns_name} names={ip.dns_names} /></td>
                    <td><Badge>{t(`ipam.ipStatus.${ip.status}`)}</Badge></td>
                    <td>{ip.source ? <SourceChip kind={ip.source} /> : <span className="text-[12px] text-fg-soft">{t("rel.manual")}</span>}</td>
                    <td className="whitespace-nowrap text-right"><AsmMark value={ip.address} />{can("editor") && (
                      <div className="inline-flex items-center gap-1">
                        {ip.asset_id && <button className={cx(iconBtn, ip.is_primary ? "text-brand" : "hover:text-brand")}
                          title={ip.is_primary ? t("asset.unsetPrimary") : t("asset.makePrimaryHint", { scope: t(ip.public ? "asset.external" : "asset.internal") })}
                          aria-label={ip.is_primary ? t("asset.unsetPrimary") : t("asset.makePrimary")} aria-pressed={ip.is_primary}
                          onClick={() => togglePrimary(ip, !ip.is_primary)}><Star size={14} fill={ip.is_primary ? "currentColor" : "none"} /></button>}
                        {ip.source && ip.asset_id
                          ? <button className={cx(iconBtn, "hover:text-fg")} title={t("asset.hideIP")} aria-label={t("asset.hideIP")} onClick={() => setHide(ip)}><EyeOff size={14} /></button>
                          : !ip.source && <button className={cx(iconBtn, "hover:text-crit")} title={t("common.delete")} aria-label={t("common.delete")} onClick={() => remove(ip)}><Trash2 size={14} /></button>}
                      </div>
                    )}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {reserve && <AssignIP open onClose={() => setReserve(false)} onDone={() => qc.invalidateQueries({ queryKey: ["ips"] })} />}
      <HideIP address={hide?.address ?? null} assetId={hide?.asset_id ?? ""} onClose={() => setHide(null)} onDone={refresh} />
      {confirm.node}
    </>
  );
}
