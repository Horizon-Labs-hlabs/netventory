import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AppWindow, AtSign, Network } from "lucide-react";
import { get, type DNSRecord } from "../lib/api";
import { Badge, Card, TypeIcon } from "./ui";

const resolveTone = { ok: "brand", mismatch: "crit", nxdomain: "crit", error: "warn" } as const;
const serviceTone = { up: "brand", warn: "warn", down: "crit", skipped: "neutral" } as const;

/** DNS column of IP lists: the manually entered name plus the names from the DNS inventory. */
export function IpDnsCell({ dnsName, names }: { dnsName: string; names: string[] | null }) {
  const list = names ?? [];
  if (!dnsName && list.length === 0) return <span className="text-fg-soft">–</span>;
  return (
    <span className="flex flex-col gap-0.5 text-[12.5px]">
      {dnsName && !list.includes(dnsName.toLowerCase().replace(/\.$/, "")) && <span>{dnsName}</span>}
      {list.map((n) => (
        <Link key={n} to={`/dns?q=${encodeURIComponent(n)}`} className="inline-flex items-center gap-1 font-mono text-[12px] hover:text-brand">
          <AtSign size={11} className="shrink-0 text-fg-soft" />{n}
        </Link>
      ))}
    </span>
  );
}

/** What a DNS record is linked to: application, asset, subnet – with how the link was found. */
export function DnsLinkCell({ r }: { r: DNSRecord }) {
  const { t } = useTranslation();
  const how = (k: string | null) => (k ? t(`dns.link.${k}`) : "");
  if (!r.app_id && !r.asset_id && !r.prefix_id) {
    return <span className="text-[12px] text-fg-soft">{r.target_ip ? t("dns.noLink") : "–"}</span>;
  }
  return (
    <span className="flex flex-col gap-0.5 text-[12.5px]">
      {r.app_id && (
        <Link to={`/assets/${r.app_id}`} title={how(r.app_link)} className="inline-flex items-center gap-1.5 font-medium hover:text-brand">
          <AppWindow size={14} className="shrink-0 text-fg-soft" /><span className="truncate">{r.app_name}</span>
          {r.app_link === "manual" && <Badge>{t("dns.link.manualShort")}</Badge>}
        </Link>
      )}
      {r.asset_id && (
        <Link to={`/assets/${r.asset_id}`} title={how(r.asset_link)} className="inline-flex items-center gap-1.5 hover:text-brand">
          <TypeIcon type={r.asset_type ?? "other"} size={14} className="shrink-0 text-fg-soft" /><span className="truncate">{r.asset_name}</span>
          {r.asset_link === "manual" && <Badge>{t("dns.link.manualShort")}</Badge>}
        </Link>
      )}
      {r.prefix_id && (
        <Link to={`/ipam/prefixes/${r.prefix_id}`} title={t("dns.link.subnet")} className="inline-flex items-center gap-1.5 font-mono text-[11.5px] text-fg-soft hover:text-brand">
          <Network size={12} className="shrink-0" />{r.type === "CNAME" && r.target_ip ? `${r.target_ip} · ` : ""}{r.prefix_cidr}
        </Link>
      )}
    </span>
  );
}

/** Card on the asset / application page: DNS names pointing to it. */
export function AssetDnsCard({ assetId, className }: { assetId: string; className?: string }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: ["asset-dns", assetId], queryFn: () => get<DNSRecord[]>(`/assets/${assetId}/dns`) });
  const items = q.data ?? [];
  if (items.length === 0) return null;
  return (
    <Card title={t("dns.assetCard")} className={className} pad={false}
      actions={<Link to="/dns" className="text-[12px] text-brand">{t("nav.dns")} →</Link>}>
      <table className="data">
        <tbody>
          {items.map((r) => (
            <tr key={r.id}>
              <td><Link to={`/dns?q=${encodeURIComponent(r.name)}`} className="font-mono text-[12.5px] font-semibold hover:text-brand">{r.name}</Link>
                {r.description && <div className="text-[12px] text-fg-soft">{r.description}</div>}</td>
              <td><Badge>{r.type}</Badge> <span className="font-mono text-[12px] text-fg-soft">{r.value}</span></td>
              <td className="text-[12px] text-fg-soft">{t(`dns.link.${r.app_id === assetId ? r.app_link : r.asset_link}`)}</td>
              <td>{r.resolve_state && <Badge tone={resolveTone[r.resolve_state]}>{t(`dns.rs.${r.resolve_state}`)}</Badge>}</td>
              <td>{r.service_state && <Badge tone={serviceTone[r.service_state]}>{t(`dns.ss.${r.service_state}`)}{r.service_port ? ` · ${r.service_port}` : ""}</Badge>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}
