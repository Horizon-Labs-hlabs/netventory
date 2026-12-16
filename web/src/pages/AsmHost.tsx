import { useState } from "react";
import { Link, useParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ArrowLeft, Crosshair, ExternalLink, Radar } from "lucide-react";
import { get, post } from "../lib/api";
import type { ASMEvent, ASMFact, ASMHost, ASMService, ASMVuln } from "../lib/asm";
import { useAuth } from "../lib/auth";
import { ago, cx, errMsg, fmtDate } from "../lib/util";
import { AssetGraphCard } from "../components/AssetGraph";
import { Badge, Button, Card, ErrorBox, KV, PageHeader, Spinner, toast } from "../components/ui";
import { AssetCell, EventRows, Expiry, VulnTable } from "./Asm";

type Detail = { host: ASMHost; services: ASMService[]; vulns: ASMVuln[]; events: ASMEvent[] };

/** Everything the scans know about one address or name, with the map of the asset behind it. */
export function AsmHostPage() {
  const { id = "" } = useParams();
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["asm", "host", id], queryFn: () => get<Detail>(`/asm/hosts/${id}`), refetchInterval: 30_000 });
  const scan = async () => {
    try { await post("/asm/scan", { host_id: id }); toast.ok(t("asm.scanQueued")); void qc.invalidateQueries({ queryKey: ["asm"] }); } catch (e) { toast.err(errMsg(e)); }
  };
  const back = <Link to="/asm" className="mb-3 inline-flex items-center gap-1 text-[12.5px] text-fg-soft hover:text-brand"><ArrowLeft size={14} /> {t("nav.asm")}</Link>;
  if (q.isLoading) return <Spinner />;
  if (!q.data) return <>{back}<ErrorBox error={q.error} /></>;
  const { host: h, services, vulns, events } = q.data;
  const open = services.filter((s) => !s.closed_at), closed = services.filter((s) => s.closed_at);
  return (
    <>
      {back}
      <PageHeader kicker={t(`asm.kind.${h.kind}`)}
        title={<span className="flex flex-wrap items-center gap-3"><span className="grid h-10 w-10 place-items-center rounded-xl bg-brand/12 text-brand"><Crosshair size={21} /></span><span className="break-all font-mono">{h.value}</span></span>}
        actions={can("editor") && <Button variant="primary" icon={<Radar size={15} />} onClick={scan}>{t("asm.scanNow")}</Button>} />
      <div className="grid gap-5 lg:grid-cols-3">
        <Card title={t("common.details")} className="min-w-0">
          <dl className="m-0">
            <KV label={t("asm.asset")}><AssetCell h={h} /></KV>
            {h.kind === "dns" && <KV label={t("asm.resolved4")} mono>{h.resolved.join(", ") || "–"}</KV>}
            <KV label={t("common.status")}>{t(`asm.hostState.${h.state}`, { defaultValue: h.state })}{h.detail && <div className="text-[12px] text-fg-soft">{h.detail}</div>}</KV>
            <KV label={t("asm.scannedBy")}><Link to={`/sources/${h.source_id}`} className="hover:text-brand">{h.source_name}</Link> <Badge tone={h.view === "external" ? "warn" : "neutral"}>{t(`asm.view.${h.view}`)}</Badge></KV>
            <KV label={t("asm.scanned")}>{ago(h.scanned_at)}</KV>
            <KV label={t("asm.vulnScanned")}>{ago(h.vuln_scanned_at)}</KV>
            <KV label={t("asm.firstSeen")}>{fmtDate(h.first_seen_at, true)}</KV>
          </dl>
          {!h.asset_id && <p className="mb-0 mt-3 rounded-lg bg-warn/12 px-3 py-2 text-[12.5px]">{t("asm.unknownAssetHint")}</p>}
        </Card>
        <Card title={`${t("nav.vulns")} (${vulns.length})`} className="min-w-0 lg:col-span-2" pad={false}>
          {vulns.length === 0 ? <p className="m-0 p-4 text-[13px] text-fg-soft">{t(h.vuln_scanned_at ? "asm.noVulnsHost" : "asm.vulnsPending")}</p>
            : <div className="max-h-[320px] overflow-auto scroll-thin"><table className="data"><tbody><VulnTable items={vulns} /></tbody></table></div>}
        </Card>
        {h.asset_id && <AssetGraphCard assetId={h.asset_id} className="lg:col-span-3" />}
        <div className="grid min-w-0 gap-5 lg:col-span-3">
          {open.map((s) => <Service key={s.id} host={h.value} s={s} />)}
          {open.length === 0 && <Card title={t("asm.tab.ports")}><p className="m-0 text-[13px] text-fg-soft">{t("asm.noOpenPorts")}</p></Card>}
        </div>
        {closed.length > 0 && (
          <Card title={t("asm.closedPorts")} className="min-w-0 lg:col-span-3">
            <div className="flex flex-wrap gap-x-5 gap-y-1 text-[12.5px]">{closed.map((s) => <span key={s.id}><span className="font-mono font-semibold">{s.port}</span> <span className="text-fg-soft">{s.name} · {t("asm.closedSince", { t: ago(s.closed_at) })}</span></span>)}</div>
          </Card>
        )}
        <Card title={t("asm.tab.events")} className="min-w-0 lg:col-span-3" pad={false}>
          {events.length === 0 ? <p className="m-0 p-4 text-[13px] text-fg-soft">{t("asm.noEvents")}</p> : <div className="overflow-x-auto scroll-thin"><table className="data"><tbody><EventRows items={events} /></tbody></table></div>}
        </Card>
      </div>
    </>
  );
}

// One open port with everything it reveals. Values come from the scanned
// system: they are rendered as text, and links only go to the scanned host.
function Service({ host, s }: { host: string; s: ASMService }) {
  const { t } = useTranslation();
  const of = (k: string) => s.facts.filter((f) => f.kind === k);
  const cert = Object.fromEntries(of("cert").map((f) => [f.name, f.value]));
  const tls = Object.fromEntries(of("tls").map((f) => [f.name, f.value]));
  const web = s.name === "http" || s.name === "https";
  const url = web ? `${s.name}://${host.includes(":") ? `[${host}]` : host}:${s.port}/` : null;
  return (
    <Card className="min-w-0" title={<span className="flex flex-wrap items-center gap-2 normal-case tracking-normal"><span className="font-mono text-[14px] font-semibold text-fg">{s.port}</span>{s.name && <span>{s.name}</span>}
      {s.http_status && <Badge tone={s.http_status >= 500 ? "warn" : "neutral"}>HTTP {s.http_status}</Badge>}{s.risk && <Badge tone="warn">{t("asm.riskyPort", { name: s.risk })}</Badge>}</span>}
      actions={url && <a href={url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[12px] text-brand"><ExternalLink size={13} /> {t("asm.openService")}</a>}>
      <div className="grid gap-x-8 gap-y-4 text-[13px] md:grid-cols-2">
        <div className="min-w-0">
          <dl className="m-0">
            {s.title && <KV label={t("asm.pageTitle")}>{s.title}</KV>}
            {s.redirect && <KV label={t("asm.redirect")} mono>{s.redirect}</KV>}
            {of("banner").map((f) => <KV key={f.name} label={t("asm.greeting")} mono>{f.value}</KV>)}
            {s.tls && <KV label="TLS">{tls.version || "–"} {tls.legacy && <Badge tone="warn">{t("asm.legacyTLS", { v: tls.legacy })}</Badge>}</KV>}
            {cert.subject !== undefined && <KV label={t("asm.subject")}>{cert.subject || "–"}{cert.names && <div className="font-mono text-[11.5px] text-fg-soft">{cert.names}</div>}</KV>}
            {cert.issuer !== undefined && <KV label={t("asm.issuer")}>{cert.self_signed ? t("asm.selfSigned") : cert.issuer || "–"}</KV>}
            {cert.not_after && <KV label={t("asm.validUntil")}><Expiry iso={cert.not_after} /></KV>}
            <KV label={t("asm.openSince")}>{ago(s.first_seen_at)}</KV>
          </dl>
        </div>
        <div className="grid min-w-0 content-start gap-3">
          <Group title={t("asm.software")} items={of("software")} render={(f) => <Badge tone="brand" className="font-semibold">{f.name}{f.value && <span className="font-mono font-medium">{f.value}</span>}</Badge>} />
          {of("header").length > 0 && <Headers items={of("header")} />}
          <Group title={t("asm.fact.cookie")} items={of("cookie")} render={(f) => <Badge className="font-mono">{f.name}</Badge>} />
        </div>
      </div>
    </Card>
  );
}

function Group({ title, items, render }: { title: string; items: ASMFact[]; render: (f: ASMFact) => React.ReactNode }) {
  if (!items.length) return null;
  return <div><div className="mb-1 text-[12px] font-semibold text-fg-soft">{title}</div><div className="flex flex-wrap gap-1">{items.map((f) => <span key={f.name} title={ago(f.first_seen_at)}>{render(f)}</span>)}</div></div>;
}

function Headers({ items }: { items: ASMFact[] }) {
  const { t } = useTranslation();
  const [all, setAll] = useState(false);
  return (
    <div className="min-w-0">
      <div className="mb-1 text-[12px] font-semibold text-fg-soft">{t("asm.fact.header")}</div>
      <dl className="m-0 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-[12px]">
        {(all ? items : items.slice(0, 8)).map((f) => <div key={f.name} className="contents"><dt className="whitespace-nowrap text-fg-soft">{f.name}</dt><dd className={cx("m-0 min-w-0 break-words", !f.value && "font-sans text-fg-soft")}>{f.value || t("asm.volatile")}</dd></div>)}
      </dl>
      {items.length > 8 && <button className="mt-1 text-[12px] font-semibold text-brand" onClick={() => setAll(!all)}>{all ? t("alerts.showLess") : t("alerts.showAll", { n: items.length })}</button>}
    </div>
  );
}
