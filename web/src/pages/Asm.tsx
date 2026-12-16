import { useEffect, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link, useNavigate, useSearchParams } from "react-router";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Check, Crosshair, Info, Plus, Radar, RotateCcw, Search, Trash2, TriangleAlert } from "lucide-react";
import { del, get, post } from "../lib/api";
import {
  daysUntil, isOpenEvent, type ASMCert, type ASMEvent, type ASMFactRow, type ASMHost, type ASMPort, type ASMSource, type ASMSummary, type ASMVuln,
} from "../lib/asm";
import { useAuth } from "../lib/auth";
import { ago, cx, errMsg, fmtDate } from "../lib/util";
import { CoverageBadge, MarkTargetModal, useASMTargets } from "../components/AsmMark";
import { ConnectorForm } from "../components/ConnectorForm";
import { SeverityIcon } from "./Alerts";
import { advisoryURL } from "./Vulnerabilities";
import { Badge, Button, Card, Empty, ErrorBox, Field, Modal, PageHeader, SeverityBadge, Spinner, Tabs, TypeIcon, VulnCounts, toast, useConfirm } from "../components/ui";

const TABS = ["hosts", "ports", "facts", "certs", "vulns", "events", "targets"] as const;
type Tab = (typeof TABS)[number];

export const hostLink = (id: string) => `/asm/hosts/${id}`;

/** Search box whose value lives in the URL, so a view can be shared and alerts can link to it. */
function useSearch() {
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState(sp.get("q") ?? "");
  useEffect(() => {
    const h = setTimeout(() => {
      if ((sp.get("q") ?? "") !== q.trim()) { const n = new URLSearchParams(sp); if (q.trim()) n.set("q", q.trim()); else n.delete("q"); setSp(n, { replace: true }); }
    }, 250);
    return () => clearTimeout(h);
  }, [q, sp, setSp]);
  return { q, setQ, dq: sp.get("q") ?? "" };
}

export function AsmPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [sp, setSp] = useSearchParams();
  const tab: Tab = TABS.find((x) => x === sp.get("tab")) ?? "hosts";
  const [mark, setMark] = useState(false);
  const [create, setCreate] = useState(false);
  const sum = useQuery({ queryKey: ["asm", "summary"], queryFn: () => get<ASMSummary>("/asm"), refetchInterval: (q) => (q.state.data?.sources.some((s) => s.queued) ? 5000 : 60_000) });
  const open = (x: string) => setSp(x === "hosts" ? {} : { tab: x });
  const d = sum.data;
  const c = d?.counts;
  const scanning = d?.sources.some((s) => s.queued);
  const scan = async () => {
    try { await post("/asm/scan"); toast.ok(t("asm.scanQueued")); void qc.invalidateQueries({ queryKey: ["asm"] }); } catch (e) { toast.err(errMsg(e)); }
  };
  if (sum.isLoading) return <Spinner />;
  return (
    <>
      <PageHeader kicker={t("vuln.kicker")} title={t("asm.title")}
        actions={<>
          {can("editor") && !!d?.sources.length && !!c?.targets && <Button icon={<Radar size={15} className={cx(scanning && "animate-pulse")} />} disabled={scanning} onClick={scan}>{t(scanning ? "asm.scanning" : "asm.scanNow")}</Button>}
          {can("admin") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setMark(true)}>{t("asm.markTarget")}</Button>}
        </>}>
        <p className="mb-0 mt-1 max-w-[760px] text-[13px] text-fg-soft">{t("asm.hint")}</p>
      </PageHeader>
      <ErrorBox error={sum.error} />
      {d && c && (
        <>
          {(!d.sources.some((s) => s.supported) || c.targets === 0) && <Setup sources={d.sources} targets={c.targets} onSource={() => setCreate(true)} onMark={() => setMark(true)} />}
          {c.hosts > 0 && (
            <div className="mb-5 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
              <Tile n={d.alerts.crit + d.alerts.warn} label={t("asm.tile.alerts")} tone={d.alerts.crit ? "crit" : d.alerts.warn ? "warn" : undefined} to="/alerts" />
              <Tile n={c.hosts_open} sub={t("asm.tile.ofHosts", { n: c.hosts })} label={t("asm.tile.hosts")} to="/asm" />
              <Tile n={c.services} sub={c.risky > 0 ? t("asm.tile.risky", { n: c.risky }) : undefined} label={t("asm.tile.ports")} to="/asm?tab=ports" />
              <Tile n={c.vulns.reduce((a, b) => a + b, 0)} sub={<VulnCounts v={c.vulns} />} label={t("asm.tile.vulns")} to="/asm?tab=vulns" />
              <Tile n={c.software} label={t("asm.tile.software")} to="/asm?tab=facts" />
              <Tile n={c.changes} label={t("asm.tile.changes")} to="/asm?tab=events" />
            </div>
          )}
          {d.sources.length > 0 && <Sources sources={d.sources} />}
          <Tabs value={tab} onChange={open} tabs={TABS.map((id) => ({ id, label: t(`asm.tab.${id}`) }))} />
          {tab === "hosts" ? <Hosts key="h" /> : tab === "ports" ? <Ports /> : tab === "facts" ? <Facts key="f" /> : tab === "certs" ? <Certs /> : tab === "vulns" ? <Vulns key="v" />
            : tab === "events" ? <Events key="e" /> : <Targets onMark={() => setMark(true)} />}
        </>
      )}
      {mark && <MarkTargetModal onClose={() => setMark(false)} />}
      <ConnectorForm open={create} onClose={() => setCreate(false)} preset={{ kind: "agent_asm", name: t("asm.defaultSource") }} key={String(create)} onSaved={() => qc.invalidateQueries({ queryKey: ["asm"] })} />
    </>
  );
}

function Tile({ n, label, sub, to, tone }: { n: number; label: string; sub?: ReactNode; to: string; tone?: "crit" | "warn" }) {
  return (
    <Link to={to} className="card block p-4 transition-colors hover:border-brand">
      <div className={cx("font-head text-[26px] font-bold leading-none", tone === "crit" && "text-crit", tone === "warn" && "text-warn")}>{n}</div>
      <div className="mt-1.5 text-[12px] font-semibold">{label}</div>
      {sub && <div className="mt-1 text-[11.5px] text-fg-soft">{sub}</div>}
    </Link>
  );
}

// Three steps until the first result; gone once a scanner and a target exist.
function Setup({ sources, targets, onSource, onMark }: { sources: ASMSource[]; targets: number; onSource: () => void; onMark: () => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const agents = useQuery({ queryKey: ["agents"], queryFn: () => get<{ capabilities: string[] | null }[]>("/agents") });
  const scanner = !!agents.data?.some((a) => a.capabilities?.includes("asm"));
  const old = !scanner && !!agents.data?.some((a) => a.capabilities?.includes("vulnscan"));
  const steps = [
    { done: scanner, title: t("asm.setup.scanner"), hint: t(old ? "asm.setup.scannerOld" : "asm.setup.scannerHint"), action: <Link to="/agents" className="text-[12.5px] font-semibold text-brand">{t("nav.agents")} →</Link> },
    { done: sources.some((s) => s.supported), title: t("asm.setup.source"), hint: t("asm.setup.sourceHint"), action: can("admin") && <Button size="sm" disabled={!scanner} onClick={onSource}>{t("sources.new")}</Button> },
    { done: targets > 0, title: t("asm.setup.targets"), hint: t("asm.setup.targetsHint"), action: can("admin") && <Button size="sm" onClick={onMark}>{t("asm.markTarget")}</Button> },
  ];
  return (
    <Card title={t("asm.setup.title")} className="mb-5">
      <ol className="m-0 grid list-none gap-4 p-0 md:grid-cols-3">
        {steps.map((s, i) => (
          <li key={i} className="flex gap-3">
            <span className={cx("grid h-7 w-7 shrink-0 place-items-center rounded-full font-head text-[12.5px] font-extrabold", s.done ? "bg-brand text-white" : "bg-soft text-fg-soft")}>{s.done ? <Check size={14} /> : i + 1}</span>
            <div className="text-[13px]"><div className="font-semibold">{s.title}</div><p className="mb-2 mt-0.5 text-[12.5px] text-fg-soft">{s.hint}</p>{!s.done && s.action}</div>
          </li>
        ))}
      </ol>
    </Card>
  );
}

// Who looks from where, how far the scanner may go, and what that means.
function Sources({ sources }: { sources: ASMSource[] }) {
  const { t } = useTranslation();
  const views = new Set(sources.filter((s) => s.enabled && s.supported).map((s) => s.view));
  return (
    <div className="mb-5 grid gap-3">
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {sources.map((s) => (
          <div key={s.id} className="card p-4 text-[12.5px]">
            <div className="flex items-center gap-2">
              <span className={cx("h-2 w-2 shrink-0 rounded-full", s.agent_online && s.enabled ? "bg-brand" : "bg-crit")} title={t(s.agent_online ? "agents.online" : "agents.offline")} />
              <Link to={`/sources/${s.id}`} className="min-w-0 truncate text-[13.5px] font-semibold hover:text-brand">{s.name}</Link>
              <Badge tone={s.view === "external" ? "warn" : "neutral"} className="whitespace-nowrap">{t(`asm.view.${s.view}`)}</Badge>
              {!s.enabled && <Badge>{t("common.disabled")}</Badge>}
            </div>
            <div className="mt-1.5 text-fg-soft">{s.queued ? t("asm.scanning") : t("asm.lastScan", { t: ago(s.last_run_at) })} · {s.agent_name}</div>
            <div className="mt-1 text-fg-soft">{t("asm.boundary")}: <span className="break-words font-mono text-[11.5px] text-fg">{s.scan_allow.length ? s.scan_allow.slice(0, 6).join(", ") + (s.scan_allow.length > 6 ? ` +${s.scan_allow.length - 6}` : "") : "–"}</span></div>
            {!s.supported && <div className="mt-2 text-warn">{t("asm.tooOld", { v: s.agent_version || "?" })}</div>}
            {s.last_error && <div className="mt-2 text-[#c2412a] dark:text-crit">{s.last_error}</div>}
          </div>
        ))}
      </div>
      {views.size > 0 && (
        <p className="m-0 flex max-w-[860px] gap-2 text-[12.5px] text-fg-soft"><Info size={15} className="mt-px shrink-0" />{t(views.size > 1 ? "asm.viewBoth" : views.has("external") ? "asm.viewExternal" : "asm.viewInternal")}</p>
      )}
    </div>
  );
}

// ------------------------------------------------------------------- shared

export function PortChip({ p }: { p: { port: number; name: string; risk: string | null; tls?: boolean } }) {
  return <span title={p.risk ?? p.name} className={cx("inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-px font-mono text-[11.5px]", p.risk ? "border-warn/50 bg-warn/12" : "border-line bg-soft")}>
    {p.port}{(p.risk || p.name) && <span className="font-sans text-fg-soft">{p.risk ?? p.name}</span>}</span>;
}

/** The inventory asset behind a finding, or a clear hint that nobody knows it. */
export function AssetCell({ h }: { h: { asset_id: string | null; asset_name: string | null; asset_type?: string | null } }) {
  const { t } = useTranslation();
  if (!h.asset_id) return <span title={t("asm.unknownAssetHint")}><Badge tone="warn" className="whitespace-nowrap">{t("asm.unknownAsset")}</Badge></span>;
  return <Link to={`/assets/${h.asset_id}`} className="inline-flex items-center gap-1.5 font-medium hover:text-brand"><TypeIcon type={h.asset_type ?? "other"} size={14} className="shrink-0 text-fg-soft" />{h.asset_name}</Link>;
}

function SearchBox({ s, placeholder, children }: { s: { q: string; setQ: (v: string) => void }; placeholder: string; children?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-center gap-2">
      <div className="relative min-w-[240px] flex-1">
        <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-soft" />
        <input className="input !pl-9" placeholder={placeholder} aria-label={placeholder} value={s.q} onChange={(e) => s.setQ(e.target.value)} />
      </div>
      {children}
    </div>
  );
}

const chip = (active: boolean) => cx("rounded-full border px-3 py-1.5 text-[12.5px] font-semibold", active ? "border-brand bg-brand/10 text-brand-deep dark:text-brand-lite" : "border-line hover:border-brand");

function Table({ q, empty, head, children, n }: { q: { isLoading: boolean; error: unknown }; n: number; empty: string; head: ReactNode[]; children: ReactNode }) {
  if (q.error) return <ErrorBox error={q.error} />;
  return (
    <div className="card overflow-hidden">
      {q.isLoading ? <Spinner /> : n === 0 ? <Empty icon={<Crosshair size={34} />}>{empty}</Empty> : (
        <div className="overflow-x-auto scroll-thin"><table className="data"><thead><tr>{head.map((h, i) => <th key={i}>{h}</th>)}</tr></thead><tbody>{children}</tbody></table></div>
      )}
    </div>
  );
}

function useItems<T>(path: string) {
  return useQuery({ queryKey: ["asm", path], queryFn: () => get<{ items: T[] }>(path), placeholderData: keepPreviousData, refetchInterval: 60_000 });
}

// -------------------------------------------------------------------- tabs

function Hosts() {
  const { t } = useTranslation();
  const s = useSearch();
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const state = sp.get("state") ?? "open";
  const list = useItems<ASMHost>(`/asm/hosts?${new URLSearchParams({ q: s.dq, state: state === "all" ? "" : state })}`);
  const items = list.data?.items ?? [];
  const several = new Set(items.map((h) => h.source_id)).size > 1;
  const setState = (v: string) => { const n = new URLSearchParams(sp); if (v === "open") n.delete("state"); else n.set("state", v); setSp(n, { replace: true }); };
  return (
    <>
      <SearchBox s={s} placeholder={t("asm.searchHosts")}>
        {["open", "silent", "uncovered", "all"].map((x) => <button key={x} className={chip(state === x)} aria-pressed={state === x} onClick={() => setState(x)}>{t(`asm.state.${x}`)}</button>)}
      </SearchBox>
      <Table q={list} n={items.length} empty={t(s.dq || state !== "open" ? "common.noData" : "asm.noHosts")}
        head={[t("asm.host"), t("asm.asset"), t("asm.tab.ports"), t("asm.software"), t("nav.vulns"), t("asm.scanned")]}>
        {items.map((h) => (
          <tr key={h.id} className="cursor-pointer" onClick={(e) => { if (!(e.target as HTMLElement).closest("a,button")) nav(hostLink(h.id)); }}>
            <td><Link to={hostLink(h.id)} className="whitespace-nowrap font-mono text-[12.5px] font-semibold hover:text-brand">{h.value}</Link>
              <div className="font-mono text-[11.5px] text-fg-soft">{h.resolved.slice(0, 2).join(", ")}{h.resolved.length > 2 && ` +${h.resolved.length - 2}`}</div>
              {several && <div className="text-[11.5px] text-fg-soft">{h.source_name}</div>}</td>
            <td className="text-[13px]"><AssetCell h={h} /></td>
            <td className="max-w-[300px]">{h.ports.length > 0 ? <div className="flex flex-wrap gap-1">{h.ports.slice(0, 8).map((p) => <PortChip key={p.port} p={p} />)}{h.ports.length > 8 && <span className="text-[12px] text-fg-soft">+{h.ports.length - 8}</span>}</div>
              : <span className="text-[12.5px] text-fg-soft">{t(`asm.hostState.${h.state}`, { defaultValue: h.state })}</span>}</td>
            <td className="max-w-[260px] text-[12.5px]">{h.software.slice(0, 4).join(" · ") || "–"}{h.software.length > 4 && <span className="text-fg-soft"> +{h.software.length - 4}</span>}</td>
            <td><VulnCounts v={h.vulns} /></td>
            <td className="whitespace-nowrap text-[12.5px] text-fg-soft">{ago(h.scanned_at)}</td>
          </tr>
        ))}
      </Table>
    </>
  );
}

// Hosts behind a port or fact: a few as links, the rest on demand.
function HostLinks({ hosts, total }: { hosts: { id: string; value: string; port?: number; asset?: string | null }[]; total: number }) {
  const { t } = useTranslation();
  const [all, setAll] = useState(false);
  const shown = all ? hosts : hosts.slice(0, 5);
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {shown.map((h) => <Link key={h.id + (h.port ?? "")} to={hostLink(h.id)} title={h.asset ?? undefined} className="font-mono text-[12.5px] hover:text-brand">{h.value}{h.port ? `:${h.port}` : ""}</Link>)}
      {hosts.length > 5 && <button className="text-[12px] font-semibold text-brand" onClick={() => setAll(!all)}>{all ? t("alerts.showLess") : `+${total - 5}`}</button>}
      {all && total > hosts.length && <span className="text-[12px] text-fg-soft">+{total - hosts.length}</span>}
    </div>
  );
}

function Ports() {
  const { t } = useTranslation();
  const list = useItems<ASMPort>("/asm/services");
  const items = list.data?.items ?? [];
  return (
    <>
      <p className="mb-4 mt-0 max-w-[760px] text-[12.5px] text-fg-soft">{t("asm.portsHint")}</p>
      <Table q={list} n={items.length} empty={t("asm.noPorts")} head={["Port", t("asm.service"), t("asm.count"), t("asm.tab.hosts")]}>
        {items.map((p) => (
          <tr key={p.port}>
            <td className="font-mono text-[13px] font-semibold">{p.port}</td>
            <td className="text-[12.5px]">{p.names.join(", ") || "–"} {p.risk && <Badge tone="warn" className="ml-1 whitespace-nowrap"><TriangleAlert size={11} />{t("asm.riskyPort", { name: p.risk })}</Badge>}</td>
            <td className="font-mono text-[12.5px]">{p.count}</td>
            <td><HostLinks hosts={p.hosts} total={p.count} /></td>
          </tr>
        ))}
      </Table>
    </>
  );
}

const FACT_KINDS = ["software", "header", "cookie", "banner"];

function Facts() {
  const { t } = useTranslation();
  const s = useSearch();
  const [sp, setSp] = useSearchParams();
  const kind = FACT_KINDS.find((k) => k === sp.get("kind")) ?? "software";
  const list = useItems<ASMFactRow>(`/asm/facts?${new URLSearchParams({ kind, q: s.dq })}`);
  const items = list.data?.items ?? [];
  const setKind = (k: string) => { const n = new URLSearchParams(sp); n.set("kind", k); setSp(n, { replace: true }); };
  return (
    <>
      <SearchBox s={s} placeholder={t("asm.searchFacts")}>
        {FACT_KINDS.map((k) => <button key={k} className={chip(kind === k)} aria-pressed={kind === k} onClick={() => setKind(k)}>{t(`asm.fact.${k}`)}</button>)}
      </SearchBox>
      <p className="mb-4 mt-0 max-w-[760px] text-[12.5px] text-fg-soft">{t(`asm.factHint.${kind}`)}</p>
      <Table q={list} n={items.length} empty={t("common.noData")} head={[t("common.name"), ...(kind === "cookie" ? [] : [t(kind === "software" ? "asm.version" : "asm.valueCol")]), t("asm.count"), t("asm.tab.hosts")]}>
        {items.map((f) => (
          <tr key={f.name + f.value}>
            <td className={cx("text-[13px] font-semibold", kind !== "software" && "font-mono text-[12.5px]")}>{kind === "banner" ? t("asm.greeting") : f.name}</td>
            {kind !== "cookie" && <td className="max-w-[420px] break-words font-mono text-[12.5px]">{f.value || <span className="font-sans text-fg-soft">{t(kind === "software" ? "asm.noVersion" : "asm.volatile")}</span>}</td>}
            <td className="font-mono text-[12.5px]">{f.count}</td>
            <td><HostLinks hosts={f.hosts} total={f.count} /></td>
          </tr>
        ))}
      </Table>
    </>
  );
}

/** Expiry of a certificate with the remaining days once it matters. */
export function Expiry({ iso }: { iso: string | null }) {
  const { t } = useTranslation();
  if (!iso) return <>–</>;
  const n = daysUntil(iso);
  const tone = n < 0 ? "crit" : n < 14 ? "warn" : null;
  return <span className="whitespace-nowrap">{fmtDate(iso)} {tone && <Badge tone={tone}>{n < 0 ? t("asm.expired") : t("asm.daysLeft", { count: n })}</Badge>}</span>;
}

function Certs() {
  const { t } = useTranslation();
  const list = useItems<ASMCert>("/asm/certs");
  const items = list.data?.items ?? [];
  return (
    <Table q={list} n={items.length} empty={t("asm.noCerts")} head={[t("asm.host"), t("asm.subject"), t("asm.issuer"), t("asm.validUntil"), "TLS"]}>
      {items.map((c) => (
        <tr key={c.host_id + c.port}>
          <td><Link to={hostLink(c.host_id)} className="whitespace-nowrap font-mono text-[12.5px] font-semibold hover:text-brand">{c.host}:{c.port}</Link></td>
          <td className="max-w-[300px] text-[12.5px]"><div className="truncate" title={c.subject}>{c.subject || "–"}</div>{c.names && <div className="truncate font-mono text-[11.5px] text-fg-soft" title={c.names}>{c.names}</div>}</td>
          <td className="max-w-[240px] text-[12.5px]">{c.self_signed ? <Badge>{t("asm.selfSigned")}</Badge> : <div className="truncate" title={c.issuer}>{c.issuer || "–"}</div>}</td>
          <td className="text-[12.5px]"><Expiry iso={c.not_after} /></td>
          <td className="whitespace-nowrap text-[12.5px]">{c.version || "–"} {c.legacy && <Badge tone="warn">{t("asm.legacyTLS", { v: c.legacy })}</Badge>}</td>
        </tr>
      ))}
    </Table>
  );
}

export function VulnTable({ items, withHost }: { items: ASMVuln[]; withHost?: boolean }) {
  const { t } = useTranslation();
  return <>{items.map((v, i) => {
    const url = advisoryURL(v.cve);
    return (
      <tr key={v.cve + v.target + i} className={cx(v.accepted && "opacity-60")}>
        <td><SeverityBadge s={v.severity} cvss={v.cvss} /></td>
        <td className="max-w-[420px]"><div className="whitespace-nowrap font-mono text-[12.5px] font-semibold">{url ? <a href={url} target="_blank" rel="noreferrer" className="hover:text-brand">{v.cve}</a> : v.cve}{v.accepted && <Badge className="ml-2 font-sans">{t("vuln.accepted")}</Badge>}</div>
          <div className="text-[12px] text-fg-soft">{v.title}</div></td>
        <td className="whitespace-nowrap font-mono text-[12.5px]">{withHost ? <Link to={hostLink(v.host_id)} className="font-semibold hover:text-brand">{v.target}</Link> : v.target}</td>
        {withHost && <td className="text-[13px]"><AssetCell h={v} /></td>}
        <td className="whitespace-nowrap text-[12.5px] text-fg-soft">{ago(v.first_seen_at)}</td>
        <td className="text-right"><Link to={`/vulnerabilities?q=${encodeURIComponent(v.cve)}`} className="whitespace-nowrap text-[12px] text-brand">{t("asm.toVulns")} →</Link></td>
      </tr>
    );
  })}</>;
}

function Vulns() {
  const { t } = useTranslation();
  const s = useSearch();
  const list = useItems<ASMVuln>(`/asm/vulnerabilities?${new URLSearchParams({ q: s.dq })}`);
  const items = list.data?.items ?? [];
  return (
    <>
      <SearchBox s={s} placeholder={t("asm.searchVulns")} />
      <Table q={list} n={items.length} empty={t(s.dq ? "common.noData" : "asm.noVulns")} head={[t("asm.severity"), "CVE", t("asm.foundOn"), t("asm.asset"), t("asm.since"), ""]}><VulnTable items={items} withHost /></Table>
    </>
  );
}

// ------------------------------------------------------------------ history

/** One change in words; values come from scanned systems and are shown as plain text. */
export function EventText({ e }: { e: ASMEvent }) {
  const { t } = useTranslation();
  const mono = (s: string) => <span className="break-words font-mono text-[12px]">{s}</span>;
  return (
    <span>
      <span className="font-medium">{t(`asm.event.${e.code}`, { defaultValue: e.code })}</span>
      {e.subject && <>: {mono(e.subject)}</>}
      {(e.old_value || e.new_value) && <span className="text-fg-soft"> {e.old_value && mono(e.old_value)}{e.old_value && e.new_value && " → "}{e.new_value && mono(e.new_value)}</span>}
    </span>
  );
}

export function EventRows({ items, withHost }: { items: ASMEvent[]; withHost?: boolean }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [done, setDone] = useState<ASMEvent | null>(null);
  const [note, setNote] = useState("");
  const refresh = () => Promise.all(["asm", "alerts", "dashboard"].map((k) => qc.invalidateQueries({ queryKey: [k] })));
  const finish = async () => {
    if (!done) return;
    try { await post(`/asm/events/${done.id}/done`, { note }); setDone(null); setNote(""); await refresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const reopen = async (e: ASMEvent) => { try { await del(`/asm/events/${e.id}/done`); await refresh(); } catch (x) { toast.err(errMsg(x)); } };
  return <>
    {items.map((e) => (
      <tr key={e.id}>
        <td className="w-6">{e.severity === "info" ? <span className="block h-1.5 w-1.5 rounded-full bg-fg-soft/50" /> : <span className={cx(!isOpenEvent(e) && "opacity-40")}><SeverityIcon s={e.severity} size={15} /></span>}</td>
        <td className="whitespace-nowrap text-[12.5px] text-fg-soft">{fmtDate(e.at, true)}</td>
        {withHost ? <td className="whitespace-nowrap font-mono text-[12.5px]"><Link to={hostLink(e.host_id)} className="font-semibold hover:text-brand">{e.host}{e.port ? `:${e.port}` : ""}</Link></td>
          : <td className="font-mono text-[12.5px]">{e.port ?? "–"}</td>}
        <td className="min-w-[240px] max-w-[520px] text-[13px]"><EventText e={e} />
          {e.done_at && <div className="mt-0.5 text-[12px] text-fg-soft">{t("asm.doneBy", { by: e.done_by, t: ago(e.done_at) })}{e.done_note && `: ${e.done_note}`}</div>}
          {!e.done_at && e.resolved_at && <div className="mt-0.5 text-[12px] text-fg-soft">{t("asm.resolved", { t: ago(e.resolved_at) })}</div>}</td>
        <td className="whitespace-nowrap text-right">
          {can("editor") && isOpenEvent(e) && <Button size="sm" icon={<Check size={13} />} onClick={() => setDone(e)}>{t("asm.done")}</Button>}
          {can("editor") && e.done_at && !e.resolved_at && <Button size="sm" variant="ghost" icon={<RotateCcw size={13} />} onClick={() => reopen(e)}>{t("asm.reopen")}</Button>}
        </td>
      </tr>
    ))}
    {done && createPortal(<Modal open onClose={() => setDone(null)} title={t("asm.doneTitle")}
      footer={<><Button onClick={() => setDone(null)}>{t("common.cancel")}</Button><Button variant="primary" onClick={finish}>{t("asm.done")}</Button></>}>
      <div className="grid gap-4 text-[13.5px]">
        <p className="m-0">{done.host}{done.port ? `:${done.port}` : ""} – <EventText e={done} /></p>
        <p className="m-0 text-[12.5px] text-fg-soft">{t("asm.doneHint")}</p>
        <Field label={`${t("asm.note")} (${t("common.optional")})`}><input className="input" autoFocus maxLength={1000} value={note} onChange={(x) => setNote(x.target.value)} /></Field>
      </div></Modal>, document.body)}
  </>;
}

function Events() {
  const { t } = useTranslation();
  const s = useSearch();
  const [before, setBefore] = useState<number[]>([]);
  useEffect(() => setBefore([]), [s.dq]);
  const list = useItems<ASMEvent>(`/asm/events?${new URLSearchParams({ q: s.dq, ...(before.length ? { before: String(before[before.length - 1]) } : {}) })}`);
  const items = list.data?.items ?? [];
  return (
    <>
      <SearchBox s={s} placeholder={t("asm.searchEvents")} />
      <Table q={list} n={items.length} empty={t(s.dq ? "common.noData" : "asm.noEvents")} head={["", t("asm.when"), t("asm.host"), t("asm.change"), ""]}><EventRows items={items} withHost /></Table>
      {(before.length > 0 || items.length >= 200) && (
        <div className="mt-3 flex justify-end gap-2">
          <Button size="sm" disabled={!before.length} onClick={() => setBefore(before.slice(0, -1))}>← {t("asm.newer")}</Button>
          <Button size="sm" disabled={items.length < 200} onClick={() => setBefore([...before, items[items.length - 1].id])}>{t("asm.older")} →</Button>
        </div>
      )}
    </>
  );
}

// ------------------------------------------------------------------ targets

function Targets({ onMark }: { onMark: () => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const q = useASMTargets();
  const [suggest, setSuggest] = useState("");
  const items = q.data?.items ?? [];
  const sources = q.data?.sources ?? [];
  const usable = sources.filter((s) => s.enabled && s.supported);
  const scan = async (id: string) => {
    try { await post("/asm/scan", { target_id: id }); toast.ok(t("asm.scanQueued")); void qc.invalidateQueries({ queryKey: ["asm"] }); } catch (e) { toast.err(errMsg(e)); }
  };
  const remove = async (id: string, value: string) => {
    if (!(await confirm.ask(t("asm.removeConfirm", { value })))) return;
    try { await del(`/asm/targets/${id}`); await Promise.all(["asm", "alerts", "vulns"].map((k) => qc.invalidateQueries({ queryKey: [k] }))); } catch (e) { toast.err(errMsg(e)); }
  };
  return (
    <>
      <p className="mb-4 mt-0 max-w-[760px] text-[12.5px] text-fg-soft">{t("asm.targetsHint")}</p>
      {q.data?.truncated && <p className="mb-4 mt-0 rounded-lg bg-warn/15 px-3 py-2 text-[12.5px]">{t("asm.truncated")}</p>}
      <Table q={q} n={items.length} empty={t("asm.noTargets")} head={[t("asm.target"), t("common.type"), t("asm.scope"), t("asm.coverage"), t("asm.note"), ""]}>
        {items.map((x) => (
          <tr key={x.id}>
            <td>{x.prefix_id ? <Link to={`/ipam/prefixes/${x.prefix_id}`} className="font-mono text-[12.5px] font-semibold hover:text-brand">{x.value}</Link> : <span className="font-mono text-[12.5px] font-semibold">{x.value}</span>}
              {x.description && <div className="text-[12px] text-fg-soft">{x.description}</div>}</td>
            <td><Badge>{t(`asm.kind.${x.kind}`)}</Badge></td>
            <td className="text-[12.5px]">{x.excluded ? <Badge tone="warn">{t("asm.excludedShort")}</Badge> : <>{t(x.every_ip ? "asm.scopeEvery" : x.kind === "wildcard" ? "asm.scopeNames" : "asm.scopeKnown", { count: x.keys })}
              {x.hosts_open > 0 && <div className="text-fg-soft">{t("asm.withPorts", { count: x.hosts_open })}</div>}</>}</td>
            <td><div className="flex flex-wrap gap-1">{x.excluded ? "–" : x.coverage.length ? x.coverage.map((c) => <CoverageBadge key={c.source_id} c={c} source={sources.find((s) => s.id === c.source_id)} showSource={usable.length > 1} />) : <span className="text-[12.5px] text-fg-soft">{t("asm.noScanner")}</span>}</div></td>
            <td className="max-w-[240px] text-[12.5px]">{x.note}<div className="text-[11.5px] text-fg-soft">{x.created_by} · {fmtDate(x.created_at)}</div></td>
            <td className="whitespace-nowrap text-right">
              {can("editor") && !x.excluded && <Button size="sm" variant="ghost" icon={<Radar size={13} />} onClick={() => scan(x.id)}>{t("asm.scanNow")}</Button>}
              {can("admin") && <button className="px-1.5 text-fg-soft hover:text-crit" title={t("asm.remove")} aria-label={`${t("asm.remove")}: ${x.value}`} onClick={() => remove(x.id, x.value)}><Trash2 size={14} /></button>}
            </td>
          </tr>
        ))}
      </Table>
      {items.length === 0 && can("admin") && !q.isLoading && <div className="mt-4 text-center"><Button variant="primary" icon={<Plus size={15} />} onClick={onMark}>{t("asm.markTarget")}</Button></div>}
      {!!q.data?.suggested.length && (
        <Card title={t("asm.suggested")} className="mt-5" pad={false}>
          <p className="m-0 border-b border-line px-4 py-2.5 text-[12.5px] text-fg-soft">{t("asm.suggestedHint")}</p>
          <ul className="m-0 max-h-72 list-none divide-y divide-[var(--line)] overflow-y-auto p-0 scroll-thin">
            {q.data.suggested.map((s) => (
              <li key={s.name} className="flex items-center gap-3 px-4 py-1.5 text-[12.5px]"><span className="min-w-0 flex-1 truncate font-mono font-semibold">{s.name}</span><span className="truncate text-fg-soft">{t("asm.seenOn", { host: s.seen_on })}</span>
                {can("admin") && <Button size="sm" variant="ghost" icon={<Crosshair size={13} />} onClick={() => setSuggest(s.name)}>{t("asm.mark")}</Button>}</li>
            ))}
          </ul>
        </Card>
      )}
      {suggest && <MarkTargetModal value={suggest} onClose={() => setSuggest("")} />}
      {confirm.node}
    </>
  );
}
