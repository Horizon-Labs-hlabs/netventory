import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ArrowLeft, Combine, ExternalLink, Eye, EyeOff, GitBranch, Lock, Pencil, Plus, Scissors, Star, Trash2, Zap } from "lucide-react";
import { RELATION_TYPES, del, get, isScannerKind, patch, post, type Asset, type AssetDetail, type AuditEntry, type Health, type Prefix, type SourceRecord } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, cx, errMsg, fmtDate } from "../lib/util";
import { AssetForm } from "../components/AssetForm";
import { AssetPicker } from "../components/AssetPicker";
import { StatusPanel } from "../components/Monitoring";
import { AssetVulnsTab } from "./Vulnerabilities";
import {
  Badge, Button, Card, Copy, Empty, ErrorBox, Field, HealthBadge, HealthDot, KV, Modal, PageHeader, SourceChip, Spinner, Tabs, TypeIcon, toast, useConfirm, IpScopeBadge } from "../components/ui";
import { AssetGraphCard } from "../components/AssetGraph";
import { AsmMark } from "../components/AsmMark";
import { AssetDnsCard, IpDnsCell } from "../components/DnsLinks";
import { AssetCostsTab } from "../components/AssetCosts";
import { useMoney } from "../lib/costs";

type Tab = "overview" | "network" | "monitoring" | "vulns" | "costs" | "relations" | "sources" | "history";

export function AssetDetailPage() {
  const { id = "" } = useParams();
  const { t } = useTranslation();
  const { can } = useAuth();
  const nav = useNavigate();
  const qc = useQueryClient();
  const [tab, setTab] = useState<Tab>("overview");
  const money = useMoney();
  const [edit, setEdit] = useState(false);
  const [merge, setMerge] = useState(false);
  const confirm = useConfirm();
  const q = useQuery({ queryKey: ["asset", id], queryFn: () => get<AssetDetail>(`/assets/${id}`), refetchInterval: 60_000 });
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["asset-graph"] }); return qc.invalidateQueries({ queryKey: ["asset", id] }); };

  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data!;
  const a = d.asset;
  const statusRecords = d.records.filter((r) => r.status_state && !r.gone);
  const monRecords = statusRecords.filter((r) => r.kind === "checkmk" || r.kind === "wazuh");
  const vulnTotal = (a.vulns ?? []).reduce((x, y) => x + y, 0);

  const remove = async () => {
    if (!(await confirm.ask(t("asset.deleteConfirm")))) return;
    try { await del(`/assets/${id}`); await qc.invalidateQueries({ queryKey: ["assets"] }); nav("/assets"); } catch (e) { toast.err(errMsg(e)); }
  };

  return (
    <>
      {a.type === "application"
        ? <Link to="/applications" className="mb-3 inline-flex items-center gap-1 text-[12.5px] text-fg-soft hover:text-brand"><ArrowLeft size={14} /> {t("nav.applications")}</Link>
        : <Link to="/assets" className="mb-3 inline-flex items-center gap-1 text-[12.5px] text-fg-soft hover:text-brand"><ArrowLeft size={14} /> {t("nav.assets")}</Link>}
      <PageHeader
        kicker={t(`assetType.${a.type}`)}
        title={<span className="flex items-center gap-3"><span className="grid h-10 w-10 place-items-center rounded-xl bg-brand/12 text-brand"><TypeIcon type={a.type} size={22} /></span>{a.name}</span>}
        actions={can("editor") && <>
          <Button icon={<Combine size={15} />} onClick={() => setMerge(true)}>{t("merge.merge")}</Button>
          <Button icon={<Pencil size={15} />} onClick={() => setEdit(true)}>{t("common.edit")}</Button>
          <Button variant="danger" icon={<Trash2 size={15} />} onClick={remove} aria-label={t("common.delete")} />
        </>}>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <HealthBadge h={a.health} />
          <Badge tone={a.status === "active" ? "brand" : "neutral"}>{t(`assetStatus.${a.status}`)}</Badge>
          <Badge tone={a.criticality === "critical" ? "crit" : a.criticality === "high" ? "warn" : "neutral"}>{t("field.criticality")}: {t(`criticality.${a.criticality}`)}</Badge>
          {a.primary_internal_ip && <span className="inline-flex items-center gap-1.5 rounded-md border border-line px-2 py-0.5 text-[12.5px]"><span className="text-[10.5px] font-semibold uppercase tracking-wider text-fg-soft">{t("asset.internal")}</span><Copy text={a.primary_internal_ip} /></span>}
          {a.primary_external_ip && <span className="inline-flex items-center gap-1.5 rounded-md border border-line px-2 py-0.5 text-[12.5px]"><span className="text-[10.5px] font-semibold uppercase tracking-wider text-fg-soft">{t("asset.external")}</span><Copy text={a.primary_external_ip} /></span>}
          {a.environment && <Badge>{t("field.environment")}: {a.environment}</Badge>}
          {a.cost_monthly != null && <button onClick={() => setTab("costs")}><Badge>{t("costs.perMonthShort", { v: money(a.cost_monthly) })}</Badge></button>}
          {a.url && <a href={a.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 rounded-md border border-line px-2 py-0.5 text-[12.5px] hover:border-brand hover:text-brand">{a.url.replace(/^https?:\/\//, "")} <ExternalLink size={11} /></a>}
          {a.sources.map((s) => <SourceChip key={s} kind={s} full />)}
          {a.last_seen_at && <span className="text-[12px] text-fg-soft">{t("common.lastSeen")} {ago(a.last_seen_at)}</span>}
        </div>
      </PageHeader>

      {d.merge_candidates > 0 && (
        <Link to="/merge" className="mb-5 flex items-center gap-3 rounded-xl border border-warn/40 bg-warn/10 px-4 py-3 text-[13.5px] hover:border-warn">
          <Combine size={18} className="text-warn" /> {t("asset.candidates", { n: d.merge_candidates })} →
        </Link>
      )}

      <Tabs value={tab} onChange={setTab} tabs={[
        { id: "overview", label: t("asset.overview") },
        { id: "network", label: t("asset.network"), badge: <Count n={d.ips.length} /> },
        { id: "monitoring", label: t("asset.monitoring"), badge: monRecords.length > 0 ? <HealthDot h={worst(monRecords.map((r) => r.status_state))} pulse={false} size={8} /> : undefined },
        { id: "vulns", label: t("nav.vulns"), badge: vulnTotal > 0 ? <span className={cx("rounded-full px-1.5 text-[10.5px] font-semibold", a.vulns![0] > 0 ? "bg-crit text-white" : "bg-soft text-fg-soft")}>{vulnTotal}</span> : undefined },
        { id: "costs", label: t("costs.tab") },
        { id: "relations", label: t("asset.relations"), badge: <Count n={d.relations.length} /> },
        { id: "sources", label: t("asset.sourcesTab"), badge: <Count n={d.records.length} /> },
        { id: "history", label: t("asset.history") },
      ]} />

      {tab === "overview" && <Overview d={d} onRefresh={refresh} goMonitoring={() => setTab("monitoring")} />}
      {tab === "network" && <NetworkTab d={d} onRefresh={refresh} />}
      {tab === "monitoring" && (
        statusRecords.length === 0 ? <div className="card"><Empty>{t("asset.noMonitoring")}</Empty></div> : (
          <div className="grid gap-5 lg:grid-cols-2">{[...monRecords, ...statusRecords.filter((r) => !monRecords.includes(r))].map((r) => <StatusPanel key={r.id} r={r} />)}</div>
        )
      )}
      {tab === "vulns" && <AssetVulnsTab assetId={id} />}
      {tab === "costs" && <AssetCostsTab assetId={id} />}
      {tab === "relations" && <RelationsTab d={d} onRefresh={refresh} />}
      {tab === "sources" && <SourcesTab d={d} onRefresh={refresh} />}
      {tab === "history" && <HistoryTab id={id} />}

      <AssetForm open={edit} onClose={() => setEdit(false)} asset={a} />
      <MergeDialog open={merge} onClose={() => setMerge(false)} target={a} />
      {confirm.node}
    </>
  );
}

const Count = ({ n }: { n: number }) => n > 0 ? <span className="rounded-full bg-soft px-1.5 text-[10.5px] text-fg-soft">{n}</span> : null;
const rank: Record<string, number> = { crit: 5, warn: 4, unknown: 3, off: 2, ok: 1 };
const worst = (hs: (Health | null)[]) => hs.reduce<Health | null>((w, h) => (h && (!w || rank[h] > rank[w]) ? h : w), null);

// ---------------------------------------------------------------- Overview

function Overview({ d, onRefresh, goMonitoring }: { d: AssetDetail; onRefresh: () => void; goMonitoring: () => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const a = d.asset;
  // One entry per subnet: an address reported by several sources appears once per source.
  const prefixes = d.subnets.filter((s, i, all) => s.prefix && all.findIndex((o) => o.prefix?.id === s.prefix!.id) === i);
  const unlock = async (field: string) => {
    if (!can("editor")) return;
    try { await post(`/assets/${a.id}/unlock`, { field }); onRefresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const L = ({ f, children }: { f: string; children: ReactNode }) => (
    <span className="inline-flex items-center gap-1.5">
      {t(`field.${f}`)}
      {a.locked_fields.includes(f) && d.records.length > 0 && (
        <button title={t("asset.locked")} onClick={() => unlock(f)} className="text-warn hover:text-brand"><Lock size={11} /></button>
      )}
      {children}
    </span>
  );
  const recs = d.records.filter((r) => r.status_state && !r.gone);
  // Kubernetes details reported by Rancher (cluster, namespace, workloads …).
  const appAttrs = Object.entries(d.records.find((r) => r.kind === "rancher" && !r.gone)?.data.attributes ?? {})
    .filter(([k, v]) => v && ["cluster", "namespace", "replicas", "workloads", "images", "hosts"].includes(k));
  return (
    <div className="grid gap-5 lg:grid-cols-3">
      {a.type === "application" ? (
      <Card title={t("asset.identity")}>
        <dl className="m-0">
          <KV label={<L f="environment">{null}</L>}>{a.environment || "–"}</KV>
          <KV label={<L f="url">{null}</L>}>{a.url ? <a href={a.url} target="_blank" rel="noopener noreferrer" className="break-all hover:text-brand">{a.url}</a> : "–"}</KV>
          {appAttrs.map(([k, v]) => <KV key={k} label={t(`apps.attr.${k}`, { defaultValue: k })} mono={k !== "replicas"}>{v}</KV>)}
        </dl>
      </Card>
      ) : (
      <Card title={t("asset.identity")}>
        <dl className="m-0">
          <KV label={<L f="hostname">{null}</L>} mono>{a.hostname || "–"}</KV>
          <KV label={<L f="fqdn">{null}</L>} mono>{a.fqdn || "–"}</KV>
          <KV label={<L f="serial">{null}</L>} mono>{a.serial ? <Copy text={a.serial} /> : "–"}</KV>
          <KV label={<L f="vendor">{null}</L>}>{[a.vendor, a.model].filter(Boolean).join(" · ") || "–"}</KV>
          <KV label={<L f="os">{null}</L>}>{[a.os, a.os_version].filter(Boolean).join(" ") || "–"}</KV>
        </dl>
      </Card>
      )}
      <Card title={t("asset.ownership")}>
        <dl className="m-0">
          <KV label={t("field.site")}>{a.site_id ? <Link className="hover:text-brand" to={`/assets?site=${a.site_id}`}>{a.site_name}</Link> : "–"}</KV>
          <KV label={t("field.owner")}>{a.owner || <span className="text-warn">–</span>}</KV>
          <KV label={t("field.criticality")}>{t(`criticality.${a.criticality}`)}</KV>
          <KV label={t("field.tags")}>{a.tags.length ? <span className="flex flex-wrap gap-1">{a.tags.map((x) => <Link key={x} to={`/assets?tag=${encodeURIComponent(x)}`}><Badge>#{x}</Badge></Link>)}</span> : "–"}</KV>
          <KV label={t("asset.subnet")}>
            {prefixes.length ? (
              <span className="flex flex-col gap-0.5">{prefixes.map((s) => (
                <Link key={s.prefix!.id} to={`/ipam/prefixes/${s.prefix!.id}`} className="font-mono text-[12.5px] hover:text-brand">{s.prefix!.cidr}{s.prefix!.vlan_vid != null && <span className="text-fg-soft"> · VLAN {s.prefix!.vlan_vid}</span>}</Link>
              ))}</span>
            ) : "–"}
          </KV>
        </dl>
      </Card>
      <Card title={t("asset.lifecycle")}>
        <dl className="m-0">
          <KV label={t("field.purchase_date")}>{fmtDate(a.purchase_date)}</KV>
          <KV label={t("field.warranty_end")}><span className={cx(a.warranty_end && new Date(a.warranty_end) < new Date() && "text-crit")}>{fmtDate(a.warranty_end)}</span></KV>
          <KV label={t("field.eol_date")}><span className={cx(a.eol_date && new Date(a.eol_date) < new Date() && "text-crit")}>{fmtDate(a.eol_date)}</span></KV>
          <KV label={t("common.lastSeen")}>{a.last_seen_at ? ago(a.last_seen_at) : "–"}</KV>
          <KV label={t("common.updated")}>{ago(a.updated_at)}</KV>
        </dl>
      </Card>
      <AssetGraphCard assetId={a.id} className="lg:col-span-3" />
      {recs.length > 0 && (
        <Card title={t("asset.monitoring")} className="lg:col-span-3" actions={<button className="text-[12px] text-brand" onClick={goMonitoring}>{t("common.details")} →</button>}>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {recs.map((r) => (
              <button key={r.id} onClick={goMonitoring} className="rounded-xl border border-line p-3 text-left hover:border-brand">
                <div className="mb-2 flex items-center justify-between"><SourceChip kind={r.kind} full /><HealthDot h={r.status_state} /></div>
                <div className="truncate text-[13px]" title={r.status_summary}>{r.status_summary || t(`health.${r.status_state}`)}</div>
                <div className="mt-1 text-[11px] text-fg-soft">{ago(r.status_at)}</div>
              </button>
            ))}
          </div>
        </Card>
      )}
      <AssetDnsCard assetId={a.id} className="lg:col-span-3" />
      {a.notes && <Card title={t("asset.notes")} className="lg:col-span-3"><p className="m-0 whitespace-pre-wrap">{a.notes}</p></Card>}
    </div>
  );
}

// ---------------------------------------------------------------- Network

function NetworkTab({ d, onRefresh }: { d: AssetDetail; onRefresh: () => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const [ipOpen, setIpOpen] = useState(false);
  const [ifOpen, setIfOpen] = useState(false);
  const confirm = useConfirm();
  const subnetOf = new Map(d.subnets.map((s) => [s.ip, s.prefix]));
  const [hideAddr, setHideAddr] = useState<string | null>(null);
  const delIP = async (id: string) => {
    if (!(await confirm.ask(t("common.confirmDelete")))) return;
    try { await del(`/ips/${id}`); onRefresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const togglePrimary = async (id: string, on: boolean) => {
    try { await patch(`/ips/${id}`, { is_primary: on }); toast.ok(t(on ? "asset.primarySet" : "asset.primaryUnset")); onRefresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const unhide = async (network: string) => {
    try { await del(`/assets/${d.asset.id}/hidden-ips?network=${encodeURIComponent(network)}`); onRefresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const iconBtn = "rounded p-1 text-fg-soft hover:bg-soft";
  return (
    <div className="grid gap-5">
      <Card title={t("asset.addresses")} pad={false} actions={can("editor") && <Button size="sm" icon={<Plus size={13} />} onClick={() => setIpOpen(true)}>{t("asset.assignIP")}</Button>}>
        {d.ips.length === 0 ? <Empty>{t("asset.noIPs")}</Empty> : (
          <table className="data">
            <thead><tr><th>IP</th><th>{t("asset.subnet")}</th><th>{t("field.interface")}</th><th>{t("field.dns_name")}</th><th>{t("common.status")}</th><th>{t("field.sources")}</th><th /></tr></thead>
            <tbody>
              {d.ips.map((ip) => {
                const p = subnetOf.get(ip.address);
                return (
                  <tr key={ip.id}>
                    <td className="whitespace-nowrap font-mono text-[12.5px]">
                      <Copy text={ip.address} />
                      <IpScopeBadge isPrimary={ip.is_primary} isPublic={ip.public} />
                      {ip.conflict && <Badge tone="crit" className="ml-2">{t("asset.conflict")}</Badge>}
                    </td>
                    <td>{p ? <Link to={`/ipam/prefixes/${p.id}`} className="font-mono text-[12.5px] hover:text-brand">{p.cidr}</Link> : <Badge tone="warn">{t("ipam.issueOrphan")}</Badge>}
                      {p?.vlan_vid != null && <span className="ml-2 text-[12px] text-fg-soft">VLAN {p.vlan_vid}</span>}</td>
                    <td className="text-[12.5px]">{ip.interface ?? "–"}{ip.mac && <div className="font-mono text-[11px] text-fg-soft">{ip.mac}</div>}</td>
                    <td><IpDnsCell dnsName={ip.dns_name} names={ip.dns_names} /></td>
                    <td><Badge>{t(`ipam.ipStatus.${ip.status}`)}</Badge></td>
                    <td>{ip.source ? <SourceChip kind={ip.source} /> : <span className="text-[12px] text-fg-soft">{t("rel.manual")}</span>}</td>
                    <td className="whitespace-nowrap text-right"><AsmMark value={ip.address} />{can("editor") && (
                      <div className="inline-flex items-center gap-1">
                        <button className={cx(iconBtn, ip.is_primary ? "text-brand" : "hover:text-brand")}
                          title={ip.is_primary ? t("asset.unsetPrimary") : t("asset.makePrimaryHint", { scope: t(ip.public ? "asset.external" : "asset.internal") })}
                          aria-label={ip.is_primary ? t("asset.unsetPrimary") : t("asset.makePrimary")} aria-pressed={ip.is_primary}
                          onClick={() => togglePrimary(ip.id, !ip.is_primary)}><Star size={14} fill={ip.is_primary ? "currentColor" : "none"} /></button>
                        {ip.source
                          ? <button className={cx(iconBtn, "hover:text-fg")} title={t("asset.hideIP")} aria-label={t("asset.hideIP")} onClick={() => setHideAddr(ip.address)}><EyeOff size={14} /></button>
                          : <button className={cx(iconBtn, "hover:text-crit")} title={t("common.delete")} aria-label={t("common.delete")} onClick={() => delIP(ip.id)}><Trash2 size={14} /></button>}
                      </div>
                    )}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Card>
      {d.hidden_ips.length > 0 && (
        <Card title={t("asset.hidden")} pad={false}>
          <p className="m-0 border-b border-line px-5 py-2.5 text-[12.5px] text-fg-soft">{t("asset.hiddenHint")}</p>
          <table className="data">
            <tbody>
              {d.hidden_ips.map((h) => (
                <tr key={h.network}>
                  <td className="font-mono text-[12.5px]">{h.network}</td>
                  <td className="text-[12.5px] text-fg-soft">{h.created_by} · {ago(h.created_at)}</td>
                  <td className="text-right">{can("editor") && <Button size="sm" variant="ghost" icon={<Eye size={13} />} onClick={() => unhide(h.network)}>{t("asset.unhide")}</Button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
      <Card title={t("asset.interfaces")} pad={false} actions={can("editor") && <Button size="sm" icon={<Plus size={13} />} onClick={() => setIfOpen(true)}>{t("asset.addInterface")}</Button>}>
        {d.interfaces.length === 0 ? <Empty>{t("common.noData")}</Empty> : (
          <table className="data">
            <thead><tr><th>{t("common.name")}</th><th>MAC</th><th>{t("common.description")}</th><th>{t("field.sources")}</th><th /></tr></thead>
            <tbody>
              {d.interfaces.map((f) => (
                <tr key={f.id}>
                  <td className="font-semibold">{f.name}</td>
                  <td className="font-mono text-[12.5px]">{f.mac ? <Copy text={f.mac} /> : "–"}</td>
                  <td className="text-[12.5px] text-fg-soft">{f.description || "–"}</td>
                  <td>{f.source ? <SourceChip kind={f.source} /> : <span className="text-[12px] text-fg-soft">{t("rel.manual")}</span>}</td>
                  <td className="text-right">{can("editor") && !f.source && <button className="text-fg-soft hover:text-crit" onClick={async () => {
                    if (await confirm.ask(t("common.confirmDelete"))) { try { await del(`/interfaces/${f.id}`); onRefresh(); } catch (e) { toast.err(errMsg(e)); } }
                  }}><Trash2 size={14} /></button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <AssignIP open={ipOpen} onClose={() => setIpOpen(false)} asset={d.asset} interfaces={d.interfaces} onDone={onRefresh} />
      <AddInterface open={ifOpen} onClose={() => setIfOpen(false)} assetId={d.asset.id} onDone={onRefresh} />
      <HideIP address={hideAddr} assetId={d.asset.id} onClose={() => setHideAddr(null)} onDone={onRefresh} />
      {confirm.node}
    </div>
  );
}

// Suggested ranges for hiding: the address itself and its typical enclosing networks.
function hideRanges(addr: string): string[] {
  if (addr.includes(":")) return [`${addr}/128`, `${addr}/64`];
  const o = addr.split(".");
  return [`${addr}/32`, `${o[0]}.${o[1]}.${o[2]}.0/24`, `${o[0]}.${o[1]}.0.0/16`];
}

export function HideIP({ address, assetId, onClose, onDone }: { address: string | null; assetId: string; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation();
  const [net, setNet] = useState("");
  const [busy, setBusy] = useState(false);
  const [prev, setPrev] = useState<string | null>(null);
  if (address !== prev) { setPrev(address); setNet(address ? `${address}${address.includes(":") ? "/128" : "/32"}` : ""); }
  const submit = async () => {
    setBusy(true);
    try {
      const r = await post<{ removed: number }>(`/assets/${assetId}/hidden-ips`, { network: net });
      toast.ok(t("asset.hideDone", { n: r.removed })); onDone(); onClose();
    } catch (e) { toast.err(errMsg(e)); } finally { setBusy(false); }
  };
  return (
    <Modal open={address !== null} onClose={onClose} title={t("asset.hideTitle")}
      footer={<><Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" icon={<EyeOff size={14} />} disabled={!net || busy} onClick={submit}>{t("asset.hideIP")}</Button></>}>
      <div className="grid gap-3">
        <p className="m-0 text-[13px] text-fg-soft">{t("asset.hideHint")}</p>
        <Field label={t("asset.hideRange")}>
          <input className="input font-mono" value={net} onChange={(e) => setNet(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && net) submit(); }} />
        </Field>
        {address && (
          <div className="flex flex-wrap gap-2">
            {hideRanges(address).map((r) => (
              <button key={r} type="button" onClick={() => setNet(r)}
                className={cx("rounded-md border px-2 py-1 font-mono text-[12px]", net === r ? "border-brand bg-brand/8 text-brand" : "border-line text-fg-soft hover:border-brand/50")}>{r}</button>
            ))}
          </div>
        )}
      </div>
    </Modal>
  );
}

export function AssignIP({ open, onClose, asset, interfaces, onDone, prefixId, address }: {
  open: boolean; onClose: () => void; asset?: Asset; interfaces?: AssetDetail["interfaces"]; onDone: () => void; prefixId?: string; address?: string;
}) {
  const { t } = useTranslation();
  const prefixes = useQuery({ queryKey: ["prefixes"], queryFn: () => get<Prefix[]>("/prefixes"), enabled: open });
  const [mode, setMode] = useState<"next" | "manual">(address ? "manual" : "next");
  const [f, setF] = useState({ prefix_id: prefixId ?? "", address: address ?? "", interface_id: "", status: "active", dns_name: "", is_primary: false, description: "" });
  const [target, setTarget] = useState<Asset | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [conflict, setConflict] = useState(false);
  const [busy, setBusy] = useState(false);
  const leaf = (prefixes.data ?? []).filter((p) => !p.is_pool);

  const submit = async (force = false) => {
    setErr(null); setBusy(true);
    const body: Record<string, unknown> = { status: f.status, dns_name: f.dns_name, is_primary: f.is_primary, description: f.description, force };
    if (mode === "next") body.prefix_id = f.prefix_id; else { body.address = f.address.trim(); if (f.prefix_id) body.prefix_id = f.prefix_id; }
    if (f.interface_id) body.interface_id = f.interface_id;
    const aid = asset?.id ?? target?.id;
    try {
      const r = aid ? await post<{ address: string }>(`/assets/${aid}/ips`, body) : await post<{ address: string }>("/ips", body);
      toast.ok(`${r.address} ✓`);
      setConflict(false); onDone(); onClose();
    } catch (e) {
      const code = (e as { code?: string }).code;
      if (code === "ip_in_use") setConflict(true);
      setErr(errMsg(e));
    } finally { setBusy(false); }
  };

  return (
    <Modal open={open} onClose={onClose} title={asset ? `${t("asset.assignIP")} · ${asset.name}` : t("ipam.reserve")}
      footer={<>
        <Button onClick={onClose}>{t("common.cancel")}</Button>
        {conflict && <Button variant="danger" loading={busy} onClick={() => submit(true)}>Force</Button>}
        <Button variant="primary" loading={busy} onClick={() => submit(false)} disabled={mode === "next" ? !f.prefix_id : !f.address}>{t("common.save")}</Button>
      </>}>
      <div className="flex flex-col gap-4">
        <ErrorBox error={err} />
        {!asset && (
          <Field label="Asset" hint={t("ipam.reserveHint")}><AssetPicker value={target} onChange={setTarget} /></Field>
        )}
        <div className="flex gap-2">
          {(["next", "manual"] as const).map((m) => (
            <button key={m} onClick={() => setMode(m)} className={cx("flex-1 rounded-lg border px-3 py-2 text-[13px] font-semibold", mode === m ? "border-brand bg-brand/10 text-brand-deep dark:text-brand-lite" : "border-line")}>
              {m === "next" ? t("ipam.nextFree") : "IP"}
            </button>
          ))}
        </div>
        <Field label={mode === "next" ? t("asset.nextFree") : t("asset.subnet") + ` (${t("common.optional")})`}>
          <select className="input" value={f.prefix_id} onChange={(e) => setF({ ...f, prefix_id: e.target.value })}>
            <option value="">–</option>
            {leaf.map((p) => <option key={p.id} value={p.id}>{p.cidr}{p.vrf_name ? ` [${p.vrf_name}]` : ""}{p.vlan_vid != null ? ` · VLAN ${p.vlan_vid}` : ""}{p.description ? ` · ${p.description}` : ""} · {p.utilization.toFixed(0)}%</option>)}
          </select>
        </Field>
        {mode === "manual" && <Field label="IP"><input className="input font-mono" placeholder="10.0.0.10" value={f.address} onChange={(e) => setF({ ...f, address: e.target.value })} /></Field>}
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={t("common.status")}>
            <select className="input" value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}>
              {["active", "reserved", "dhcp", "deprecated"].map((s) => <option key={s} value={s}>{t(`ipam.ipStatus.${s}`)}</option>)}
            </select>
          </Field>
          {interfaces && interfaces.length > 0 && (
            <Field label={t("field.interface")}>
              <select className="input" value={f.interface_id} onChange={(e) => setF({ ...f, interface_id: e.target.value })}>
                <option value="">–</option>{interfaces.map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}
              </select>
            </Field>
          )}
          <Field label={t("field.dns_name")}><input className="input" value={f.dns_name} onChange={(e) => setF({ ...f, dns_name: e.target.value })} /></Field>
          <Field label={t("common.description")}><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        </div>
        {(asset || target) && (
          <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" className="accent-[var(--color-brand)]" checked={f.is_primary} onChange={(e) => setF({ ...f, is_primary: e.target.checked })} /> {t("asset.primary")}</label>
        )}
      </div>
    </Modal>
  );
}

function AddInterface({ open, onClose, assetId, onDone }: { open: boolean; onClose: () => void; assetId: string; onDone: () => void }) {
  const { t } = useTranslation();
  const [f, setF] = useState({ name: "", mac: "", description: "" });
  const [err, setErr] = useState<string | null>(null);
  const save = async () => {
    try { await post(`/assets/${assetId}/interfaces`, f); setF({ name: "", mac: "", description: "" }); onDone(); onClose(); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <Modal open={open} onClose={onClose} title={t("asset.addInterface")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" disabled={!f.name} onClick={save}>{t("common.save")}</Button></>}>
      <div className="grid gap-4">
        <ErrorBox error={err} />
        <Field label={t("common.name")}><input className="input" autoFocus placeholder="eth0" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
        <Field label="MAC"><input className="input font-mono" placeholder="00:11:22:33:44:55" value={f.mac} onChange={(e) => setF({ ...f, mac: e.target.value })} /></Field>
        <Field label={t("common.description")}><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- Relations

type Impact = { id: string; name: string; type: string; health: Health | null; criticality: string; depth: number; via: string };

function RelationsTab({ d, onRefresh }: { d: AssetDetail; onRefresh: () => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const [add, setAdd] = useState(false);
  const impact = useQuery({ queryKey: ["impact", d.asset.id], queryFn: () => get<Impact[]>(`/assets/${d.asset.id}/impact`) });
  const confirm = useConfirm();
  const out = d.relations.filter((r) => r.direction === "out");
  const inc = d.relations.filter((r) => r.direction === "in");
  const remove = async (id: string) => {
    if (!(await confirm.ask(t("common.confirmDelete")))) return;
    try { await del(`/relations/${id}`); onRefresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const list = (rs: typeof out, dir: "out" | "in") => rs.length === 0 ? <div className="px-4 py-4 text-[13px] text-fg-soft">{t("common.noData")}</div> : (
    <ul className="m-0 list-none divide-y divide-[var(--line)] p-0">
      {rs.map((r) => (
        <li key={r.id} className="flex items-center gap-3 px-4 py-2.5">
          <span className="w-28 shrink-0 text-[12px] text-fg-soft">{t(dir === "out" ? `rel.${r.type}` : `rel.${r.type}_in`)}</span>
          <HealthDot h={r.other_health} />
          <TypeIcon type={r.other_type} size={15} className="text-fg-soft" />
          <Link to={`/assets/${r.other_id}`} className="flex-1 truncate font-semibold hover:text-brand">{r.other_name}</Link>
          {r.origin === "manual" ? (can("editor") && <button className="text-fg-soft hover:text-crit" onClick={() => remove(r.id)}><Trash2 size={14} /></button>) : <SourceChip kind={r.origin} />}
        </li>
      ))}
    </ul>
  );
  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <Card title={t("asset.relationsOut")} pad={false} actions={can("editor") && <Button size="sm" icon={<Plus size={13} />} onClick={() => setAdd(true)}>{t("asset.addRelation")}</Button>}>{list(out, "out")}</Card>
      <Card title={t("asset.relationsIn")} pad={false}>{list(inc, "in")}</Card>
      <Card className="lg:col-span-2" title={<span className="inline-flex items-center gap-2"><Zap size={13} className="text-coral" />{t("asset.impact")}</span>}
        actions={<Link to={`/map?focus=${d.asset.id}`} className="inline-flex items-center gap-1 text-[12px] text-brand"><GitBranch size={13} /> {t("nav.map")}</Link>}>
        <p className="mb-3 mt-0 text-[13px] text-fg-soft">{t("asset.impactHint", { name: d.asset.name })}</p>
        {impact.data && impact.data.length === 0 && <div className="text-[13px] text-fg-soft">{t("asset.impactNone")}</div>}
        <div className="flex flex-col gap-1">
          {impact.data?.map((i) => (
            <Link key={i.id} to={`/assets/${i.id}`} className="flex items-center gap-3 rounded-lg px-2 py-1.5 hover:bg-brand/6" style={{ paddingLeft: 8 + (i.depth - 1) * 22 }}>
              <span className="w-14 shrink-0 font-mono text-[11px] text-fg-soft">{t("asset.depth")} {i.depth}</span>
              <HealthDot h={i.health} /><TypeIcon type={i.type} size={15} className="text-fg-soft" />
              <span className="flex-1 truncate font-medium">{i.name}</span>
              <span className="text-[11.5px] text-fg-soft">{t(`rel.${i.via}`)}</span>
              {(i.criticality === "critical" || i.criticality === "high") && <Badge tone={i.criticality === "critical" ? "crit" : "warn"}>{t(`criticality.${i.criticality}`)}</Badge>}
            </Link>
          ))}
        </div>
      </Card>
      <AddRelation open={add} onClose={() => setAdd(false)} source={d.asset} onDone={() => { onRefresh(); void impact.refetch(); }} />
      {confirm.node}
    </div>
  );
}

function AddRelation({ open, onClose, source, onDone }: { open: boolean; onClose: () => void; source: Asset; onDone: () => void }) {
  const { t } = useTranslation();
  const [type, setType] = useState<string>("depends_on");
  const [target, setTarget] = useState<Asset | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const save = async () => {
    try { await post("/relations", { source_asset_id: source.id, target_asset_id: target!.id, type }); setTarget(null); onDone(); onClose(); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <Modal open={open} onClose={onClose} title={t("asset.addRelation")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" disabled={!target} onClick={save}>{t("common.save")}</Button></>}>
      <div className="grid gap-4">
        <ErrorBox error={err} />
        <Field label={t("rel.type")}>
          <select className="input" value={type} onChange={(e) => setType(e.target.value)}>
            {RELATION_TYPES.map((r) => <option key={r} value={r}>{source.name} {t(`rel.${r}`)} …</option>)}
          </select>
        </Field>
        <Field label={t("rel.target")}><AssetPicker value={target} onChange={setTarget} exclude={source.id} /></Field>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- Sources

const MATRIX = ["name", "hostname", "fqdn", "vendor", "model", "serial", "os", "os_version"] as const;

function SourcesTab({ d, onRefresh }: { d: AssetDetail; onRefresh: () => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const nav = useNavigate();
  const confirm = useConfirm();
  const split = async (r: SourceRecord) => {
    if (!(await confirm.ask(t("asset.splitConfirm")))) return;
    try { const res = await post<{ asset_id: string }>(`/records/${r.id}/split`); toast.ok("✓"); onRefresh(); nav(`/assets/${res.asset_id}`); } catch (e) { toast.err(errMsg(e)); }
  };
  if (d.records.length === 0) return <div className="card"><Empty>{t("rel.manual")} – {t("common.noData")}</Empty></div>;
  const a = d.asset as unknown as Record<string, string>;
  return (
    <div className="grid gap-5">
      <p className="m-0 text-[13px] text-fg-soft">{t("asset.sourcesHint")}</p>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {d.records.map((r) => (
          <div key={r.id} className={cx("card p-4", r.gone && "opacity-60")}>
            <div className="mb-2 flex items-center gap-2">
              <SourceChip kind={r.kind} full />
              <Link to={`/sources/${r.connector_id}`} className="flex-1 truncate text-[13px] font-semibold hover:text-brand">{r.connector_name}</Link>
              {r.status_state && <HealthDot h={r.status_state} />}
            </div>
            <div className="truncate font-mono text-[11.5px] text-fg-soft" title={r.external_id}>{r.external_id}</div>
            <div className="mt-2 flex flex-wrap gap-1.5 text-[12px]">
              <Badge tone="brand">{t("asset.linkReason")}: {t(`merge.reasons.${r.link_reason}`, { defaultValue: r.link_reason || "–" })}</Badge>
              {r.gone && <Badge tone="warn">{t("asset.gone")}</Badge>}
            </div>
            <div className="mt-2 text-[11.5px] text-fg-soft">{t("common.lastSeen")} {ago(r.last_seen_at)} · {t("common.created")} {fmtDate(r.first_seen_at)}</div>
            {can("editor") && !isScannerKind(r.kind) && d.records.filter((x) => !isScannerKind(x.kind)).length > 1 && (
              <Button size="sm" variant="ghost" className="mt-2 -ml-2" icon={<Scissors size={13} />} onClick={() => split(r)}>{t("asset.split")}</Button>
            )}
          </div>
        ))}
      </div>
      <Card title={t("asset.fieldMatrix")} pad={false}>
        <div className="overflow-x-auto scroll-thin">
          <table className="data">
            <thead><tr><th>{t("asset.field")}</th><th>Netventory</th>{d.records.map((r) => <th key={r.id}><SourceChip kind={r.kind} /> <span className="normal-case">{r.connector_name}</span></th>)}</tr></thead>
            <tbody>
              {MATRIX.map((f) => {
                const vals = d.records.map((r) => String((r.data as Record<string, unknown>)[f] ?? ""));
                const distinct = new Set(vals.filter(Boolean).map((v) => v.toLowerCase()));
                return (
                  <tr key={f}>
                    <td className="text-fg-soft">{t(`field.${f}`)}{d.asset.locked_fields.includes(f) && <Lock size={11} className="ml-1 inline text-warn" />}</td>
                    <td className="font-semibold">{a[f] || "–"}</td>
                    {vals.map((v, i) => <td key={i} className={cx("text-[12.5px]", distinct.size > 1 && v && "text-[#9a6a00] dark:text-warn", v && v.toLowerCase() === (a[f] ?? "").toLowerCase() && "font-semibold")}>{v || <span className="text-fg-soft">–</span>}</td>)}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
      {confirm.node}
    </div>
  );
}

// ---------------------------------------------------------------- History

function HistoryTab({ id }: { id: string }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: ["history", id], queryFn: () => get<AuditEntry[]>(`/assets/${id}/history`) });
  if (q.isLoading) return <Spinner />;
  if (!q.data?.length) return <div className="card"><Empty>{t("common.noData")}</Empty></div>;
  return (
    <div className="card">
      <ol className="m-0 list-none p-0">
        {q.data.map((e) => (
          <li key={e.id} className="relative border-b border-line px-5 py-3 last:border-0">
            <div className="flex flex-wrap items-baseline gap-x-3">
              <span className="font-mono text-[12px] text-brand">{e.action}</span>
              <span className="font-medium">{e.summary}</span>
              <span className="ml-auto text-[12px] text-fg-soft">{e.username} · {fmtDate(e.at, true)}</span>
            </div>
            <Diff diff={e.diff} />
          </li>
        ))}
      </ol>
    </div>
  );
}

function Diff({ diff }: { diff: unknown }) {
  if (!diff || typeof diff !== "object" || Array.isArray(diff)) return null;
  const entries = Object.entries(diff as Record<string, unknown>).filter(([, v]) => Array.isArray(v) && v.length === 2);
  if (entries.length === 0) return null;
  const s = (v: unknown) => (v === null || v === undefined || v === "" ? "∅" : Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v));
  return (
    <div className="mt-1.5 flex flex-col gap-0.5 text-[12px]">
      {entries.map(([k, v]) => {
        const [from, to] = v as [unknown, unknown];
        return <div key={k}><span className="text-fg-soft">{k}:</span> <span className="text-crit line-through">{s(from)}</span> → <span className="text-brand-deep dark:text-brand-lite">{s(to)}</span></div>;
      })}
    </div>
  );
}

// ---------------------------------------------------------------- Manual merge

function MergeDialog({ open, onClose, target }: { open: boolean; onClose: () => void; target: Asset }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [other, setOther] = useState<Asset | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const go = async () => {
    try {
      await post("/assets/merge", { target: target.id, source: other!.id });
      await qc.invalidateQueries({ queryKey: ["asset", target.id] });
      await qc.invalidateQueries({ queryKey: ["assets"] });
      setOther(null); toast.ok("✓"); onClose();
    } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <Modal open={open} onClose={onClose} title={t("asset.mergeWith")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" disabled={!other} onClick={go}>{t("merge.merge")}</Button></>}>
      <div className="grid gap-4">
        <p className="m-0 text-[13px] text-fg-soft">{t("asset.mergeHint")}</p>
        <ErrorBox error={err} />
        <AssetPicker value={other} onChange={setOther} exclude={target.id} />
      </div>
    </Modal>
  );
}
