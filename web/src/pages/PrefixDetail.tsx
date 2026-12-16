import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ArrowLeft, Pencil, Plus, Radar, Sparkles, Trash2 } from "lucide-react";
import { del, get, post, type IP, type Prefix } from "../lib/api";
import { useAuth } from "../lib/auth";
import { AsmPrefixButton } from "../components/AsmMark";
import { intToV4, parseCidr, v4ToInt } from "../lib/ip";
import { cx, errMsg } from "../lib/util";
import { PrefixForm } from "../components/PrefixForm";
import { ConnectorForm } from "../components/ConnectorForm";
import { Badge, Button, Card, Copy, ErrorBox, Field, KV, Modal, PageHeader, SourceChip, Spinner, TypeIcon, UtilBar, toast, useConfirm } from "../components/ui";
import { IpDnsCell } from "../components/DnsLinks";
import { AssignIP } from "./AssetDetail";

type Range = { id: string; start: string; end: string; kind: string; description: string };
type Detail = { prefix: Prefix; parents: Prefix[]; children: Prefix[]; ips: IP[]; ranges: Range[]; free: { start: string; end: string }[] };

const tileColor: Record<string, string> = {
  active: "bg-brand text-white", reserved: "bg-net-blue/80 text-white", dhcp: "bg-warn/70 text-ink", deprecated: "bg-off text-ink",
  range: "bg-warn/25", gateway: "bg-dark-1 text-mist dark:bg-mist dark:text-ink", conflict: "bg-crit text-white", network: "bg-sand-2 dark:bg-dark-3 text-fg-soft",
  free: "bg-surface border border-line hover:border-brand",
};

export function PrefixDetailPage() {
  const { id = "" } = useParams();
  const { t } = useTranslation();
  const { can } = useAuth();
  const nav = useNavigate();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const q = useQuery({ queryKey: ["prefix", id], queryFn: () => get<Detail>(`/prefixes/${id}`) });
  const [edit, setEdit] = useState(false);
  const [scan, setScan] = useState(false);
  const [child, setChild] = useState(false);
  const [assign, setAssign] = useState<{ address?: string } | null>(null);
  const [range, setRange] = useState(false);

  const grid = useMemo(() => {
    const d = q.data;
    if (!d) return null;
    const c = parseCidr(d.prefix.cidr);
    if (!c || c.bits < 22) return null;
    const size = 2 ** (32 - c.bits);
    const byAddr = new Map<number, IP[]>();
    for (const ip of d.ips) { const n = v4ToInt(ip.address); if (n !== null) byAddr.set(n, [...(byAddr.get(n) ?? []), ip]); }
    const ranges = d.ranges.map((r) => ({ s: v4ToInt(r.start) ?? 0, e: v4ToInt(r.end) ?? 0, r }));
    const gw = d.prefix.gateway ? v4ToInt(d.prefix.gateway) : null;
    return Array.from({ length: size }, (_, i) => {
      const n = c.base + i;
      const ips = byAddr.get(n) ?? [];
      const rg = ranges.find((x) => n >= x.s && n <= x.e);
      let kind = "free";
      if (size > 2 && (i === 0 || i === size - 1)) kind = "network";
      // Several rows of one asset (one per data source) are not a conflict.
      else if (ips.some((x) => x.conflict) || new Set(ips.map((x) => x.asset_id ?? `ip:${x.id}`)).size > 1) kind = "conflict";
      else if (ips.length) kind = ips[0].status;
      else if (n === gw) kind = "gateway";
      else if (rg) kind = "range";
      return { n, addr: intToV4(n), kind, ips, range: rg?.r };
    });
  }, [q.data]);

  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data!;
  const p = d.prefix;
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["prefix", id] }); void qc.invalidateQueries({ queryKey: ["prefixes"] }); };

  const nextFree = async () => {
    try { const r = await post<{ address: string }>(`/prefixes/${id}/next-free`); setAssign({ address: r.address }); } catch (e) { toast.err(errMsg(e)); }
  };
  const remove = async () => {
    if (!(await confirm.ask(t("common.confirmDelete")))) return;
    try { await del(`/prefixes/${id}`); await qc.invalidateQueries({ queryKey: ["prefixes"] }); nav("/ipam"); } catch (e) { toast.err(errMsg(e)); }
  };

  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-1 text-[12.5px] text-fg-soft">
        <Link to="/ipam" className="inline-flex items-center gap-1 hover:text-brand"><ArrowLeft size={14} /> {t("nav.prefixes")}</Link>
        {d.parents.map((x) => <span key={x.id}> / <Link to={`/ipam/prefixes/${x.id}`} className="font-mono hover:text-brand">{x.cidr}</Link></span>)}
      </div>
      <PageHeader kicker={[p.vrf_name ?? t("common.global"), p.purpose && t(`ipam.purposes.${p.purpose}`)].filter(Boolean).join(" · ")}
        title={<span className="font-mono">{p.cidr}</span>}
        actions={<>
          {!p.is_pool && <Button variant="primary" icon={<Sparkles size={15} />} onClick={nextFree}>{t("ipam.nextFree")}</Button>}
          {can("editor") && <Button icon={<Plus size={15} />} onClick={() => setChild(true)}>{t("ipam.newPrefix")}</Button>}
          <AsmPrefixButton prefixId={id} />
          {can("admin") && <Button icon={<Radar size={15} />} onClick={() => setScan(true)}>{t("agents.scanPrefix")}</Button>}
          {can("editor") && <Button icon={<Pencil size={15} />} onClick={() => setEdit(true)}>{t("common.edit")}</Button>}
          {can("editor") && <Button variant="danger" icon={<Trash2 size={15} />} onClick={remove} />}
        </>}>
        {p.description && <p className="mb-0 mt-1 text-fg-soft">{p.description}</p>}
      </PageHeader>

      <div className="mb-5 grid gap-5 lg:grid-cols-[1fr_2fr]">
        <Card title={t("common.details")}>
          <dl className="m-0">
            <KV label={t("ipam.utilization")}><UtilBar pct={p.utilization} /></KV>
            <KV label={t("ipam.used")} mono>{p.used} {t("ipam.of")} {p.usable}</KV>
            <KV label={t("ipam.gateway")} mono>{p.gateway ?? "–"}</KV>
            <KV label={t("common.vlan")}>{p.vlan_vid != null ? `${p.vlan_vid} · ${p.vlan_name}` : "–"}</KV>
            <KV label={t("common.site")}>{p.site_name ?? "–"}</KV>
            <KV label={t("common.vrf")}>{p.vrf_name ?? t("common.global")}</KV>
          </dl>
          <div className="mt-4 flex gap-2">
            <Link to={`/assets?prefix=${p.id}`} className="text-[12.5px] text-brand">{t("nav.assets")} →</Link>
          </div>
        </Card>
        <Card title={t("ipam.free")} pad={false}>
          {d.free.length === 0 ? <div className="px-4 py-4 text-[13px] text-fg-soft">{t("common.noData")}</div> : (
            <div className="flex max-h-[230px] flex-wrap gap-1.5 overflow-y-auto p-4 scroll-thin">
              {d.free.map((r, i) => (
                <button key={i} onClick={() => can("editor") && setAssign({ address: r.start })} className="rounded-md border border-line px-2 py-1 font-mono text-[12px] hover:border-brand">
                  {r.start === r.end ? r.start : `${r.start} – ${r.end.split(/[.:]/).pop()}`}
                </button>
              ))}
            </div>
          )}
        </Card>
      </div>

      {d.children.length > 0 && (
        <Card title={t("ipam.children")} pad={false} className="mb-5">
          <table className="data">
            <tbody>
              {d.children.map((c) => (
                <tr key={c.id}>
                  <td><Link to={`/ipam/prefixes/${c.id}`} className="font-mono font-semibold hover:text-brand">{c.cidr}</Link></td>
                  <td>{c.description}</td><td className="text-[12.5px]">{c.vlan_vid != null ? `VLAN ${c.vlan_vid}` : ""}</td>
                  <td className="w-[240px]"><UtilBar pct={c.utilization} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}

      {grid && (
        <Card title={t("ipam.grid")} className="mb-5">
          <div className="mb-3 flex flex-wrap gap-3 text-[11.5px] text-fg-soft">
            {(["active", "reserved", "dhcp", "range", "gateway", "conflict", "network", "free"] as const).map((k) => (
              <span key={k} className="flex items-center gap-1.5"><span className={cx("inline-block h-3 w-3 rounded-[3px]", tileColor[k])} />{t(`ipam.legend.${k}`)}</span>
            ))}
          </div>
          <div className="grid gap-[3px]" style={{ gridTemplateColumns: `repeat(${grid.length >= 256 ? 32 : 16}, minmax(0, 1fr))` }}>
            {grid.map((c) => {
              const ip = c.ips[0];
              const title = [c.addr, ip?.asset_name, ip?.dns_name, c.range && `${c.range.kind}: ${c.range.description}`, c.kind !== "free" && t(`ipam.legend.${c.kind}`, { defaultValue: c.kind })].filter(Boolean).join(" · ");
              const last = c.addr.split(".")[3];
              const cls = cx("flex aspect-square items-center justify-center rounded-[4px] font-mono text-[9.5px] transition-transform hover:scale-110", tileColor[c.kind] ?? tileColor.active);
              if (ip?.asset_id) return <Link key={c.n} to={`/assets/${ip.asset_id}`} title={title} className={cls}>{last}</Link>;
              if (c.kind === "free" || c.kind === "range") return <button key={c.n} title={title} className={cls} onClick={() => can("editor") && setAssign({ address: c.addr })}>{last}</button>;
              return <span key={c.n} title={title} className={cls}>{last}</span>;
            })}
          </div>
        </Card>
      )}
      {!grid && !p.is_pool && <p className="mb-5 text-[12.5px] text-fg-soft">{t("ipam.gridTooLarge")}</p>}

      <div className="grid gap-5 lg:grid-cols-[2fr_1fr]">
        <Card title={t("ipam.addressesTitle")} pad={false}>
          {d.ips.length === 0 ? <div className="px-4 py-4 text-[13px] text-fg-soft">{t("common.noData")}</div> : (
            <div className="max-h-[520px] overflow-y-auto scroll-thin">
              <table className="data">
                <thead><tr><th>IP</th><th>Asset</th><th>{t("field.dns_name")}</th><th>{t("common.status")}</th><th>{t("field.sources")}</th></tr></thead>
                <tbody>
                  {d.ips.map((ip) => (
                    <tr key={ip.id}>
                      <td className="font-mono text-[12.5px]"><Copy text={ip.address} />{ip.conflict && <Badge tone="crit" className="ml-2">{t("asset.conflict")}</Badge>}</td>
                      <td>{ip.asset_id ? <Link to={`/assets/${ip.asset_id}`} className="inline-flex items-center gap-2 font-medium hover:text-brand"><TypeIcon type={ip.asset_type ?? "other"} size={14} className="text-fg-soft" />{ip.asset_name}</Link> : <span className="text-fg-soft">{ip.description || "–"}</span>}</td>
                      <td><IpDnsCell dnsName={ip.dns_name} names={ip.dns_names} /></td>
                      <td><Badge>{t(`ipam.ipStatus.${ip.status}`)}</Badge></td>
                      <td>{ip.source ? <SourceChip kind={ip.source} /> : <span className="text-[12px] text-fg-soft">{t("rel.manual")}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <Card title={t("ipam.ranges")} pad={false} actions={can("editor") && <Button size="sm" icon={<Plus size={13} />} onClick={() => setRange(true)}>{t("ipam.addRange")}</Button>}>
          {d.ranges.length === 0 ? <div className="px-4 py-4 text-[13px] text-fg-soft">{t("common.noData")}</div> : (
            <ul className="m-0 list-none divide-y divide-[var(--line)] p-0">
              {d.ranges.map((r) => (
                <li key={r.id} className="flex items-center gap-3 px-4 py-2.5 text-[13px]">
                  <Badge tone={r.kind === "dhcp" ? "warn" : "neutral"}>{r.kind.toUpperCase()}</Badge>
                  <span className="flex-1 font-mono text-[12px]">{r.start} – {r.end}<div className="font-sans text-[11.5px] text-fg-soft">{r.description}</div></span>
                  {can("editor") && <button className="text-fg-soft hover:text-crit" onClick={async () => { if (await confirm.ask(t("common.confirmDelete"))) { await del(`/ranges/${r.id}`).catch((e) => toast.err(errMsg(e))); refresh(); } }}><Trash2 size={14} /></button>}
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <PrefixForm open={edit} onClose={() => setEdit(false)} prefix={p} />
      {scan && <ConnectorForm open={scan} onClose={() => setScan(false)} onSaved={(cid) => nav(`/sources/${cid}`)}
        preset={{ kind: "agent_netscan", name: `Scan ${p.cidr}`, options: { prefix_ids: p.id, ports: "common", ...(p.vrf_id ? { vrf_id: p.vrf_id } : {}) } }} />}
      <PrefixForm open={child} onClose={() => setChild(false)} onSaved={(nid) => nav(`/ipam/prefixes/${nid}`)} />
      {assign && <AssignIP key={assign.address} open onClose={() => setAssign(null)} prefixId={p.id} address={assign.address} onDone={refresh} />}
      <RangeForm open={range} onClose={() => setRange(false)} prefixId={p.id} onDone={refresh} />
      {confirm.node}
    </>
  );
}

function RangeForm({ open, onClose, prefixId, onDone }: { open: boolean; onClose: () => void; prefixId: string; onDone: () => void }) {
  const { t } = useTranslation();
  const [f, setF] = useState({ start: "", end: "", kind: "dhcp", description: "" });
  const [err, setErr] = useState<string | null>(null);
  const save = async () => {
    try { await post(`/prefixes/${prefixId}/ranges`, f); onDone(); onClose(); setF({ start: "", end: "", kind: "dhcp", description: "" }); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <Modal open={open} onClose={onClose} title={t("ipam.addRange")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" onClick={save}>{t("common.save")}</Button></>}>
      <div className="grid gap-4">
        <ErrorBox error={err} />
        <div className="grid grid-cols-2 gap-4">
          <Field label={t("ipam.start")}><input className="input font-mono" value={f.start} onChange={(e) => setF({ ...f, start: e.target.value })} /></Field>
          <Field label={t("ipam.end")}><input className="input font-mono" value={f.end} onChange={(e) => setF({ ...f, end: e.target.value })} /></Field>
        </div>
        <Field label={t("common.type")}>
          <select className="input" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
            <option value="dhcp">DHCP</option><option value="reserved">{t("ipam.legend.reserved")}</option>
          </select>
        </Field>
        <Field label={t("common.description")}><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
      </div>
    </Modal>
  );
}
