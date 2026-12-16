import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AtSign, Pencil, Plus, RefreshCw, Search, Trash2 } from "lucide-react";
import { del, get, patch, post, type Asset, type DNSRecord } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, cx, errMsg, fmtDate } from "../lib/util";
import { Badge, Button, Empty, ErrorBox, Field, Modal, PageHeader, SourceChip, Spinner, toast, useConfirm } from "../components/ui";
import { AsmMark } from "../components/AsmMark";
import { AssetPicker } from "../components/AssetPicker";
import { DnsLinkCell } from "../components/DnsLinks";

type ListResp = { items: DNSRecord[]; sources: { id: string; name: string }[]; checking: boolean };

const resolveTone = { ok: "brand", mismatch: "crit", nxdomain: "crit", error: "warn" } as const;
const serviceTone = { up: "brand", warn: "warn", down: "crit", skipped: "neutral" } as const;

export function DnsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [edit, setEdit] = useState<DNSRecord | "new" | null>(null);
  useEffect(() => {
    const h = setTimeout(() => {
      if ((sp.get("q") ?? "") !== q) { const n = new URLSearchParams(sp); if (q) n.set("q", q); else n.delete("q"); setSp(n, { replace: true }); }
    }, 250);
    return () => clearTimeout(h);
  }, [q, sp, setSp]);
  const params = sp.toString();
  const list = useQuery({
    queryKey: ["dns", params], queryFn: () => get<ListResp>(`/dns?${params}`), placeholderData: keepPreviousData,
    refetchInterval: (query) => (query.state.data?.checking ? 4000 : 60_000),
  });
  const setParam = (k: string, v: string | null) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n); };
  const refresh = () => void qc.invalidateQueries({ queryKey: ["dns"] });
  const checkNow = async () => {
    try { await post("/dns/check"); toast.ok(t("dns.checkStarted")); setTimeout(refresh, 800); } catch (e) { toast.err(errMsg(e)); }
  };
  const remove = async (r: DNSRecord) => {
    if (!(await confirm.ask(t("dns.deleteConfirm", { name: r.name })))) return;
    try { await del(`/dns/${r.id}`); refresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const status = sp.get("status") ?? "";
  const items = list.data?.items ?? [];

  return (
    <>
      <PageHeader kicker={t("ipam.kicker")} title={t("dns.title")}
        actions={can("editor") && <>
          <Button icon={<RefreshCw size={15} className={cx(list.data?.checking && "animate-spin")} />} onClick={checkNow} disabled={list.data?.checking}>
            {list.data?.checking ? t("dns.checking") : t("dns.checkNow")}
          </Button>
          <Button variant="primary" icon={<Plus size={15} />} onClick={() => setEdit("new")}>{t("dns.add")}</Button>
        </>}>
        <div className="mt-1 max-w-2xl text-[13px] text-fg-soft">{t("dns.hint")}</div>
      </PageHeader>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[240px] flex-1">
          <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-soft" />
          <input className="input !pl-9" placeholder={t("dns.search")} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {[["", t("common.all")], ["problem", t("dns.problems")], ["ok", t("dns.healthy")], ["unchecked", t("dns.unchecked")], ["unlinked", t("dns.unlinked")]].map(([k, l]) => (
          <button key={k} onClick={() => setParam("status", k)}
            className={cx("rounded-full border px-3 py-1.5 text-[12.5px] font-semibold", status === k ? "border-brand bg-brand/10 text-brand-deep dark:text-brand-lite" : "border-line hover:border-brand")}>{l}</button>
        ))}
        <select className="input !w-auto" value={sp.get("source") ?? ""} onChange={(e) => setParam("source", e.target.value)}>
          <option value="">{t("field.sources")}: {t("common.all")}</option>
          <option value="manual">{t("rel.manual")}</option>
          {list.data?.sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
        </select>
      </div>
      <ErrorBox error={list.error} />
      <div className="card overflow-hidden">
        {list.isLoading ? <Spinner /> : items.length === 0 ? (
          <Empty icon={<AtSign size={36} />}>{params ? t("common.noData") : t("dns.empty")}</Empty>
        ) : (
          <div className="overflow-x-auto scroll-thin">
            <table className={cx("data", list.isFetching && !list.data?.checking && "opacity-70")}>
              <thead><tr>
                <th>{t("common.name")}</th><th>{t("common.type")}</th><th>{t("dns.value")}</th><th>{t("dns.linkCol")}</th>
                <th>{t("dns.resolve")}</th><th>{t("dns.service")}</th><th>{t("field.sources")}</th><th>{t("dns.checked")}</th><th />
              </tr></thead>
              <tbody>
                {items.map((r) => (
                  <tr key={r.id}>
                    <td className="max-w-[300px]">
                      <div className="flex items-center gap-2 font-mono text-[12.5px] font-semibold">
                        <span className="truncate">{r.name}</span>
                        {r.duplicate && <Badge tone="warn">{t("dns.duplicate")}</Badge>}
                      </div>
                      {r.description && <div className="truncate text-[12px] text-fg-soft" title={r.description}>{r.description}</div>}
                    </td>
                    <td><Badge>{r.type}</Badge></td>
                    <td className="font-mono text-[12.5px]">{r.value}</td>
                    <td className="max-w-[240px]"><DnsLinkCell r={r} /></td>
                    <td>
                      {r.resolve_state ? <Badge tone={resolveTone[r.resolve_state]}>{t(`dns.rs.${r.resolve_state}`)}</Badge> : <span className="text-fg-soft">–</span>}
                      {r.resolve_state === "mismatch" && <div className="mt-0.5 font-mono text-[11.5px] text-fg-soft">→ {r.resolved.join(", ")}</div>}
                      {r.resolve_state === "error" && <div className="mt-0.5 max-w-[220px] truncate text-[11.5px] text-fg-soft" title={r.resolve_error}>{r.resolve_error}</div>}
                    </td>
                    <td className="max-w-[260px]">
                      {r.service_state ? <Badge tone={serviceTone[r.service_state]}>{t(`dns.ss.${r.service_state}`)}{r.service_port ? ` · ${r.service_port}` : ""}</Badge> : <span className="text-fg-soft">–</span>}
                      {r.service_detail && r.service_state !== "skipped" && <div className="mt-0.5 truncate text-[11.5px] text-fg-soft" title={r.service_detail}>{r.service_detail}</div>}
                      {r.cert_expires && <div className={cx("text-[11.5px]", new Date(r.cert_expires).getTime() - Date.now() < 14 * 864e5 ? "text-warn" : "text-fg-soft")}>{t("dns.certUntil", { date: fmtDate(r.cert_expires) })}</div>}
                    </td>
                    <td>{r.source ? <span title={r.connector_name ?? ""}><SourceChip kind={r.source} /></span> : <span className="text-[12px] text-fg-soft">{t("rel.manual")}</span>}</td>
                    <td className="whitespace-nowrap text-[12.5px] text-fg-soft">{r.check_at ? ago(r.check_at) : "–"}</td>
                    <td className="whitespace-nowrap text-right"><AsmMark value={r.name} />{can("editor") && (
                      <div className="inline-flex gap-1">
                        <button className="rounded p-1 text-fg-soft hover:bg-soft hover:text-brand" title={t("common.edit")} aria-label={t("common.edit")} onClick={() => setEdit(r)}><Pencil size={14} /></button>
                        {!r.connector_id && <button className="rounded p-1 text-fg-soft hover:bg-soft hover:text-crit" title={t("common.delete")} aria-label={t("common.delete")} onClick={() => remove(r)}><Trash2 size={14} /></button>}
                      </div>
                    )}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {edit && <DnsForm rec={edit === "new" ? null : edit} onClose={() => setEdit(null)} onDone={refresh} />}
      {confirm.node}
    </>
  );
}

function DnsForm({ rec, onClose, onDone }: { rec: DNSRecord | null; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation();
  const manual = !rec || !rec.connector_id;
  const [f, setF] = useState({ name: rec?.name ?? "", type: rec?.type ?? "A", value: rec?.value ?? "", description: rec?.description ?? "" });
  const [portMode, setPortMode] = useState<"auto" | "none" | "port">(rec?.check_port == null ? "auto" : rec.check_port === 0 ? "none" : "port");
  const [port, setPort] = useState(rec?.check_port ? String(rec.check_port) : "");
  const manualLink = rec?.manual_asset_id
    ? (rec.app_link === "manual" ? { id: rec.app_id!, name: rec.app_name!, type: "application" } : { id: rec.asset_id!, name: rec.asset_name!, type: rec.asset_type ?? "other" })
    : null;
  const [linkMode, setLinkMode] = useState<"auto" | "manual">(manualLink ? "manual" : "auto");
  const [link, setLink] = useState<Pick<Asset, "id" | "name" | "type"> | null>(manualLink);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const save = async () => {
    if (linkMode === "manual" && !link) { setErr(t("dns.pickAsset")); return; }
    setErr(null); setBusy(true);
    const body: Record<string, unknown> = { description: f.description };
    if (manual) Object.assign(body, { name: f.name, type: f.type, value: f.value });
    if (portMode === "auto") body.auto_port = true; else body.check_port = portMode === "none" ? 0 : Number(port);
    body.asset_id = linkMode === "manual" && link ? link.id : "";
    try {
      if (rec) await patch(`/dns/${rec.id}`, body); else await post("/dns", body);
      toast.ok(t("common.saved")); onDone(); onClose();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };
  return (
    <Modal open onClose={onClose} title={rec ? rec.name : t("dns.add")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" loading={busy} onClick={save}>{t("common.save")}</Button></>}>
      <div className="grid gap-4">
        <ErrorBox error={err} />
        {!manual && <p className="m-0 rounded-lg bg-soft px-3 py-2 text-[12.5px] text-fg-soft">{t("dns.sourceOwned", { name: rec?.connector_name })}</p>}
        <div className="grid gap-4 md:grid-cols-[2fr_1fr]">
          <Field label={t("common.name") + " *"}><input className="input font-mono" disabled={!manual} autoFocus={manual} placeholder="nas.home.lan" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label={t("common.type")}>
            <select className="input" disabled={!manual} value={f.type} onChange={(e) => setF({ ...f, type: e.target.value as DNSRecord["type"] })}>
              {["A", "AAAA", "CNAME"].map((x) => <option key={x}>{x}</option>)}
            </select>
          </Field>
        </div>
        <Field label={t("dns.value") + " *"}><input className="input font-mono" disabled={!manual} placeholder={f.type === "CNAME" ? "server.home.lan" : f.type === "AAAA" ? "fd00::10" : "192.168.1.10"} value={f.value} onChange={(e) => setF({ ...f, value: e.target.value })} /></Field>
        <Field label={t("common.description")}><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        <Field label={t("dns.linkCol")} hint={linkMode === "auto" ? t("dns.linkAutoHint") : undefined}>
          <div className="grid gap-2">
            <select className="input !w-auto" value={linkMode} onChange={(e) => setLinkMode(e.target.value as typeof linkMode)}>
              <option value="auto">{t("dns.linkAuto")}</option>
              <option value="manual">{t("dns.linkManual")}</option>
            </select>
            {linkMode === "auto" && rec && !rec.manual_asset_id && (rec.app_id || rec.asset_id) && (
              <div className="text-[12.5px] text-fg-soft">{t("dns.linkCurrent")}: {[rec.app_name, rec.asset_name].filter(Boolean).join(" · ")}</div>
            )}
            {linkMode === "manual" && <AssetPicker value={link as Asset | null} onChange={(a) => setLink(a)} />}
          </div>
        </Field>
        <Field label={t("dns.serviceCheck")} hint={t("dns.serviceCheckHint")}>
          <div className="flex flex-wrap items-center gap-2">
            <select className="input !w-auto" value={portMode} onChange={(e) => setPortMode(e.target.value as typeof portMode)}>
              <option value="auto">{t("dns.portAuto")}</option>
              <option value="port">{t("dns.portFixed")}</option>
              <option value="none">{t("dns.portNone")}</option>
            </select>
            {portMode === "port" && <input className="input !w-28 font-mono" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} />}
          </div>
        </Field>
      </div>
    </Modal>
  );
}
