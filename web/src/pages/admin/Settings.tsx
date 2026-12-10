import { useEffect, useState } from "react";
import { Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ArrowLeft, ArrowRight, Plus, Trash2 } from "lucide-react";
import { del, get, post, put, type Settings } from "../../lib/api";
import { ago, errMsg } from "../../lib/util";
import { Button, Card, Empty, ErrorBox, Field, PageHeader, SourceChip, Spinner, Toggle, toast } from "../../components/ui";

const PRIO_FIELDS = ["*", "name", "hostname", "fqdn", "serial", "vendor", "model", "os", "os_version", "type"];
const KINDS = ["vcenter", "proxmox", "wazuh", "checkmk", "rancher", "hetzner"];

export function SettingsPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["settings"], queryFn: () => get<Settings>("/settings") });
  const [s, setS] = useState<Settings | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { if (q.data) setS(q.data); }, [q.data]);
  if (q.isLoading || !s) return <Spinner />;

  const prio = (f: string) => s.field_priorities[f] ?? s.field_priorities["*"] ?? KINDS;
  const move = (f: string, i: number, d: -1 | 1) => {
    const p = [...prio(f)];
    const j = i + d;
    if (j < 0 || j >= p.length) return;
    [p[i], p[j]] = [p[j], p[i]];
    setS({ ...s, field_priorities: { ...s.field_priorities, [f]: p } });
  };
  const save = async () => {
    setErr(null);
    try { await put("/settings", s); toast.ok(t("common.saved")); void qc.invalidateQueries({ queryKey: ["settings"] }); } catch (e) { setErr(errMsg(e)); }
  };

  return (
    <>
      <PageHeader kicker={t("nav.admin")} title={t("admin.settingsTitle")} actions={<Button variant="primary" onClick={save}>{t("common.save")}</Button>} />
      <ErrorBox error={err} />
      <div className="grid gap-5 lg:grid-cols-2">
        <Card title={t("nav.admin")}>
          <div className="flex flex-col gap-4">
            <div>
              <Toggle checked={s.local_login_enabled} onChange={(v) => setS({ ...s, local_login_enabled: v })} label={t("admin.localLogin")} />
              <p className="mb-0 ml-12 mt-1 text-[12px] text-fg-soft">{t("admin.localLoginHint")}</p>
            </div>
            <Toggle checked={s.enforce_admin_mfa} onChange={(v) => setS({ ...s, enforce_admin_mfa: v })} label={t("admin.enforceMFA")} />
            <div className="grid gap-4 md:grid-cols-3">
              <Field label={t("admin.staleDays")}><input className="input" type="number" min={1} value={s.stale_days} onChange={(e) => setS({ ...s, stale_days: Number(e.target.value) })} /></Field>
              <Field label={t("admin.warrantyDays")}><input className="input" type="number" min={0} value={s.warranty_warn_days} onChange={(e) => setS({ ...s, warranty_warn_days: Number(e.target.value) })} /></Field>
              <Field label={t("admin.utilWarn")}><input className="input" type="number" min={1} max={100} value={s.utilization_warn} onChange={(e) => setS({ ...s, utilization_warn: Number(e.target.value) })} /></Field>
            </div>
            <Field label={t("admin.dnsServer")} hint={t("admin.dnsServerHint")}>
              <input className="input font-mono" placeholder="192.168.1.2:53" value={s.dns_server ?? ""} onChange={(e) => setS({ ...s, dns_server: e.target.value })} />
            </Field>
          </div>
        </Card>
        <Card title={t("costs.title")} actions={<Link to="/costs" className="text-[12px] text-brand">{t("costs.open")} →</Link>}>
          <div className="flex flex-col gap-4">
            <div>
              <Toggle checked={s.costs_in_nav} onChange={(v) => setS({ ...s, costs_in_nav: v })} label={t("admin.costsInNav")} />
              <p className="mb-0 ml-12 mt-1 text-[12px] text-fg-soft">{t("admin.costsInNavHint")}</p>
            </div>
            <div>
              <Toggle checked={s.costs_gross} onChange={(v) => setS({ ...s, costs_gross: v })} label={t("admin.costsGross")} />
              <p className="mb-0 ml-12 mt-1 text-[12px] text-fg-soft">{t("admin.costsGrossHint")}</p>
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              <Field label={t("admin.costsVat")}><input className="input" type="number" min={0} max={100} step={0.1} value={s.costs_vat_rate} onChange={(e) => setS({ ...s, costs_vat_rate: Number(e.target.value) })} /></Field>
              <Field label={t("admin.costsCurrency")} hint={t("admin.costsCurrencyHint")}><input className="input font-mono uppercase" maxLength={3} value={s.costs_currency} onChange={(e) => setS({ ...s, costs_currency: e.target.value.toUpperCase() })} /></Field>
            </div>
          </div>
        </Card>
        <Card title={t("admin.priorities")}>
          <p className="mb-3 mt-0 text-[12.5px] text-fg-soft">{t("admin.prioritiesHint")}</p>
          <div className="flex flex-col gap-2">
            {PRIO_FIELDS.map((f) => (
              <div key={f} className="flex flex-wrap items-center gap-2">
                <span className="w-32 text-[13px] text-fg-soft">{f === "*" ? t("admin.fallback") : t(`field.${f}`)}</span>
                {prio(f).map((k, i) => (
                  <span key={k} className="inline-flex items-center gap-0.5 rounded-lg border border-line px-1 py-0.5">
                    <button className="p-0.5 text-fg-soft hover:text-brand disabled:opacity-30" disabled={i === 0} onClick={() => move(f, i, -1)}><ArrowLeft size={11} /></button>
                    <SourceChip kind={k} />
                    <button className="p-0.5 text-fg-soft hover:text-brand disabled:opacity-30" disabled={i === prio(f).length - 1} onClick={() => move(f, i, 1)}><ArrowRight size={11} /></button>
                  </span>
                ))}
              </div>
            ))}
          </div>
        </Card>
        <IgnoredNetworks />
      </div>
    </>
  );
}

type IgnoredNet = { network: string; description: string; created_by: string; created_at: string; matches: number };

// Common internal networks that container/virtualisation hosts report.
const IGNORE_SUGGESTIONS: [string, string][] = [
  ["172.17.0.0/16", "Docker bridge"], ["10.88.0.0/16", "Podman"], ["10.42.0.0/16", "k3s/RKE2 pods"], ["10.43.0.0/16", "k3s/RKE2 services"],
  ["192.168.122.0/24", "libvirt default"],
];

function IgnoredNetworks() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["ignored-networks"], queryFn: () => get<IgnoredNet[]>("/ignored-networks") });
  const [net, setNet] = useState("");
  const [desc, setDesc] = useState("");
  const [busy, setBusy] = useState(false);
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["ignored-networks"] }); void qc.invalidateQueries({ queryKey: ["dashboard"] }); };
  const add = async (network: string, description: string) => {
    setBusy(true);
    try {
      const r = await post<{ network: string; removed: number }>("/ignored-networks", { network, description });
      toast.ok(t("admin.ignoredAdded", { net: r.network, n: r.removed })); setNet(""); setDesc(""); refresh();
    } catch (e) { toast.err(errMsg(e)); } finally { setBusy(false); }
  };
  const remove = async (n: IgnoredNet) => {
    try { await del(`/ignored-networks?network=${encodeURIComponent(n.network)}`); refresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const have = new Set(q.data?.map((n) => n.network));
  return (
    <Card title={t("admin.ignoredNets")} className="lg:col-span-2" pad={false}>
      <p className="m-0 border-b border-line px-5 py-3 text-[12.5px] text-fg-soft">{t("admin.ignoredNetsHint")}</p>
      {q.isLoading ? <Spinner /> : !q.data?.length ? <Empty>{t("admin.ignoredNone")}</Empty> : (
        <table className="data">
          <thead><tr><th>{t("admin.network")}</th><th>{t("common.description")}</th><th>{t("admin.ignoredMatches")}</th><th /><th /></tr></thead>
          <tbody>
            {q.data.map((n) => (
              <tr key={n.network}>
                <td className="font-mono text-[12.5px]">{n.network}</td>
                <td className="text-[13px]">{n.description || "–"}</td>
                <td className="text-[12.5px] text-fg-soft">{n.matches}</td>
                <td className="whitespace-nowrap text-[12px] text-fg-soft">{n.created_by} · {ago(n.created_at)}</td>
                <td className="text-right"><button className="rounded p-1 text-fg-soft hover:bg-soft hover:text-crit" title={t("common.delete")} aria-label={t("common.delete")} onClick={() => remove(n)}><Trash2 size={14} /></button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <form className="grid gap-3 border-t border-line px-5 py-4" onSubmit={(e) => { e.preventDefault(); if (net) void add(net, desc); }}>
        <div className="grid gap-3 md:grid-cols-[220px_1fr_auto] md:items-end">
          <Field label={t("admin.network")}><input className="input font-mono" placeholder="172.17.0.0/16" value={net} onChange={(e) => setNet(e.target.value)} /></Field>
          <Field label={t("common.description")}><input className="input" value={desc} onChange={(e) => setDesc(e.target.value)} /></Field>
          <Button type="submit" icon={<Plus size={14} />} disabled={!net || busy}>{t("common.add")}</Button>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[12px] text-fg-soft">
          {t("admin.ignoredSuggest")}
          {IGNORE_SUGGESTIONS.filter(([n]) => !have.has(n)).map(([n, d]) => (
            <button key={n} type="button" onClick={() => { setNet(n); setDesc(d); }}
              className="rounded-md border border-line px-2 py-0.5 hover:border-brand/60"><span className="font-mono">{n}</span> · {d}</button>
          ))}
        </div>
      </form>
    </Card>
  );
}
