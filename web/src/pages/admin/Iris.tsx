import { useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AlertTriangle, CheckCircle2, Eye, PlugZap, RefreshCw, Trash2, XCircle } from "lucide-react";
import { ApiError, del, get, post, put } from "../../lib/api";
import i18n from "../../lib/i18n";
import { ASSET_TYPES, body, formOf, needsKey, runCounts, type IrisDefaults, type IrisForm, type IrisOptions, type IrisSettings, type IrisStats } from "../../lib/iris";
import { ago, errMsg, fmtDate } from "../../lib/util";
import { Badge, Button, Card, Empty, ErrorBox, Field, KV, Modal, PageHeader, Spinner, Toggle, toast, useConfirm } from "../../components/ui";

type Run = { id: number; triggered_by: string; started_at: string; finished_at: string | null; ok: boolean | null; error: string; stats: IrisStats | null };
type Data = { settings: IrisSettings | null; defaults: IrisDefaults; progress: { done: number; total: number } | null; base_url_configured: boolean; linked: number; runs: Run[] };
type Answer<T> = { ok: boolean; error?: string; result?: T };
type Preview = { counts: Record<string, number>; kept: number; fallback: Record<string, number>; items: { action: string; name: string; type_id: number; fields: string[] }[] };

const SEVERITIES = ["critical", "high", "medium", "low"] as const;
const ACTIONS = ["create", "link", "update", "replace", "deactivate", "unchanged"] as const;

function summary(s: IrisStats) {
  const { changed, counts } = runCounts(s);
  return [...(changed ? [] : [i18n.t("iris.nothing")]), ...counts.map(([k, n]) => i18n.t(`iris.stat.${k}`, { n }))].join(" · ");
}

function Notice({ tone, children }: { tone: "warn" | "crit"; children: ReactNode }) {
  return (
    <div className={"mb-4 flex gap-3 rounded-xl border px-4 py-3 text-[13.5px] " + (tone === "warn" ? "border-warn/40 bg-warn/10" : "border-crit/40 bg-crit/8")}>
      <AlertTriangle size={17} className={"mt-0.5 shrink-0 " + (tone === "warn" ? "text-warn" : "text-crit")} /><div className="min-w-0 break-words">{children}</div>
    </div>
  );
}

export function IrisPage() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: ["iris-export"], queryFn: () => get<Data>("/iris-export"), refetchInterval: (qq) => (qq.state.data?.progress ? 2000 : 30_000) });
  const configured = !!q.data?.settings?.has_key;
  const opts = useQuery({ queryKey: ["iris-options"], enabled: configured, staleTime: 300_000, refetchOnWindowFocus: false, queryFn: () => post<Answer<IrisOptions>>("/iris-export/test") });
  const [pv, setPv] = useState<Answer<Preview> | null>(null);
  const [busy, setBusy] = useState(false);
  const confirm = useConfirm();
  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error} />;
  const { settings: s, progress, runs } = q.data;
  const ready = configured && s?.customer_id != null && s.options.fallback_type > 0;

  const preview = async () => {
    setBusy(true);
    try { setPv(await post<Answer<Preview>>("/iris-export/preview")); } catch (e) { toast.err(errMsg(e)); } finally { setBusy(false); }
  };
  const run = async () => {
    try { await post("/iris-export/run"); toast.ok(t("iris.started")); void q.refetch(); } catch (e) { toast.err(errMsg(e)); }
  };
  const remove = async () => {
    if (!(await confirm.ask(t("iris.removeConfirm")))) return;
    try { await del("/iris-export"); location.reload(); } catch (e) { toast.err(errMsg(e)); }
  };
  return (
    <>
      <PageHeader kicker={t("nav.admin")} title={t("iris.title")}
        actions={configured && <>
          <Button icon={<PlugZap size={15} />} loading={opts.isFetching} onClick={() => void opts.refetch()}>{t("sources.test")}</Button>
          <Button icon={<Eye size={15} />} loading={busy} disabled={!ready || !!progress} onClick={preview}>{t("iris.preview")}</Button>
          <Button variant="primary" icon={<RefreshCw size={15} className={progress ? "animate-spin" : ""} />} disabled={!ready || !!progress} onClick={run}>
            {progress ? t("iris.running", { done: progress.done, total: progress.total }) : t("iris.run")}</Button>
          <Button variant="danger" aria-label={t("iris.remove")} title={t("iris.remove")} icon={<Trash2 size={15} />} disabled={!!progress} onClick={remove} />
        </>}>
        <p className="mb-0 mt-1 max-w-3xl text-[13px] text-fg-soft">{t("iris.hint")}</p>
      </PageHeader>
      {!q.data.base_url_configured && <Notice tone="warn">{t("iris.noBaseUrl")}</Notice>}
      {opts.data && !opts.data.ok && <Notice tone="crit"><div className="font-semibold">{t("sources.failed")}</div><div className="font-mono text-[12px]">{opts.data.error}</div></Notice>}
      {opts.data?.result?.warnings.map((w) => <Notice key={w} tone="warn">{t(`iris.warning.${w}`)}</Notice>)}

      <div className="grid items-start gap-5 xl:grid-cols-[3fr_2fr]">
        <SettingsForm s={s} defaults={q.data.defaults} options={opts.data?.result} onSaved={() => { void q.refetch(); void opts.refetch(); }} />
        <div className="grid gap-5">
          {s && (
            <Card title={t("common.status")}>
              <dl className="m-0">
                <KV label={t("iris.server")}>{opts.data?.ok ? <span className="inline-flex items-center gap-1.5"><CheckCircle2 size={15} className="text-brand" />IRIS {opts.data.result?.version}</span> : opts.isFetching ? "…" : "–"}</KV>
                <KV label={t("iris.schedule")}>{s.enabled ? <Badge tone="brand">{t("common.enabled")}</Badge> : <Badge>{t("common.disabled")}</Badge>}</KV>
                <KV label={t("iris.linked")}>{q.data.linked}</KV>
                <KV label={t("iris.lastRun")}>{ago(s.last_run_at)}</KV>
              </dl>
            </Card>
          )}
          <Card title={t("sources.runs")} pad={false}>
            {!runs.length ? <Empty>{t("common.noData")}</Empty> : (
              <ul className="m-0 max-h-[560px] list-none overflow-y-auto p-0 scroll-thin">
                {runs.map((r) => (
                  <li key={r.id} className="flex gap-3 border-b border-line px-4 py-3 text-[12.5px] last:border-b-0">
                    {r.ok === null ? <RefreshCw size={15} className="mt-0.5 shrink-0 animate-spin text-brand" /> : r.ok ? <CheckCircle2 size={15} className="mt-0.5 shrink-0 text-brand" />
                      : <XCircle size={15} className="mt-0.5 shrink-0 text-crit" />}
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap justify-between gap-x-3"><span className="font-semibold">{fmtDate(r.started_at, true)}</span><span className="text-fg-soft">{r.triggered_by || t("iris.bySchedule")}</span></div>
                      {r.stats && <div className="text-fg-soft">{summary(r.stats)}</div>}
                      {r.error && <div className="break-words text-crit">{r.error}</div>}
                      {!!r.stats?.messages?.length && (
                        <details className="mt-1"><summary className="cursor-pointer text-crit">{t("iris.errors", { n: r.stats.errors })}</summary>
                          <ul className="m-0 mt-1 list-none p-0">{r.stats.messages.map((m, i) => <li key={i} className="break-words py-0.5">{m.asset && <b>{m.asset}: </b>}{m.error}</li>)}</ul>
                        </details>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      </div>
      <PreviewModal pv={pv} types={opts.data?.result?.asset_types} onClose={() => setPv(null)} />
      {confirm.node}
    </>
  );
}

function PreviewModal({ pv, types, onClose }: { pv: Answer<Preview> | null; types?: IrisOptions["asset_types"]; onClose: () => void }) {
  const { t } = useTranslation();
  const p = pv?.result;
  const total = p ? ACTIONS.reduce((n, a) => n + (a === "unchanged" ? 0 : p.counts[a] ?? 0), 0) : 0;
  return (
    <Modal open={!!pv} onClose={onClose} wide title={t("iris.preview")} footer={<Button onClick={onClose}>{t("common.close")}</Button>}>
      <ErrorBox error={pv?.error} />
      {p && (
        <div className="grid gap-4">
          <p className="m-0 text-[13px] text-fg-soft">{t("iris.previewHint")}</p>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-6">
            {ACTIONS.map((a) => <div key={a} className="rounded-lg bg-soft px-3 py-2"><div className="font-head text-[20px] font-extrabold">{p.counts[a] ?? 0}</div><div className="text-[11.5px] text-fg-soft">{t(`iris.action.${a}`)}</div></div>)}
          </div>
          {p.kept > 0 && <p className="m-0 text-[13px]">{t("iris.keptHint", { n: p.kept })}</p>}
          {Object.keys(p.fallback).length > 0 && (
            <p className="m-0 text-[13px]">{t("iris.fallbackHint")} {Object.entries(p.fallback).map(([k, n]) => `${t(`assetType.${k}`)} (${n})`).join(", ")}</p>
          )}
          {p.items.length > 0 && (
            <div className="overflow-x-auto"><table className="data">
              <thead><tr><th>{t("iris.change")}</th><th>{t("common.name")}</th><th>{t("iris.irisType")}</th><th>{t("iris.fields")}</th></tr></thead>
              <tbody>{p.items.map((i, n) => (
                <tr key={n}><td className="whitespace-nowrap">{t(`iris.action.${i.action}`)}</td><td className="font-semibold">{i.name}</td>
                  <td className="whitespace-nowrap text-[12.5px]">{types?.find((x) => x.asset_id === i.type_id)?.asset_name ?? i.type_id}</td>
                  <td className="text-[12.5px] text-fg-soft">{i.fields.map((f) => t(`iris.field.${f}`)).join(", ")}</td></tr>
              ))}</tbody>
            </table></div>
          )}
          {total > p.items.length && <p className="m-0 text-[12.5px] text-fg-soft">{t("iris.more", { n: total - p.items.length })}</p>}
        </div>
      )}
    </Modal>
  );
}

function SettingsForm({ s, defaults, options, onSaved }: { s: IrisSettings | null; defaults: IrisDefaults; options?: IrisOptions; onSaved: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [f, setF] = useState<IrisForm>(() => formOf(s, defaults));
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<IrisForm>) => setF((x) => ({ ...x, ...p }));
  const key = needsKey(f, s);
  const save = async () => {
    setErr(null); setBusy(true);
    try {
      await put("/iris-export", body(f, options));
      toast.ok(t("common.saved")); set({ api_key: "" });
      await qc.invalidateQueries({ queryKey: ["iris-export"] });
      onSaved();
    } catch (e) {
      const code = e instanceof ApiError ? e.code : "";
      setErr(code === "credentials_required" ? t("iris.keyRequired") : code === "incomplete" ? t("iris.incomplete") : code === "running" ? t("iris.busy") : errMsg(e));
    } finally { setBusy(false); }
  };
  const types = options?.asset_types;
  const typeSelect = (value: number, onChange: (v: number) => void, empty: string) => (
    <select className="input" value={value || ""} disabled={!types} onChange={(e) => onChange(Number(e.target.value))}>
      <option value="">{empty}</option>
      {value > 0 && !types?.some((x) => x.asset_id === value) && <option value={value}>#{value}</option>}
      {types?.map((x) => <option key={x.asset_id} value={x.asset_id}>{x.asset_name}</option>)}
    </select>
  );
  const toggleType = (ty: string) => set({ asset_types: f.asset_types.includes(ty) ? f.asset_types.filter((x) => x !== ty) : [...f.asset_types, ty] });
  return (
    <div className="grid gap-5">
      <ErrorBox error={err} />
      <Card title={t("iris.connection")}>
        <div className="grid gap-4">
          <div className="grid gap-4 md:grid-cols-2">
            <Field label={t("sources.url")}><input className="input font-mono" placeholder="https://iris.example.com" value={f.base_url} onChange={(e) => set({ base_url: e.target.value })} /></Field>
            <Field label={t("iris.apiKey")} hint={key ? t("iris.keyRequired") : s?.has_key ? t("sources.secretSet") : undefined}>
              <input className="input" type="password" autoComplete="off" placeholder={s?.has_key ? "••••••" : ""} value={f.api_key} onChange={(e) => set({ api_key: e.target.value })} /></Field>
          </div>
          <p className="m-0 rounded-lg bg-soft px-3 py-2 text-[12.5px] text-fg-soft">{t("iris.keyHint")}</p>
          {f.base_url.trim().toLowerCase().startsWith("http://") && <p className="m-0 text-[12.5px] text-warn">{t("iris.plainHttp")}</p>}
          <Toggle checked={f.verify_tls} onChange={(v) => set({ verify_tls: v })} label={t("sources.verifyTLS")} />
          {!f.verify_tls && <p className="m-0 text-[12.5px] text-warn">{t("sources.verifyTLSOff")}</p>}
          <Field label={t("sources.ca") + ` (${t("common.optional")})`}>
            <textarea className="input min-h-16 font-mono text-[11.5px]" placeholder="-----BEGIN CERTIFICATE-----" value={f.ca_pem} onChange={(e) => set({ ca_pem: e.target.value })} /></Field>
        </div>
      </Card>
      <Card title={t("iris.target")}>
        <div className="grid gap-4">
          {!types && <p className="m-0 text-[12.5px] text-fg-soft">{t("iris.saveFirst")}</p>}
          <div className="grid gap-4 md:grid-cols-2">
            <Field label={t("iris.customer")} hint={s?.customer_id && f.customer_id !== s.customer_id ? t("iris.customerChange") : undefined}>
              {options && !options.customers.length ? (
                <input className="input" type="number" min={1} placeholder="ID" value={f.customer_id ?? ""} onChange={(e) => set({ customer_id: Number(e.target.value) || null })} />
              ) : (
                <select className="input" value={f.customer_id ?? ""} disabled={!options} onChange={(e) => set({ customer_id: Number(e.target.value) || null })}>
                  <option value="">{t("iris.choose")}</option>
                  {f.customer_id && !options?.customers.some((c) => c.customer_id === f.customer_id) && <option value={f.customer_id}>{s?.customer_name || `#${f.customer_id}`}</option>}
                  {options?.customers.map((c) => <option key={c.customer_id} value={c.customer_id}>{c.customer_name}</option>)}
                </select>
              )}
            </Field>
            <Field label={t("iris.fallback")} hint={t("iris.fallbackFieldHint")}>{typeSelect(f.fallback_type, (v) => set({ fallback_type: v }), t("iris.choose"))}</Field>
          </div>
          <details>
            <summary className="cursor-pointer text-[13px] font-semibold">{t("iris.typeMap")}</summary>
            <p className="mb-3 mt-1 text-[12.5px] text-fg-soft">{t("iris.typeMapHint")}</p>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {ASSET_TYPES.map((ty) => <Field key={ty} label={t(`assetType.${ty}`)}>{typeSelect(f.type_map[ty] ?? 0, (v) => set({ type_map: { ...f.type_map, [ty]: v } }), t("iris.auto"))}</Field>)}
            </div>
          </details>
        </div>
      </Card>
      <Card title={t("iris.scope")}>
        <div className="grid gap-4">
          <fieldset className="m-0 border-0 p-0">
            <legend className="mb-1 p-0 text-[12px] font-semibold text-fg-soft">{t("iris.assetTypes")}</legend>
            <div className="flex flex-wrap gap-x-4 gap-y-1 rounded-lg border border-line p-2">
              {ASSET_TYPES.map((ty) => <label key={ty} className="flex cursor-pointer items-center gap-1.5 text-[12.5px]"><input type="checkbox" checked={f.asset_types.includes(ty)} onChange={() => toggleType(ty)} />{t(`assetType.${ty}`)}</label>)}
            </div>
          </fieldset>
          <Field label={t("iris.tags")}><input className="input" placeholder="prod, dmz" value={f.tags} onChange={(e) => set({ tags: e.target.value })} /></Field>
          <p className="m-0 text-[12.5px] text-fg-soft">{t("iris.scopeHint")}</p>
          <div className="grid gap-4 md:grid-cols-2">
            <Field label={t("iris.minSeverity")}>
              <select className="input" value={f.min_severity} onChange={(e) => set({ min_severity: e.target.value })}>{SEVERITIES.map((x) => <option key={x} value={x}>{t(`vuln.sev.${x}`)}</option>)}</select></Field>
            <Field label={t("iris.maxFindings")} hint={t("iris.maxFindingsHint")}><input className="input" type="number" min={0} max={1000} value={f.max_findings} onChange={(e) => set({ max_findings: e.target.value })} /></Field>
          </div>
        </div>
      </Card>
      <Card title={t("iris.schedule")}>
        <div className="grid gap-4">
          <Field label={t("iris.interval")}><input className="input max-w-40" type="number" min={5} value={f.minutes} onChange={(e) => set({ minutes: e.target.value })} /></Field>
          <Toggle checked={f.enabled} onChange={(v) => set({ enabled: v })} label={t("iris.enabled")} />
          <div><Button variant="primary" loading={busy} onClick={save}>{t("common.save")}</Button></div>
        </div>
      </Card>
    </div>
  );
}
