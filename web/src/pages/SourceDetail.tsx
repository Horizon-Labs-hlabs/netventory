import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ArrowLeft, CheckCircle2, Pencil, PlugZap, RefreshCw, Search, Trash2, XCircle } from "lucide-react";
import { ASM, del, get, isAgentKind, isScannerKind, post, type AgentJob, type Connector, type SourceRecord } from "../lib/api";
import { useAuth } from "../lib/auth";
import i18n from "../lib/i18n";
import { ago, errMsg, fmtDate } from "../lib/util";
import { ConnectorForm } from "../components/ConnectorForm";
import { ScanStatus } from "../components/ScanStatus";
import { Badge, Button, Card, ErrorBox, HealthDot, KV, PageHeader, Spinner, toast, useConfirm } from "../components/ui";

function runSummary(s: Record<string, number | string>, kind: string) {
  const parts: string[] = [];
  if (kind === "agent_vulnscan") {
    parts.push(i18n.t("scan.runStat", { n: s.scanned ?? 0 }));
    if (s.ignored) parts.push(i18n.t("scan.runIgnored", { n: s.ignored }));
  } else if (kind === ASM) {
    return i18n.t("asm.runStat", { hosts: s.reachable ?? 0, total: s.hosts ?? 0, services: s.services ?? 0, vulns: s.vulnerabilities ?? 0, changes: s.changes ?? 0 });
  } else if (kind !== "pihole") parts.push(i18n.t("sources.stats", { records: s.records ?? 0, created: s.created ?? 0, linked: s.linked ?? 0, suggested: s.suggested ?? 0, gone: s.gone ?? 0 }));
  if (s.dns_records != null) parts.push(i18n.t("dns.runStat", { n: s.dns_records }));
  if (s.vulnerabilities != null) parts.push(i18n.t("vuln.runStat", { n: s.vulnerabilities }));
  if (s.vulnerability_error) parts.push(`${i18n.t("vuln.runError")}: ${s.vulnerability_error}`);
  return parts.join(" · ");
}

type Run = { id: number; kind: string; started_at: string; finished_at: string | null; ok: boolean | null; error: string; stats: Record<string, number | string> | null };
type TestRes = { ok: boolean; error?: string; result?: { version: string; message: string; warnings: string[] | null }; pending?: boolean; job_id?: string };

// Agent sources are tested by their agent: wait for the job (max. 3 minutes).
async function waitForJob(jobID: string): Promise<TestRes> {
  const until = Date.now() + 180_000;
  while (Date.now() < until) {
    await new Promise((r) => setTimeout(r, 2000));
    const j = await get<AgentJob>(`/agent-jobs/${jobID}`);
    if (j.state === "done") return { ok: true, result: j.result ?? undefined };
    if (j.state === "failed") return { ok: false, error: j.error };
  }
  return { ok: false, error: i18n.t("agents.testTimeout") };
}

export function SourceDetailPage() {
  const { id = "" } = useParams();
  const { t } = useTranslation();
  const { can } = useAuth();
  const nav = useNavigate();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const q = useQuery({ queryKey: ["connector", id], queryFn: () => get<{ connector: Connector; runs: Run[] }>(`/connectors/${id}`),
    refetchInterval: (qq) => (qq.state.data?.connector.running ? 2500 : 30_000) });
  const [rq, setRq] = useState("");
  const recs = useQuery({ queryKey: ["records", id, rq], enabled: !!q.data && !isScannerKind(q.data.connector.kind), queryFn: () => get<SourceRecord[]>(`/records?connector=${id}&q=${encodeURIComponent(rq)}`) });
  const [edit, setEdit] = useState(false);
  const [test, setTest] = useState<TestRes | null>(null);
  const [testing, setTesting] = useState(false);

  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const c = q.data!.connector;
  const runs = q.data!.runs;

  const runTest = async () => {
    setTesting(true); setTest(null);
    try {
      const r = await post<TestRes>(`/connectors/${id}/test`);
      setTest(r.pending && r.job_id ? await waitForJob(r.job_id) : r);
    } catch (e) { setTest({ ok: false, error: errMsg(e) }); } finally { setTesting(false); }
  };
  const sync = async () => {
    try { await post(`/connectors/${id}/sync`); toast.ok(t("sources.syncing")); void q.refetch(); } catch (e) { toast.err(errMsg(e)); }
  };
  const remove = async () => {
    if (!(await confirm.ask(t("common.confirmDelete")))) return;
    try { await del(`/connectors/${id}`); await qc.invalidateQueries({ queryKey: ["connectors"] }); nav("/sources"); } catch (e) { toast.err(errMsg(e)); }
  };

  return (
    <>
      <Link to="/sources" className="mb-3 inline-flex items-center gap-1 text-[12.5px] text-fg-soft hover:text-brand"><ArrowLeft size={14} /> {t("nav.sources")}</Link>
      <PageHeader kicker={t(`sources.kinds.${c.kind}`)} title={c.name}
        actions={<>
          {can("admin") && <Button icon={<PlugZap size={15} />} loading={testing} onClick={runTest}>{t("sources.test")}</Button>}
          {can("editor") && <Button variant="primary" icon={<RefreshCw size={15} className={c.running ? "animate-spin" : ""} />} disabled={c.running} onClick={sync}>{c.running ? t("sources.syncing") : t("sources.sync")}</Button>}
          {can("admin") && <Button icon={<Pencil size={15} />} onClick={() => setEdit(true)}>{t("common.edit")}</Button>}
          {can("admin") && <Button variant="danger" icon={<Trash2 size={15} />} onClick={remove} />}
        </>} />

      {test && (
        <div className={"mb-5 flex gap-3 rounded-xl border px-4 py-3 " + (test.ok ? "border-brand/40 bg-brand/8" : "border-crit/40 bg-crit/8")}>
          {test.ok ? <CheckCircle2 className="shrink-0 text-brand" /> : <XCircle className="shrink-0 text-crit" />}
          <div className="text-[13.5px]">
            <div className="font-semibold">{test.ok ? t("sources.ok") : t("sources.failed")}{test.result?.version && <span className="ml-2 font-mono text-[12px] text-fg-soft">{test.result.version}</span>}</div>
            {test.result?.message && <div className="text-fg-soft">{test.result.message}</div>}
            {test.error && <div className="font-mono text-[12px]">{test.error}</div>}
            {test.result?.warnings?.map((w, i) => <div key={i} className="text-[#9a6a00] dark:text-warn">⚠ {w}</div>)}
          </div>
        </div>
      )}

      <div className="mb-5 grid gap-5 lg:grid-cols-[1fr_2fr]">
        <Card title={t("common.details")}>
          <dl className="m-0">
            {c.agent_id && (
              <KV label={isAgentKind(c.kind) ? t("agents.agent") : t("sources.fetchedBy")}>
                <Link to="/agents" className="inline-flex items-center gap-1.5 hover:text-brand">
                  <span className={"h-2 w-2 rounded-full " + (c.agent_online ? "bg-brand" : "bg-crit")} />{c.agent_name} · {c.agent_online ? t("agents.online") : t("agents.offline")}
                </Link>
              </KV>
            )}
            {!isAgentKind(c.kind) && <>
              <KV label={t("sources.url")} mono>{c.base_url}</KV>
              <KV label={t("sources.verifyTLS")}>{c.config.verify_tls ? t("common.yes") : <span className="text-warn">{t("common.no")}</span>}</KV>
            </>}
            <KV label={t("sources.invInterval")}>{c.inventory_interval}</KV>
            <KV label={t("sources.statusInterval")}>{c.status_interval}</KV>
            <KV label={t("sources.lastInventory")}>{ago(c.last_inventory_at)}</KV>
            <KV label={t("sources.lastStatus")}>{ago(c.last_status_at)}</KV>
            {c.kind === "pihole"
              ? <KV label={t("dns.records")}><Link to={`/dns?source=${c.id}`} className="text-brand hover:underline">{c.dns_records} → {t("nav.dns")}</Link></KV>
              : <KV label={t("sources.records")}>{c.records} · {c.assets} {t("nav.assets")}</KV>}
            <KV label={t("common.status")}>{c.enabled ? <Badge tone="brand">{t("common.enabled")}</Badge> : <Badge>{t("common.disabled")}</Badge>}</KV>
          </dl>
          {c.last_error && <div className="mt-3 rounded-md bg-crit/8 px-2.5 py-1.5 font-mono text-[12px] text-[#c2412a] dark:text-crit">{c.last_error}</div>}
        </Card>
        <Card title={t("sources.runs")} pad={false}>
          <div className="max-h-[360px] overflow-y-auto scroll-thin">
            <table className="data">
              <tbody>
                {runs.map((r) => (
                  <tr key={r.id}>
                    <td className="w-6">{r.ok === null ? <RefreshCw size={14} className="animate-spin text-brand" /> : r.ok ? <CheckCircle2 size={15} className="text-brand" /> : <XCircle size={15} className="text-crit" />}</td>
                    <td><Badge>{r.kind}</Badge></td>
                    <td className="whitespace-nowrap text-[12.5px]">{fmtDate(r.started_at, true)}</td>
                    <td className="whitespace-nowrap text-[12.5px] text-fg-soft">{r.finished_at ? `${((new Date(r.finished_at).getTime() - new Date(r.started_at).getTime()) / 1000).toFixed(1)} s` : ""}</td>
                    <td className="text-[12.5px]">{r.error ? <span className="text-crit">{r.error}</span> : r.stats && r.kind === "inventory" ? runSummary(r.stats, c.kind)
                      : r.stats ? Object.entries(r.stats).map(([k, v]) => `${v} ${k}`).join(" · ") : ""}</td>
                  </tr>
                ))}
                {runs.length === 0 && <tr><td className="text-fg-soft">{t("common.noData")}</td></tr>}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      {c.kind === "agent_vulnscan" ? <ScanStatus id={c.id} /> : c.kind === ASM ? (
        <Card title={t("asm.title")}><p className="mb-2 mt-0 text-[13px] text-fg-soft">{t("asm.sourceInfo")}</p><Link to="/asm" className="text-[13px] font-semibold text-brand">{t("asm.toPage")} →</Link></Card>
      ) : <Card title={t("sources.raw")} pad={false} actions={
        <div className="relative w-56"><Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-soft" /><input className="input !py-1 !pl-7 text-[12.5px]" value={rq} onChange={(e) => setRq(e.target.value)} placeholder={t("common.search")} /></div>
      }>
        <div className="max-h-[560px] overflow-y-auto scroll-thin">
          <table className="data">
            <thead><tr><th>{t("common.name")}</th><th>{t("common.type")}</th><th>IPs</th><th>{t("common.status")}</th><th>Asset</th><th>{t("common.lastSeen")}</th></tr></thead>
            <tbody>
              {recs.data?.map((r) => {
                const data = r.data as { name?: string; type?: string; ips?: string[] };
                return (
                  <tr key={r.id}>
                    <td className="font-medium">{data.name}<div className="font-mono text-[11px] text-fg-soft">{r.external_id}</div></td>
                    <td className="text-[12.5px]">{data.type ? t(`assetType.${data.type}`, { defaultValue: data.type }) : "–"}</td>
                    <td className="font-mono text-[11.5px]">{(data.ips ?? []).slice(0, 3).join(", ")}</td>
                    <td><span className="inline-flex items-center gap-1.5 text-[12.5px]"><HealthDot h={r.status_state} pulse={false} />{r.status_summary}</span></td>
                    <td>{r.asset_id ? <Link to={`/assets/${r.asset_id}`} className="font-semibold text-brand">→</Link> : "–"}</td>
                    <td className="whitespace-nowrap text-[12px] text-fg-soft">{ago(r.last_seen_at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>}
      <ConnectorForm open={edit} onClose={() => setEdit(false)} connector={c} key={c.id + String(edit)} />
      {confirm.node}
    </>
  );
}
