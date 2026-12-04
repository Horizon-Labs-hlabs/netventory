import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { CheckCircle2, ExternalLink, Radar, Search, ShieldAlert, ShieldCheck, Wrench } from "lucide-react";
import { SEVERITIES, VULNSCAN, del, get, post, type VulnFinding, type VulnGroup, type VulnSummary } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, cx, errMsg, fmtDate } from "../lib/util";
import { Badge, Button, Card, Empty, ErrorBox, Field, Modal, PageHeader, SeverityBadge, SourceChip, Spinner, TypeIcon, toast } from "../components/ui";

type ListResp = { summary: VulnSummary; items: VulnGroup[]; top_assets: { id: string; name: string; type: string; critical: number; high: number }[] };

export function advisoryURL(id: string): string | null {
  if (/^CVE-\d{4}-\d+$/i.test(id)) return `https://nvd.nist.gov/vuln/detail/${id.toUpperCase()}`;
  if (/^GHSA-[\w-]+$/i.test(id)) return `https://github.com/advisories/${id}`;
  return null;
}

/** Where a CVE comes from: confirmed by host agent (Wazuh) and network scan, or only seen by the network scan. */
export function VulnOrigin({ sources, confirmed }: { sources: string[]; confirmed: boolean }) {
  const { t } = useTranslation();
  if (confirmed) return <span title={t("vuln.confirmedHint")}><Badge tone="crit" className="whitespace-nowrap font-sans"><ShieldAlert size={11} /> {t("vuln.confirmed")}</Badge></span>;
  if (sources.length > 0 && sources.every((x) => x === VULNSCAN)) return <span title={t("vuln.networkFindingHint")}><Badge tone="warn" className="whitespace-nowrap font-sans"><Radar size={11} /> {t("vuln.networkFinding")}</Badge></span>;
  return null;
}

export function VulnerabilitiesPage() {
  const { t } = useTranslation();
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => {
    const h = setTimeout(() => {
      if ((sp.get("q") ?? "") !== q) { const n = new URLSearchParams(sp); if (q) n.set("q", q); else n.delete("q"); setSp(n, { replace: true }); }
    }, 250);
    return () => clearTimeout(h);
  }, [q, sp, setSp]);
  const params = sp.toString();
  const list = useQuery({ queryKey: ["vulns", params], queryFn: () => get<ListResp>(`/vulnerabilities?${params}`), placeholderData: keepPreviousData });
  const setParam = (k: string, v: string | null) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n); };
  const sevFilter = sp.get("severity") ?? "";
  const s = list.data?.summary;

  return (
    <>
      <PageHeader kicker={t("vuln.kicker")} title={t("vuln.title")}>
        <div className="mt-1 max-w-2xl text-[13px] text-fg-soft">{t("vuln.hint")}</div>
      </PageHeader>
      <ErrorBox error={list.error} />
      {s && (
        <div className="mb-5 grid gap-3 sm:grid-cols-3 xl:grid-cols-6">
          {(["critical", "high", "medium", "low"] as const).map((k) => (
            <button key={k} onClick={() => setParam("severity", sevFilter === k ? null : k)}
              className={cx("card p-4 text-left transition-colors hover:border-brand", sevFilter === k && "border-brand ring-2 ring-brand/20")}>
              <div className="mb-2"><SeverityBadge s={k} /></div>
              <div className="font-head text-[26px] font-bold leading-none">{s[k]}</div>
              <div className="mt-1 text-[11.5px] text-fg-soft">{t("vuln.cves")}</div>
            </button>
          ))}
          <div className="card p-4">
            <div className="kicker mb-2 text-[10px] text-fg-soft">{t("vuln.affected")}</div>
            <div className="font-head text-[26px] font-bold leading-none">{s.assets}</div>
            <div className="mt-1 text-[11.5px] text-fg-soft">{t("vuln.assets")}</div>
          </div>
          <button onClick={() => setParam("fixable", sp.get("fixable") ? null : "1")}
            className={cx("card p-4 text-left hover:border-brand", sp.get("fixable") && "border-brand ring-2 ring-brand/20")}>
            <div className="kicker mb-2 flex items-center gap-1 text-[10px] text-fg-soft"><Wrench size={11} /> {t("vuln.fixable")}</div>
            <div className="font-head text-[26px] font-bold leading-none">{s.fixable}</div>
            <div className="mt-1 text-[11.5px] text-fg-soft">{t("vuln.fixableHint")}</div>
          </button>
        </div>
      )}

      <div className="grid gap-5 xl:grid-cols-[1fr_300px]">
        <div className="min-w-0">
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <div className="relative min-w-[240px] flex-1">
              <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-soft" />
              <input className="input !pl-9" placeholder={t("vuln.search")} value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <select className="input !w-auto" value={sevFilter} onChange={(e) => setParam("severity", e.target.value)}>
              <option value="">{t("vuln.severity")}: {t("common.all")}</option>
              {SEVERITIES.map((x) => <option key={x} value={x}>{t(`vuln.sev.${x}`)}</option>)}
            </select>
            <select className="input !w-auto" value={sp.get("class") ?? ""} onChange={(e) => setParam("class", e.target.value)}>
              <option value="">{t("vuln.scope")}: {t("common.all")}</option>
              <option value="infrastructure">{t("vuln.scopeInfra")}</option>
              <option value="application">{t("vuln.scopeApps")}</option>
            </select>
            <select className="input !w-auto" value={sp.get("accepted") ?? ""} onChange={(e) => setParam("accepted", e.target.value)}>
              <option value="">{t("vuln.accepted")}: {t("common.all")}</option>
              <option value="hide">{t("vuln.hideAccepted")}</option>
              <option value="only">{t("vuln.onlyAccepted")}</option>
            </select>
          </div>
          <div className="card overflow-hidden">
            {list.isLoading ? <Spinner /> : !list.data?.items.length ? (
              <Empty icon={<ShieldCheck size={36} />}>{params ? t("common.noData") : t("vuln.empty")}</Empty>
            ) : (
              <div className="overflow-x-auto scroll-thin">
                <table className={cx("data", list.isFetching && "opacity-70")}>
                  <thead><tr><th>{t("vuln.cve")}</th><th>{t("vuln.severity")}</th><th>{t("vuln.package")}</th><th>{t("vuln.assets")}</th><th>{t("vuln.sources")}</th><th>{t("vuln.fix")}</th><th>{t("vuln.firstSeen")}</th></tr></thead>
                  <tbody>
                    {list.data.items.map((v) => (
                      <tr key={v.cve} className={cx("cursor-pointer", v.accepted && "opacity-55")} onClick={() => setOpen(v.cve)}>
                        <td className="max-w-[420px]">
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[12.5px] font-semibold"><span className="whitespace-nowrap">{v.cve}</span>{v.accepted && <Badge>{t("vuln.acceptedBadge")}</Badge>}<VulnOrigin sources={v.sources ?? []} confirmed={v.confirmed} /></div>
                          {v.title && <div className="truncate text-[12px] text-fg-soft" title={v.title}>{v.title}</div>}
                        </td>
                        <td><SeverityBadge s={v.severity} cvss={v.cvss} /></td>
                        <td className="max-w-[220px] truncate text-[12.5px]" title={(v.packages ?? []).join(", ")}>{(v.packages ?? []).join(", ") || "–"}</td>
                        <td className="font-semibold">{v.assets}</td>
                        <td><div className="flex flex-wrap gap-1">{(v.sources ?? []).map((x) => <SourceChip key={x} kind={x} />)}</div></td>
                        <td>{v.fixable ? <Badge tone="brand"><Wrench size={11} /> {t("vuln.fixAvailable")}</Badge> : <span className="text-fg-soft">–</span>}</td>
                        <td className="whitespace-nowrap text-[12.5px] text-fg-soft">{ago(v.first_seen)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
          {list.data && list.data.items.length >= 2000 && <div className="mt-2 text-[12px] text-fg-soft">{t("vuln.truncated")}</div>}
        </div>
        <Card title={t("vuln.topAssets")} pad={false} className="self-start">
          {!list.data?.top_assets.length ? <Empty>{t("vuln.noTop")}</Empty> : (
            <ul className="m-0 list-none p-0">
              {list.data.top_assets.map((a) => (
                <li key={a.id} className="border-b border-line last:border-0">
                  <Link to={`/assets/${a.id}`} className="flex items-center gap-2.5 px-4 py-2.5 hover:bg-brand/5">
                    <TypeIcon type={a.type} size={15} className="shrink-0 text-fg-soft" />
                    <span className="flex-1 truncate text-[13px] font-medium">{a.name}</span>
                    {a.critical > 0 && <span className="rounded bg-crit px-1.5 font-mono text-[11px] font-semibold text-white">{a.critical}</span>}
                    {a.high > 0 && <span className="rounded bg-crit/14 px-1.5 font-mono text-[11px] font-semibold text-[#c2412a] dark:text-crit">{a.high}</span>}
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
      <CveModal cve={open} onClose={() => setOpen(null)} />
    </>
  );
}

// ---------------------------------------------------------------- CVE detail

export function CveModal({ cve, onClose }: { cve: string | null; onClose: () => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const d = useQuery({
    queryKey: ["vuln", cve], enabled: !!cve,
    queryFn: () => get<{ findings: VulnFinding[]; acceptance: { reason: string; created_by: string; created_at: string } | null }>(`/vulnerabilities/${encodeURIComponent(cve!)}`),
  });
  useEffect(() => setReason(""), [cve]);
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["vulns"] }); void qc.invalidateQueries({ queryKey: ["vuln", cve] }); void qc.invalidateQueries({ queryKey: ["asset-vulns"] }); void qc.invalidateQueries({ queryKey: ["assets"] }); };
  const accept = async () => {
    setBusy(true);
    try { await post(`/vulnerabilities/${encodeURIComponent(cve!)}/accept`, { reason }); toast.ok(t("vuln.acceptedToast")); refresh(); } catch (e) { toast.err(errMsg(e)); } finally { setBusy(false); }
  };
  const unaccept = async () => {
    setBusy(true);
    try { await del(`/vulnerabilities/${encodeURIComponent(cve!)}/accept`); refresh(); } catch (e) { toast.err(errMsg(e)); } finally { setBusy(false); }
  };
  const f = d.data?.findings ?? [];
  const head = f[0];
  const link = cve ? advisoryURL(cve) : null;
  const assets = new Set(f.map((x) => x.asset_id)).size;
  return (
    <Modal open={!!cve} onClose={onClose} wide title={<span className="font-mono">{cve}</span>}>
      {d.isLoading ? <Spinner /> : (
        <div className="flex flex-col gap-4">
          <ErrorBox error={d.error} />
          <div className="flex flex-wrap items-center gap-2">
            {head && <SeverityBadge s={head.severity} cvss={head.cvss} />}
            <span className="text-[13px] text-fg-soft">{t("vuln.affectsN", { n: assets })}</span>
            {link && <a href={link} target="_blank" rel="noopener noreferrer" className="ml-auto inline-flex items-center gap-1 text-[12.5px] text-brand hover:underline">{t("vuln.advisory")} <ExternalLink size={12} /></a>}
          </div>
          {head?.title && <p className="m-0 text-[13.5px]">{head.title}</p>}
          <div className="overflow-x-auto rounded-xl border border-line scroll-thin">
            <table className="data">
              <thead><tr><th>Asset</th><th>{t("vuln.package")}</th><th>{t("vuln.installed")}</th><th>{t("vuln.fixedIn")}</th><th>{t("vuln.target")}</th><th>{t("field.sources")}</th></tr></thead>
              <tbody>
                {f.map((x, i) => (
                  <tr key={i}>
                    <td><Link to={`/assets/${x.asset_id}`} onClick={onClose} className="inline-flex items-center gap-2 font-medium hover:text-brand"><TypeIcon type={x.asset_type} size={14} className="text-fg-soft" />{x.asset_name}</Link></td>
                    <td className="text-[12.5px]">{x.package || (x.template_id ? <span className="font-mono text-[12px]" title={t("vuln.template")}>{x.template_id}</span> : "–")}</td>
                    <td className="font-mono text-[12px]">{x.version || "–"}</td>
                    <td className="font-mono text-[12px]">{x.fixed_version ? <span className="text-brand-deep dark:text-brand-lite">{x.fixed_version}</span> : "–"}</td>
                    <td className="max-w-[240px] truncate text-[12px] text-fg-soft" title={x.target}>{x.target || "–"}</td>
                    <td><SourceChip kind={x.source} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {d.data?.acceptance ? (
            <div className="flex flex-wrap items-start gap-3 rounded-xl border border-line bg-soft p-3">
              <CheckCircle2 size={18} className="mt-0.5 text-brand" />
              <div className="min-w-0 flex-1 text-[13px]">
                <div className="font-semibold">{t("vuln.acceptedBy", { user: d.data.acceptance.created_by, date: fmtDate(d.data.acceptance.created_at) })}</div>
                <div className="whitespace-pre-wrap text-fg-soft">{d.data.acceptance.reason}</div>
              </div>
              {can("editor") && <Button size="sm" loading={busy} onClick={unaccept}>{t("vuln.unaccept")}</Button>}
            </div>
          ) : can("editor") && (
            <div className="rounded-xl border border-line p-3">
              <Field label={t("vuln.acceptTitle")} hint={t("vuln.acceptHint")}>
                <textarea className="input min-h-16" value={reason} onChange={(e) => setReason(e.target.value)} placeholder={t("vuln.reasonPlaceholder")} />
              </Field>
              <div className="mt-2 flex justify-end"><Button icon={<ShieldAlert size={14} />} disabled={!reason.trim()} loading={busy} onClick={accept}>{t("vuln.accept")}</Button></div>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------- Asset tab

export function AssetVulnsTab({ assetId }: { assetId: string }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["asset-vulns", assetId], queryFn: () => get<VulnFinding[]>(`/assets/${assetId}/vulnerabilities`) });
  if (q.isLoading) return <Spinner />;
  const rows = q.data ?? [];
  // Sources per CVE on this asset: Wazuh + network scan = confirmed.
  const byCve = new Map<string, string[]>();
  for (const v of rows) {
    const l = byCve.get(v.cve) ?? [];
    if (!l.includes(v.source)) l.push(v.source);
    byCve.set(v.cve, l);
  }
  const seen = new Set<string>();
  return (
    <div className="card overflow-hidden">
      <ErrorBox error={q.error} />
      {rows.length === 0 ? <Empty icon={<ShieldCheck size={32} />}>{t("vuln.noneForAsset")}</Empty> : (
        <div className="overflow-x-auto scroll-thin">
          <table className="data">
            <thead><tr><th>{t("vuln.cve")}</th><th>{t("vuln.severity")}</th><th>{t("vuln.package")}</th><th>{t("vuln.installed")}</th><th>{t("vuln.fixedIn")}</th><th>{t("vuln.target")}</th><th>{t("field.sources")}</th><th>{t("vuln.firstSeen")}</th></tr></thead>
            <tbody>
              {rows.map((v, i) => {
                const srcs = byCve.get(v.cve) ?? [];
                const first = !seen.has(v.cve);
                seen.add(v.cve);
                return (
                <tr key={i} className={cx("cursor-pointer", v.accepted && "opacity-55")} onClick={() => setOpen(v.cve)}>
                  <td className="max-w-[360px]">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[12.5px] font-semibold"><span className="whitespace-nowrap">{v.cve}</span>{v.accepted && <Badge>{t("vuln.acceptedBadge")}</Badge>}
                      {first && <VulnOrigin sources={srcs} confirmed={srcs.includes("wazuh") && srcs.includes(VULNSCAN)} />}</div>
                    {v.title && <div className="truncate text-[12px] text-fg-soft" title={v.title}>{v.title}</div>}
                  </td>
                  <td><SeverityBadge s={v.severity} cvss={v.cvss} /></td>
                  <td className="text-[12.5px]">{v.package || (v.template_id ? <span className="font-mono text-[12px]" title={t("vuln.template")}>{v.template_id}</span> : "–")}</td>
                  <td className="font-mono text-[12px]">{v.version || "–"}</td>
                  <td className="font-mono text-[12px]">{v.fixed_version || "–"}</td>
                  <td className="max-w-[220px] truncate text-[12px] text-fg-soft" title={v.target}>{v.target || "–"}</td>
                  <td><SourceChip kind={v.source} /></td>
                  <td className="whitespace-nowrap text-[12.5px] text-fg-soft">{ago(v.first_seen_at)}</td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <CveModal cve={open} onClose={() => setOpen(null)} />
    </div>
  );
}
