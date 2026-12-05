import { useState } from "react";
import { Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Loader2, Plus, PlugZap, RefreshCw } from "lucide-react";
import { get, isAgentKind, post, type Connector } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, cx, errMsg } from "../lib/util";
import { ConnectorForm } from "../components/ConnectorForm";
import { Badge, Button, Empty, ErrorBox, PageHeader, SourceChip, Spinner, toast } from "../components/ui";

export function SourcesPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["connectors"], queryFn: () => get<Connector[]>("/connectors"), refetchInterval: (qq) => (qq.state.data?.some((c) => c.running) ? 3000 : 30_000) });
  const [form, setForm] = useState(false);
  const sync = async (c: Connector) => {
    try { await post(`/connectors/${c.id}/sync`); toast.ok(t("sources.syncing")); void qc.invalidateQueries({ queryKey: ["connectors"] }); } catch (e) { toast.err(errMsg(e)); }
  };
  return (
    <>
      <PageHeader kicker={t("sources.kicker")} title={t("sources.title")}
        actions={can("admin") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setForm(true)}>{t("sources.new")}</Button>}>
        <p className="mb-0 mt-1 text-[13px] text-fg-soft">{t("sources.hint")}</p>
      </PageHeader>
      <ErrorBox error={q.error} />
      {q.isLoading ? <Spinner /> : !q.data?.length ? <div className="card"><Empty icon={<PlugZap size={36} />}>{t("sources.empty")}</Empty></div> : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {q.data.map((c) => (
            <div key={c.id} className={cx("card flex flex-col p-5", !c.enabled && "opacity-60")}>
              <div className="flex items-start gap-3">
                <div className="min-w-0 flex-1">
                  <SourceChip kind={c.kind} full />
                  <Link to={`/sources/${c.id}`} className="mt-2 block truncate font-head text-[16px] font-bold hover:text-brand">{c.name}</Link>
                  {!isAgentKind(c.kind) && <div className="truncate font-mono text-[11.5px] text-fg-soft">{c.base_url}</div>}
                  {c.agent_id && (
                    <Link to="/agents" className="flex items-center gap-1.5 truncate text-[11.5px] text-fg-soft hover:text-brand">
                      <span className={cx("h-1.5 w-1.5 rounded-full", c.agent_online ? "bg-brand" : "bg-crit")} />{t("agents.via", { name: c.agent_name })}
                    </Link>
                  )}
                </div>
                {c.running ? <Loader2 size={18} className="animate-spin text-brand" /> : c.last_error ? <AlertTriangle size={18} className="text-crit" /> : null}
              </div>
              {c.last_error && <div className="mt-3 line-clamp-2 rounded-md bg-crit/8 px-2.5 py-1.5 text-[12px] text-[#c2412a] dark:text-crit">{c.last_error}</div>}
              <div className="mt-4 grid grid-cols-2 gap-3 text-[12.5px]">
                {c.kind === "pihole" ? (
                  <div className="col-span-2"><div className="text-fg-soft">{t("dns.records")}</div>
                    <Link to={`/dns?source=${c.id}`} className="font-head text-[18px] font-extrabold hover:text-brand">{c.dns_records} →</Link></div>
                ) : <>
                  <div><div className="text-fg-soft">{t("sources.records")}</div><div className="font-head text-[18px] font-extrabold">{c.records}</div></div>
                  <div><div className="text-fg-soft">{t("nav.assets")}</div><div className="font-head text-[18px] font-extrabold">{c.assets}</div></div>
                </>}
                <div><div className="text-fg-soft">{t("sources.lastInventory")}</div><div>{ago(c.last_inventory_at)}</div></div>
                <div><div className="text-fg-soft">{t("sources.lastStatus")}</div><div>{ago(c.last_status_at)}</div></div>
              </div>
              <div className="mt-4 flex items-center gap-2 border-t border-line pt-3">
                {!c.enabled && <Badge>{t("common.disabled")}</Badge>}
                <span className="flex-1" />
                {can("editor") && <Button size="sm" icon={<RefreshCw size={13} />} disabled={c.running} onClick={() => sync(c)}>{t("sources.sync")}</Button>}
                <Link to={`/sources/${c.id}`}><Button size="sm" variant="ghost">{t("common.details")}</Button></Link>
              </div>
            </div>
          ))}
        </div>
      )}
      <ConnectorForm open={form} onClose={() => setForm(false)} />
    </>
  );
}
