import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { get, put, type Settings } from "../../lib/api";
import { errMsg } from "../../lib/util";
import { Button, Card, ErrorBox, Field, PageHeader, SourceChip, Spinner, Toggle, toast } from "../../components/ui";

const PRIO_FIELDS = ["*", "name", "hostname", "fqdn", "serial", "vendor", "model", "os", "os_version", "type"];
const KINDS = ["vcenter", "proxmox", "wazuh", "checkmk"];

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
      </div>
    </>
  );
}
