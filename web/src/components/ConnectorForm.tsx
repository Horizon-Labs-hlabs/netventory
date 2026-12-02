import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { get, post, put, type Connector, type VRF } from "../lib/api";
import { errMsg } from "../lib/util";
import { Button, ErrorBox, Field, Modal, Toggle, toast } from "./ui";

export const SCHEMA: Record<string, { secrets: string[]; options: string[] }> = {
  proxmox: { secrets: ["token_id", "token_secret"], options: ["vrf_id"] },
  vcenter: { secrets: ["username", "password"], options: ["vrf_id"] },
  checkmk: { secrets: ["username", "secret"], options: ["vrf_id"] },
  wazuh: { secrets: ["username", "password", "indexer_username", "indexer_password"], options: ["vrf_id", "indexer_url", "dashboard_url"] },
  pihole: { secrets: ["password"], options: ["dns_server"] },
  rancher: { secrets: ["token"], options: ["vrf_id", "clusters", "exclude_namespaces", "backup_check", "backup_max_age_hours"] },
};
// Example base URLs – the most common mistake is the Wazuh dashboard instead of its API.
const URL_EXAMPLE: Record<string, string> = {
  proxmox: "https://pve.example.com:8006",
  vcenter: "https://vcenter.example.com",
  checkmk: "https://monitoring.example.com/mysite",
  wazuh: "https://wazuh-manager.example.com:55000",
  rancher: "https://rancher.example.com",
  pihole: "https://pihole.example.com",
};
const SECRET_PLAIN = new Set(["token_id", "username", "indexer_username"]);

export function ConnectorForm({ open, onClose, connector, onSaved }: { open: boolean; onClose: () => void; connector?: Connector; onSaved?: (id: string) => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const vrfs = useQuery({ queryKey: ["vrfs"], queryFn: () => get<VRF[]>("/vrfs"), enabled: open });
  const [kind, setKind] = useState(connector?.kind ?? "proxmox");
  const [f, setF] = useState({
    name: connector?.name ?? "", base_url: connector?.base_url ?? "", verify_tls: connector?.config.verify_tls ?? true, ca_pem: connector?.config.ca_pem ?? "",
    enabled: connector?.enabled ?? true, inventory_interval: connector?.inventory_interval ?? 3600, status_interval: connector?.status_interval ?? 120,
  });
  const [opts, setOpts] = useState<Record<string, string>>(connector?.config.options ?? {});
  const [secret, setSecret] = useState<Record<string, string>>({});
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const sch = SCHEMA[kind];

  const save = async () => {
    setErr(null); setBusy(true);
    const sec = Object.fromEntries(Object.entries(secret).filter(([, v]) => v !== ""));
    const body = { ...f, kind, options: Object.fromEntries(Object.entries(opts).filter(([k]) => sch.options.includes(k))), secret: sec,
      inventory_interval: Number(f.inventory_interval), status_interval: Number(f.status_interval) };
    try {
      const r = connector ? await put<{ id: string }>(`/connectors/${connector.id}`, body) : await post<{ id: string }>("/connectors", body);
      await qc.invalidateQueries({ queryKey: ["connectors"] });
      await qc.invalidateQueries({ queryKey: ["connector", r.id] });
      toast.ok(t("common.saved")); setSecret({}); onSaved?.(r.id); onClose();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };

  return (
    <Modal open={open} onClose={onClose} wide title={connector ? connector.name : t("sources.new")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" loading={busy} onClick={save}>{t("common.save")}</Button></>}>
      <div className="grid gap-4">
        <ErrorBox error={err} />
        {!connector && (
          <div className="grid grid-cols-2 gap-2 md:grid-cols-6">
            {Object.keys(SCHEMA).map((k) => (
              <button key={k} type="button" onClick={() => setKind(k)}
                className={"rounded-xl border px-3 py-3 text-left " + (kind === k ? "border-brand bg-brand/8" : "border-line hover:border-brand/50")}>
                <div className="font-head text-[13.5px] font-bold">{t(`sources.kinds.${k}`)}</div>
              </button>
            ))}
          </div>
        )}
        <p className="m-0 rounded-lg bg-soft px-3 py-2 text-[12.5px] text-fg-soft">{t(`sources.kindHint.${kind}`)}</p>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={t("common.name")}><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label={t("sources.url")}><input className="input font-mono" placeholder={URL_EXAMPLE[kind] ?? "https://"} value={f.base_url} onChange={(e) => setF({ ...f, base_url: e.target.value })} /></Field>
          {sch.secrets.map((k) => (
            <Field key={k} label={t(`sources.secret.${k}`)} hint={connector?.has_secret ? t("sources.secretSet") : undefined}>
              <input className="input" type={SECRET_PLAIN.has(k) ? "text" : "password"} autoComplete="off" value={secret[k] ?? ""}
                onChange={(e) => setSecret({ ...secret, [k]: e.target.value })} placeholder={connector?.has_secret ? "••••••" : ""} />
            </Field>
          ))}
          {sch.options.map((k) => (
            <Field key={k} label={t(`sources.option.${k}`)}>
              {k === "vrf_id" ? (
                <select className="input" value={opts[k] ?? ""} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })}>
                  <option value="">{t("common.global")}</option>{vrfs.data?.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
                </select>
              ) : <input className="input font-mono" value={opts[k] ?? ""} onChange={(e) => setOpts({ ...opts, [k]: e.target.value })} />}
            </Field>
          ))}
          <Field label={t("sources.invInterval")}><input className="input" type="number" min={300} value={f.inventory_interval} onChange={(e) => setF({ ...f, inventory_interval: Number(e.target.value) })} /></Field>
          <Field label={t("sources.statusInterval")}><input className="input" type="number" min={60} value={f.status_interval} onChange={(e) => setF({ ...f, status_interval: Number(e.target.value) })} /></Field>
        </div>
        <Toggle checked={f.verify_tls} onChange={(v) => setF({ ...f, verify_tls: v })} label={t("sources.verifyTLS")} />
        {!f.verify_tls && <p className="m-0 text-[12.5px] text-warn">{t("sources.verifyTLSOff")}</p>}
        <Field label={t("sources.ca") + ` (${t("common.optional")})`}>
          <textarea className="input min-h-20 font-mono text-[11.5px]" placeholder="-----BEGIN CERTIFICATE-----" value={f.ca_pem} onChange={(e) => setF({ ...f, ca_pem: e.target.value })} />
        </Field>
        <Toggle checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label={t("common.enabled")} />
      </div>
    </Modal>
  );
}
