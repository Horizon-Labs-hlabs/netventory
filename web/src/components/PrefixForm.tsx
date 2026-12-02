import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { PURPOSES, get, post, put, type Prefix, type VLAN, type VRF } from "../lib/api";
import { errMsg } from "../lib/util";
import { SiteSelect } from "./AssetForm";
import { Button, ErrorBox, Field, Modal, Toggle, toast } from "./ui";

export function PrefixForm({ open, onClose, prefix, parentCidr, onSaved }: { open: boolean; onClose: () => void; prefix?: Prefix; parentCidr?: string; onSaved?: (id: string) => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const vlans = useQuery({ queryKey: ["vlans"], queryFn: () => get<VLAN[]>("/vlans"), enabled: open });
  const vrfs = useQuery({ queryKey: ["vrfs"], queryFn: () => get<VRF[]>("/vrfs"), enabled: open });
  const init = () => ({
    cidr: prefix?.cidr ?? parentCidr ?? "", vrf_id: prefix?.vrf_id ?? "", vlan_id: prefix?.vlan_id ?? "", site_id: prefix?.site_id ?? "",
    purpose: prefix?.purpose ?? "", gateway: prefix?.gateway ?? "", status: prefix?.status ?? "active", is_pool: prefix?.is_pool ?? false, description: prefix?.description ?? "",
  });
  const [f, setF] = useState(init);
  const [k, setK] = useState(prefix?.id ?? "new" + parentCidr);
  if ((prefix?.id ?? "new" + parentCidr) !== k) { setK(prefix?.id ?? "new" + parentCidr); setF(init()); }
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setErr(null); setBusy(true);
    const body = { ...f, vrf_id: f.vrf_id || null, vlan_id: f.vlan_id || null, site_id: f.site_id || null, gateway: f.gateway || null };
    try {
      const r = prefix ? await put<{ id: string }>(`/prefixes/${prefix.id}`, body) : await post<{ id: string }>("/prefixes", body);
      await qc.invalidateQueries({ queryKey: ["prefixes"] });
      await qc.invalidateQueries({ queryKey: ["prefix"] });
      toast.ok(t("common.saved")); onSaved?.(r.id); onClose();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };
  return (
    <Modal open={open} onClose={onClose} title={prefix ? prefix.cidr : t("ipam.newPrefix")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" loading={busy} onClick={save}>{t("common.save")}</Button></>}>
      <div className="grid gap-4">
        <ErrorBox error={err} />
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={t("ipam.cidr") + " *"}><input className="input font-mono" autoFocus placeholder="10.20.30.0/24" value={f.cidr} onChange={(e) => setF({ ...f, cidr: e.target.value })} /></Field>
          <Field label={t("ipam.gateway")}><input className="input font-mono" placeholder="10.20.30.1" value={f.gateway} onChange={(e) => setF({ ...f, gateway: e.target.value })} /></Field>
          <Field label={t("common.vrf")}>
            <select className="input" value={f.vrf_id} onChange={(e) => setF({ ...f, vrf_id: e.target.value })}>
              <option value="">{t("common.global")}</option>{vrfs.data?.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
            </select>
          </Field>
          <Field label={t("common.vlan")}>
            <select className="input" value={f.vlan_id} onChange={(e) => setF({ ...f, vlan_id: e.target.value })}>
              <option value="">–</option>{vlans.data?.map((v) => <option key={v.id} value={v.id}>{v.vid} · {v.name}{v.site_name ? ` (${v.site_name})` : ""}</option>)}
            </select>
          </Field>
          <Field label={t("common.site")}><SiteSelect value={f.site_id || null} onChange={(v) => setF({ ...f, site_id: v ?? "" })} /></Field>
          <Field label={t("ipam.purpose")}>
            <select className="input" value={f.purpose} onChange={(e) => setF({ ...f, purpose: e.target.value })}>
              {PURPOSES.map((p) => <option key={p} value={p}>{t(`ipam.purposes.${p}`)}</option>)}
            </select>
          </Field>
        </div>
        <Field label={t("common.description")}><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        <Toggle checked={f.is_pool} onChange={(v) => setF({ ...f, is_pool: v })} label={t("ipam.pool")} />
      </div>
    </Modal>
  );
}
