import { useState } from "react";
import { Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Cable, Pencil, Plus, Trash2, Waypoints } from "lucide-react";
import { del, get, post, put, type VLAN, type VRF } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg } from "../lib/util";
import { SiteSelect } from "../components/AssetForm";
import { Button, Empty, ErrorBox, Field, Modal, PageHeader, Spinner, toast, useConfirm } from "../components/ui";

export function VlansPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const q = useQuery({ queryKey: ["vlans"], queryFn: () => get<VLAN[]>("/vlans") });
  const [edit, setEdit] = useState<Partial<VLAN> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const save = async () => {
    setErr(null);
    const body = { vid: Number(edit!.vid), name: edit!.name ?? "", site_id: edit!.site_id || null, description: edit!.description ?? "" };
    try { if (edit!.id) await put(`/vlans/${edit!.id}`, body); else await post("/vlans", body); await qc.invalidateQueries({ queryKey: ["vlans"] }); setEdit(null); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <>
      <PageHeader kicker={t("ipam.kicker")} title={t("nav.vlans")} actions={can("editor") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setEdit({})}>{t("common.add")}</Button>} />
      <div className="card overflow-hidden">
        {q.isLoading ? <Spinner /> : !q.data?.length ? <Empty icon={<Cable size={36} />}>{t("common.noData")}</Empty> : (
          <table className="data">
            <thead><tr><th>{t("ipam.vid")}</th><th>{t("common.name")}</th><th>{t("common.site")}</th><th>{t("common.description")}</th><th>{t("nav.prefixes")}</th><th /></tr></thead>
            <tbody>
              {q.data.map((v) => (
                <tr key={v.id}>
                  <td className="font-mono font-bold">{v.vid}</td><td className="font-semibold">{v.name}</td><td>{v.site_name ?? "–"}</td>
                  <td className="text-fg-soft">{v.description || "–"}</td>
                  <td><Link to="/ipam" className="hover:text-brand">{v.prefixes}</Link></td>
                  <td className="whitespace-nowrap text-right">{can("editor") && <>
                    <button className="mr-3 text-fg-soft hover:text-brand" onClick={() => setEdit(v)}><Pencil size={14} /></button>
                    <button className="text-fg-soft hover:text-crit" onClick={async () => { if (await confirm.ask(t("common.confirmDelete"))) { await del(`/vlans/${v.id}`).catch((e) => toast.err(errMsg(e))); void qc.invalidateQueries({ queryKey: ["vlans"] }); } }}><Trash2 size={14} /></button>
                  </>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <Modal open={!!edit} onClose={() => setEdit(null)} title={edit?.id ? `VLAN ${edit.vid}` : t("common.add")}
        footer={<><Button onClick={() => setEdit(null)}>{t("common.cancel")}</Button><Button variant="primary" onClick={save}>{t("common.save")}</Button></>}>
        {edit && (
          <div className="grid gap-4">
            <ErrorBox error={err} />
            <div className="grid grid-cols-[120px_1fr] gap-4">
              <Field label={t("ipam.vid")}><input className="input font-mono" type="number" min={1} max={4094} value={edit.vid ?? ""} onChange={(e) => setEdit({ ...edit, vid: Number(e.target.value) })} /></Field>
              <Field label={t("common.name")}><input className="input" value={edit.name ?? ""} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></Field>
            </div>
            <Field label={t("common.site")}><SiteSelect value={edit.site_id ?? null} onChange={(v) => setEdit({ ...edit, site_id: v })} /></Field>
            <Field label={t("common.description")}><input className="input" value={edit.description ?? ""} onChange={(e) => setEdit({ ...edit, description: e.target.value })} /></Field>
          </div>
        )}
      </Modal>
      {confirm.node}
    </>
  );
}

export function VrfsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const q = useQuery({ queryKey: ["vrfs"], queryFn: () => get<VRF[]>("/vrfs") });
  const [edit, setEdit] = useState<Partial<VRF> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const save = async () => {
    setErr(null);
    const body = { name: edit!.name ?? "", rd: edit!.rd ?? "", description: edit!.description ?? "" };
    try { if (edit!.id) await put(`/vrfs/${edit!.id}`, body); else await post("/vrfs", body); await qc.invalidateQueries({ queryKey: ["vrfs"] }); setEdit(null); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <>
      <PageHeader kicker={t("ipam.kicker")} title={t("nav.vrfs")} actions={can("editor") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setEdit({})}>{t("common.add")}</Button>} />
      <div className="card overflow-hidden">
        {q.isLoading ? <Spinner /> : !q.data?.length ? <Empty icon={<Waypoints size={36} />}>{t("common.noData")}</Empty> : (
          <table className="data">
            <thead><tr><th>{t("common.name")}</th><th>{t("ipam.rd")}</th><th>{t("common.description")}</th><th>{t("nav.prefixes")}</th><th /></tr></thead>
            <tbody>
              {q.data.map((v) => (
                <tr key={v.id}>
                  <td className="font-semibold">{v.name}</td><td className="font-mono text-[12.5px]">{v.rd || "–"}</td><td className="text-fg-soft">{v.description || "–"}</td><td>{v.prefixes}</td>
                  <td className="whitespace-nowrap text-right">{can("editor") && <>
                    <button className="mr-3 text-fg-soft hover:text-brand" onClick={() => setEdit(v)}><Pencil size={14} /></button>
                    <button className="text-fg-soft hover:text-crit" onClick={async () => { if (await confirm.ask(t("common.confirmDelete"))) { await del(`/vrfs/${v.id}`).catch((e) => toast.err(errMsg(e))); void qc.invalidateQueries({ queryKey: ["vrfs"] }); } }}><Trash2 size={14} /></button>
                  </>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <Modal open={!!edit} onClose={() => setEdit(null)} title={edit?.id ? edit.name : t("common.add")}
        footer={<><Button onClick={() => setEdit(null)}>{t("common.cancel")}</Button><Button variant="primary" onClick={save}>{t("common.save")}</Button></>}>
        {edit && (
          <div className="grid gap-4">
            <ErrorBox error={err} />
            <Field label={t("common.name")}><input className="input" value={edit.name ?? ""} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></Field>
            <Field label={t("ipam.rd")}><input className="input font-mono" placeholder="65000:100" value={edit.rd ?? ""} onChange={(e) => setEdit({ ...edit, rd: e.target.value })} /></Field>
            <Field label={t("common.description")}><input className="input" value={edit.description ?? ""} onChange={(e) => setEdit({ ...edit, description: e.target.value })} /></Field>
          </div>
        )}
      </Modal>
      {confirm.node}
    </>
  );
}
