import { useState } from "react";
import { Link } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { MapPin, Pencil, Plus, Trash2 } from "lucide-react";
import { del, post, put, type Site } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg } from "../lib/util";
import { SiteSelect, useSites } from "../components/AssetForm";
import { Badge, Button, Empty, ErrorBox, Field, Modal, PageHeader, Spinner, toast, useConfirm } from "../components/ui";

const KINDS = ["region", "site", "building", "room", "rack"];

export function SitesPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const q = useSites();
  const [edit, setEdit] = useState<Partial<Site> | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const tree: { s: Site; depth: number }[] = [];
  const all = q.data ?? [];
  const walk = (pid: string | null, depth: number) => {
    all.filter((s) => s.parent_id === pid).sort((a, b) => a.name.localeCompare(b.name)).forEach((s) => { tree.push({ s, depth }); if (depth < 10) walk(s.id, depth + 1); });
  };
  walk(null, 0);

  const save = async () => {
    setErr(null);
    const body = { name: edit!.name ?? "", kind: edit!.kind ?? "site", parent_id: edit!.parent_id || null, description: edit!.description ?? "" };
    try { if (edit!.id) await put(`/sites/${edit!.id}`, body); else await post("/sites", body); await qc.invalidateQueries({ queryKey: ["sites"] }); setEdit(null); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <>
      <PageHeader kicker={t("assets.kicker")} title={t("nav.sites")} actions={can("editor") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setEdit({ kind: "site" })}>{t("common.add")}</Button>} />
      <div className="card overflow-hidden">
        {q.isLoading ? <Spinner /> : !tree.length ? <Empty icon={<MapPin size={36} />}>{t("common.noData")}</Empty> : (
          <table className="data">
            <thead><tr><th>{t("common.name")}</th><th>{t("ipam.siteKind")}</th><th>{t("common.description")}</th><th>{t("nav.assets")}</th><th>{t("nav.prefixes")}</th><th /></tr></thead>
            <tbody>
              {tree.map(({ s, depth }) => (
                <tr key={s.id}>
                  <td><span style={{ paddingLeft: depth * 22 }} className="inline-flex items-center gap-2 font-semibold"><MapPin size={14} className="text-brand" />{s.name}</span></td>
                  <td><Badge>{t(`ipam.siteKinds.${s.kind}`, { defaultValue: s.kind })}</Badge></td>
                  <td className="text-fg-soft">{s.description || "–"}</td>
                  <td><Link to={`/assets?site=${s.id}`} className="hover:text-brand">{s.assets}</Link></td>
                  <td>{s.prefixes}</td>
                  <td className="whitespace-nowrap text-right">{can("editor") && <>
                    <button className="mr-3 text-fg-soft hover:text-brand" title={t("common.add")} onClick={() => setEdit({ kind: "building", parent_id: s.id })}><Plus size={14} /></button>
                    <button className="mr-3 text-fg-soft hover:text-brand" onClick={() => setEdit(s)}><Pencil size={14} /></button>
                    <button className="text-fg-soft hover:text-crit" onClick={async () => { if (await confirm.ask(t("common.confirmDelete"))) { await del(`/sites/${s.id}`).catch((e) => toast.err(errMsg(e))); void qc.invalidateQueries({ queryKey: ["sites"] }); } }}><Trash2 size={14} /></button>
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
            <div className="grid grid-cols-[2fr_1fr] gap-4">
              <Field label={t("common.name")}><input className="input" autoFocus value={edit.name ?? ""} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></Field>
              <Field label={t("ipam.siteKind")}>
                <select className="input" value={edit.kind ?? "site"} onChange={(e) => setEdit({ ...edit, kind: e.target.value })}>{KINDS.map((k) => <option key={k} value={k}>{t(`ipam.siteKinds.${k}`)}</option>)}</select>
              </Field>
            </div>
            <Field label={t("ipam.parent")}><SiteSelect value={edit.parent_id ?? null} onChange={(v) => setEdit({ ...edit, parent_id: v })} /></Field>
            <Field label={t("common.description")}><input className="input" value={edit.description ?? ""} onChange={(e) => setEdit({ ...edit, description: e.target.value })} /></Field>
          </div>
        )}
      </Modal>
      {confirm.node}
    </>
  );
}
