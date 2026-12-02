import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { del, get, post, put, type Role } from "../../lib/api";
import { errMsg } from "../../lib/util";
import { Badge, Button, Copy, Empty, ErrorBox, Field, Modal, PageHeader, Spinner, Toggle, toast, useConfirm } from "../../components/ui";

type Provider = { id: string; name: string; issuer: string; client_id: string; has_secret: boolean; scopes: string[]; groups_claim: string; role_mapping: Partial<Record<Role, string[]>>; default_role: Role | null; enabled: boolean; redirect_uri: string };
type Form = { id?: string; name: string; issuer: string; client_id: string; client_secret: string; scopes: string; groups_claim: string; admin: string; editor: string; viewer: string; default_role: string; enabled: boolean; has_secret?: boolean };

const empty: Form = { name: "", issuer: "", client_id: "", client_secret: "", scopes: "openid, profile, email", groups_claim: "groups", admin: "", editor: "", viewer: "", default_role: "", enabled: true };
const split = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);

export function OidcPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const q = useQuery({ queryKey: ["oidc"], queryFn: () => get<{ providers: Provider[]; base_url_configured: boolean }>("/oidc-providers") });
  const [f, setF] = useState<Form | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const open = (p?: Provider) => {
    setErr(null);
    setF(p ? { id: p.id, name: p.name, issuer: p.issuer, client_id: p.client_id, client_secret: "", scopes: p.scopes.join(", "), groups_claim: p.groups_claim,
      admin: (p.role_mapping.admin ?? []).join(", "), editor: (p.role_mapping.editor ?? []).join(", "), viewer: (p.role_mapping.viewer ?? []).join(", "),
      default_role: p.default_role ?? "", enabled: p.enabled, has_secret: p.has_secret } : { ...empty });
  };
  const save = async () => {
    if (!f) return;
    const body = { name: f.name, issuer: f.issuer.trim(), client_id: f.client_id.trim(), client_secret: f.client_secret ? f.client_secret : f.id ? null : "",
      scopes: split(f.scopes), groups_claim: f.groups_claim, role_mapping: { admin: split(f.admin), editor: split(f.editor), viewer: split(f.viewer) },
      default_role: f.default_role, enabled: f.enabled };
    try { if (f.id) await put(`/oidc-providers/${f.id}`, body); else await post("/oidc-providers", body); toast.ok(t("common.saved")); setF(null); void qc.invalidateQueries({ queryKey: ["oidc"] }); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <>
      <PageHeader kicker={t("nav.admin")} title={t("admin.oidcTitle")} actions={<Button variant="primary" icon={<Plus size={15} />} onClick={() => open()}>{t("admin.newProvider")}</Button>} />
      {q.data && !q.data.base_url_configured && <div className="mb-4 rounded-xl border border-warn/40 bg-warn/10 px-4 py-3 text-[13.5px]">{t("admin.baseUrlMissing")}</div>}
      <div className="card overflow-hidden">
        {q.isLoading ? <Spinner /> : !q.data?.providers.length ? <Empty>{t("common.noData")}</Empty> : (
          <table className="data">
            <thead><tr><th>{t("common.name")}</th><th>{t("admin.issuer")}</th><th>{t("admin.redirectUri")}</th><th>{t("common.status")}</th><th /></tr></thead>
            <tbody>
              {q.data.providers.map((p) => (
                <tr key={p.id}>
                  <td className="font-semibold">{p.name}</td>
                  <td className="font-mono text-[12px]">{p.issuer}</td>
                  <td className="text-[12px]">{p.redirect_uri ? <Copy text={p.redirect_uri} /> : "–"}</td>
                  <td>{p.enabled ? <Badge tone="brand">{t("common.enabled")}</Badge> : <Badge>{t("common.disabled")}</Badge>}</td>
                  <td className="whitespace-nowrap text-right">
                    <button className="mr-3 text-fg-soft hover:text-brand" onClick={() => open(p)}><Pencil size={14} /></button>
                    <button className="text-fg-soft hover:text-crit" onClick={async () => { if (await confirm.ask(t("common.confirmDelete"))) { await del(`/oidc-providers/${p.id}`).catch((e) => toast.err(errMsg(e))); void qc.invalidateQueries({ queryKey: ["oidc"] }); } }}><Trash2 size={14} /></button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <Modal open={!!f} onClose={() => setF(null)} wide title={f?.id ? f.name : t("admin.newProvider")}
        footer={<><Button onClick={() => setF(null)}>{t("common.cancel")}</Button><Button variant="primary" onClick={save}>{t("common.save")}</Button></>}>
        {f && (
          <div className="grid gap-4">
            <ErrorBox error={err} />
            <div className="grid gap-4 md:grid-cols-2">
              <Field label={t("common.name")}><input className="input" placeholder="Entra ID / Keycloak / authentik" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
              <Field label={t("admin.issuer")}><input className="input font-mono" placeholder="https://idp.example.com/realms/main" value={f.issuer} onChange={(e) => setF({ ...f, issuer: e.target.value })} /></Field>
              <Field label={t("admin.clientId")}><input className="input font-mono" value={f.client_id} onChange={(e) => setF({ ...f, client_id: e.target.value })} /></Field>
              <Field label={t("admin.clientSecret")} hint={f.has_secret ? t("sources.secretSet") : undefined}><input className="input" type="password" autoComplete="off" value={f.client_secret} onChange={(e) => setF({ ...f, client_secret: e.target.value })} /></Field>
              <Field label={t("admin.scopes")}><input className="input" value={f.scopes} onChange={(e) => setF({ ...f, scopes: e.target.value })} /></Field>
              <Field label={t("admin.groupsClaim")}><input className="input font-mono" value={f.groups_claim} onChange={(e) => setF({ ...f, groups_claim: e.target.value })} /></Field>
            </div>
            <div className="kicker mt-2 text-fg-soft">{t("admin.mapping")}</div>
            <div className="grid gap-4 md:grid-cols-3">
              {(["admin", "editor", "viewer"] as const).map((r) => (
                <Field key={r} label={t(`admin.roles.${r}`)}><input className="input" placeholder={`netventory-${r}s`} value={f[r]} onChange={(e) => setF({ ...f, [r]: e.target.value })} /></Field>
              ))}
            </div>
            <Field label={t("admin.defaultRole")}>
              <select className="input" value={f.default_role} onChange={(e) => setF({ ...f, default_role: e.target.value })}>
                <option value="">{t("admin.denyNoGroup")}</option>{(["viewer", "editor", "admin"] as const).map((r) => <option key={r} value={r}>{t(`admin.roles.${r}`)}</option>)}
              </select>
            </Field>
            <Toggle checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label={t("common.enabled")} />
          </div>
        )}
      </Modal>
      {confirm.node}
    </>
  );
}
