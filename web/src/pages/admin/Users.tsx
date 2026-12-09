import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { KeyRound, Plus, ShieldOff, Trash2, Unlock } from "lucide-react";
import { del, get, patch, post, type Role } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { ago, errMsg } from "../../lib/util";
import { Badge, Button, ErrorBox, Field, Modal, PageHeader, Spinner, toast, useConfirm } from "../../components/ui";

type User = { id: string; username: string; display_name: string; email: string; role: Role; provider: string | null; totp_enabled: boolean; disabled: boolean; locked_until: string | null; last_login_at: string | null; created_at: string };

export function UsersPage() {
  const { t } = useTranslation();
  const { me } = useAuth();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const q = useQuery({ queryKey: ["users"], queryFn: () => get<User[]>("/users") });
  const [create, setCreate] = useState(false);
  const [pw, setPw] = useState<User | null>(null);
  const [f, setF] = useState({ username: "", display_name: "", email: "", role: "viewer", password: "" });
  const [newPw, setNewPw] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["users"] });
  const upd = async (u: User, body: Record<string, unknown>) => { try { await patch(`/users/${u.id}`, body); toast.ok(t("common.saved")); void refresh(); } catch (e) { toast.err(errMsg(e)); } };

  return (
    <>
      <PageHeader kicker={t("nav.admin")} title={t("admin.users")} actions={<Button variant="primary" icon={<Plus size={15} />} onClick={() => { setErr(null); setCreate(true); }}>{t("admin.newUser")}</Button>}>
        <p className="mb-0 mt-1 text-[13px] text-fg-soft">{t("admin.rolesHint")}</p>
      </PageHeader>
      <div className="card overflow-hidden">
        {q.isLoading ? <Spinner /> : (
          <div className="overflow-x-auto scroll-thin">
            <table className="data">
              <thead><tr><th>{t("login.username")}</th><th>{t("admin.role")}</th><th>2FA</th><th>{t("admin.lastLogin")}</th><th>{t("common.status")}</th><th /></tr></thead>
              <tbody>
                {q.data?.map((u) => {
                  const locked = u.locked_until && new Date(u.locked_until) > new Date();
                  return (
                    <tr key={u.id}>
                      <td><div className="font-semibold">{u.display_name || u.username}</div><div className="text-[12px] text-fg-soft">{u.username}{u.email && ` · ${u.email}`}</div></td>
                      <td>
                        <select className="input !w-auto !py-1 text-[12.5px]" value={u.role} disabled={u.id === me?.id} onChange={(e) => upd(u, { role: e.target.value })}>
                          {(["viewer", "editor", "admin"] as const).map((r) => <option key={r} value={r}>{t(`admin.roles.${r}`)}</option>)}
                        </select>
                      </td>
                      <td>{u.provider ? <Badge>SSO · {u.provider}</Badge> : u.totp_enabled ? <Badge tone="brand">✓</Badge> : <span className="text-fg-soft">–</span>}</td>
                      <td className="text-[12.5px] text-fg-soft">{ago(u.last_login_at)}</td>
                      <td className="flex flex-wrap gap-1">
                        {u.disabled ? <Badge tone="crit">{t("common.disabled")}</Badge> : <Badge tone="brand">{t("common.enabled")}</Badge>}
                        {locked && <Badge tone="warn">{t("admin.locked")}</Badge>}
                      </td>
                      <td className="whitespace-nowrap text-right">
                        <div className="flex justify-end gap-1">
                          {locked && <Button size="sm" variant="ghost" icon={<Unlock size={13} />} onClick={() => upd(u, { unlock: true })}>{t("admin.unlock")}</Button>}
                          {!u.provider && u.id !== me?.id && <Button size="sm" variant="ghost" icon={<KeyRound size={13} />} onClick={() => { setErr(null); setNewPw(""); setPw(u); }}>{t("admin.setPassword")}</Button>}
                          {u.totp_enabled && u.id !== me?.id && <Button size="sm" variant="ghost" icon={<ShieldOff size={13} />} onClick={() => upd(u, { reset_totp: true })}>{t("admin.resetTOTP")}</Button>}
                          {u.id !== me?.id && <Button size="sm" variant="ghost" onClick={() => upd(u, { disabled: !u.disabled })}>{u.disabled ? t("admin.enable") : t("admin.disable")}</Button>}
                          {u.id !== me?.id && <button className="px-1 text-fg-soft hover:text-crit" onClick={async () => { if (await confirm.ask(t("common.confirmDelete"))) { await del(`/users/${u.id}`).catch((e) => toast.err(errMsg(e))); void refresh(); } }}><Trash2 size={14} /></button>}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <Modal open={create} onClose={() => setCreate(false)} title={t("admin.newUser")}
        footer={<><Button onClick={() => setCreate(false)}>{t("common.cancel")}</Button><Button variant="primary" onClick={async () => {
          try { await post("/users", f); setCreate(false); setF({ username: "", display_name: "", email: "", role: "viewer", password: "" }); void refresh(); } catch (e) { setErr(errMsg(e)); }
        }}>{t("common.create")}</Button></>}>
        <div className="grid gap-4">
          <ErrorBox error={err} />
          <div className="grid gap-4 md:grid-cols-2">
            <Field label={t("login.username")}><input className="input" autoComplete="off" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></Field>
            <Field label={t("common.name")}><input className="input" value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} /></Field>
            <Field label="E-Mail"><input className="input" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></Field>
            <Field label={t("admin.role")}>
              <select className="input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{(["viewer", "editor", "admin"] as const).map((r) => <option key={r} value={r}>{t(`admin.roles.${r}`)}</option>)}</select>
            </Field>
          </div>
          <Field label={t("login.password")} hint={t("setup.passwordHint")}><input className="input" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></Field>
        </div>
      </Modal>
      <Modal open={!!pw} onClose={() => setPw(null)} title={`${t("admin.setPassword")} · ${pw?.username}`}
        footer={<><Button onClick={() => setPw(null)}>{t("common.cancel")}</Button><Button variant="primary" onClick={async () => {
          try { await patch(`/users/${pw!.id}`, { password: newPw }); setPw(null); toast.ok(t("common.saved")); } catch (e) { setErr(errMsg(e)); }
        }}>{t("common.save")}</Button></>}>
        <div className="grid gap-4">
          <ErrorBox error={err} />
          <Field label={t("admin.newPassword")} hint={t("setup.passwordHint")}><input className="input" type="password" autoComplete="new-password" value={newPw} onChange={(e) => setNewPw(e.target.value)} /></Field>
        </div>
      </Modal>
      {confirm.node}
    </>
  );
}
