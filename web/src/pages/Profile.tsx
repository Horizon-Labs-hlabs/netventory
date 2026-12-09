import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { KeyRound, LogOut, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { del, get, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, errMsg, fmtDate } from "../lib/util";
import { Badge, Button, Card, Copy, ErrorBox, Field, Modal, PageHeader, toast } from "../components/ui";

type Token = { id: string; name: string; prefix: string; scope: string; expires_at: string | null; last_used_at: string | null; created_at: string; username: string };

export function ProfilePage() {
  const { t } = useTranslation();
  const { me, refresh } = useAuth();
  const qc = useQueryClient();
  const [pw, setPw] = useState({ current: "", new: "" });
  const [pwErr, setPwErr] = useState<string | null>(null);
  const [totp, setTotp] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [totpErr, setTotpErr] = useState<string | null>(null);
  const [disable, setDisable] = useState(false);
  const [dis, setDis] = useState({ password: "", code: "" });
  const tokens = useQuery({ queryKey: ["tokens"], queryFn: () => get<Token[]>("/tokens"), enabled: !me?.must_enroll_totp });
  const [tokForm, setTokForm] = useState(false);
  const [tf, setTf] = useState({ name: "", scope: "read", expires_in_days: 90 });
  const [newTok, setNewTok] = useState<string | null>(null);
  if (!me) return null;

  const changePw = async () => {
    setPwErr(null);
    try {
      await post("/me/password", pw); setPw({ current: "", new: "" }); toast.ok(t("profile.changed"));
      void qc.invalidateQueries({ queryKey: ["tokens"] }); // the server deleted them
    } catch (e) { setPwErr(errMsg(e)); }
  };
  const startTotp = async () => { setTotpErr(null); try { setTotp(await post("/me/totp/setup")); } catch (e) { setTotpErr(errMsg(e)); } };
  const enableTotp = async () => {
    setTotpErr(null);
    try { await post("/me/totp/enable", { code: code.replace(/\s/g, "") }); setTotp(null); setCode(""); await refresh(); toast.ok("2FA ✓"); } catch (e) { setTotpErr(errMsg(e)); }
  };

  return (
    <>
      <PageHeader kicker={t(`admin.roles.${me.role}`)} title={me.display_name || me.username}>
        <div className="mt-1 text-[13px] text-fg-soft">{me.username}</div>
      </PageHeader>
      {me.must_enroll_totp && <div className="mb-5 rounded-xl border border-warn/40 bg-warn/10 px-4 py-3 text-[13.5px] font-semibold">{t("profile.totpRequired")}</div>}
      {!me.local ? <Card><p className="m-0">{t("profile.sso")}</p></Card> : (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card title={<span className="inline-flex items-center gap-2"><ShieldCheck size={13} />{t("profile.totp")}</span>}>
            <ErrorBox error={totpErr} />
            {me.totp_enabled ? (
              <div className="flex items-center justify-between gap-3">
                <span className="flex items-center gap-2"><Badge tone="brand">✓</Badge>{t("profile.totpOn")}</span>
                <Button variant="danger" size="sm" onClick={() => setDisable(true)}>{t("profile.totpDisable")}</Button>
              </div>
            ) : totp ? (
              <div className="flex flex-col gap-3">
                <p className="m-0 text-[13px] text-fg-soft">{t("profile.totpScan")}</p>
                <div className="rounded-lg bg-soft px-3 py-2.5 text-center font-mono text-[15px] tracking-[0.12em]"><Copy text={totp.secret}>{totp.secret.replace(/(.{4})/g, "$1 ").trim()}</Copy></div>
                <a href={totp.uri} className="text-[12.5px] text-brand">otpauth://… ↗</a>
                <div className="flex gap-2">
                  <input className="input text-center font-mono tracking-[0.3em]" inputMode="numeric" maxLength={7} placeholder="123456" value={code} onChange={(e) => setCode(e.target.value)} />
                  <Button variant="primary" onClick={enableTotp}>{t("profile.totpEnable")}</Button>
                </div>
              </div>
            ) : (
              <div className="flex flex-col items-start gap-3">
                <p className="m-0 text-[13px] text-fg-soft">{t("profile.totpOff")}</p>
                <Button variant="primary" onClick={startTotp}>{t("profile.totpSetup")}</Button>
              </div>
            )}
          </Card>
          <Card title={<span className="inline-flex items-center gap-2"><KeyRound size={13} />{t("profile.password")}</span>}>
            <div className="flex flex-col gap-3">
              <ErrorBox error={pwErr} />
              <Field label={t("profile.current")}><input className="input" type="password" autoComplete="current-password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} /></Field>
              <Field label={t("profile.newPw")} hint={t("setup.passwordHint")}><input className="input" type="password" autoComplete="new-password" value={pw.new} onChange={(e) => setPw({ ...pw, new: e.target.value })} /></Field>
              <Button className="self-start" onClick={changePw} disabled={!pw.current || !pw.new}>{t("profile.change")}</Button>
            </div>
          </Card>
        </div>
      )}
      {!me.must_enroll_totp && (
        <div className="mt-5 grid gap-5">
          <Card title={t("profile.sessions")}>
            <Button icon={<LogOut size={14} />} onClick={async () => { try { const r = await post<{ revoked: number }>("/me/sessions/revoke"); toast.ok(t("profile.revoked", { n: r.revoked })); } catch (e) { toast.err(errMsg(e)); } }}>{t("profile.revoke")}</Button>
          </Card>
          <Card title={t("profile.tokens")} pad={false} actions={<Button size="sm" icon={<Plus size={13} />} onClick={() => { setNewTok(null); setTokForm(true); }}>{t("profile.newToken")}</Button>}>
            <table className="data">
              <thead><tr><th>{t("common.name")}</th><th>Prefix</th><th>{t("profile.scope")}</th><th>{t("profile.expires")}</th><th>{t("profile.lastUsed")}</th>{me.role === "admin" && <th>{t("admin.user")}</th>}<th /></tr></thead>
              <tbody>
                {tokens.data?.map((k) => (
                  <tr key={k.id}>
                    <td className="font-semibold">{k.name}</td><td className="font-mono text-[12px]">{k.prefix}…</td>
                    <td><Badge tone={k.scope === "write" ? "warn" : "neutral"}>{k.scope === "write" ? t("profile.write") : t("profile.read")}</Badge></td>
                    <td className="text-[12.5px]">{fmtDate(k.expires_at)}</td><td className="text-[12.5px] text-fg-soft">{ago(k.last_used_at)}</td>
                    {me.role === "admin" && <td className="text-[12.5px]">{k.username}</td>}
                    <td className="text-right"><button className="text-fg-soft hover:text-crit" onClick={async () => { await del(`/tokens/${k.id}`).catch((e) => toast.err(errMsg(e))); void qc.invalidateQueries({ queryKey: ["tokens"] }); }}><Trash2 size={14} /></button></td>
                  </tr>
                ))}
                {tokens.data?.length === 0 && <tr><td colSpan={7} className="text-fg-soft">{t("common.noData")}</td></tr>}
              </tbody>
            </table>
          </Card>
        </div>
      )}
      <Modal open={tokForm} onClose={() => setTokForm(false)} title={t("profile.newToken")}
        footer={newTok ? <Button variant="primary" onClick={() => setTokForm(false)}>{t("common.close")}</Button> : <><Button onClick={() => setTokForm(false)}>{t("common.cancel")}</Button><Button variant="primary" disabled={!tf.name} onClick={async () => {
          try { const r = await post<{ token: string }>("/tokens", tf); setNewTok(r.token); void qc.invalidateQueries({ queryKey: ["tokens"] }); } catch (e) { toast.err(errMsg(e)); }
        }}>{t("common.create")}</Button></>}>
        {newTok ? (
          <div className="flex flex-col gap-3">
            <p className="m-0 font-semibold text-warn">{t("profile.tokenOnce")}</p>
            <div className="break-all rounded-lg bg-soft px-3 py-2.5 font-mono text-[12.5px]"><Copy text={newTok} /></div>
          </div>
        ) : (
          <div className="grid gap-4">
            <Field label={t("common.name")}><input className="input" autoFocus value={tf.name} onChange={(e) => setTf({ ...tf, name: e.target.value })} /></Field>
            <div className="grid grid-cols-2 gap-4">
              <Field label={t("profile.scope")}>
                <select className="input" value={tf.scope} onChange={(e) => setTf({ ...tf, scope: e.target.value })}><option value="read">{t("profile.read")}</option><option value="write">{t("profile.write")}</option></select>
              </Field>
              <Field label={t("profile.expiresDays")}><input className="input" type="number" min={1} max={730} value={tf.expires_in_days} onChange={(e) => setTf({ ...tf, expires_in_days: Number(e.target.value) })} /></Field>
            </div>
          </div>
        )}
      </Modal>
      <Modal open={disable} onClose={() => setDisable(false)} title={t("profile.totpDisable")}
        footer={<><Button onClick={() => setDisable(false)}>{t("common.cancel")}</Button><Button variant="danger" onClick={async () => {
          try { await post("/me/totp/disable", dis); setDisable(false); setDis({ password: "", code: "" }); await refresh(); } catch (e) { toast.err(errMsg(e)); }
        }}>{t("profile.totpDisable")}</Button></>}>
        <div className="grid gap-4">
          <Field label={t("login.password")}><input className="input" type="password" value={dis.password} onChange={(e) => setDis({ ...dis, password: e.target.value })} /></Field>
          <Field label={t("login.code")}><input className="input font-mono" inputMode="numeric" value={dis.code} onChange={(e) => setDis({ ...dis, code: e.target.value })} /></Field>
        </div>
      </Modal>
    </>
  );
}
