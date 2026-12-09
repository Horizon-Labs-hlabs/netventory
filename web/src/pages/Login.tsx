import { useEffect, useState, type FormEvent } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { KeyRound, ShieldCheck } from "lucide-react";
import { ApiError, get, post, type AuthConfig } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Button, ErrorBox, Field } from "../components/ui";
import { LogoMark, Wordmark } from "../components/Logo";

export function LoginPage() {
  const { t } = useTranslation();
  const { me, refresh } = useAuth();
  const nav = useNavigate();
  const [sp] = useSearchParams();
  const cfg = useQuery({ queryKey: ["authcfg"], queryFn: () => get<AuthConfig>("/auth/config") });
  const [step, setStep] = useState<"login" | "totp">("login");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [f, setF] = useState({ username: "", password: "", code: "", token: "" });
  const next = sp.get("next")?.startsWith("/") && !sp.get("next")?.startsWith("//") ? sp.get("next")! : "/";

  useEffect(() => {
    const e = sp.get("error");
    if (e) setErr(e === "oidc_no_role" ? t("login.oidcNoRole") : t("login.oidcError"));
  }, [sp, t]);
  useEffect(() => { if (me?.mfa_pending) setStep("totp"); }, [me]);

  if (me && !me.mfa_pending) return <Navigate to={next} replace />;

  const fail = (e: unknown) => {
    if (e instanceof ApiError) {
      if (e.status === 429) return setErr(t("login.rateLimited"));
      if (e.code === "invalid_credentials" || e.code === "invalid_code") return setErr(t("login.invalid"));
      if (e.code === "login_locked") {
        setStep("login"); setF((v) => ({ ...v, password: "", code: "" })); void refresh();
        return setErr(t("login.locked"));
      }
      return setErr(e.message);
    }
    setErr(t("common.error"));
  };

  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    setErr(null); setBusy(true);
    try {
      if (cfg.data?.setup_required) {
        await post("/setup", { token: f.token.trim(), username: f.username, password: f.password });
        await post("/auth/login", { username: f.username, password: f.password });
        await cfg.refetch(); await refresh(); nav("/");
      } else if (step === "login") {
        const r = await post<{ mfa_required: boolean }>("/auth/login", { username: f.username, password: f.password });
        if (r.mfa_required) { setStep("totp"); await refresh(); }
        else { await refresh(); nav(next); }
      } else {
        await post("/auth/totp", { code: f.code.replace(/\s/g, "") });
        await refresh(); nav(next);
      }
    } catch (e) { fail(e); } finally { setBusy(false); }
  };

  const setup = cfg.data?.setup_required;
  const providers = cfg.data?.providers ?? [];

  return (
    <div className="grid min-h-full lg:grid-cols-[1.05fr_1fr]">
      <div className="relative hidden overflow-hidden bg-dark-2 lg:block">
        <HeroGraphic />
        <div className="relative z-10 flex h-full flex-col justify-between p-12 text-mist">
          <div className="flex items-center gap-3"><LogoMark size={40} /><Wordmark className="text-[28px] text-white" /></div>
          <div>
            <div className="kicker mb-3 text-brand-lite">Open Source Asset & IPAM</div>
            <h2 className="m-0 max-w-lg text-[40px] font-extrabold leading-[1.08] text-white">
              {t("dashboard.title")}
            </h2>
            <p className="mt-4 max-w-md text-[15px] text-mist-soft">
              {t("login.hero")}
            </p>
          </div>
          <div className="text-[12px] text-mist-soft">{t("footer")}</div>
        </div>
      </div>

      <div className="flex items-center justify-center px-6 py-12">
        <form onSubmit={submit} className="w-full max-w-[380px]">
          <div className="mb-8 flex items-center gap-2.5 lg:hidden"><LogoMark size={32} /><Wordmark className="text-[22px]" /></div>
          {setup ? (
            <>
              <div className="kicker mb-2 text-brand">Setup</div>
              <h1 className="m-0 text-[28px] font-extrabold">{t("setup.title")}</h1>
              <p className="mb-7 mt-2 text-fg-soft">{t("setup.subtitle")}</p>
            </>
          ) : step === "totp" ? (
            <>
              <ShieldCheck className="mb-3 text-brand" size={30} />
              <h1 className="m-0 text-[28px] font-extrabold">{t("login.totpTitle")}</h1>
              <p className="mb-7 mt-2 text-fg-soft">{t("login.totpHint")}</p>
            </>
          ) : (
            <>
              <h1 className="m-0 text-[30px] font-extrabold">{t("login.title")}</h1>
              <p className="mb-7 mt-2 text-fg-soft">{t("login.subtitle")}</p>
            </>
          )}

          <div className="flex flex-col gap-4">
            {err && <ErrorBox error={err} />}
            {step === "totp" && !setup ? (
              <Field label={t("login.code")}>
                <input className="input text-center font-mono text-[22px] tracking-[0.4em]" inputMode="numeric" autoComplete="one-time-code"
                  maxLength={7} autoFocus value={f.code} onChange={(e) => setF({ ...f, code: e.target.value })} />
              </Field>
            ) : (cfg.data?.local_login || setup) ? (
              <>
                {setup && (
                  <Field label={t("setup.token")}>
                    <input className="input font-mono" autoComplete="off" required value={f.token} onChange={(e) => setF({ ...f, token: e.target.value })} />
                  </Field>
                )}
                <Field label={t("login.username")}>
                  <input className="input" autoComplete="username" autoFocus required value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} />
                </Field>
                <Field label={t("login.password")} hint={setup ? t("setup.passwordHint") : undefined}>
                  <input className="input" type="password" autoComplete={setup ? "new-password" : "current-password"} required minLength={setup ? 12 : 1}
                    value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />
                </Field>
              </>
            ) : (
              <p className="text-fg-soft">{t("login.localDisabled")}</p>
            )}
            {(step === "totp" || cfg.data?.local_login || setup) && (
              <Button variant="primary" type="submit" loading={busy} className="mt-1 py-2.5" icon={<KeyRound size={15} />}>
                {setup ? t("setup.submit") : step === "totp" ? t("login.verify") : t("login.submit")}
              </Button>
            )}
            {!setup && step === "login" && providers.length > 0 && (
              <>
                {cfg.data?.local_login && (
                  <div className="my-1 flex items-center gap-3 text-[12px] text-fg-soft"><span className="h-px flex-1 bg-[var(--line)]" />{t("login.or")}<span className="h-px flex-1 bg-[var(--line)]" /></div>
                )}
                {providers.map((p) => (
                  <a key={p.id} href={`/api/auth/oidc/${p.id}/start`}
                    className="inline-flex items-center justify-center gap-2 rounded-[9px] border border-line bg-surface px-3.5 py-2.5 font-head text-[12.5px] font-bold hover:border-brand hover:text-brand">
                    {t("login.sso", { name: p.name })}
                  </a>
                ))}
              </>
            )}
          </div>
        </form>
      </div>
    </div>
  );
}

// Decorative network constellation (pure SVG, no animation needed).
function HeroGraphic() {
  const pts: [number, number][] = [[120, 140], [260, 90], [400, 170], [520, 110], [180, 300], [340, 260], [480, 330], [600, 250], [90, 470], [250, 430], [420, 480], [570, 440], [300, 600], [480, 620], [150, 640]];
  const edges = [[0, 1], [1, 2], [2, 3], [0, 4], [4, 5], [5, 2], [5, 6], [6, 7], [3, 7], [4, 8], [8, 9], [9, 5], [9, 10], [10, 6], [10, 11], [11, 7], [9, 12], [12, 13], [13, 10], [12, 14], [8, 14]];
  return (
    <svg className="absolute inset-0 h-full w-full opacity-60" viewBox="0 0 700 760" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      <defs>
        <linearGradient id="hg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#2f7fd8" /><stop offset="1" stopColor="#2fb36a" /></linearGradient>
        <radialGradient id="hglow" cx="70%" cy="30%" r="70%"><stop offset="0" stopColor="#12a594" stopOpacity=".35" /><stop offset="1" stopColor="#05100e" stopOpacity="0" /></radialGradient>
      </defs>
      <rect width="700" height="760" fill="url(#hglow)" />
      {edges.map(([a, b], i) => <line key={i} x1={pts[a][0]} y1={pts[a][1]} x2={pts[b][0]} y2={pts[b][1]} stroke="url(#hg)" strokeOpacity=".45" strokeWidth="1.4" />)}
      {pts.map(([x, y], i) => <circle key={i} cx={x} cy={y} r={i % 4 === 0 ? 7 : 4.5} fill={i === 6 ? "#ff6a4d" : "url(#hg)"} />)}
    </svg>
  );
}
