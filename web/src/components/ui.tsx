import { forwardRef, useEffect, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import {
  AppWindow, Box, Cloud, Container, Cpu, Flame, HardDrive, Laptop, Loader2, Monitor, Network, Phone, Printer, Router, Server, Shield, Ship, Wifi, X,
} from "lucide-react";
import type { Health, Severity } from "../lib/api";
import { cx } from "../lib/util";

// ---------------------------------------------------------------- Button

type BtnProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
  loading?: boolean;
  icon?: ReactNode;
};
export const Button = forwardRef<HTMLButtonElement, BtnProps>(function Button(
  { variant = "secondary", size = "md", loading, icon, className, children, disabled, ...rest }, ref) {
  const base = "inline-flex items-center justify-center gap-2 rounded-[9px] font-head font-bold tracking-wide transition-colors disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap";
  const sz = size === "sm" ? "text-[11.5px] px-2.5 py-1.5" : "text-[12.5px] px-3.5 py-2";
  const v = {
    primary: "bg-brand text-white hover:bg-brand-deep shadow-sm",
    secondary: "border border-line bg-surface hover:border-brand hover:text-brand",
    ghost: "hover:bg-brand/10 text-fg-soft hover:text-fg",
    danger: "border border-crit/50 text-crit hover:bg-crit hover:text-white",
  }[variant];
  return (
    <button ref={ref} className={cx(base, sz, v, className)} disabled={disabled || loading} {...rest}>
      {loading ? <Loader2 size={14} className="animate-spin" /> : icon}
      {children}
    </button>
  );
});

// ---------------------------------------------------------------- Health

export const healthColor: Record<string, string> = {
  ok: "var(--color-ok)", warn: "var(--color-warn)", crit: "var(--color-crit)", unknown: "var(--color-unknown)", off: "var(--color-off)", none: "transparent",
};

export function HealthDot({ h, size = 9, pulse = true }: { h: Health | null | undefined | string; size?: number; pulse?: boolean }) {
  const { t } = useTranslation();
  const k = h ?? "none";
  return (
    <span
      title={t(`health.${k}`)}
      className={cx("inline-block shrink-0 rounded-full", pulse && k === "crit" && "ping ping-crit", k === "none" && "border border-dashed border-ink-mute")}
      style={{ width: size, height: size, background: healthColor[k] }}
    />
  );
}

export function HealthBadge({ h }: { h: Health | null | undefined }) {
  const { t } = useTranslation();
  const k = h ?? "none";
  const cls: Record<string, string> = {
    ok: "bg-ok/12 text-brand-deep dark:text-brand-lite", warn: "bg-warn/15 text-[#9a6a00] dark:text-warn", crit: "bg-crit/14 text-[#c2412a] dark:text-crit",
    unknown: "bg-unknown/20 text-fg-soft", off: "bg-off/25 text-fg-soft", none: "bg-transparent border border-dashed border-line text-fg-soft",
  };
  return (
    <span className={cx("inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11.5px] font-semibold", cls[k])}>
      <HealthDot h={k} size={7} pulse={false} /> {t(`health.${k}`)}
    </span>
  );
}

// ---------------------------------------------------------------- Badge & chips

export function Badge({ children, tone = "neutral", className }: { children: ReactNode; tone?: "neutral" | "brand" | "warn" | "crit"; className?: string }) {
  const tones = {
    neutral: "bg-soft text-fg-soft border border-line",
    brand: "bg-brand/12 text-brand-deep dark:text-brand-lite",
    warn: "bg-warn/15 text-[#9a6a00] dark:text-warn",
    crit: "bg-crit/14 text-[#c2412a] dark:text-crit",
  };
  return <span className={cx("inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11.5px] font-medium", tones[tone], className)}>{children}</span>;
}

// ---------------------------------------------------------------- Vulnerabilities

const sevCls: Record<Severity, string> = {
  critical: "bg-crit text-white", high: "bg-crit/14 text-[#c2412a] dark:text-crit", medium: "bg-warn/15 text-[#9a6a00] dark:text-warn",
  low: "bg-soft text-fg-soft border border-line", unknown: "bg-transparent border border-dashed border-line text-fg-soft",
};
export function SeverityBadge({ s, cvss }: { s: Severity; cvss?: number | null }) {
  const { t } = useTranslation();
  return (
    <span className={cx("inline-flex items-center gap-1 whitespace-nowrap rounded-md px-1.5 py-0.5 text-[11px] font-bold font-head uppercase tracking-wide", sevCls[s])}>
      {t(`vuln.sev.${s}`)}{cvss != null && <span className="font-mono font-medium normal-case opacity-80">{cvss.toFixed(1)}</span>}
    </span>
  );
}

// Compact "critical · high · medium · low" counter.
export function VulnCounts({ v }: { v: [number, number, number, number] | null | undefined }) {
  const { t } = useTranslation();
  if (!v || v.every((x) => x === 0)) return <span className="text-fg-soft">–</span>;
  const tones = ["bg-crit text-white", "bg-crit/14 text-[#c2412a] dark:text-crit", "bg-warn/15 text-[#9a6a00] dark:text-warn", "bg-soft text-fg-soft"];
  const keys = ["critical", "high", "medium", "low"] as const;
  return (
    <span className="inline-flex gap-1">
      {v.map((n, i) => n > 0 && (
        <span key={i} title={t(`vuln.sev.${keys[i]}`)} className={cx("min-w-[22px] rounded px-1 text-center font-mono text-[11px] font-semibold", tones[i])}>{n}</span>
      ))}
    </span>
  );
}

const sourceStyle: Record<string, string> = {
  proxmox: "#e57000", vcenter: "#1d6fb8", checkmk: "#15a05a", wazuh: "#3595f6", rancher: "#0075a8", pihole: "#96060c", hetzner: "#d50c2d", manual: "#8a9693",
  agent_netscan: "#7a5af8", agent_snmp: "#b5179e", agent_vulnscan: "#d63c6b", agent_asm: "#c2541a",
};
const sourceShort: Record<string, string> = { proxmox: "PVE", vcenter: "vC", checkmk: "CMK", wazuh: "WZ", rancher: "RCH", pihole: "PH", hetzner: "HZ", agent_netscan: "SCAN", agent_snmp: "SNMP", agent_vulnscan: "VULN", agent_asm: "ASM" };

export function SourceChip({ kind, full = false }: { kind: string; full?: boolean }) {
  const { t } = useTranslation();
  return (
    <span title={t(`sources.kinds.${kind}`, { defaultValue: kind })}
      className="inline-flex items-center gap-1 rounded-md border border-line px-1.5 py-[1px] text-[10.5px] font-bold font-head tracking-wide">
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: sourceStyle[kind] ?? "#8a9693" }} />
      {full ? t(`sources.kinds.${kind}`, { defaultValue: kind }) : sourceShort[kind] ?? kind}
    </span>
  );
}

// ---------------------------------------------------------------- Type icon

const typeIcons: Record<string, typeof Server> = {
  server: Server, vm: Box, hypervisor: Cpu, client: Laptop, switch: Network, router: Router, firewall: Flame, access_point: Wifi,
  storage: HardDrive, printer: Printer, iot: Cpu, phone: Phone, container: Container, cloud_resource: Cloud, cluster: Ship, application: AppWindow, other: Monitor,
};
export function TypeIcon({ type, size = 16, className }: { type: string; size?: number; className?: string }) {
  const I = typeIcons[type] ?? Shield;
  return <I size={size} className={className} strokeWidth={1.8} />;
}

// ---------------------------------------------------------------- Layout bits

export function PageHeader({ kicker, title, actions, children }: { kicker?: string; title: ReactNode; actions?: ReactNode; children?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        {kicker && <div className="kicker mb-1.5 text-brand">{kicker}</div>}
        <h1 className="m-0 text-[26px] font-extrabold leading-tight">{title}</h1>
        {children}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Card({ title, actions, children, className, pad = true }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean }) {
  return (
    <section className={cx("card", className)}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          <h2 className="m-0 kicker text-fg-soft">{title}</h2>
          {actions}
        </header>
      )}
      <div className={pad ? "p-4" : ""}>{children}</div>
    </section>
  );
}

export function Empty({ children, icon }: { children: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center text-fg-soft">
      {icon && <div className="text-brand/70">{icon}</div>}
      <div className="max-w-md">{children}</div>
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  const { t } = useTranslation();
  return (
    <div className="flex items-center justify-center gap-2 py-12 text-fg-soft">
      <Loader2 size={18} className="animate-spin text-brand" /> {label ?? t("common.loading")}
    </div>
  );
}

// ErrorBox scrolls itself into view: in long forms (modals) it sits at the
// top while the user clicked a button at the bottom.
export function ErrorBox({ error }: { error: unknown }) {
  const ref = useRef<HTMLDivElement>(null);
  const msg = !error ? "" : error instanceof Error ? error.message : String(error);
  useEffect(() => {
    if (msg) ref.current?.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
  }, [msg]);
  if (!msg) return null;
  return <div ref={ref} role="alert" className="rounded-lg border border-crit/40 bg-crit/8 px-3 py-2 text-[13px] text-[#c2412a] dark:text-crit">{msg}</div>;
}

export function KV({ label, children, mono }: { label: ReactNode; children: ReactNode; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[minmax(110px,38%)_1fr] gap-3 py-1.5 text-[13.5px]">
      <dt className="text-fg-soft">{label}</dt>
      <dd className={cx("m-0 min-w-0 break-words", mono && "font-mono text-[12.5px]")}>{children ?? "–"}</dd>
    </div>
  );
}

// ---------------------------------------------------------------- Form fields

export function Field({ label, hint, children, className }: { label: ReactNode; hint?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <label className={cx("block", className)}>
      <span className="mb-1 block text-[12px] font-semibold text-fg-soft">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[11.5px] text-fg-soft">{hint}</span>}
    </label>
  );
}

export function Toggle({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; disabled?: boolean }) {
  return (
    <label className={cx("flex cursor-pointer items-center gap-3 text-[13.5px]", disabled && "opacity-50")}>
      <button type="button" role="switch" aria-checked={checked} disabled={disabled} onClick={() => onChange(!checked)}
        className={cx("relative inline-block h-5 w-9 shrink-0 rounded-full p-0 transition-colors", checked ? "bg-brand" : "bg-sand-2 dark:bg-dark-3")}>
        <span className={cx("absolute left-0.5 top-0.5 h-4 w-4 rounded-full bg-white shadow transition-transform", checked ? "translate-x-4" : "translate-x-0")} />
      </button>
      {label}
    </label>
  );
}

// ---------------------------------------------------------------- Tabs

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; label: ReactNode; badge?: ReactNode }[]; value: T; onChange: (v: T) => void }) {
  return (
    <div role="tablist" className="mb-5 flex gap-1 overflow-x-auto overflow-y-hidden border-b border-line scroll-thin">
      {tabs.map((tb) => (
        <button key={tb.id} role="tab" aria-selected={value === tb.id} onClick={() => onChange(tb.id)}
          className={cx("-mb-px flex items-center gap-2 whitespace-nowrap border-b-2 px-3 py-2.5 font-head text-[12.5px] font-bold tracking-wide transition-colors",
            value === tb.id ? "border-brand text-fg" : "border-transparent text-fg-soft hover:text-fg")}>
          {tb.label}
          {tb.badge}
        </button>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- Modal (native <dialog>: focus trap + Esc for free, CSP-safe)

export function Modal({ open, onClose, title, children, footer, wide }: {
  open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; footer?: ReactNode; wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} className={cx("modal", wide && "!max-w-[min(1000px,calc(100vw-32px))]")} onClose={onClose}
      onClick={(e) => { if (e.target === ref.current) onClose(); }}>
      {open && (
        <div className="card flex max-h-[calc(100dvh-2rem)] flex-col shadow-2xl">
          <header className="flex items-center justify-between border-b border-line px-5 py-3.5">
            <h2 className="m-0 text-[16px] font-bold">{title}</h2>
            <button className="rounded-md p-1 text-fg-soft hover:bg-brand/10 hover:text-fg" onClick={onClose} aria-label="close"><X size={18} /></button>
          </header>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 scroll-thin">{children}</div>
          {footer && <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">{footer}</footer>}
        </div>
      )}
    </dialog>
  );
}

export function useConfirm() {
  const { t } = useTranslation();
  const [state, setState] = useState<{ msg: string; resolve: (v: boolean) => void } | null>(null);
  const ask = (msg: string) => new Promise<boolean>((resolve) => setState({ msg, resolve }));
  const close = (v: boolean) => { state?.resolve(v); setState(null); };
  const node = (
    <Modal open={!!state} onClose={() => close(false)} title={t("common.details")}
      footer={<><Button onClick={() => close(false)}>{t("common.cancel")}</Button><Button variant="danger" onClick={() => close(true)}>{t("common.yes")}</Button></>}>
      <p className="m-0">{state?.msg}</p>
    </Modal>
  );
  return { ask, node };
}

// ---------------------------------------------------------------- Utilisation bar

export function UtilBar({ pct, warn = 85, className }: { pct: number; warn?: number; className?: string }) {
  const c = pct >= 95 ? "var(--color-crit)" : pct >= warn ? "var(--color-warn)" : "var(--color-brand)";
  return (
    <div className={cx("flex items-center gap-2", className)}>
      <div className="h-1.5 w-full min-w-16 overflow-hidden rounded-full bg-sand-2 dark:bg-dark-3">
        <div className="h-full rounded-full" style={{ width: `${Math.min(100, Math.max(pct > 0 ? 2 : 0, pct))}%`, background: c }} />
      </div>
      <span className="w-11 shrink-0 text-right font-mono text-[11.5px] text-fg-soft">{pct.toFixed(pct < 10 && pct > 0 ? 1 : 0)}%</span>
    </div>
  );
}

// ---------------------------------------------------------------- Copy

export function Copy({ text, children }: { text: string; children?: ReactNode }) {
  const { t } = useTranslation();
  const [done, setDone] = useState(false);
  return (
    <button type="button" title={t("common.copy")} className="group inline-flex items-center gap-1 font-mono hover:text-brand"
      onClick={(e) => { e.preventDefault(); e.stopPropagation(); void navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1200); }}>
      {children ?? text}
      <span className="text-[10px] text-brand opacity-0 transition-opacity group-hover:opacity-100">{done ? "✓" : "⧉"}</span>
    </button>
  );
}

// ---------------------------------------------------------------- Toast (tiny, global)

type ToastMsg = { id: number; text: string; tone: "ok" | "err" };
let push: (m: Omit<ToastMsg, "id">) => void = () => {};
export const toast = { ok: (text: string) => push({ text, tone: "ok" }), err: (text: string) => push({ text, tone: "err" }) };
export function Toaster() {
  const [items, setItems] = useState<ToastMsg[]>([]);
  useEffect(() => {
    push = (m) => {
      const id = Date.now() + Math.random();
      setItems((x) => [...x, { ...m, id }]);
      setTimeout(() => setItems((x) => x.filter((i) => i.id !== id)), 3800);
    };
  }, []);
  return (
    <div className="pointer-events-none fixed bottom-5 right-5 z-50 flex flex-col gap-2" aria-live="polite">
      {items.map((i) => (
        <div key={i.id} className={cx("pointer-events-auto rounded-xl px-4 py-2.5 text-[13.5px] font-medium shadow-lg",
          i.tone === "ok" ? "bg-dark-1 text-mist" : "bg-crit text-white")}>{i.text}</div>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- Primary IPs

/** Badge for an address: primary internal/external, or just its scope for external ones. */
export function IpScopeBadge({ isPrimary, isPublic }: { isPrimary: boolean; isPublic: boolean }) {
  const { t } = useTranslation();
  if (isPrimary) return <Badge tone="brand" className="ml-2">{t(isPublic ? "asset.primaryExternal" : "asset.primaryInternal")}</Badge>;
  return isPublic ? <Badge className="ml-2">{t("asset.external")}</Badge> : null;
}

/** Primary internal and external address of an asset, compact. */
export function PrimaryIPs({ internal, external, copy = false }: { internal: string | null; external: string | null; copy?: boolean }) {
  const { t } = useTranslation();
  if (!internal && !external) return <span className="text-fg-soft">–</span>;
  // Two-column grid: the label column takes the width of the longest label,
  // so the addresses line up without fixed widths (labels differ per language).
  const row = (label: string, ip: string) => (
    <>
      <span className="text-[10.5px] font-semibold uppercase tracking-wider text-fg-soft">{label}</span>
      <span className="whitespace-nowrap font-mono text-[12.5px]">{copy ? <Copy text={ip} /> : ip}</span>
    </>
  );
  return (
    <span className="inline-grid grid-cols-[auto_auto] items-baseline gap-x-2.5 gap-y-0.5">
      {internal && row(t("asset.internal"), internal)}
      {external && row(t("asset.external"), external)}
    </span>
  );
}
