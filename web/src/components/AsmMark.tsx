import { useEffect, useState } from "react";
import { Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Crosshair } from "lucide-react";
import { ApiError, get, post, type Prefix } from "../lib/api";
import { markOf, type ASMCoverage, type ASMPreview, type ASMSource, type ASMSummary, type ASMTargets } from "../lib/asm";
import { useAuth } from "../lib/auth";
import { cx, errMsg } from "../lib/util";
import { Badge, Button, ErrorBox, Field, Modal, Toggle, toast } from "./ui";

export const useASMTargets = () => useQuery({ queryKey: ["asm", "targets"], queryFn: () => get<ASMTargets>("/asm/targets"), staleTime: 30_000 });

const coverTone = { ok: "brand", partial: "warn", outside: "crit", unresolved: "warn", never: "neutral", error: "crit", empty: "neutral" } as const;

/** How far one scanner covers a target, in words, with what to do about it as a tooltip. */
export function CoverageBadge({ c, source, showSource }: { c: ASMCoverage; source?: ASMSource; showSource?: boolean }) {
  const { t } = useTranslation();
  const allow = source?.scan_allow.join(", ") || "–";
  return (
    <span title={t(`asm.coverHint.${c.state}`, { allow })}>
      <Badge tone={coverTone[c.state]} className="whitespace-nowrap">{showSource && source && <span className="font-normal opacity-80">{source.name}:</span>}{t(`asm.cover.${c.state}`)}</Badge>
    </span>
  );
}

/** Marks an address, a name (or wildcard) or a subnet as attack surface after showing what would be scanned. */
export function MarkTargetModal({ value, prefixId, excluded = false, onClose }: { value?: string; prefixId?: string; excluded?: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const fixed = !!(value || prefixId);
  const [mode, setMode] = useState<"value" | "prefix">(prefixId ? "prefix" : "value");
  const [v, setV] = useState(value ?? "");
  const [dv, setDv] = useState(v);
  useEffect(() => { const h = setTimeout(() => setDv(v.trim()), 350); return () => clearTimeout(h); }, [v]);
  const [pid, setPid] = useState(prefixId ?? "");
  const [ex, setEx] = useState(excluded);
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const prefixes = useQuery({ queryKey: ["prefixes"], queryFn: () => get<Prefix[]>("/prefixes"), enabled: mode === "prefix" });
  const summary = useQuery({ queryKey: ["asm", "summary"], queryFn: () => get<ASMSummary>("/asm") });
  const param = mode === "prefix" ? (pid ? `prefix_id=${pid}` : "") : dv ? `value=${encodeURIComponent(dv)}` : "";
  const pre = useQuery({ queryKey: ["asm", "preview", param], enabled: !!param, retry: false, queryFn: () => get<ASMPreview>(`/asm/targets/preview?${param}`) });
  const p = param && !pre.isError ? pre.data : undefined;
  const ready = (summary.data?.sources ?? []).filter((s) => s.enabled && s.supported);
  const save = async () => {
    setErr(null); setBusy(true);
    try {
      const r = await post<{ scans: number }>("/asm/targets", { ...(mode === "prefix" ? { prefix_id: pid } : { value: v }), excluded: ex, note });
      toast.ok(t(ex ? "asm.excludedSaved" : r.scans > 0 ? "asm.markedScan" : "asm.marked"));
      await Promise.all([qc.invalidateQueries({ queryKey: ["asm"] }), qc.invalidateQueries({ queryKey: ["alerts"] })]);
      onClose();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };
  return (
    <Modal open onClose={onClose} title={t(ex ? "asm.exclude" : "asm.markTitle")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button>
        <Button variant="primary" loading={busy} disabled={!p || p.exists} onClick={save}>{t(ex ? "asm.exclude" : "asm.mark")}</Button></>}>
      <div className="grid gap-4">
        <ErrorBox error={err} />
        {!fixed && (
          <div className="flex gap-2">
            {(["value", "prefix"] as const).map((m) => (
              <button key={m} type="button" aria-pressed={mode === m} onClick={() => setMode(m)}
                className={cx("flex-1 rounded-xl border px-3 py-2 text-left font-head text-[13px] font-bold", mode === m ? "border-brand bg-brand/8" : "border-line hover:border-brand/50")}>{t(`asm.mode.${m}`)}</button>
            ))}
          </div>
        )}
        {mode === "value" ? (
          <Field label={t("asm.value")} hint={t("asm.valueHint")}>
            <input className="input font-mono" autoFocus={!fixed} placeholder="*.example.com" value={v} onChange={(e) => setV(e.target.value)} />
          </Field>
        ) : (
          <Field label={t("asm.prefix")}>
            <select className="input font-mono" disabled={!!prefixId} value={pid} onChange={(e) => setPid(e.target.value)}>
              <option value="">–</option>
              {prefixes.data?.map((x) => <option key={x.id} value={x.id}>{[x.cidr, x.vrf_name, x.description].filter(Boolean).join(" · ")}</option>)}
            </select>
          </Field>
        )}
        {param && pre.isError && <p className="m-0 text-[12.5px] text-[#c2412a] dark:text-crit">{t(`asm.invalid.${pre.error instanceof ApiError ? pre.error.code : ""}`, { defaultValue: errMsg(pre.error) })}</p>}
        {p && (
          <div className="rounded-lg bg-soft px-3 py-2.5 text-[12.5px]">
            {p.exists ? <span className="font-semibold">{t("asm.alreadyMarked")}</span> : ex ? t("asm.excludePreview") : <>
              <div className="font-semibold">{t(p.kind === "wildcard" ? "asm.previewNames" : p.kind === "prefix" ? (p.every_ip ? "asm.previewEvery" : "asm.previewKnown") : "asm.previewOne", { count: p.count })}</div>
              {p.kind === "wildcard" && <>
                <div className="mt-1 text-fg-soft">{t("asm.wildcardHint")}</div>
                {p.names.length > 0 && (
                  <ul className="m-0 mt-2 max-h-40 list-none overflow-y-auto p-0 font-mono text-[12px] scroll-thin">
                    {p.names.map((n) => <li key={n.name} className="flex justify-between gap-3"><span className="truncate">{n.name}</span><span className="shrink-0 font-sans text-fg-soft">{t(`asm.origin.${n.origin}`, { defaultValue: n.origin })}</span></li>)}
                  </ul>
                )}
              </>}
              {p.coverage.length > 0 && (
                <ul className="m-0 mt-2 grid list-none gap-1 p-0">
                  {p.coverage.map((c) => {
                    const src = ready.find((s) => s.id === c.source_id);
                    return <li key={c.source_id}><span className="font-semibold">{src?.name}:</span> {c.state === "outside"
                      ? <span className="text-[#c2412a] dark:text-crit">{t("asm.coverHint.outside", { allow: src?.scan_allow.join(", ") || "–" })}</span>
                      : <span className="text-fg-soft">{t("asm.willScan", { view: t(`asm.view.${src?.view ?? "internal"}`) })}</span>}</li>;
                  })}
                </ul>
              )}
              {summary.data && ready.length === 0 && <div className="mt-2 text-warn">{t("asm.noScannerYet")}</div>}
            </>}
          </div>
        )}
        <Toggle checked={ex} onChange={setEx} label={t("asm.excludeToggle")} />
        <Field label={`${t("asm.note")} (${t("common.optional")})`}><input className="input" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
      </div>
    </Modal>
  );
}

/** Small icon button for tables: shows whether a value is marked and lets admins mark it. */
export function AsmMark({ value, label }: { value: string; label?: boolean }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const targets = useASMTargets();
  const [open, setOpen] = useState(false);
  if (!targets.data) return null;
  const m = markOf(targets.data.items, value);
  const base = "inline-flex items-center gap-1.5 rounded p-1 text-[12.5px]";
  if (m) {
    const title = t(m.excluded ? "asm.isExcluded" : "asm.isMarked", { by: m.value });
    return <Link to="/asm?tab=targets" title={title} aria-label={title} className={cx(base, "hover:bg-soft", m.excluded ? "text-fg-soft" : "text-brand")}><Crosshair size={14} />{label && title}</Link>;
  }
  if (!can("admin")) return null;
  return <>
    <button type="button" title={t("asm.markTitle")} aria-label={`${t("asm.markTitle")}: ${value}`} className={cx(base, "text-fg-soft opacity-60 hover:bg-soft hover:text-brand hover:opacity-100")} onClick={() => setOpen(true)}>
      <Crosshair size={14} />{label && t("asm.markTitle")}</button>
    {open && <MarkTargetModal value={value} onClose={() => setOpen(false)} />}
  </>;
}

/** The same as a page action of a subnet. */
export function AsmPrefixButton({ prefixId }: { prefixId: string }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const targets = useASMTargets();
  const [open, setOpen] = useState(false);
  if (!targets.data) return null;
  const m = targets.data.items.find((x) => x.prefix_id === prefixId);
  if (m) return <Link to="/asm?tab=targets" className="inline-flex items-center gap-1.5 rounded-[9px] border border-line px-3 py-2 font-head text-[12.5px] font-bold text-brand hover:border-brand"><Crosshair size={15} />{t(m.excluded ? "asm.excludedShort" : "asm.markedShort")}</Link>;
  if (!can("admin")) return null;
  return <>
    <Button icon={<Crosshair size={15} />} onClick={() => setOpen(true)}>{t("asm.markTitle")}</Button>
    {open && <MarkTargetModal prefixId={prefixId} onClose={() => setOpen(false)} />}
  </>;
}
