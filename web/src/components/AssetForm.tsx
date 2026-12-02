import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ALL_ASSET_TYPES, ASSET_STATUS, CRITICALITY, get, patch, post, type Asset, type Site } from "../lib/api";
import { errMsg, parseTags } from "../lib/util";
import { Button, ErrorBox, Field, Modal, toast } from "./ui";

export function useSites() {
  return useQuery({ queryKey: ["sites"], queryFn: () => get<Site[]>("/sites"), staleTime: 60_000 });
}

export function siteLabel(sites: Site[], id: string | null): string {
  const by = new Map(sites.map((s) => [s.id, s]));
  const parts: string[] = [];
  for (let s = id ? by.get(id) : undefined, n = 0; s && n < 10; s = s.parent_id ? by.get(s.parent_id) : undefined, n++) parts.unshift(s.name);
  return parts.join(" › ");
}

export function SiteSelect({ value, onChange, allowEmpty = true }: { value: string | null; onChange: (v: string | null) => void; allowEmpty?: boolean }) {
  const { t } = useTranslation();
  const sites = useSites().data ?? [];
  const opts = sites.map((s) => ({ id: s.id, label: siteLabel(sites, s.id) })).sort((a, b) => a.label.localeCompare(b.label));
  return (
    <select className="input" value={value ?? ""} onChange={(e) => onChange(e.target.value || null)}>
      {allowEmpty && <option value="">{t("common.none")}</option>}
      {opts.map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}
    </select>
  );
}

type F = Record<string, string>;
const textFields = ["hostname", "fqdn", "vendor", "model", "serial", "os", "os_version", "owner"] as const;
const appFields = ["owner", "environment", "url"] as const;

export function AssetForm({ open, onClose, asset, onSaved, defaultType = "server" }: { open: boolean; onClose: () => void; asset?: Asset; onSaved?: (id: string) => void; defaultType?: string }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const init = (): F => ({
    name: asset?.name ?? "", type: asset?.type ?? defaultType, status: asset?.status ?? "active", criticality: asset?.criticality ?? "medium",
    site_id: asset?.site_id ?? "", tags: (asset?.tags ?? []).join(", "), notes: asset?.notes ?? "",
    purchase_date: asset?.purchase_date?.slice(0, 10) ?? "", warranty_end: asset?.warranty_end?.slice(0, 10) ?? "", eol_date: asset?.eol_date?.slice(0, 10) ?? "",
    ...Object.fromEntries([...textFields, ...appFields].map((k) => [k, (asset?.[k] as string) ?? ""])),
  });
  const [f, setF] = useState<F>(init);
  const [key, setKey] = useState(asset?.id ?? "new");
  if ((asset?.id ?? "new") !== key) { setKey(asset?.id ?? "new"); setF(init()); }
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: string) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });

  const isApp = f.type === "application";
  const save = async () => {
    setErr(null); setBusy(true);
    const body: Record<string, unknown> = { ...f, site_id: f.site_id || "", tags: parseTags(f.tags) };
    if (!asset && isApp) for (const k of textFields) if (k !== "owner") delete body[k];
    if (!asset && !isApp) { delete body.environment; delete body.url; }
    if (asset) { // only send changed fields: unchanged fields stay unlocked for data sources
      const before = init();
      for (const k of Object.keys(body)) if (k !== "tags" && body[k] === before[k]) delete body[k];
      if (f.tags === before.tags) delete body.tags;
    }
    try {
      const r = asset ? await patch<{ id: string }>(`/assets/${asset.id}`, body) : await post<{ id: string }>("/assets", body);
      await qc.invalidateQueries({ queryKey: ["assets"] });
      await qc.invalidateQueries({ queryKey: ["asset", r.id] });
      toast.ok(t("common.saved"));
      onSaved?.(r.id);
      onClose();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };

  return (
    <Modal open={open} onClose={onClose} wide title={asset ? `${t("common.edit")}: ${asset.name}` : t(defaultType === "application" ? "apps.new" : "assets.new")}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" loading={busy} onClick={save}>{t("common.save")}</Button></>}>
      <div className="flex flex-col gap-4">
        <ErrorBox error={err} />
        <div className="grid gap-4 md:grid-cols-[2fr_1fr_1fr_1fr]">
          <Field label={t("field.name") + " *"}><input className="input" autoFocus value={f.name} onChange={set("name")} /></Field>
          <Field label={t("field.type")}>
            <select className="input" value={f.type} onChange={set("type")}>{ALL_ASSET_TYPES.map((x) => <option key={x} value={x}>{t(`assetType.${x}`)}</option>)}</select>
          </Field>
          <Field label={t("field.status")}>
            <select className="input" value={f.status} onChange={set("status")}>{ASSET_STATUS.map((x) => <option key={x} value={x}>{t(`assetStatus.${x}`)}</option>)}</select>
          </Field>
          <Field label={t("field.criticality")}>
            <select className="input" value={f.criticality} onChange={set("criticality")}>{CRITICALITY.map((x) => <option key={x} value={x}>{t(`criticality.${x}`)}</option>)}</select>
          </Field>
        </div>
        {isApp ? (
          <div className="grid gap-4 md:grid-cols-[1fr_1fr_2fr]">
            {appFields.map((k) => <Field key={k} label={t(`field.${k}`)}><input className="input" value={f[k]} onChange={set(k)} placeholder={k === "url" ? "https://app.example.com" : undefined} /></Field>)}
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-4">
            {textFields.map((k) => <Field key={k} label={t(`field.${k}`)}><input className="input" value={f[k]} onChange={set(k)} /></Field>)}
          </div>
        )}
        <div className="grid gap-4 md:grid-cols-[2fr_2fr]">
          <Field label={t("field.site")}><SiteSelect value={f.site_id || null} onChange={(v) => setF({ ...f, site_id: v ?? "" })} /></Field>
          <Field label={t("field.tags")} hint={t("field.tagsHint")}><input className="input" value={f.tags} onChange={set("tags")} /></Field>
        </div>
        <div className="grid gap-4 md:grid-cols-3">
          <Field label={t("field.purchase_date")}><input type="date" className="input" value={f.purchase_date} onChange={set("purchase_date")} /></Field>
          <Field label={t("field.warranty_end")}><input type="date" className="input" value={f.warranty_end} onChange={set("warranty_end")} /></Field>
          <Field label={t("field.eol_date")}><input type="date" className="input" value={f.eol_date} onChange={set("eol_date")} /></Field>
        </div>
        <Field label={t("field.notes")}><textarea className="input min-h-24" value={f.notes} onChange={set("notes")} /></Field>
      </div>
    </Modal>
  );
}
