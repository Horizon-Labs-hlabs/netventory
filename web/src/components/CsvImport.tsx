import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Upload } from "lucide-react";
import { api } from "../lib/api";
import { errMsg } from "../lib/util";
import { Button, ErrorBox, Modal, toast } from "./ui";

type Result = { created: number; updated: number; skipped: number; errors: { line: number; message: string }[]; dry_run: boolean };

export function CsvImport({ open, onClose, endpoint, title, hint, invalidate }: {
  open: boolean; onClose: () => void; endpoint: string; title: string; hint: string; invalidate: string[];
}) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [text, setText] = useState("");
  const [res, setRes] = useState<Result | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (dry: boolean) => {
    setErr(null); setBusy(true);
    try {
      const r = await api<Result>(endpoint + (dry ? "?dry_run=1" : ""), { method: "POST", raw: text, contentType: "text/csv" });
      setRes(r);
      if (!dry) {
        for (const k of invalidate) await qc.invalidateQueries({ queryKey: [k] });
        toast.ok(t("assets.importResult", r));
        if (r.errors.length === 0) { setText(""); setRes(null); onClose(); }
      }
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };

  return (
    <Modal open={open} onClose={onClose} title={title} wide
      footer={<>
        <Button onClick={onClose}>{t("common.cancel")}</Button>
        <Button disabled={!text} loading={busy} onClick={() => run(true)}>{t("assets.importPreview")}</Button>
        <Button variant="primary" disabled={!text} loading={busy} onClick={() => run(false)}>{t("assets.importRun")}</Button>
      </>}>
      <div className="flex flex-col gap-3">
        <p className="m-0 text-[13px] text-fg-soft">{hint}</p>
        <label className="flex cursor-pointer items-center gap-2 self-start rounded-lg border border-dashed border-line px-3 py-2 text-[13px] hover:border-brand">
          <Upload size={15} /> CSV …
          <input type="file" accept=".csv,text/csv" className="hidden" onChange={async (e) => {
            const file = e.target.files?.[0];
            if (file && file.size < 10 << 20) { setText(await file.text()); setRes(null); }
          }} />
        </label>
        <textarea className="input min-h-48 font-mono text-[12px]" value={text} onChange={(e) => { setText(e.target.value); setRes(null); }} spellCheck={false} />
        <ErrorBox error={err} />
        {res && (
          <div className="rounded-lg bg-soft px-3 py-2 text-[13px]">
            <b>{res.dry_run ? t("assets.importPreview") + ": " : ""}</b>{t("assets.importResult", res)}
            {res.errors.length > 0 && (
              <ul className="mb-0 mt-2 pl-4 text-crit">
                {res.errors.slice(0, 30).map((e, i) => <li key={i}>{t("assets.line")} {e.line}: {e.message}</li>)}
              </ul>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}
