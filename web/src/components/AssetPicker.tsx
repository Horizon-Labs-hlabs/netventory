import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { get, type Asset } from "../lib/api";
import { cx } from "../lib/util";
import { HealthDot, TypeIcon } from "./ui";

export function AssetPicker({ value, onChange, exclude }: { value: Asset | null; onChange: (a: Asset | null) => void; exclude?: string }) {
  const { t } = useTranslation();
  const [q, setQ] = useState("");
  const [dq, setDq] = useState("");
  useEffect(() => { const h = setTimeout(() => setDq(q), 180); return () => clearTimeout(h); }, [q]);
  const res = useQuery({ queryKey: ["assets", "pick", dq], queryFn: () => get<{ items: Asset[] }>(`/assets?limit=12&q=${encodeURIComponent(dq)}`), enabled: !value });
  if (value) {
    return (
      <div className="input flex items-center gap-2">
        <TypeIcon type={value.type} className="text-fg-soft" /> <span className="flex-1 font-semibold">{value.name}</span>
        <button type="button" className="text-[12px] text-brand" onClick={() => onChange(null)}>{t("common.edit")}</button>
      </div>
    );
  }
  const items = (res.data?.items ?? []).filter((a) => a.id !== exclude);
  return (
    <div>
      <input className="input" autoFocus placeholder={t("nav.search")} value={q} onChange={(e) => setQ(e.target.value)} />
      <ul className="m-0 mt-1 max-h-56 list-none overflow-y-auto rounded-lg border border-line p-1 scroll-thin">
        {items.map((a) => (
          <li key={a.id}>
            <button type="button" onClick={() => onChange(a)} className={cx("flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[13px] hover:bg-brand/10")}>
              <TypeIcon type={a.type} size={15} className="text-fg-soft" />
              <span className="flex-1 truncate font-medium">{a.name}</span>
              <span className="font-mono text-[11.5px] text-fg-soft">{a.primary_ip}</span>
              <HealthDot h={a.health} pulse={false} />
            </button>
          </li>
        ))}
        {items.length === 0 && <li className="px-2 py-2 text-[13px] text-fg-soft">{t("common.noData")}</li>}
      </ul>
    </div>
  );
}
