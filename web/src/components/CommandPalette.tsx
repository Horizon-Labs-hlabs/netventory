import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ArrowRight, Globe, MapPin, Network, Search, Tags, AtSign } from "lucide-react";
import { get } from "../lib/api";
import { cx } from "../lib/util";
import { TypeIcon } from "./ui";

type Hit = { kind: string; id: string; title: string; sub: string; extra: string | null };
type Item = { key: string; icon: React.ReactNode; title: string; sub?: string; to: string };

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const nav = useNavigate();
  const ref = useRef<HTMLDialogElement>(null);
  const [q, setQ] = useState("");
  const [dq, setDq] = useState("");
  const [sel, setSel] = useState(0);

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) { d.showModal(); setQ(""); setSel(0); }
    if (!open && d.open) d.close();
  }, [open]);
  useEffect(() => { const h = setTimeout(() => setDq(q.trim()), 140); return () => clearTimeout(h); }, [q]);

  const res = useQuery({ queryKey: ["search", dq], queryFn: () => get<Hit[]>("/search?q=" + encodeURIComponent(dq)), enabled: open && dq.length > 0 });

  const pages: Item[] = useMemo(() => [
    ["/", t("nav.dashboard")], ["/alerts", t("nav.alerts")], ["/assets", t("nav.assets")], ["/applications", t("nav.applications")], ["/vulnerabilities", t("nav.vulns")], ["/asm", t("nav.asm")], ["/dns", t("nav.dns")], ["/ipam", t("nav.prefixes")], ["/ipam/addresses", t("nav.addresses")],
    ["/ipam/vlans", t("nav.vlans")], ["/ipam/vrfs", t("nav.vrfs")], ["/sites", t("nav.sites")], ["/map", t("nav.map")], ["/heatmap", t("nav.heatmap")],
    ["/sources", t("nav.sources")], ["/merge", t("nav.merge")], ["/costs", t("nav.costs")], ["/profile", t("nav.profile")], ["/admin/users", t("nav.users")],
    ["/admin/iris", t("nav.iris")], ["/admin/settings", t("nav.settings")], ["/admin/audit", t("nav.audit")],
  ].map(([to, title]) => ({ key: "p" + to, icon: <ArrowRight size={15} />, title, to })), [t]);

  const items: Item[] = useMemo(() => {
    const hits: Item[] = (res.data ?? []).map((h, i) => {
      const to = h.kind === "asset" || (h.kind === "ip" && h.extra) ? `/assets/${h.id}`
        : h.kind === "dns" ? `/dns?q=${encodeURIComponent(h.title)}` : h.kind === "prefix" ? `/ipam/prefixes/${h.id}` : h.kind === "vlan" ? "/ipam/vlans" : h.kind === "site" ? `/assets?site=${h.id}` : `/ipam/addresses?q=${encodeURIComponent(h.title)}`;
      const icon = h.kind === "dns" ? <AtSign size={15} /> : h.kind === "prefix" ? <Network size={15} /> : h.kind === "vlan" ? <Tags size={15} /> : h.kind === "site" ? <MapPin size={15} />
        : h.kind === "ip" && !h.extra ? <Globe size={15} /> : <TypeIcon type={h.extra ?? "other"} size={15} />;
      const sub = [h.kind === "prefix" && h.extra ? `VLAN ${h.extra}` : "", h.sub].filter(Boolean).join(" · ");
      return { key: `${h.kind}${h.id}${i}`, icon, title: h.title, sub, to };
    });
    const ql = q.trim().toLowerCase();
    const pg = ql ? pages.filter((p) => p.title.toLowerCase().includes(ql)) : pages.slice(0, 8);
    return [...hits, ...pg];
  }, [res.data, pages, q]);

  useEffect(() => setSel(0), [dq]);

  const go = (it?: Item) => { if (!it) return; onClose(); nav(it.to); };

  return (
    <dialog ref={ref} className="modal !mt-[12vh] !max-w-[640px]" onClose={onClose} onClick={(e) => { if (e.target === ref.current) onClose(); }}>
      {open && (
        <div className="card overflow-hidden shadow-2xl">
          <div className="flex items-center gap-3 border-b border-line px-4">
            <Search size={18} className="text-brand" />
            <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("nav.searchHint")}
              className="no-focus-ring w-full bg-transparent py-4 text-[15px] outline-none placeholder:text-ink-mute"
              onKeyDown={(e) => {
                if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(items.length - 1, s + 1)); }
                if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(0, s - 1)); }
                if (e.key === "Enter") { e.preventDefault(); go(items[sel]); }
              }} />
            <kbd className="rounded border border-line px-1.5 text-[11px] text-fg-soft">Esc</kbd>
          </div>
          <ul className="m-0 max-h-[52vh] list-none overflow-y-auto p-2 scroll-thin">
            {items.map((it, i) => (
              <li key={it.key}>
                <button onMouseEnter={() => setSel(i)} onClick={() => go(it)}
                  className={cx("flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left", i === sel && "bg-brand/10")}>
                  <span className={cx("text-fg-soft", i === sel && "text-brand")}>{it.icon}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{it.title}</span>
                    {it.sub && <span className="block truncate text-[12px] text-fg-soft">{it.sub}</span>}
                  </span>
                  {i === sel && <kbd className="text-[11px] text-fg-soft">↵</kbd>}
                </button>
              </li>
            ))}
            {items.length === 0 && <li className="px-3 py-6 text-center text-fg-soft">{t("common.noData")}</li>}
          </ul>
        </div>
      )}
    </dialog>
  );
}
