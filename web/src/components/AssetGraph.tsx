import { useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AtSign, Network, Share2 } from "lucide-react";
import { get } from "../lib/api";
import { layoutGraph, type AssetGraphData, type Box } from "../lib/graph";
import { cx } from "../lib/util";
import { Card, ErrorBox, HealthDot, Spinner, Toggle, TypeIcon } from "./ui";

const PAD = 4;

/** Small map of one asset: dependencies left, dependents right, subnets above, DNS names below. Every box is a link. */
export function AssetGraphCard({ assetId, className }: { assetId: string; className?: string }) {
  const { t } = useTranslation();
  const [second, setSecond] = useState(false);
  const q = useQuery({
    queryKey: ["asset-graph", assetId, second], queryFn: () => get<AssetGraphData>(`/assets/${assetId}/graph?depth=${second ? 2 : 1}`), refetchInterval: 60_000,
    // Keep the picture while the second level loads, but never show another asset's.
    placeholderData: (prev, prevQuery) => (prevQuery?.queryKey[1] === assetId ? prev : undefined),
  });
  const g = q.data;
  if (g && g.nodes.length <= 1 && g.dns.length === 0 && g.subnets.length === 0) return null;
  return (
    <Card title={t("graph.title")} className={cx("min-w-0", className)} pad={false}
      actions={<div className="flex flex-wrap items-center gap-x-5 gap-y-1">
        <Toggle checked={second} onChange={setSecond} label={<span className="text-[12px] text-fg-soft">{t("graph.second")}</span>} />
        <Link to={`/map?focus=${assetId}`} className="inline-flex items-center gap-1 text-[12px] text-brand"><Share2 size={13} /> {t("graph.bigMap")}</Link>
      </div>}>
      {q.isLoading ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : g && <Graph key={assetId} g={g} />}
    </Card>
  );
}

function Graph({ g }: { g: AssetGraphData }) {
  const { t } = useTranslation();
  const [expanded, setExpanded] = useState<ReadonlySet<number | string>>(new Set());
  const [hot, setHot] = useState("");
  const [width, setWidth] = useState(0);
  const l = useMemo(() => layoutGraph(g, expanded, width ? width - 2 * PAD : undefined), [g, expanded, width]);
  const scroller = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = scroller.current;
    if (!el) return;
    const measure = () => setWidth(el.clientWidth);
    measure();
    const o = new ResizeObserver(measure);
    o.observe(el);
    return () => o.disconnect();
  }, []);
  const arrow = useId();
  // On narrow screens start with the asset itself in view.
  useLayoutEffect(() => {
    const el = scroller.current;
    if (el) el.scrollLeft = l.center - el.clientWidth / 2;
  }, [l.center, width]);
  const toggle = (k: number | string) => setExpanded((s) => { const n = new Set(s); if (!n.delete(k)) n.add(k); return n; });
  const root = g.nodes.find((n) => n.level === 0);
  const left = g.nodes.some((n) => n.level < 0), right = g.nodes.some((n) => n.level > 0);
  return (
    <div className="p-4">
      <div ref={scroller} className="overflow-x-auto scroll-thin">
        {(left || right) && (
          <div className="mx-auto mb-3 flex justify-between gap-4 px-1 text-[11.5px] font-semibold text-fg-soft" style={{ width: l.width + 2 * PAD }}>
            <span>{left && <>← {t("asset.relationsOut")}</>}</span><span>{right && <>{t("asset.relationsIn")} →</>}</span>
          </div>
        )}
        <nav aria-label={t("graph.aria", { name: root?.name })} className="relative mx-auto" style={{ width: l.width + 2 * PAD, height: l.height + 2 * PAD }}>
          <svg width={l.width + 2 * PAD} height={l.height + 2 * PAD} viewBox={`${-PAD} ${-PAD} ${l.width + 2 * PAD} ${l.height + 2 * PAD}`} className="pointer-events-none absolute inset-0 text-ink-mute" aria-hidden>
            <defs>
              {["", "-hot"].map((k) => (
                <marker key={k} id={arrow + k} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0.5 L8,4 L0,7.5 z" fill={k ? "var(--color-brand)" : "currentColor"} /></marker>
              ))}
            </defs>
            {l.lines.map((x) => {
              const on = hot !== "" && (x.from === hot || x.to === hot);
              const head = `url(#${arrow}${on ? "-hot" : ""})`;
              return <path key={x.key} d={x.d} fill="none" stroke={on ? "var(--color-brand)" : "currentColor"} strokeWidth={on ? 2 : 1.3} opacity={on ? 1 : 0.6}
                strokeDasharray={x.arrow === "none" ? "3 3" : undefined}
                markerStart={x.arrow === "start" || x.arrow === "both" ? head : undefined} markerEnd={x.arrow === "end" || x.arrow === "both" ? head : undefined} />;
            })}
          </svg>
          {l.boxes.map((b) => (
            <div key={b.key} className="absolute" style={{ left: b.x + PAD, top: b.y + PAD, width: b.w, height: b.h }}
              onMouseEnter={() => setHot(b.key)} onMouseLeave={() => setHot("")} onFocus={() => setHot(b.key)} onBlur={() => setHot("")}>
              <BoxView b={b} onToggle={toggle} />
            </div>
          ))}
        </nav>
      </div>
      {g.truncated && <p className="mb-0 mt-3 text-[12px] text-fg-soft">{t("graph.truncated")}</p>}
    </div>
  );
}

const chip = "flex h-full items-center gap-1.5 rounded-lg border border-line bg-soft px-2.5 font-mono text-[11.5px] hover:border-brand hover:text-brand";

function BoxView({ b, onToggle }: { b: Box; onToggle: (k: number | string) => void }) {
  const { t } = useTranslation();
  switch (b.kind) {
    case "dns": {
      const bad = b.dns.service_state === "down" || (b.dns.resolve_state && b.dns.resolve_state !== "ok");
      return <Link to={`/dns?q=${encodeURIComponent(b.dns.name)}`} title={`${b.dns.name} · ${b.dns.type}`} className={cx(chip, bad && "border-crit/50")}><AtSign size={12} className={cx("shrink-0", bad ? "text-crit" : "text-fg-soft")} /><span className="truncate">{b.dns.name}</span></Link>;
    }
    case "subnet":
      return (
        <Link to={`/ipam/prefixes/${b.subnet.id}`} title={[b.subnet.cidr, b.subnet.description].filter(Boolean).join(" · ")} className={chip}>
          <Network size={12} className="shrink-0 text-fg-soft" /><span className="truncate">{b.subnet.cidr}{b.subnet.vlan_vid != null && <span className="text-fg-soft"> · VLAN {b.subnet.vlan_vid}</span>}</span>
        </Link>
      );
    case "more":
      return (
        <button type="button" onClick={() => onToggle(b.key === "more:dns" ? "dns" : b.key === "more:subnets" ? "subnets" : b.level)}
          className="h-full w-full rounded-lg border border-dashed border-line text-[12px] font-semibold text-brand hover:border-brand hover:bg-brand/6">
          {b.hidden > 0 ? t("graph.more", { n: b.hidden }) : t("graph.less")}
        </button>
      );
    case "asset": {
      const n = b.node, isRoot = n.level === 0;
      const sub = [b.via && t(b.via.incoming ? `rel.${b.via.type}_in` : `rel.${b.via.type}`), n.ip].filter(Boolean).join(" · ") || t(`assetType.${n.type}`);
      const body = (
        <>
          <TypeIcon type={n.type} size={17} className={cx("shrink-0", isRoot ? "text-brand" : "text-fg-soft")} />
          <span className="min-w-0 flex-1 leading-tight">
            <span className="block truncate text-[13px] font-semibold">{n.name}</span>
            <span className="block truncate text-[11px] text-fg-soft">{sub}</span>
          </span>
          <HealthDot h={n.health} size={8} pulse={false} />
        </>
      );
      const cls = "flex h-full items-center gap-2 rounded-[10px] px-2.5";
      const title = [n.name, t(`assetType.${n.type}`), n.ip].filter(Boolean).join(" · ");
      return isRoot
        ? <div aria-current="page" title={title} className={cx(cls, "border-2 border-brand bg-brand/8")}>{body}</div>
        : <Link to={`/assets/${n.id}`} title={title} className={cx(cls, "border border-line bg-surface hover:border-brand")}>{body}</Link>;
    }
  }
}
