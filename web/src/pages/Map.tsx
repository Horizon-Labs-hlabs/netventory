import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import elk from "cytoscape-elk";
import { Maximize2, RotateCcw, Share2, X, Zap } from "lucide-react";
import { get, type Health } from "../lib/api";
import { cx } from "../lib/util";
import { Button, Empty, ErrorBox, HealthBadge, PageHeader, SourceChip, Spinner, Toggle, TypeIcon } from "../components/ui";

cytoscape.use(elk);

// Cytoscape injects a <style> tag (position: relative) that our strict CSP blocks. The rule lives in
// styles.css instead; a placeholder element with the expected id stops the injection attempt.
if (!document.getElementById("__________cytoscape_stylesheet")) {
  const ph = document.createElement("meta");
  ph.id = "__________cytoscape_stylesheet";
  document.head.prepend(ph);
}

type MapAsset = { id: string; name: string; type: string; status: string; criticality: string; health: Health | null; site_id: string | null; ip: string | null; sources: string[]; prefix_id: string };
type MapData = {
  assets: MapAsset[];
  sites: { id: string; name: string; parent_id: string | null }[];
  prefixes: { id: string; cidr: string; description: string; vlan_vid: number | null; children: number }[];
  relations: { id: string; source: string; target: string; type: string }[];
};

const HEALTH: Record<string, string> = { ok: "#12a594", warn: "#e8a317", crit: "#ff6a4d", unknown: "#9fb8b2", off: "#c3bdb1", none: "#8a9693" };
const TYPE_COLOR: Record<string, string> = {
  server: "#2f7fd8", vm: "#5b9be6", hypervisor: "#1d5fae", client: "#8a9693", switch: "#2fb36a", router: "#1f8f52", firewall: "#ff6a4d",
  access_point: "#34d8c4", storage: "#9a6ad8", printer: "#c3bdb1", iot: "#e8a317", phone: "#c3bdb1", container: "#7cc4ff", cloud_resource: "#6fb7e8", other: "#8a9693",
};
const SHAPE: Record<string, cytoscape.Css.NodeShape> = {
  server: "round-rectangle", hypervisor: "round-rectangle", storage: "barrel", vm: "ellipse", container: "ellipse", client: "ellipse",
  switch: "diamond", router: "octagon", firewall: "hexagon", access_point: "triangle", cloud_resource: "round-pentagon", iot: "round-tag", printer: "round-rectangle", phone: "ellipse", other: "ellipse",
};

type Group = "site" | "subnet" | "none";

export default function MapPage() {
  const { t } = useTranslation();
  const [sp, setSp] = useSearchParams();
  const q = useQuery({ queryKey: ["map"], queryFn: () => get<MapData>("/map") });
  const [group, setGroup] = useState<Group>((localStorage.getItem("nv.mapGroup") as Group) || "site");
  const [color, setColor] = useState<"health" | "type">("health");
  const [related, setRelated] = useState<boolean | null>(null);
  const focus = sp.get("focus");
  const box = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const [affected, setAffected] = useState<string[]>([]);
  const [laidOut, setLaidOut] = useState(0);

  useEffect(() => localStorage.setItem("nv.mapGroup", group), [group]);
  const d = q.data;
  const onlyRelated = related ?? (d ? d.assets.length > 250 : false);

  const elements = useMemo<ElementDefinition[]>(() => {
    if (!d) return [];
    const linked = new Set(d.relations.flatMap((r) => [r.source, r.target]));
    const assets = onlyRelated ? d.assets.filter((a) => linked.has(a.id) || a.id === focus) : d.assets;
    const ids = new Set(assets.map((a) => a.id));
    const els: ElementDefinition[] = [];
    const parents = new Set<string>();
    const parentOf = (a: MapAsset) => {
      if (group === "site") return a.site_id ? "s:" + a.site_id : "s:none";
      if (group === "subnet") return a.prefix_id ? "p:" + a.prefix_id : "p:none";
      return undefined;
    };
    for (const a of assets) {
      const p = parentOf(a);
      if (p) parents.add(p);
      els.push({ data: { id: a.id, label: a.name, parent: p, type: a.type, health: a.health ?? "none", crit: a.criticality } });
    }
    if (group === "site") {
      const by = new Map(d.sites.map((s) => [s.id, s]));
      const add = (id: string) => {
        if (id === "s:none") { els.push({ data: { id, label: t("map.noGroup"), isGroup: true } }); return; }
        const s = by.get(id.slice(2));
        if (!s) return;
        const parent = s.parent_id ? "s:" + s.parent_id : undefined;
        if (parent && !parents.has(parent)) { parents.add(parent); add(parent); }
        els.push({ data: { id, label: s.name, parent, isGroup: true } });
      };
      [...parents].forEach(add);
    } else if (group === "subnet") {
      const by = new Map(d.prefixes.map((p) => [p.id, p]));
      for (const id of parents) {
        const p = by.get(id.slice(2));
        els.push({ data: { id, label: p ? `${p.cidr}${p.vlan_vid != null ? ` · VLAN ${p.vlan_vid}` : ""}${p.description ? ` · ${p.description}` : ""}` : t("map.noGroup"), isGroup: true } });
      }
    }
    for (const r of d.relations) if (ids.has(r.source) && ids.has(r.target)) els.push({ data: { id: "e" + r.id, source: r.source, target: r.target, type: r.type, label: t(`rel.${r.type}`) } });
    return els;
  }, [d, group, onlyRelated, focus, t]);

  // Build / rebuild the graph.
  useEffect(() => {
    if (!box.current || elements.length === 0) return;
    const dark = document.documentElement.classList.contains("dark");
    const fg = dark ? "#eef4f2" : "#16211f";
    const soft = dark ? "#9fb8b2" : "#596763";
    const groupBg = dark ? "rgba(238,244,242,0.03)" : "rgba(22,33,31,0.025)";
    const groupLine = dark ? "rgba(238,244,242,0.14)" : "rgba(22,33,31,0.16)";
    const c = cytoscape({
      container: box.current,
      elements,
      wheelSensitivity: 0.25,
      minZoom: 0.08,
      maxZoom: 3,
      style: [
        { selector: "node", style: {
          width: 26, height: 26, shape: (e: cytoscape.NodeSingular) => SHAPE[e.data("type")] ?? "ellipse",
          "background-color": (e: cytoscape.NodeSingular) => color === "health" ? HEALTH[e.data("health")] : TYPE_COLOR[e.data("type")] ?? "#8a9693",
          "border-width": (e: cytoscape.NodeSingular) => (e.data("crit") === "critical" ? 3 : e.data("crit") === "high" ? 2 : 0),
          "border-color": fg, label: "data(label)", color: fg, "font-size": 10, "font-family": "Inter, system-ui, sans-serif",
          "text-valign": "bottom", "text-margin-y": 5, "text-max-width": "110px", "text-wrap": "ellipsis",
          "text-background-color": dark ? "#05100e" : "#fbfaf8", "text-background-opacity": 0.75, "text-background-padding": "1px",
        } },
        { selector: "node[?isGroup]", style: {
          shape: "round-rectangle", "background-color": groupBg, "background-opacity": 1, "border-width": 1, "border-color": groupLine, "border-style": "dashed",
          label: "data(label)", "text-valign": "top", "text-halign": "center", "text-margin-y": -6, color: soft, "font-size": 11, "font-weight": 700,
          "font-family": "Montserrat, Inter, sans-serif", "text-transform": "uppercase", padding: "18px", "text-background-opacity": 0,
        } },
        { selector: "edge", style: {
          width: 1.4, "line-color": soft, "target-arrow-color": soft, "target-arrow-shape": "triangle", "arrow-scale": 0.8, "curve-style": "bezier", opacity: 0.55,
          "line-style": (e: cytoscape.EdgeSingular) => (e.data("type") === "connected_to" || e.data("type") === "uplink" ? "solid" : e.data("type") === "runs_on" ? "solid" : "dashed"),
        } },
        { selector: ".dim", style: { opacity: 0.12 } },
        { selector: "edge.hot", style: { "line-color": "#ff6a4d", "target-arrow-color": "#ff6a4d", width: 2.4, opacity: 1 } },
        { selector: "node.hot", style: { "border-width": 3, "border-color": "#ff6a4d" } },
        { selector: "node.root", style: { width: 40, height: 40, "border-width": 4, "border-color": "#ff6a4d", "font-weight": 700, "font-size": 12 } },
        { selector: "node:selected", style: { "overlay-color": "#12a594", "overlay-opacity": 0.18 } },
      ],
      layout: {
        name: "elk",
        nodeDimensionsIncludeLabels: true,
        fit: true,
        padding: 30,
        elk: {
          algorithm: "layered", "elk.direction": "DOWN", "elk.hierarchyHandling": "INCLUDE_CHILDREN",
          "elk.spacing.nodeNode": 28, "elk.layered.spacing.nodeNodeBetweenLayers": 46, "elk.padding": "[top=28,left=14,bottom=14,right=14]",
          "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES", "elk.aspectRatio": 1.8,
        },
      } as cytoscape.LayoutOptions,
    });
    c.on("tap", "node", (ev) => { const n = ev.target as cytoscape.NodeSingular; if (!n.data("isGroup")) setSp({ focus: n.id() }, { replace: true }); });
    c.on("tap", (ev) => { if (ev.target === c) setSp({}, { replace: true }); });
    c.on("mouseover", "node", () => { if (box.current) box.current.style.cursor = "pointer"; });
    c.on("mouseout", "node", () => { if (box.current) box.current.style.cursor = "default"; });
    c.one("layoutstop", () => setLaidOut((n) => n + 1));
    cy.current = c;
    return () => { c.destroy(); cy.current = null; };
  }, [elements, color, setSp]);

  // Focus mode: highlight everything that (transitively) depends on the focused asset.
  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    c.elements().removeClass("dim hot root");
    if (!focus) { setAffected([]); return; }
    const root = c.getElementById(focus);
    if (root.empty()) { setAffected([]); return; }
    // relation edges point source → target ("source depends on target"): dependents are reached via incoming edges.
    const hit = root.predecessors();
    c.elements().not(hit).not(root).not("node[?isGroup]").addClass("dim");
    hit.addClass("hot");
    root.addClass("root");
    setAffected(hit.nodes().map((n) => n.id()));
    c.animate({ fit: { eles: hit.union(root), padding: 80 } }, { duration: 350 });
  }, [focus, laidOut]);

  const focused = d?.assets.find((a) => a.id === focus);
  const affectedAssets = d ? d.assets.filter((a) => affected.includes(a.id)) : [];

  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;

  return (
    <>
      <PageHeader kicker={t("map.kicker")} title={t("map.title")}
        actions={<>
          <Seg label={t("map.groupBy")} value={group} onChange={setGroup} options={[["site", t("map.bySite")], ["subnet", t("map.bySubnet")], ["none", t("map.byNone")]]} />
          <Seg label={t("map.colorBy")} value={color} onChange={setColor} options={[["health", t("map.byHealth")], ["type", t("map.byType")]]} />
        </>}>
        <p className="mb-0 mt-1 text-[13px] text-fg-soft">{t("map.focusHint")}</p>
      </PageHeader>
      <div className="mb-3 flex flex-wrap items-center gap-4">
        <Toggle checked={onlyRelated} onChange={setRelated} label={t("map.onlyRelated")} />
        <span className="flex-1" />
        <Button size="sm" icon={<Maximize2 size={13} />} onClick={() => cy.current?.animate({ fit: { eles: cy.current.elements(), padding: 30 } }, { duration: 300 })}>{t("map.fit")}</Button>
        {focus && <Button size="sm" icon={<RotateCcw size={13} />} onClick={() => setSp({})}>{t("map.reset")}</Button>}
      </div>
      {elements.length === 0 ? <div className="card"><Empty icon={<Share2 size={36} />}>{t("map.empty")}</Empty></div> : (
        <div className="relative">
          <div ref={box} className="card h-[calc(100vh-270px)] min-h-[480px] w-full overflow-hidden" />
          <Legend color={color} />
          {focused && (
            <aside className="card absolute right-3 top-3 w-[320px] max-w-[calc(100%-24px)] shadow-xl">
              <header className="flex items-start gap-3 border-b border-line p-4">
                <span className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-brand/12 text-brand"><TypeIcon type={focused.type} size={18} /></span>
                <div className="min-w-0 flex-1">
                  <Link to={`/assets/${focused.id}`} className="block truncate font-head text-[15px] font-bold hover:text-brand">{focused.name}</Link>
                  <div className="font-mono text-[12px] text-fg-soft">{focused.ip ?? "–"}</div>
                </div>
                <button onClick={() => setSp({})} className="text-fg-soft hover:text-fg"><X size={16} /></button>
              </header>
              <div className="flex flex-wrap items-center gap-1.5 px-4 pt-3"><HealthBadge h={focused.health} />{focused.sources.map((s) => <SourceChip key={s} kind={s} />)}</div>
              <div className="px-4 pb-4 pt-3">
                <div className="mb-2 flex items-center gap-2 font-head text-[12.5px] font-bold"><Zap size={14} className="text-coral" />{t("map.affected", { n: affectedAssets.length })}</div>
                <ul className="m-0 max-h-[300px] list-none overflow-y-auto p-0 scroll-thin">
                  {affectedAssets.map((a) => (
                    <li key={a.id}>
                      <button onClick={() => setSp({ focus: a.id })} className="flex w-full items-center gap-2 rounded-md px-1.5 py-1 text-left text-[13px] hover:bg-brand/8">
                        <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: HEALTH[a.health ?? "none"] }} />
                        <span className="flex-1 truncate">{a.name}</span>
                        {(a.criticality === "critical" || a.criticality === "high") && <span className="text-[10.5px] font-bold text-coral">{t(`criticality.${a.criticality}`)}</span>}
                      </button>
                    </li>
                  ))}
                  {affectedAssets.length === 0 && <li className="text-[12.5px] text-fg-soft">{t("asset.impactNone")}</li>}
                </ul>
              </div>
            </aside>
          )}
        </div>
      )}
    </>
  );
}

function Seg<T extends string>({ label, value, onChange, options }: { label: string; value: T; onChange: (v: T) => void; options: [T, string][] }) {
  return (
    <div className="flex items-center gap-2">
      <span className="text-[11.5px] text-fg-soft">{label}</span>
      <div className="flex rounded-[9px] border border-line bg-surface p-0.5">
        {options.map(([k, l]) => (
          <button key={k} onClick={() => onChange(k)} className={cx("rounded-[7px] px-2.5 py-1 font-head text-[11.5px] font-bold", value === k ? "bg-brand text-white" : "text-fg-soft hover:text-fg")}>{l}</button>
        ))}
      </div>
    </div>
  );
}

function Legend({ color }: { color: "health" | "type" }) {
  const { t } = useTranslation();
  const items = color === "health"
    ? (["ok", "warn", "crit", "unknown", "off", "none"] as const).map((k) => [HEALTH[k], t(`health.${k}`)] as const)
    : (["server", "vm", "hypervisor", "switch", "router", "firewall", "access_point", "storage", "client"] as const).map((k) => [TYPE_COLOR[k], t(`assetType.${k}`)] as const);
  return (
    <div className="card absolute bottom-3 left-3 flex max-w-[70%] flex-wrap gap-x-3 gap-y-1 px-3 py-2 text-[11.5px] shadow">
      {items.map(([c, l]) => <span key={l} className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full" style={{ background: c }} />{l}</span>)}
    </div>
  );
}
