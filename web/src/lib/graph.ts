// Layout of the small dependency map: what the asset depends on is left, what
// depends on it is right, its subnets are above and its DNS names below.
import type { Health } from "./api";

export type GraphNode = { id: string; name: string; type: string; status: string; criticality: string; health: Health | null; ip: string | null; level: number };
export type GraphEdge = { source: string; target: string; type: string };
export type AssetGraphData = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  dns: { id: string; name: string; type: string; resolve_state: string | null; service_state: string | null }[];
  subnets: { id: string; cidr: string; description: string; vlan_vid: number | null }[];
  truncated: boolean;
};

export type Box =
  | { kind: "asset"; key: string; x: number; y: number; w: number; h: number; node: GraphNode; via: { type: string; incoming: boolean } | null }
  | { kind: "more"; key: string; x: number; y: number; w: number; h: number; level: number; hidden: number }
  | { kind: "dns"; key: string; x: number; y: number; w: number; h: number; dns: AssetGraphData["dns"][number] }
  | { kind: "subnet"; key: string; x: number; y: number; w: number; h: number; subnet: AssetGraphData["subnets"][number] };
export type Line = { key: string; d: string; arrow: "start" | "end" | "both" | "none"; from: string; to: string };
export type Layout = { boxes: Box[]; lines: Line[]; width: number; height: number; center: number };

const MAX_W = 204, MIN_W = 156; // boxes shrink to fit all columns, then the view scrolls
export const NODE_H = 46, COL_GAP = 48, ROW_GAP = 10, CHIP_H = 28, CHIP_GAP = 6, SIDE_GAP = 26;
const COLLAPSED = 7, COLLAPSED_CHIPS = 4;

const rank: Record<string, number> = { crit: 0, warn: 1, unknown: 2, off: 3, ok: 4 };
const byHealth = (a: GraphNode, b: GraphNode) => (rank[a.health ?? ""] ?? 5) - (rank[b.health ?? ""] ?? 5) || a.name.localeCompare(b.name);

/** expanded holds the levels (and "dns", "subnets") that are shown in full, available is the width to fit into. */
export function layoutGraph(g: AssetGraphData, expanded: ReadonlySet<number | string> = new Set(), available = Infinity): Layout {
  const root = g.nodes.find((n) => n.level === 0);
  if (!root) return { boxes: [], lines: [], width: 0, height: 0, center: 0 };
  const level = new Map(g.nodes.map((n) => [n.id, n.level]));
  // The neighbour one step closer to the asset, with the relation to it.
  const parents = new Map<string, { id: string; type: string; incoming: boolean }[]>();
  for (const e of g.edges) {
    const s = level.get(e.source), t = level.get(e.target);
    if (s === undefined || t === undefined) continue;
    const add = (child: string, id: string, incoming: boolean) => parents.set(child, [...(parents.get(child) ?? []), { id, type: e.type, incoming }]);
    if (Math.abs(s) === Math.abs(t) + 1 && (t === 0 || Math.sign(s) === Math.sign(t))) add(e.source, e.target, false);
    if (Math.abs(t) === Math.abs(s) + 1 && (s === 0 || Math.sign(s) === Math.sign(t))) add(e.target, e.source, true);
  }

  const boxes = new Map<string, Box>();
  const min = Math.min(...g.nodes.map((n) => n.level)), max = Math.max(...g.nodes.map((n) => n.level));
  const cols = max - min + 1;
  const NODE_W = Math.min(MAX_W, Math.max(MIN_W, Math.floor((available - (cols - 1) * COL_GAP) / cols)));
  const colX = (l: number) => (l - min) * (NODE_W + COL_GAP);
  const order = new Map<string, number>([[root.id, 0]]);
  // Columns are centred on the asset (y = 0) and filled from the inside out.
  for (const l of [...Array(cols).keys()].map((i) => i + min).sort((a, b) => Math.abs(a) - Math.abs(b))) {
    if (l === 0) {
      boxes.set(root.id, { kind: "asset", key: root.id, x: colX(0), y: -NODE_H / 2, w: NODE_W, h: NODE_H, node: root, via: null });
      continue;
    }
    const pos = (n: GraphNode) => Math.min(...(parents.get(n.id) ?? []).map((p) => order.get(p.id) ?? 1e6), 1e6);
    const col = g.nodes.filter((n) => n.level === l).sort((a, b) => pos(a) - pos(b) || byHealth(a, b));
    if (Math.abs(l) === 1) col.sort(byHealth);
    col.forEach((n, i) => order.set(n.id, i));
    const show = expanded.has(l) || col.length <= COLLAPSED + 1 ? col : col.slice(0, COLLAPSED);
    const canToggle = col.length > COLLAPSED + 1;
    const height = show.length * NODE_H + (show.length - 1) * ROW_GAP + (canToggle ? ROW_GAP + CHIP_H : 0);
    let y = -height / 2;
    for (const n of show) {
      const p = parents.get(n.id)?.[0];
      boxes.set(n.id, { kind: "asset", key: n.id, x: colX(l), y, w: NODE_W, h: NODE_H, node: n, via: p ? { type: p.type, incoming: p.incoming } : null });
      y += NODE_H + ROW_GAP;
    }
    if (canToggle) boxes.set("more:" + l, { kind: "more", key: "more:" + l, x: colX(l), y, w: NODE_W, h: CHIP_H, level: l, hidden: col.length - show.length });
  }

  // Chips above and below the asset.
  const chips = <T,>(name: "dns" | "subnets", items: T[], make: (x: T, y: number) => Box, dir: 1 | -1) => {
    const show = expanded.has(name) || items.length <= COLLAPSED_CHIPS + 1 ? items : items.slice(0, COLLAPSED_CHIPS);
    const rows = show.length + (items.length > COLLAPSED_CHIPS + 1 ? 1 : 0);
    const top = dir === 1 ? NODE_H / 2 + SIDE_GAP : -NODE_H / 2 - SIDE_GAP - rows * CHIP_H - (rows - 1) * CHIP_GAP;
    show.forEach((x, i) => { const b = make(x, top + i * (CHIP_H + CHIP_GAP)); boxes.set(b.key, b); });
    if (rows > show.length) boxes.set("more:" + name, { kind: "more", key: "more:" + name, x: colX(0), y: top + show.length * (CHIP_H + CHIP_GAP), w: NODE_W, h: CHIP_H, level: dir * 100, hidden: items.length - show.length });
    return rows;
  };
  const nSub = chips("subnets", g.subnets, (s, y) => ({ kind: "subnet", key: "net:" + s.id, x: colX(0), y, w: NODE_W, h: CHIP_H, subnet: s }), -1);
  const nDns = chips("dns", g.dns, (d, y) => ({ kind: "dns", key: "dns:" + d.id, x: colX(0), y, w: NODE_W, h: CHIP_H, dns: d }), 1);

  const top = Math.min(...[...boxes.values()].map((b) => b.y));
  for (const b of boxes.values()) b.y -= top;

  // One line per pair of assets in different columns. The arrow points to the dependency.
  const lines = new Map<string, Line>();
  for (const e of g.edges) {
    const s = boxes.get(e.source), t = boxes.get(e.target);
    if (!s || !t || s.x === t.x) continue;
    const [a, b] = s.x < t.x ? [s, t] : [t, s];
    const key = a.key + ">" + b.key, arrow = t === a ? "start" : "end";
    const known = lines.get(key);
    if (known) { if (known.arrow !== arrow) known.arrow = "both"; continue; }
    lines.set(key, { key, from: a.key, to: b.key, arrow, d: curve(a, b) });
  }
  const rootBox = boxes.get(root.id)!;
  for (const b of boxes.values()) {
    if (b.kind !== "more" || Math.abs(b.level) !== 1 || b.hidden === 0) continue;
    const [l, r] = b.x < rootBox.x ? [b, rootBox] : [rootBox, b];
    lines.set(b.key, { key: b.key, from: l.key, to: r.key, arrow: "start", d: curve(l, r) });
  }
  const mid = rootBox.x + NODE_W / 2;
  if (nSub) lines.set("subnets", { key: "subnets", from: "subnets", to: root.id, arrow: "none", d: `M${mid},${rootBox.y} v${-SIDE_GAP}` });
  if (nDns) lines.set("dns", { key: "dns", from: "dns", to: root.id, arrow: "none", d: `M${mid},${rootBox.y + NODE_H} v${SIDE_GAP}` });

  const all = [...boxes.values()];
  return { boxes: all, lines: [...lines.values()], width: Math.max(...all.map((b) => b.x + b.w)), height: Math.max(...all.map((b) => b.y + b.h)), center: mid };
}

type Rect = { x: number; y: number; w: number; h: number };
function curve(a: Rect, b: Rect): string {
  const x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2;
  const c = Math.max(24, (x2 - x1) / 2);
  return `M${x1},${y1} C${x1 + c},${y1} ${x2 - c},${y2} ${x2},${y2}`;
}
