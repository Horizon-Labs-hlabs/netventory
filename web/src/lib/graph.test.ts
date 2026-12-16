import { describe, expect, it } from "vitest";
import { layoutGraph, type AssetGraphData, type GraphNode } from "./graph";

const node = (id: string, level: number, health: GraphNode["health"] = "ok"): GraphNode =>
  ({ id, name: id, type: "vm", status: "active", criticality: "medium", health, ip: null, level });
const graph = (g: Partial<AssetGraphData>): AssetGraphData => ({ nodes: [], edges: [], dns: [], subnets: [], truncated: false, ...g });
const box = (l: ReturnType<typeof layoutGraph>, key: string) => l.boxes.find((b) => b.key === key)!;

describe("layoutGraph", () => {
  it("puts dependencies left and dependents right, with the arrow at the dependency", () => {
    const l = layoutGraph(graph({
      nodes: [node("vm", 0), node("host", -1), node("app", 1)],
      edges: [{ source: "vm", target: "host", type: "runs_on" }, { source: "app", target: "vm", type: "runs_on" }],
    }));
    expect(box(l, "host").x).toBeLessThan(box(l, "vm").x);
    expect(box(l, "app").x).toBeGreaterThan(box(l, "vm").x);
    expect(l.lines.map((x) => [x.from, x.to, x.arrow])).toEqual([["host", "vm", "start"], ["vm", "app", "start"]]);
    expect(box(l, "host")).toMatchObject({ via: { type: "runs_on", incoming: true } });
    expect(box(l, "app")).toMatchObject({ via: { type: "runs_on", incoming: false } });
  });

  it("draws a circular dependency as one line with two arrows", () => {
    const l = layoutGraph(graph({
      nodes: [node("a", 0), node("b", -1)],
      edges: [{ source: "a", target: "b", type: "uplink" }, { source: "b", target: "a", type: "depends_on" }],
    }));
    expect(l.lines).toHaveLength(1);
    expect(l.lines[0].arrow).toBe("both");
  });

  it("collapses long columns, problems first, and expands them", () => {
    const g = graph({
      nodes: [node("host", 0), ...Array.from({ length: 30 }, (_, i) => node(`vm${String(i).padStart(2, "0")}`, 1, i === 29 ? "crit" : "ok"))],
      edges: Array.from({ length: 30 }, (_, i) => ({ source: `vm${String(i).padStart(2, "0")}`, target: "host", type: "runs_on" })),
    });
    const l = layoutGraph(g);
    const shown = l.boxes.filter((b) => b.kind === "asset" && b.key !== "host");
    expect(shown).toHaveLength(7);
    expect(shown[0].key).toBe("vm29");
    expect(box(l, "more:1")).toMatchObject({ hidden: 23 });
    const full = layoutGraph(g, new Set([1]));
    expect(full.boxes.filter((b) => b.kind === "asset")).toHaveLength(31);
    expect(box(full, "more:1")).toMatchObject({ hidden: 0 });
  });

  it("never overlaps boxes and stays inside its size", () => {
    const l = layoutGraph(graph({
      nodes: [node("r", 0), node("d", -1), node("dd", -2), node("u1", 1), node("u2", 1), node("uu", 2)],
      edges: [
        { source: "r", target: "d", type: "runs_on" }, { source: "d", target: "dd", type: "uplink" }, { source: "u1", target: "r", type: "runs_on" },
        { source: "u2", target: "r", type: "runs_on" }, { source: "uu", target: "u2", type: "depends_on" },
      ],
      dns: Array.from({ length: 9 }, (_, i) => ({ id: String(i), name: `n${i}`, type: "A", resolve_state: null, service_state: null })),
      subnets: [{ id: "s", cidr: "10.0.0.0/24", description: "", vlan_vid: null }],
    }));
    for (const a of l.boxes) {
      expect(a.x).toBeGreaterThanOrEqual(0);
      expect(a.y).toBeGreaterThanOrEqual(0);
      expect(a.x + a.w).toBeLessThanOrEqual(l.width);
      expect(a.y + a.h).toBeLessThanOrEqual(l.height);
      for (const b of l.boxes) if (a !== b) expect(a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y).toBe(true);
    }
    expect(box(l, "net:s").y).toBeLessThan(box(l, "r").y);
    expect(box(l, "dns:0").y).toBeGreaterThan(box(l, "r").y);
  });

  it("shrinks the boxes to the available width, but keeps them readable", () => {
    const g = graph({ nodes: [node("r", 0), node("d", -1), node("dd", -2), node("u", 1), node("uu", 2)] });
    expect(layoutGraph(g).width).toBeGreaterThan(1100);
    expect(layoutGraph(g, new Set(), 1100).width).toBeLessThanOrEqual(1100);
    expect(layoutGraph(g, new Set(), 300).boxes[0].w).toBe(156);
  });

  it("copes with an asset without relations and with an empty answer", () => {
    expect(layoutGraph(graph({ nodes: [node("a", 0)] })).boxes).toHaveLength(1);
    expect(layoutGraph(graph({})).boxes).toHaveLength(0);
  });
});
