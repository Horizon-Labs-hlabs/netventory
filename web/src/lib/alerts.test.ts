import { describe, expect, it } from "vitest";
import { alertEventId, alertItemLink, openAlerts } from "./alerts";

describe("alertItemLink", () => {
  it("leads to the page of the entry", () => {
    expect(alertItemLink("no_owner", { id: "a1", label: "srv" })).toBe("/assets/a1");
    expect(alertItemLink("prefix_full", { id: "p1", label: "10.0.0.0/24" })).toBe("/ipam/prefixes/p1");
    expect(alertItemLink("connector_error", { id: "c1", label: "Proxmox" })).toBe("/sources/c1");
  });
  it("does not mistake a DNS record id for an asset id", () => {
    expect(alertItemLink("dns_problem", { id: "d1", label: "www.example.com" })).toBe("/dns?q=www.example.com");
  });
  it("finds addresses by value and has no link without id", () => {
    expect(alertItemLink("ip_orphan", { id: "", label: "2001:db8::1" })).toBe("/ipam/addresses?q=2001%3Adb8%3A%3A1");
    expect(alertItemLink("agent_disconnected", { id: "", label: "host" })).toBeNull();
  });
});

describe("openAlerts", () => {
  it("counts critical entries and warnings only", () => {
    expect(openAlerts([{ severity: "crit", count: 2 }, { severity: "warn", count: 3 }, { severity: "info", count: 90 }])).toBe(5);
    expect(openAlerts(undefined)).toBe(0);
  });
});

describe("attack surface alerts", () => {
  it("lead to the host, whatever else the id holds", () => {
    expect(alertItemLink("asm_port_new", { id: "h1:42", label: "x" })).toBe("/asm/hosts/h1");
    expect(alertItemLink("asm_vuln", { id: "h1", label: "x" })).toBe("/asm/hosts/h1");
    expect(alertItemLink("asm_not_covered", { id: "t1", label: "x" })).toBe("/asm?tab=targets");
    expect(alertItemLink("asm_stale", { id: "c1", label: "x" })).toBe("/sources/c1");
  });
  it("close changes by event, everything else by ignoring", () => {
    expect(alertEventId("asm_port_new", { id: "h1:42" })).toBe("42");
    expect(alertEventId("asm_vuln", { id: "h1" })).toBeNull();
    expect(alertEventId("dns_problem", { id: "a:b" })).toBeNull();
  });
});
