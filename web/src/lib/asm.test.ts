import { describe, expect, it } from "vitest";
import { daysUntil, isOpenEvent, markOf, type ASMTarget } from "./asm";

const mark = (kind: ASMTarget["kind"], value: string, excluded = false) => ({ id: value, kind, value, excluded }) as ASMTarget;

describe("markOf", () => {
  const marks = [mark("wildcard", "*.example.com"), mark("dns", "app.example.com"), mark("dns", "old.example.com", true), mark("ip", "192.0.2.9"), mark("prefix", "10.0.4.0/22"),
    mark("prefix", "10.0.5.0/24", true)];
  it("prefers the exact mark, then wildcards and subnets", () => {
    expect(markOf(marks, "App.example.com.")?.id).toBe("app.example.com");
    expect(markOf(marks, "a.b.example.com")?.id).toBe("*.example.com");
    expect(markOf(marks, "192.0.2.9")?.id).toBe("192.0.2.9");
    expect(markOf(marks, "10.0.7.255")?.id).toBe("10.0.4.0/22");
  });
  it("lets exclusions win", () => {
    expect(markOf(marks, "old.example.com")?.excluded).toBe(true);
    expect(markOf(marks, "10.0.5.1")?.excluded).toBe(true);
  });
  it("does not match neighbours", () => {
    for (const v of ["example.com", "badexample.com", "10.0.8.0", "10.0.3.255", "2001:db8::1", ""]) expect(markOf(marks, v)).toBeUndefined();
    expect(markOf(undefined, "app.example.com")).toBeUndefined();
  });
});

it("only counts unhandled changes as open", () => {
  const e = { code: "asm_port_new", severity: "warn" as const, resolved_at: null, done_at: null };
  expect(isOpenEvent(e)).toBe(true);
  expect(isOpenEvent({ ...e, done_at: "2026-01-01" })).toBe(false);
  expect(isOpenEvent({ ...e, resolved_at: "2026-01-01" })).toBe(false);
  expect(isOpenEvent({ ...e, severity: "info" })).toBe(false);
  expect(isOpenEvent({ ...e, code: "asm_version" })).toBe(false);
});

it("counts days until expiry", () => {
  const now = Date.parse("2026-12-15T12:00:00Z");
  expect(daysUntil("2026-12-29T12:00:00Z", now)).toBe(14);
  expect(daysUntil("2026-12-15T11:00:00Z", now)).toBe(-1);
});
