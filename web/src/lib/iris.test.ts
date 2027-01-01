import { describe, expect, it } from "vitest";
import { body, formOf, needsKey, runCounts, type IrisDefaults, type IrisSettings, type IrisStats } from "./iris";

const defaults: IrisDefaults = { asset_types: [], tags: [], type_map: {}, fallback_type: 0, min_severity: "high", max_findings: 100 };
const stored: IrisSettings = { base_url: "https://iris.example.com", verify_tls: true, ca_pem: "", has_key: true, enabled: true, interval: 3600, customer_id: 1, customer_name: "Example",
  options: { ...defaults, tags: ["prod", "dmz"], type_map: { storage: 3 }, fallback_type: 1 }, last_run_at: null, last_error: "" };

describe("iris settings", () => {
  it("asks for the key again when it would go to a new place", () => {
    const f = formOf(stored, defaults);
    expect(needsKey(f, stored)).toBe(false);
    expect(needsKey({ ...f, base_url: "https://iris.example.com/ " }, stored)).toBe(false);
    expect(needsKey({ ...f, base_url: "https://other.example.com" }, stored)).toBe(true);
    expect(needsKey({ ...f, verify_tls: false }, stored)).toBe(true);
    expect(needsKey({ ...f, ca_pem: "x" }, stored)).toBe(true);
    expect(needsKey({ ...f, ca_pem: "x", api_key: "k" }, stored)).toBe(false);
  });
  it("sends what was loaded", () => {
    const b = body({ ...formOf(stored, defaults), type_map: { storage: 3, vm: 0 } }, { version: "", customers: [{ customer_id: 1, customer_name: "Example" }], asset_types: [], warnings: [] });
    expect(b).toMatchObject({ base_url: stored.base_url, api_key: "", interval: 3600, customer_id: 1, customer_name: "Example", options: stored.options });
  });
  it("starts switched off", () => expect(formOf(null, defaults)).toMatchObject({ enabled: false, verify_tls: true, minutes: "60", max_findings: "100" }));
  it("lists only what happened", () => {
    expect(runCounts({ created: 2, updated: 0, errors: 1, unchanged: 9 } as IrisStats)).toEqual({ changed: true, counts: [["created", 2], ["errors", 1]] });
    expect(runCounts({ kept: 1, unchanged: 9 } as IrisStats)).toEqual({ changed: false, counts: [["kept", 1]] });
  });
});
