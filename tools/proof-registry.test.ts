import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { expectTable, loadPack } from "../src/proof/catalog.js";
import { buildRegistry, expectFile, generated, REGISTRY_FILE, registryText } from "./proof-registry.js";

// The registry the catalogue's claims are checked against is the build's own, regenerated from the rules, the Defend
// act table and techniques.json; the expect table each pack ships is generated from the pack. Both are goldens: a
// change to a rule, an act or a pack without the regenerated file fails here.

describe("tools/proof-registry", () => {
  it("holds the registry the build makes, unchanged", () => {
    expect(readFileSync(REGISTRY_FILE, "utf8")).toBe(registryText(buildRegistry()));
  });

  it("holds the core pack's expect table, unchanged (the golden)", () => {
    expect(readFileSync(expectFile("core"), "utf8")).toBe(expectTable(loadPack().pack));
    for (const g of generated()) expect(readFileSync(g.file, "utf8"), g.file).toBe(g.text);
  });

  it("puts one row per chain, with live and analysis steps counted and the goal's mode named", () => {
    const { pack } = loadPack();
    const table = expectTable(pack);
    const rows = table.split("\n").filter((l) => /^\| [SB]-/.test(l));
    expect(rows).toHaveLength(pack.scenarios.length);
    expect(table).toContain("| S-20 | scripted | F2 | The trail Warden reads is stopped | 0 / 1 | analysis |");
    expect(table).toContain(
      "| S-07 | scripted | F2 | New user, admin-shaped policy attached within fifteen minutes | 2 / 0 | live on flag admin-policy |",
    );
  });

  it("reads cadence and self-play status from techniques.json, and every Defend act", () => {
    const reg = buildRegistry(
      JSON.stringify({ techniques: [{ technique: "x", rules: ["V-003"], cadence: "hourly", status: "detected" }] }),
    );
    expect(reg.rules.find((r) => r.id === "V-003")?.cadence).toBe("hourly");
    expect(reg.rules.find((r) => r.id === "V-004")?.cadence).toBeNull();
    expect(reg.acts.map((a) => a.id)).toContain("aws.iam.role.fence");
  });
});
