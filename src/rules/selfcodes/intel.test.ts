import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ADVISORY_CODES, INTEL_CODES } from "./intel.js";

// the advisory feed's self codes, each in never-quiet.json, banded as the design says so that a keeper's own choice
// never raises one.

const neverQuiet = JSON.parse(
  readFileSync(new URL("../../authority/kernel/data/never-quiet.json", import.meta.url), "utf8"),
) as { self_codes: string[] };

describe("the advisory feed's self codes", () => {
  it("are registered with the design's bands", () => {
    const bands = Object.fromEntries(ADVISORY_CODES.map((c) => [c, INTEL_CODES[c].band]));
    expect(bands).toEqual({
      ADVISORIES_STALE: ["info", "high"],
      ADVISORIES_REJECTED: ["high", "high"],
      ADVISORIES_SPLIT_VIEW: ["high", "high"],
      ADVISORIES_DIFF_HELD: ["medium", "medium"],
      ADVISORIES_FEED_KEY_DISTRUSTED: ["high", "high"],
      ADVISORIES_SURGE: ["high", "high"],
    });
  });

  it("are exactly the ADVISORIES_ codes in never-quiet.json, which stays sorted", () => {
    expect(neverQuiet.self_codes.filter((c) => c.startsWith("ADVISORIES_")).sort()).toEqual([...ADVISORY_CODES].sort());
    const intelAdvisory = Object.keys(INTEL_CODES).filter((c) => c.startsWith("ADVISORIES_"));
    expect(intelAdvisory.sort()).toEqual([...ADVISORY_CODES].sort());
    expect([...neverQuiet.self_codes].sort()).toEqual(neverQuiet.self_codes);
  });
});

// 7: Warden's own vulnerabilities.
describe("SELF_VULNERABLE", () => {
  it("is registered high to critical, is never quiet, and names its runbook and channel", () => {
    expect(INTEL_CODES.SELF_VULNERABLE).toEqual({
      band: ["high", "critical"],
      degrades: true,
      title: "This Warden release has a known vulnerability",
      runbook: "R-01",
      channel: "page",
    });
    expect(neverQuiet.self_codes).toContain("SELF_VULNERABLE");
    expect([...neverQuiet.self_codes].sort()).toEqual(neverQuiet.self_codes);
  });
});
