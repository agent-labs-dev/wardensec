import { describe, expect, it } from "vitest";
import { type AddedMatch, measureSurge, SURGE_LIMITS } from "./surge.js";

// what a newly accepted head adds on this estate, after matching and ranking.

const HEAD = { seq: 120, sha256: "f".repeat(64) };
const add = (n: number, p: Partial<AddedMatch> = {}, from = 0): AddedMatch[] =>
  Array.from({ length: n }, (_, i) => ({
    resource: `r${from + i}`,
    advisory: "CVE-2026-1000",
    severity: "medium",
    kind: "vuln",
    curated_active: false,
    ...p,
  }));

describe("surge measurement", () => {
  it("a head adding 25 new high or critical findings is not a surge; 26 is", () => {
    expect(measureSurge({ head: HEAD, added: add(25, { severity: "high" }), running: 10_000 }).surge).toBe(false);
    const s = measureSurge({ head: HEAD, added: add(26, { severity: "critical" }), running: 10_000 });
    expect(s).toMatchObject({ surge: true, reasons: ["high_or_critical"] });
    expect(s.notice).toEqual({
      code: "ADVISORIES_SURGE",
      seq: 120,
      high_or_critical: 26,
      resources: 26,
      running: 10_000,
      malicious_or_curated_max: 0,
    });
  });

  it("new matches on more than 10% of running resources", () => {
    expect(measureSurge({ head: HEAD, added: add(10), running: 100 }).surge).toBe(false);
    expect(measureSurge({ head: HEAD, added: add(11), running: 100 }).reasons).toEqual(["running_share"]);
    // One resource matched by many records counts once.
    const many = Array.from(
      { length: 50 },
      (_, i) => ({ ...add(1)[0], advisory: `CVE-2026-${2000 + i}` }) as AddedMatch,
    );
    expect(measureSurge({ head: HEAD, added: many, running: 5 }).reasons).toEqual(["running_share"]);
    expect(measureSurge({ head: HEAD, added: many, running: 10 }).surge).toBe(false);
  });

  it("a malicious or curated-active record matching more than 20 resources", () => {
    expect(measureSurge({ head: HEAD, added: add(20, { kind: "malicious" }), running: 100_000 }).surge).toBe(false);
    expect(measureSurge({ head: HEAD, added: add(21, { kind: "malicious" }), running: 100_000 }).reasons).toEqual([
      "malicious_or_curated_spread",
    ]);
    expect(measureSurge({ head: HEAD, added: add(21, { curated_active: true }), running: 100_000 }).reasons).toEqual([
      "malicious_or_curated_spread",
    ]);
    // Spread is per record, not summed across records.
    const two = [
      ...add(15, { kind: "malicious", advisory: "MAL-2026-0001" }),
      ...add(15, { kind: "malicious", advisory: "MAL-2026-0002" }, 15),
    ];
    expect(measureSurge({ head: HEAD, added: two, running: 100_000 }).surge).toBe(false);
  });

  it("an estate with nothing running never divides by zero, and the limits are the design's", () => {
    expect(measureSurge({ head: HEAD, added: [], running: 0 }).surge).toBe(false);
    expect(SURGE_LIMITS).toEqual({ high_or_critical: 25, running_share: 0.1, malicious_or_curated: 20 });
  });
});
