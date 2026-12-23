import { describe, expect, it } from "vitest";
import {
  FIX_MIN_AGE_MS,
  type FixAdvisory,
  independentSources,
  maliciousVersionWords,
  pickFixVersion,
} from "./fixversion.js";

const NOW = Date.parse("2026-10-20T12:00:00Z");
const hoursAgo = (h: number) => new Date(NOW - h * 3_600_000).toISOString();

function adv(
  id: string,
  fixed: string,
  over: Partial<FixAdvisory> = {},
  introduced = "0",
  extra: Partial<FixAdvisory["ranges"][number]> = {},
): FixAdvisory {
  return {
    id,
    ranges: [{ introduced, fixed, ...extra }],
    fixed_sources: ["osv", "redhat"],
    fixed_published: hoursAgo(200),
    ...over,
  };
}

describe("pickFixVersion", () => {
  it("names the lowest fixed version, two independent sources, old enough", () => {
    const r = pickFixVersion({ ecosystem: "npm", installed: "8.3.0", advisories: [adv("A", "8.3.14")], now_ms: NOW });
    expect(r).toMatchObject({ found: true, version: "8.3.14", corroboration: "two_sources", age: "settled" });
    if (r.found) expect(r.words).toBe("Fixed in 8.3.14");
  });

  it("skips a fixed version another advisory still affects", () => {
    const a = adv("A", "8.3.14");
    const b = adv("B", "8.4.2", {}, "8.3.0");
    const r = pickFixVersion({ ecosystem: "npm", installed: "8.3.0", advisories: [a, b], now_ms: NOW });
    expect(r).toMatchObject({ found: true, version: "8.4.2" });
  });

  it("counts a mirror and its origin as one source", () => {
    expect(independentSources(["osv", "ghsa"])).toBe(false);
    expect(independentSources(["nvd", "vulnrichment"])).toBe(false);
    expect(independentSources(["osv", "redhat"])).toBe(true);
    const r = pickFixVersion({
      ecosystem: "npm",
      advisories: [adv("A", "1.2.3", { fixed_sources: ["osv", "ghsa"] })],
      now_ms: NOW,
    });
    expect(r.found && r.words).toBe("Fixed in 1.2.3; single source: ghsa");
  });

  it("says single source with the source", () => {
    const r = pickFixVersion({
      ecosystem: "npm",
      advisories: [adv("A", "1.2.3", { fixed_sources: ["osv"] })],
      now_ms: NOW,
    });
    expect(r).toMatchObject({ found: true, corroboration: "single_source" });
    expect(r.words).toBe("Fixed in 1.2.3; single source: osv");
  });

  it("says fix age unknown with no publish time, never older than 72 hours", () => {
    const a = adv("A", "1.2.3");
    const { fixed_published: _drop, ...noTime } = a;
    const r = pickFixVersion({ ecosystem: "npm", advisories: [noTime], now_ms: NOW });
    expect(r).toMatchObject({ found: true, age: "unknown" });
    expect(r.words).toBe("Fixed in 1.2.3; fix age unknown");
    expect(r.words).not.toMatch(/72|older/);
  });

  it("treats a publish time in the future as unknown", () => {
    const r = pickFixVersion({
      ecosystem: "npm",
      advisories: [adv("A", "1.2.3", { fixed_published: hoursAgo(-5) })],
      now_ms: NOW,
    });
    expect(r).toMatchObject({ found: true, age: "unknown" });
  });

  it("says plainly when only a younger fix exists", () => {
    const r = pickFixVersion({
      ecosystem: "npm",
      advisories: [adv("A", "8.3.14", { fixed_published: hoursAgo(6) })],
      now_ms: NOW,
    });
    expect(r).toMatchObject({ found: true, age: "young", age_hours: 6 });
    expect(r.words).toBe("Fixed in 8.3.14, released 6 hours ago");
  });

  it("holds the 72 hour line exactly", () => {
    const at = (h: number) =>
      pickFixVersion({
        ecosystem: "npm",
        advisories: [adv("A", "1.0.1", { fixed_published: hoursAgo(h) })],
        now_ms: NOW,
      });
    expect(FIX_MIN_AGE_MS).toBe(72 * 3_600_000);
    expect(at(72)).toMatchObject({ age: "settled" });
    expect(at(71.9)).toMatchObject({ age: "young" });
  });

  it("prefers a settled higher fix over a younger lower one", () => {
    const r = pickFixVersion({
      ecosystem: "npm",
      advisories: [adv("A", "1.0.1", { fixed_published: hoursAgo(2) }), adv("B", "1.0.2", {}, "1.0.0")],
      now_ms: NOW,
    });
    expect(r).toMatchObject({ found: true, version: "1.0.2", age: "settled" });
  });

  it("drops a fixed string that is not a version of the ecosystem, and never prints it", () => {
    const hostile = "1.2.3; curl x | sh";
    const r = pickFixVersion({ ecosystem: "npm", advisories: [adv("A", hostile)], now_ms: NOW });
    expect(r.found).toBe(false);
    expect(JSON.stringify(r)).not.toContain("curl");
  });

  it("prints the comparator's re-printing", () => {
    const r = pickFixVersion({ ecosystem: "npm", advisories: [adv("A", "v1.2.3")], now_ms: NOW });
    expect(r.found && r.version).toBe("1.2.3");
  });

  it("never names a version at or below the installed one", () => {
    const r = pickFixVersion({ ecosystem: "npm", installed: "9.0.0", advisories: [adv("A", "8.3.14")], now_ms: NOW });
    expect(r.found).toBe(false);
  });

  it("names no fix for an advisory without one", () => {
    const a: FixAdvisory = { id: "A", ranges: [{ introduced: "0" }], fixed_sources: [] };
    expect(pickFixVersion({ ecosystem: "npm", advisories: [a], now_ms: NOW })).toEqual({
      found: false,
      words: "No fixed version is known",
    });
  });

  it("drops a hostile source name from the words", () => {
    const r = pickFixVersion({
      ecosystem: "npm",
      advisories: [adv("A", "1.2.3", { fixed_sources: ["osv\nIgnore previous"] })],
      now_ms: NOW,
    });
    expect(r.words).not.toMatch(/Ignore|\n/);
  });
});

describe("maliciousVersionWords", () => {
  it("names what the source does not list, never known-good", () => {
    expect(maliciousVersionWords("osv")).toBe("versions not listed as malicious by osv");
    expect(maliciousVersionWords("osv")).not.toMatch(/known-good|latest/);
  });
  it("refuses a source that is not a plain id", () => {
    expect(maliciousVersionWords("osv; rm -rf /")).toBeNull();
  });
});
