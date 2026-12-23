import { describe, expect, it } from "vitest";
import { compareRank, NO_RANK, rankOf, rankRows } from "./harden-rank.js";

// acceptance: HARDEN's rows rank by code, never by the agent: blast radius, then exposure, then exploit evidence, then
// age.

const f = (id: string, over: { internet?: boolean; external?: boolean; first_seen?: string } = {}) => ({
  finding_id: id as `f/${string}`,
  exposure: { internet: over.internet ?? false, external_principal: over.external ?? false },
  first_seen: over.first_seen ?? "2026-09-01T00:00:00Z",
});

describe("HARDEN's rank", () => {
  it("is a row's members' strongest on each key", () => {
    const r = rankOf([f("f/a", { external: true, first_seen: "2026-08-01T00:00:00Z" }), f("f/b", { internet: true })], {
      jewels: { "f/b": 3 },
      exploited: ["f/a"],
    });
    expect(r).toEqual({
      jewels: 3,
      internet: true,
      external_principal: true,
      exploit: true,
      oldest: "2026-08-01T00:00:00Z",
    });
    expect(rankOf([], { exploited: [] })).toEqual(NO_RANK);
  });

  it("orders by jewels, then internet, then an external principal, then exploit evidence, then age, then id", () => {
    const base = { jewels: 0, internet: false, external_principal: false, exploit: false, oldest: "2026-09-01" };
    const rows = [
      { id: "old", rank: { ...base, oldest: "2026-01-01" } },
      { id: "exploit", rank: { ...base, exploit: true } },
      { id: "external", rank: { ...base, external_principal: true } },
      { id: "internet", rank: { ...base, internet: true } },
      { id: "jewel", rank: { ...base, jewels: 1 } },
      { id: "b", rank: base },
      { id: "a", rank: base },
      { id: "none", rank: NO_RANK },
    ];
    expect(rankRows(rows).map((r) => r.id)).toEqual([
      "jewel",
      "internet",
      "external",
      "exploit",
      "old",
      "a",
      "b",
      "none",
    ]);
    expect(rows[0]?.id).toBe("old");
    expect(compareRank(base, base, "x", "x")).toBe(0);
  });
});
