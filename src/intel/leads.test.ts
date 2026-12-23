import { describe, expect, it } from "vitest";
import { E, STORE } from "../agent/jobs/__fixtures__/world.js";
import type { CaseStatement } from "./casefile.js";
import { type Claim, checkClaim } from "./claims.js";
import { type Lead, leadBar, leadKey, leadKindOf, leadSeed, linkEarlier } from "./leads.js";

// acceptance ("Leads"): the lead bar, the closed kinds, links to earlier closed cases, and the case seed a lead
// becomes, all code.

const T5 = "2026-09-08T06:05:00.000Z";
const CLOSURE = { closure: ["user-7", "user-8", ...Object.values(E).map((e) => e.tid)] };
function stmt(claim: Claim): CaseStatement {
  const o = checkClaim(claim, CLOSURE, STORE);
  return { claim, status: o.status, proposed_by: "t4", cites: o.cites };
}
const MINTED = stmt({ t: "minted", parent: "user-7", child: E.use8.tid });
const SAME_SOURCE = stmt({ t: "same_source", a: E.mint.tid, b: E.use8.tid });
const FROM_OUTSIDE = stmt({ t: "from_outside", tid: E.mint.tid });

describe("the lead bar", () => {
  it("uses real checker output", () => {
    expect([MINTED.status, SAME_SOURCE.status]).toEqual(["confirmed", "confirmed"]);
  });

  it("needs two confirmed statements of two kinds, one not network-only, and no confirmed counter", () => {
    expect(leadBar({ statements: [MINTED], confirmed_counters: [] })).toEqual({ passed: false, why: "too_few" });
    expect(leadBar({ statements: [MINTED, MINTED], confirmed_counters: [] })).toEqual({
      passed: false,
      why: "one_kind",
    });
    const net = [SAME_SOURCE, { ...FROM_OUTSIDE, status: "confirmed" as const }];
    expect(leadBar({ statements: net, confirmed_counters: [] })).toEqual({ passed: false, why: "network_only" });
    expect(leadBar({ statements: [MINTED, SAME_SOURCE], confirmed_counters: [] })).toEqual({ passed: true });
    expect(leadBar({ statements: [MINTED, SAME_SOURCE], confirmed_counters: ["did"] })).toEqual({
      passed: false,
      why: "refuted",
    });
    // A statement no checker confirmed never counts.
    const rejected = { ...SAME_SOURCE, status: "rejected" as const };
    expect(leadBar({ statements: [MINTED, rejected], confirmed_counters: [] }).passed).toBe(false);
  });
});

describe("the lead's kind", () => {
  it("is the most specific closed kind the confirmed claims name, else the oddity's", () => {
    expect(leadKindOf(["minted", "replicates"], [])).toBe("replication");
    expect(leadKindOf(["minted", "same_source"], [])).toBe("persistence");
    expect(leadKindOf(["same_source", "from_outside"], ["breadth_burst"])).toBe("enumeration");
    expect(leadKindOf(["same_source"], [])).toBe("credential_misuse");
  });
});

describe("links to earlier cases", () => {
  const earlier = [
    { case_id: "a".repeat(64), lineage_keys: ["credential_lineage:1"], tooling: [], outcome: "closed" },
    { case_id: "b".repeat(64), lineage_keys: [], tooling: ["f00d"], outcome: "closed" },
    { case_id: "c".repeat(64), lineage_keys: ["credential_lineage:1"], tooling: [], outcome: "active_attack" },
  ];
  it("links a closed case sharing a lineage key or a tooling fingerprint, never an open one", () => {
    expect(linkEarlier({ lineage_keys: ["credential_lineage:1"], tooling: ["f00d"] }, earlier)).toEqual([
      "a".repeat(64),
      "b".repeat(64),
    ]);
    expect(linkEarlier({ lineage_keys: ["credential_lineage:2"], tooling: [] }, earlier)).toEqual([]);
  });
});

describe("the case seed a lead becomes", () => {
  const lead: Lead = {
    key: leadKey("lineage-1"),
    kind: "persistence",
    lineage_keys: ["credential_lineage:5"],
    principals: [],
    refs: [E.mint.tid, E.use8.tid, "t/00000000-0000-4000-8000-000000009999"],
    claim_kinds: ["minted", "same_source"],
    statements: 2,
    linked: [],
    last_at: T5,
  };
  it("makes an advisory seed over the events this run's store holds, with this run's handles", () => {
    const seed = leadSeed(lead, STORE);
    expect(seed?.trigger).toBe("hunt");
    expect(seed?.planner_eligible).toBe(false);
    expect(seed?.case_id).toMatch(/^[0-9a-f]{64}$/);
    expect(seed?.case_id).not.toBe(lead.key);
    expect(seed?.seed_refs).toEqual([E.mint.tid, E.use8.tid]);
    expect(seed?.seed_handles).toEqual(["user-7", "user-8"]);
    expect(seed?.seed_findings).toEqual([]);
  });
  it("is nothing when the store holds none of its events", () => {
    expect(leadSeed({ ...lead, refs: ["t/00000000-0000-4000-8000-000000009999"] }, STORE)).toBeNull();
  });
});
