import { describe, expect, it } from "vitest";
import type { OddityRow } from "../../intel/oddities.js";
import { log2Bucket } from "../../llm/project.js";
import { callIdOf } from "../../model/__fixtures__/call-id.js";
import { LeadRecord } from "../../model/agents-result.js";
import { type KeyedHash, sha256Hex } from "../../model/primitives.js";
import type { PriorAgents } from "../../run/agents/result.js";
import { decideCases } from "../../run/steps/cases.js";
import { advisorySeeds, runSeeds } from "../../run/steps/common.js";
import { runPhaseA } from "../../run/steps/investigate.js";
import { E, LOCK, STORE, scriptedRun, T, table } from "./__fixtures__/world.js";
import { type HuntDeps, huntRow, rowIdentity } from "./hunt.js";

// acceptance: HUNT on the hunt role over one oddity row; claims become a lead only past the lead bar, the refuter's one
// turn can demote it only through a counter a checker confirms, earlier closed cases are linked, and the lead keeps
// stable ids only.

const HUNT = callIdOf(LOCK, "hunt");
const ROW: OddityRow = {
  lineage: "lineage-1",
  principal: "user-7" as OddityRow["principal"],
  kinds: ["mint_fanout"],
  refs: [E.mint.tid, E.use8.tid],
  jewel_reach: 0,
  tier: "unknown",
  depth: 1,
  calls: log2Bucket(2),
  first_at: T(0) as OddityRow["first_at"],
  last_at: T(5) as OddityRow["last_at"],
};
const MINTED = { t: "minted", parent: "user-7", child: E.use8.tid };
const SAME_SOURCE = { t: "same_source", a: E.mint.tid, b: E.use8.tid };
const claim = (claims: unknown[], done = true) => ({ queries: [], reads: [], claims, done });

function deps(turns: unknown[], over: Partial<HuntDeps> = {}) {
  const { run, router, sent } = scriptedRun(turns);
  const d: HuntDeps = {
    run,
    router,
    store: STORE,
    table: table(),
    principals: 4,
    rng: () => 0.5,
    model: { model: HUNT, mode: "tool" },
    tools: () => ({ query: async () => ({ ok: false }), read: async () => ({ ok: false }) }),
    refuter: { converse: async () => ({ counter: [] }) },
    earlier: [],
    keyOf: (h) => (h === "user-7" ? ("7".repeat(32) as KeyedHash) : undefined),
    ...over,
  };
  return { d, sent, run };
}

describe("HUNT", () => {
  it("turns two confirmed claims of two kinds into a lead of a closed kind, with stable ids only", async () => {
    const { d, sent, run } = deps([claim([MINTED, SAME_SOURCE], false), claim([])]);
    const out = await huntRow(ROW, d);
    expect(sent.every((m) => m === HUNT)).toBe(true);
    expect(out.bar).toEqual({ passed: true });
    expect(out.lead?.kind).toBe("persistence");
    expect(out.lead?.claim_kinds).toEqual(["minted", "same_source"]);
    expect(out.lead?.principals).toEqual(["7".repeat(32)]);
    expect(JSON.stringify(out.lead)).not.toMatch(/user-\d/);
    expect(out.lead?.refs).toEqual(expect.arrayContaining([E.mint.tid, E.use8.tid]));
    expect(run.block().jobs).toEqual([{ job: "hunt", items: 1, turns: 2 }]);
  });

  it("keeps a lead under the bar out of sight: one kind, or claims the checker refuses", async () => {
    const one = await huntRow(ROW, deps([claim([MINTED])]).d);
    expect(one.lead).toBeNull();
    expect(one.bar).toEqual({ passed: false, why: "too_few" });
    const refused = await huntRow(ROW, deps([claim([{ t: "minted", parent: "user-8", child: E.mint.tid }])]).d);
    expect(refused.lead).toBeNull();
    expect(refused.confirmed).toBe(0);
  });

  it("demotes the lead when the refuter's counter is confirmed by code, and only then", async () => {
    const counterOk = { converse: async () => ({ counter: [{ claim: SAME_SOURCE }] }) };
    const demoted = await huntRow(
      ROW,
      deps([claim([MINTED, SAME_SOURCE], false), claim([])], { refuter: counterOk }).d,
    );
    expect(demoted.lead).toBeNull();
    expect(demoted.bar).toEqual({ passed: false, why: "refuted" });
    const counterBad = {
      converse: async () => ({ counter: [{ claim: { t: "minted", parent: "user-8", child: E.mint.tid } }] }),
    };
    const stands = await huntRow(
      ROW,
      deps([claim([MINTED, SAME_SOURCE], false), claim([])], { refuter: counterBad }).d,
    );
    expect(stands.lead).not.toBeNull();
  });

  it("lets the lead stand, and says so, when the refuter cannot answer", async () => {
    const none = await huntRow(ROW, deps([claim([MINTED, SAME_SOURCE], false), claim([])], { refuter: null }).d);
    expect(none.lead).not.toBeNull();
    expect(none.refuter_off).toBe(true);
    const junk = await huntRow(
      ROW,
      deps([claim([MINTED, SAME_SOURCE], false), claim([])], { refuter: { converse: async () => "free text" } }).d,
    );
    expect(junk.lead).not.toBeNull();
    expect(junk.refuter_off).toBe(true);
  });

  it("links an earlier closed case with the same lineage key or tooling fingerprint", async () => {
    const id = rowIdentity(ROW, STORE);
    expect(id.lineage_keys.length).toBeGreaterThan(0);
    const earlier = [
      { case_id: "e".repeat(64), lineage_keys: [id.lineage_keys[0] as string], tooling: [], outcome: "closed" },
      { case_id: "f".repeat(64), lineage_keys: [], tooling: [sha256Hex("nothing")], outcome: "closed" },
    ];
    const out = await huntRow(ROW, deps([claim([MINTED, SAME_SOURCE], false), claim([])], { earlier }).d);
    expect(out.lead?.linked).toEqual(["e".repeat(64)]);
  });

  it("makes no call without a hunt model", async () => {
    const { d, sent } = deps([claim([MINTED, SAME_SOURCE])], { model: null });
    expect((await huntRow(ROW, d)).lead).toBeNull();
    expect(sent).toEqual([]);
  });
});

describe("a lead past the bar is the next tick's suspected hunt case", () => {
  it("is seeded beside the findings' seeds, investigated by phase A and decided by the cases step's code", async () => {
    const out = await huntRow(ROW, deps([claim([MINTED, SAME_SOURCE], false), claim([])]).d);
    const lead = LeadRecord.parse(out.lead);
    const prior = { kind: "ok", result: { leads: [lead] } } as unknown as PriorAgents;
    const seeds = advisorySeeds(STORE, prior);
    const hunt = seeds.cases.filter((x) => x.trigger === "hunt");
    expect(hunt).toHaveLength(1);
    expect(hunt[0]?.case_id).not.toBe(lead.key);
    // The same lead twice seeds one case; a run with no record seeds none.
    expect(runSeeds(STORE, []).cases.some((x) => x.trigger === "hunt")).toBe(false);
    const phaseA = runPhaseA({ store: STORE, seeds, now: () => 0 });
    const decided = decideCases({
      store: STORE,
      seeds: seeds.cases,
      investigations: phaseA.cases,
      prior: [],
      decisions: [],
      sources: [],
      tick_ms: 900_000,
      exact: {},
      protected_arns: [],
    });
    const huntCase = decided.cases.find((r) => r.case.case_id === hunt[0]?.case_id);
    expect(huntCase?.case.origin).toBe("model-found");
    expect(huntCase?.plan_request).toBeNull();
    expect(decided.notices).toEqual([]);
    expect(["suspected", "active_attack"]).toContain(huntCase?.case.status);
  });
});
