import { describe, expect, it } from "vitest";
import type { AdoptionView } from "../authority/kernel/fold.js";
import { TRUST_PATH_FILES } from "../release/files.js";
import { BUILT_IN, Bucket, DAY, indexText, stock, release as stockedRelease, T0 } from "./__fixtures__/stocked.js";
import { GATE_CODES, GateResponse, refused } from "./api.js";
import { type ConsentInput, decideConsent, type ReleaseFacts } from "./apply/consent.js";
import { valueSha256 } from "./apply/params.js";
import {
  bindingAdoption,
  candidateAllowed,
  freshnessClock,
  judgeRollback,
  loadForPlan,
  ROLLBACK_CODES,
} from "./apply/rollback.js";

// Rollback floors, freshness and channel. Only an effectively adopted release's floor binds a rollback; an unadopted
// running release's floor is shown, not enforced. A `below_floor` adoption passes the adopted floor and nothing else
// (not the index minimum, not the schema rule), and an adoption below the floor without it is void for the gate. For
// every store `target.reads_min <= binding.writes <= target.writes` (ROLLBACK_SCHEMA). A move asks the index to be
// fresh by AWS's clock (the STS reply's Date), a refresh does not. A candidate is planned only when AllowCandidate is
// signed true.

const h = (c: string) => c.repeat(64);
const [V3, V4, V5, V7] = [h("3"), h("4"), h("5"), h("7")];
const ONE = { authority: 1, config: 1, ledger: 1, state: 1 };

function facts(sha: string, seq: number, over: Partial<ReleaseFacts> = {}): ReleaseFacts {
  return {
    release_sha256: sha,
    version: `1.${seq}.0`,
    seq,
    rollback_floor: 1,
    files: new Map([...TRUST_PATH_FILES.map((f) => [f, h("1")] as [string, string]), ["wardensec-hub.yaml", h("2")]]),
    schema: ONE,
    reads_min: ONE,
    ...over,
  };
}

let pos = 0;
function adoption(sha: string, rseq: number, lane: "active" | "effective", over: Partial<AdoptionView> = {}) {
  const seq = over.seq ?? pos++;
  return {
    body_sha256: seq === 0 ? null : h("e"),
    seq,
    version: `1.${rseq}.0`,
    release_sha256: sha,
    release_seq: seq === 0 ? null : rseq,
    rollback: false,
    below_floor: false,
    lane,
    active_ms: 0,
    effective_at: lane === "effective" ? 0 : null,
    ...over,
  } satisfies AdoptionView;
}

const loaded =
  (...rs: ReleaseFacts[]) =>
  (sha: string) =>
    rs.find((r) => r.release_sha256 === sha) ?? null;

function consent(over: Partial<ConsentInput> & Pick<ConsentInput, "target" | "adopted" | "adoptions">): ConsentInput {
  return {
    mode: "signed",
    plan: { kind: "stack", stack: "hub" },
    vouched: () => true,
    index_minimum: 1,
    derived: { widens: false, declared_agrees: true },
    param_new: [],
    defend_enabled: false,
    defend_licensed: false,
    facts: () => null,
    running: over.adopted === null ? [] : [over.adopted],
    ...over,
  };
}

describe("D-G12 rollback floors", () => {
  it("an unadopted running release's floor does not bind: it is shown", () => {
    const v4 = facts(V4, 4);
    const v5 = facts(V5, 5);
    const v7 = facts(V7, 7, { rollback_floor: 7 }); // running in the active lane only
    const j = judgeRollback({ target: v4, binding: v5, index_minimum: 1, below_floor: false, running: v7 });
    expect(j.issues).toEqual([]);
    expect(j.shown).toEqual(["1.7.0 sets floor 7; it is not effectively adopted, so it does not bind"]);
    // Through consent: the active-only adoption of v7 does not count, so v5 binds and a rollback to v4 runs.
    const adoptions = [adoption(V4, 4, "effective", { seq: 0 }), adoption(V5, 5, "effective", { seq: 1 })];
    adoptions.push(adoption(V7, 7, "active", { seq: 2 }));
    const walk = bindingAdoption(adoptions, () => true, loaded(v4, v5, v7));
    expect(walk.ok && walk.binding?.facts.release_sha256).toBe(V5);
    const r = decideConsent(consent({ target: v4, adopted: v5, adoptions, facts: loaded(v4, v5, v7) }));
    expect(r).toMatchObject({ ok: true, lane: "rollback", executable: true, needs: [] });
  });

  it("an adopted floor binds, naming the release that raised it", () => {
    const v4 = facts(V4, 4);
    const v5 = facts(V5, 5, { rollback_floor: 5 });
    const j = judgeRollback({ target: v4, binding: v5, index_minimum: 1, below_floor: false });
    expect(j.issues).toEqual([
      {
        code: "ROLLBACK_BELOW_FLOOR",
        detail: "1.4.0 is seq 4, below floor 5 raised by 1.5.0; approvers may adopt it with below_floor",
      },
    ]);
    expect(j.below_floor_fixes).toBe(true);
    const adoptions = [adoption(V4, 4, "effective", { seq: 0 }), adoption(V5, 5, "effective", { seq: 1 })];
    const r = decideConsent(consent({ target: v4, adopted: v5, adoptions, facts: loaded(v4, v5) }));
    expect(r).toMatchObject({ ok: true, executable: false, needs: ["adoption.effective"] });
    expect(r.ok && r.blockers.map((b) => b.code)).toEqual(["ROLLBACK_BELOW_FLOOR", "GATE_NEEDS_ADOPTION"]);
    // An effective rollback adoption WITHOUT below_floor is void for the gate: v5 still binds, the plan still waits.
    const plain = [...adoptions, adoption(V4, 4, "effective", { seq: 2, rollback: true })];
    const walk = bindingAdoption(plain, () => true, loaded(v4, v5));
    expect(walk).toMatchObject({ ok: true, void: [{ issues: [{ code: "ROLLBACK_BELOW_FLOOR" }] }] });
    expect(walk.ok && walk.binding?.facts.release_sha256).toBe(V5);
    expect(decideConsent(consent({ target: v4, adopted: v5, adoptions: plain, facts: loaded(v4, v5) }))).toMatchObject({
      executable: false,
      blockers: [{ code: "ROLLBACK_BELOW_FLOOR" }, { code: "GATE_NEEDS_ADOPTION" }],
    });
    // The gate that loaded v4 as adopted over that void adoption is not trusted: it does not match the walk.
    expect(decideConsent(consent({ target: v4, adopted: v4, adoptions: plain, facts: loaded(v4, v5) }))).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED" }],
    });
  });

  it("a below_floor adoption passes the adopted floor, and nothing else", () => {
    const v4 = facts(V4, 4);
    const v5 = facts(V5, 5, { rollback_floor: 5 });
    expect(judgeRollback({ target: v4, binding: v5, index_minimum: 1, below_floor: true }).issues).toEqual([]);
    const adoptions = [
      adoption(V4, 4, "effective", { seq: 0 }),
      adoption(V5, 5, "effective", { seq: 1 }),
      adoption(V4, 4, "effective", { seq: 2, rollback: true, below_floor: true }),
    ];
    const walk = bindingAdoption(adoptions, () => true, loaded(v4, v5));
    expect(walk).toMatchObject({ ok: true, void: [] });
    expect(walk.ok && walk.binding?.adoption.seq).toBe(2);
    expect(decideConsent(consent({ target: v4, adopted: v4, adoptions, facts: loaded(v4, v5) }))).toMatchObject({
      ok: true,
      lane: "adopted",
      executable: true,
    });
    // Not the index minimum: only a root reset line moves it. Refused, not waiting for a record.
    const minimum = judgeRollback({ target: v4, binding: v5, index_minimum: 5, below_floor: true });
    expect(minimum.issues.map((i) => i.code)).toEqual(["ROLLBACK_BELOW_FLOOR"]);
    expect(minimum.issues[0]?.detail).toContain("index minimum 5");
    expect(minimum.below_floor_fixes).toBe(false);
    // Not the schema rule.
    const v5s = { ...v5, schema: { ...ONE, state: 4 } };
    const schema = judgeRollback({ target: v4, binding: v5s, index_minimum: 1, below_floor: true });
    expect(schema.issues.map((i) => i.code)).toEqual(["ROLLBACK_SCHEMA"]);
    const across = [adoptions[0], adoptions[1], adoptions[2]] as AdoptionView[];
    expect(bindingAdoption(across, () => true, loaded(v4, v5s))).toMatchObject({
      ok: true,
      binding: { facts: { release_sha256: V5 } },
      void: [{ issues: [{ code: "ROLLBACK_SCHEMA" }] }],
    });
  });

  it("the schema rule: target.reads_min <= written <= target.writes, for every store, with the values", () => {
    const v5 = facts(V5, 5, { schema: { ...ONE, state: 4 } });
    const reads23 = facts(V4, 4, { schema: { ...ONE, state: 3 }, reads_min: { ...ONE, state: 2 } });
    expect(judgeRollback({ target: reads23, binding: v5, index_minimum: 1, below_floor: false }).issues).toEqual([
      { code: "ROLLBACK_SCHEMA", detail: "state written by 1.5.0 is schema 4; 1.4.0 reads 2 to 3" },
    ]);
    const reads46 = facts(V4, 4, { schema: { ...ONE, state: 6 }, reads_min: { ...ONE, state: 4 } });
    expect(judgeRollback({ target: reads46, binding: v5, index_minimum: 1, below_floor: false }).issues).toEqual([]);
    const tooNew = facts(V4, 4, { schema: { ...ONE, state: 6 }, reads_min: { ...ONE, state: 5 } });
    expect(judgeRollback({ target: tooNew, binding: v5, index_minimum: 1, below_floor: false }).issues).toHaveLength(1);
    // Consent refuses it outright: no keeper record can make old code read new state.
    const adoptions = [adoption(V4, 4, "effective", { seq: 0 }), adoption(V5, 5, "effective", { seq: 1 })];
    expect(
      decideConsent(consent({ target: reads23, adopted: v5, adoptions, facts: loaded(reads23, v5) })),
    ).toMatchObject({ ok: false, refusals: [{ code: "ROLLBACK_SCHEMA" }] });
    // A move up is not a rollback: its schema rise is consent's one-way door, not this rule.
    expect(judgeRollback({ target: v5, binding: reads23, index_minimum: 1, below_floor: false }).issues).toEqual([]);
  });

  it("setup fails closed when an effective adoption's release was not loaded", () => {
    const adoptions = [adoption(V4, 4, "effective", { seq: 0 }), adoption(V3, 3, "effective", { seq: 1 })];
    expect(bindingAdoption(adoptions, () => true, loaded(facts(V4, 4)))).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED" }],
    });
  });

  it("the rollback codes are gate codes and fit the response", () => {
    for (const code of ROLLBACK_CODES) {
      expect(GATE_CODES).toContain(code);
      expect(() => GateResponse.parse(refused("plan", code, "x"))).not.toThrow();
    }
  });
});

describe("D-G12 freshness by AWS's clock, and channel", () => {
  const aws = (ms: number) => ({
    calls: 0,
    getCallerIdentity() {
      this.calls++;
      return Promise.resolve({ date: new Date(ms) });
    },
  });

  function stocked(channel: "stable" | "candidate" = "stable") {
    const bucket = new Bucket();
    const r = channel === "stable" ? stockedRelease() : stockedRelease({ channel, name: "v1.5.0-rc.1", seq: 16 });
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    const base = { release_sha256: r.sha, index_chain: chain, builtInRoot: BUILT_IN, allowTestRoots: true };
    return { bucket, base };
  }

  it("an expired index refuses a rollback and an upgrade, and not a refresh or a parameter plan", async () => {
    const late = aws(T0 + 40 * DAY); // the index expires 30 days after T0
    for (const change of ["rollback", "upgrade"] as const) {
      const { bucket, base } = stocked();
      const r = await loadForPlan(bucket, late, { ...base, change, allowCandidateSigned: null });
      expect(r).toMatchObject({ ok: false, code: "GATE_INDEX_EXPIRED" });
    }
    for (const change of ["refresh", "params"] as const) {
      const { bucket, base } = stocked();
      const clock = aws(T0 + 40 * DAY);
      expect(await loadForPlan(bucket, clock, { ...base, change, allowCandidateSigned: null })).toMatchObject({
        ok: true,
      });
      expect(clock.calls).toBe(0);
    }
    // Fresh by AWS's clock, whatever the local clock says (the fixture's index is issued in the future of it).
    const { bucket, base } = stocked();
    expect(
      await loadForPlan(bucket, aws(T0 + DAY), { ...base, change: "rollback", allowCandidateSigned: null }),
    ).toMatchObject({ ok: true });
  });

  it("a move with no readable AWS clock is refused; a refresh never asks", async () => {
    const broken = { getCallerIdentity: () => Promise.reject(new Error("throttled")) };
    expect(await freshnessClock("rollback", broken)).toMatchObject({ ok: false, code: "GATE_INDEX_EXPIRED" });
    const invalid = { getCallerIdentity: () => Promise.resolve({ date: new Date(Number.NaN) }) };
    expect(await freshnessClock("upgrade", invalid)).toMatchObject({ ok: false, code: "GATE_INDEX_EXPIRED" });
    expect(await freshnessClock("refresh", broken)).toEqual({ ok: true, now: null });
    expect(await freshnessClock("rollback", aws(T0))).toEqual({ ok: true, now: T0 });
  });

  it("a candidate is refused without AllowCandidate signed true", async () => {
    expect(candidateAllowed(null)).toBe(false);
    expect(candidateAllowed(valueSha256("false"))).toBe(false);
    expect(candidateAllowed(valueSha256("True"))).toBe(false);
    expect(candidateAllowed(valueSha256("true"))).toBe(true);
    const clock = aws(T0 + DAY);
    for (const signed of [null, valueSha256("false")]) {
      const { bucket, base } = stocked("candidate");
      expect(
        await loadForPlan(bucket, clock, { ...base, change: "upgrade", allowCandidateSigned: signed }),
      ).toMatchObject({ ok: false, code: "GATE_RELEASE_CANDIDATE" });
    }
    const { bucket, base } = stocked("candidate");
    expect(
      await loadForPlan(bucket, clock, { ...base, change: "upgrade", allowCandidateSigned: valueSha256("true") }),
    ).toMatchObject({ ok: true });
  });
});
