import { describe, expect, it } from "vitest";
import type { EventRecord } from "../model/event.js";
import { property, type Rand } from "../testing/rng.js";
import {
  emit,
  fresh,
  type Actor as GenActor,
  HORIZON,
  START,
  scenario,
  shapeOf,
  spawn,
  storeOf,
  type World,
} from "./__fixtures__/lineage-world.js";
import { buildCase, type Case, type CaseDecided, type CaseInput } from "./casefile.js";
import type { CaseSeed } from "./cases.js";
import { lineageTree, REPLICATES_DEPTH } from "./lineage.js";
import { buildEvidenceStore, type EvidenceStore } from "./store.js";
import { SWARM, swarmOf, swarmStatements } from "./swarm.js";

// the deterministic swarm detector, through the case builder, with agents off (no statement but
// code's own). A lineage that replicates at any branching factor is a swarm once it shows 3 lineage identity actors;
// linked actors, deployers, long-seen principals and protected identities never count toward the 3; a planner's
// statement never makes one; and the view is the same whatever order the store got its records in.

const DECIDED: CaseDecided = {
  status: "suspected",
  severity: "high",
  severity_because: null,
  confidence: {
    level: "weak",
    basis: { statements_confirmed: 0, claim_kinds: 0, evidence_records: 0, independent_sources: 0, undecidable: 0 },
  },
};
const TICK = 300_000;

function seedOf(origin: EventRecord): CaseSeed {
  return {
    case_id: "a".repeat(64),
    seed_findings: [],
    seeds_elided: 0,
    seed_refs: [origin.tid],
    seed_handles: [],
    // As buildCaseSeeds keys a seed: the origin's credential lineage.
    lineage_keys:
      origin.principal.access_key_h === undefined ? [] : [`credential_lineage:${origin.principal.access_key_h}`],
    trigger: "new_finding",
    self: false,
    planner_eligible: true,
    shape: {
      ember: false,
      lineage_depth: 0,
      mint_events: 0,
      jewel_reach: 0,
      max_severity: "high",
      has_new: true,
      lineage_keys: 0,
    },
    last_seed_at: origin.time,
  } as CaseSeed;
}

function caseOf(origin: EventRecord, store: EvidenceStore, over: Partial<CaseInput> = {}): Case {
  return buildCase(
    {
      seed: seedOf(origin),
      statements: [],
      decided: DECIDED,
      prior: [],
      holds: [],
      coverage: { tick_ms: TICK, verified: true, source_dark: false },
      ...over,
    },
    store,
  );
}

// A store whose AWS clock and horizon sit `afterMs` past the last record.
function storeAt(events: readonly EventRecord[], afterMs: number): EvidenceStore {
  const last = Math.max(...events.map((e) => Date.parse(e.time)));
  const now = new Date(last + afterMs).toISOString();
  const s = storeOf(events);
  return buildEvidenceStore({
    run_id: s.run_id,
    profile: s.profile,
    aws_now: now,
    horizon: now,
    evidence: [],
    events,
    findings: [],
    history: s.history,
    aggregates: s.aggregates,
    coverage: s.coverage,
  });
}

// A binary tree two generations deep, one child per 40 minutes.
function binary(kind: "key" | "user"): { w: World; origin: EventRecord } {
  const w: World = { events: [], truth: new Map(), creations: [], clock: START, n: 0 };
  const r = { int: () => 40, pick: <T>(xs: readonly T[]) => xs[0] as T, chance: () => false } as unknown as Rand;
  const root: GenActor = { principal: { arn_h: fresh(), access_key_h: fresh(), name_h: fresh() }, depth: 0 };
  const origin = emit(w, r, root.principal, "s3.amazonaws.com", "ListBuckets", { read_only: true });
  const level = (as: GenActor[]): GenActor[] =>
    as.flatMap((a) => [spawn(w, r, a, kind), spawn(w, r, a, kind)] as GenActor[]);
  level(level([root]));
  return { w, origin };
}

const ids = (c: Case, entry: "lineage" | "linked"): Set<string> =>
  new Set(c.actors.filter((a) => a.entry === entry).map((a) => a.actor_id));

describe("swarm (property)", () => {
  it("finds replication at any branching factor with agents off, from lineage actors only", () => {
    property({ seed: 4040, runs: 60 }, (r) => {
      const { w, origin } = scenario(r, shapeOf(r, 3));
      const store = storeOf(w.events);
      const tree = lineageTree(origin.tid, store);
      if (tree === undefined || tree.truncated) return;
      const c = caseOf(origin, store);
      const deep = [...w.truth.values()].some((d) => d >= REPLICATES_DEPTH);
      if (deep) {
        expect(c.swarm, "a depth-2 lineage is a swarm").not.toBeNull();
        expect(c.swarm?.kinds).toContain("replicates");
      }
      if (c.swarm === null) return;
      const lineage = ids(c, "lineage");
      for (const g of c.swarm.generations) for (const id of g) expect(lineage.has(id)).toBe(true);
      expect(c.swarm.generations[0]).toContain(c.swarm.origin);
      for (const id of c.swarm.linked) expect(ids(c, "linked").has(id)).toBe(true);
      // Order-free.
      expect(caseOf(origin, storeOf(r.shuffle(w.events))).swarm).toEqual(c.swarm);
    });
  });

  it("never counts a linked actor: principals in lockstep with a lone origin stay linked and make no swarm", () => {
    property({ seed: 4041, runs: 30 }, (r) => {
      // The origin enumerates at an agent's pace (one A1.8 kind) and 2 to 8 principals call with it within a second
      // (a second kind, lockstep). Its lineage is its principal and key: 2 identity actors. Were the linked ones counted,
      // this would be a swarm.
      const w: World = { events: [], truth: new Map(), creations: [], clock: START, n: 0 };
      const still = { int: () => 0 } as unknown as Rand;
      const root: GenActor = { principal: { arn_h: fresh(), access_key_h: fresh(), name_h: fresh() }, depth: 0 };
      const partners = Array.from({ length: r.int(2, 8) }, () => ({ arn_h: fresh(), access_key_h: fresh() }));
      let origin: EventRecord | undefined;
      const count = r.int(45, 60);
      for (let i = 0; i < count; i++) {
        w.clock += r.int(5, 25) * 1000;
        const name = `Describe${String.fromCharCode(65 + (i % 26))}${String.fromCharCode(65 + Math.floor(i / 26))}`;
        const e = emit(w, still, root.principal, `svc${i % 9}.amazonaws.com`, name, { read_only: true });
        origin ??= e;
        for (const p of partners) {
          w.events.push({
            ...e,
            tid: `t/00000000-0000-4000-9000-${fresh().slice(20)}`,
            time: new Date(w.clock + r.int(-1, 1) * 1000).toISOString(),
            principal: { ...e.principal, ...p, name_h: fresh() },
          });
        }
      }
      const store = storeOf(w.events);
      const c = caseOf(origin as EventRecord, store);
      const own = new Set(swarmStatements(origin?.tid, c.actors, store).map((s) => s.claim.t));
      expect(own.has("lockstep") && own.has("agent_pace")).toBe(true);
      expect(ids(c, "linked").size).toBeGreaterThanOrEqual(partners.length);
      expect(ids(c, "lineage").size).toBe(2);
      expect(c.swarm).toBeNull();
    });
  });

  it("without replicates or fanout, needs 2 kinds of A1.8 claim: one is not a swarm", () => {
    // Three lineage identity actors (the origin's principal and key, and a key it minted) and an agent-paced
    // enumeration over 9 services; then the same enumeration over 16 services, a breadth burst too.
    const build = (services: number): { origin: EventRecord; store: EvidenceStore } => {
      const w: World = { events: [], truth: new Map(), creations: [], clock: START, n: 0 };
      const still = { int: () => 0 } as unknown as Rand;
      const root: GenActor = { principal: { arn_h: fresh(), access_key_h: fresh(), name_h: fresh() }, depth: 0 };
      let origin: EventRecord | undefined;
      for (let i = 0; i < 48; i++) {
        w.clock += 15_000;
        const name = `Describe${String.fromCharCode(65 + (i % 26))}${String.fromCharCode(65 + Math.floor(i / 26))}`;
        origin ??= emit(w, still, root.principal, `svc${i % services}.amazonaws.com`, name, { read_only: true });
        if (i > 0) emit(w, still, root.principal, `svc${i % services}.amazonaws.com`, name, { read_only: true });
      }
      spawn(w, still, root, "key");
      return { origin: origin as EventRecord, store: storeOf(w.events) };
    };
    const one = build(9);
    const c1 = caseOf(one.origin, one.store);
    expect(new Set(swarmStatements(one.origin.tid, c1.actors, one.store).map((s) => s.claim.t))).toEqual(
      new Set(["agent_pace"]),
    );
    expect(c1.actors.filter((a) => a.entry === "lineage")).toHaveLength(3);
    expect(c1.swarm).toBeNull();
    const two = build(16);
    const c2 = caseOf(two.origin, two.store);
    expect(c2.swarm?.kinds).toEqual(["agent_pace", "broad_enumeration"]);
  });

  it("never counts a deployer, a principal seen on 20 of the last 30 days, or a protected identity", () => {
    // A binary tree of keys two generations deep: a swarm. Generation 0 is the origin's principal and key; 1, two keys
    // and the two principals that used them; 2, the four keys those minted.
    const { w, origin } = binary("key");
    const store = storeOf(w.events);
    const c = caseOf(origin, store);
    expect(c.swarm).not.toBeNull();
    expect(c.swarm?.generations.map((g) => g.length)).toEqual([2, 4, 4]);

    // Every identity protected: nothing counts.
    const every = w.events.flatMap((e) =>
      [e.principal.arn_h, e.principal.access_key_h, e.response_ref?.access_key_h].filter((h) => h !== undefined),
    );
    expect(caseOf(origin, store, { protected_h: every }).swarm).toBeNull();
    // Every call a deployer's: nothing counts.
    const deployers = w.events.map((e) => ({ ...e, principal: { ...e.principal, is_deployer: true } }));
    expect(caseOf(origin, storeOf(deployers)).swarm).toBeNull();
    // Principals seen daily stop counting; their keys still do, so the swarm stands on the keys alone.
    const daily = storeOf(w.events);
    const seen = buildEvidenceStore({
      run_id: daily.run_id,
      profile: daily.profile,
      aws_now: daily.aws_now,
      horizon: daily.horizon,
      evidence: [],
      events: w.events,
      findings: [],
      history: daily.history,
      aggregates: {
        fingerprint_key_id: daily.aggregates?.fingerprint_key_id as string,
        warm_days: 30,
        daily: Object.fromEntries(
          Array.from({ length: SWARM.days_seen_max }, (_, i) => [
            new Date(Date.parse(HORIZON) - (i + 1) * 86_400_000).toISOString().slice(0, 10),
            {
              ...(Object.values(daily.aggregates?.daily ?? {})[0] ?? {}),
              principal_event: Object.fromEntries(w.events.map((e) => [`${e.principal.arn_h}|ListBuckets`, 1])),
            },
          ]),
        ),
      } as never,
      coverage: daily.coverage,
    });
    const keysOnly = caseOf(origin, seen).swarm;
    expect(keysOnly).not.toBeNull();
    expect(keysOnly?.members).not.toEqual(c.swarm?.members);
  });

  it("is still growing while the newest generation is within 2 ticks, and not after", () => {
    const w: World = { events: [], truth: new Map(), creations: [], clock: START, n: 0 };
    const r = { int: () => 40, pick: <T>(xs: readonly T[]) => xs[0] as T, chance: () => false } as unknown as Rand;
    const root: GenActor = { principal: { arn_h: fresh(), access_key_h: fresh(), name_h: fresh() }, depth: 0 };
    const origin = emit(w, r, root.principal, "s3.amazonaws.com", "ListBuckets", { read_only: true });
    const child = spawn(w, r, root, "user") as GenActor;
    spawn(w, r, child, "user");
    spawn(w, r, child, "instance");
    expect(caseOf(origin, storeAt(w.events, TICK)).swarm?.still_growing).toBe(true);
    expect(caseOf(origin, storeAt(w.events, 3 * TICK)).swarm?.still_growing).toBe(false);
  });

  it("never counts a planner's statement: only code's own make a swarm", () => {
    const { w, origin } = binary("user");
    const store = storeOf(w.events);
    const c = caseOf(origin, store);
    const planner = swarmStatements(origin.tid, c.actors, store).map((s) => ({ ...s, proposed_by: "t4" as const }));
    expect(planner.length).toBeGreaterThan(0);
    const view = swarmOf(
      { origin: origin.tid, actors: c.actors, statements: planner, protected_h: [], tick_ms: TICK },
      store,
    );
    expect(view).toBeNull();
  });
});
