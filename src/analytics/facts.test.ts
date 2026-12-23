import { describe, expect, it } from "vitest";
import { ACCOUNT, EID, event, evidence, finding, OTHER_ACCOUNT, RUN_ID, TID } from "../model/__fixtures__/samples.js";
import {
  CollectorId,
  type EventRecord,
  type EvidenceRecord,
  type Finding,
  type FindingState,
  findingIdFor,
  fingerprintFor,
  type Sev,
} from "../model/index.js";
import type { ScopeVector } from "../obs/telemetry.js";
import { COLLECTOR_SERVICE, type DimSources, dimsOf, techniquesFromCatalog } from "./dims.js";
import { EpisodeCarry, lostSightAlarms } from "./episodes.js";
import { buildFacts, type FactsInput, OverflowRow, RunFacts, TRANSITION_BUDGET } from "./facts.js";

// Run facts core (.1): transitions with ids, episodes that close as `lost_sight` when the product stopped reading,
// dimensions derived from the citation (never guessed), and a bounded transition list that never trims a critical or
// high transition.

const R1 = "01J9Q0AAAAAAAAAAAAAAAAAAA1";
const R2 = "01J9Q0AAAAAAAAAAAAAAAAAAA2";
const R3 = "01J9Q0AAAAAAAAAAAAAAAAAAA3";
const R4 = "01J9Q0AAAAAAAAAAAAAAAAAAA4";
const AT1 = "2026-09-08T07:00:00.000Z";
const AT2 = "2026-09-09T07:00:00.000Z";
const AT3 = "2026-09-10T07:00:00.000Z";
const AT4 = "2026-09-11T07:00:00.000Z";

const EV = evidence();
const EVT: EventRecord = { ...event(), time: "2026-09-08T06:30:00.000Z" };

function sources(over: Partial<DimSources> = {}): DimSources {
  const ev = new Map<string, EvidenceRecord>([[EV.eid, EV]]);
  const evt = new Map<string, EventRecord>([[EVT.tid, EVT]]);
  return {
    evidence: (eid) => ev.get(eid),
    events: (tid) => evt.get(tid),
    techniques: (rule) => (rule === "V-004" ? ["T1098.001"] : undefined),
    ...over,
  };
}

function one<T>(xs: readonly T[], i = 0): T {
  const x = xs[i];
  if (x === undefined) throw new Error(`no element ${i}`);
  return x;
}

let seq = 0;
function f(o: { state?: FindingState; sev?: Sev; key?: string; ref?: string; resolved_at?: string } = {}): Finding {
  const key = o.key ?? `k${seq++}`;
  const fingerprint = fingerprintFor("V-004", 1, [key]);
  const sev = o.sev ?? "critical";
  const base = finding();
  const state = o.state ?? "NEW";
  return {
    ...base,
    fingerprint,
    finding_id: findingIdFor(fingerprint),
    state,
    severity: { floor: "info", ceiling: "critical", assigned: sev, reasons: [] },
    evidence: [{ ...one(base.evidence, 0), ref: o.ref ?? TID }],
    ...(state === "RESOLVED" ? { resolved_at: o.resolved_at ?? AT2 } : {}),
    ...(state === "SUPPRESSED" ? { suppression: { id: "S-0012", expires: "2026-12-01T00:00:00Z" } } : {}),
  } as Finding;
}

function at(fx: Finding, state: FindingState, extra: Partial<Finding> = {}): Finding {
  const { resolved_at: _r, suppression: _s, ...rest } = fx;
  return {
    ...rest,
    state,
    ...(state === "RESOLVED" ? { resolved_at: AT2 } : {}),
    ...(state === "SUPPRESSED" ? { suppression: { id: "S-0012", expires: "2026-12-01T00:00:00Z" } } : {}),
    ...extra,
  } as Finding;
}

function input(o: Partial<FactsInput> & Pick<FactsInput, "board">): FactsInput {
  return { run_id: R1, profile: "full", finished: AT1, prevBoard: null, carry: null, sources: sources(), ...o };
}

describe("transitions", () => {
  it("each changed finding is one transition with a unique id run_id/fingerprint/to", () => {
    const a = f({ key: "a" });
    const b = f({ key: "b", sev: "low" });
    const out = buildFacts(input({ board: [a, b] }));
    const facts = RunFacts.parse(out.facts);
    expect(facts.v).toBe(1);
    expect(facts.transitions).toHaveLength(2);
    for (const t of facts.transitions) expect(t.tid).toBe(`${R1}/${t.fingerprint}/${t.to}`);
    expect(new Set(facts.transitions.map((t) => t.tid)).size).toBe(2);
    expect(facts.transitions[0]).toMatchObject({ from: null, to: "NEW", cause: "lifecycle", decision_seq: null });
  });

  it("an unchanged state is no transition; CHANGED always is", () => {
    const a = f({ key: "a", state: "PERSISTING" });
    const c = f({ key: "c", state: "PERSISTING" });
    const prev = [a, c];
    const changed = at(c, "CHANGED", {
      change: [{ path: "material.x", from_hash: "a".repeat(64), to_hash: "b".repeat(64) }],
    });
    const out = buildFacts(input({ run_id: R2, finished: AT2, board: [a, changed], prevBoard: prev }));
    expect(out.facts.transitions.map((t) => [t.from, t.to])).toEqual([["PERSISTING", "CHANGED"]]);
    const again = buildFacts(input({ run_id: R3, finished: AT3, board: [a, changed], prevBoard: [a, changed] }));
    expect(again.facts.transitions.map((t) => [t.from, t.to])).toEqual([["CHANGED", "CHANGED"]]);
  });

  it("causes: suppress, unsuppress, unobserved, a decision's cause and seq, and a vanished finding", () => {
    const s = f({ key: "s", state: "PERSISTING" });
    const u = f({ key: "u", state: "SUPPRESSED" });
    const o = f({ key: "o", state: "PERSISTING" });
    const d = f({ key: "d", state: "PERSISTING" });
    const gone = f({ key: "gone", state: "PERSISTING" });
    const out = buildFacts(
      input({
        run_id: R2,
        finished: AT2,
        prevBoard: [s, u, o, d, gone],
        board: [at(s, "SUPPRESSED"), at(u, "OPEN"), at(o, "UNOBSERVED"), at(d, "SUPPRESSED")],
        decisions: new Map([[d.fingerprint, { cause: "accept_class", decision_seq: 41 }]]),
      }),
    );
    const by = new Map(out.facts.transitions.map((t) => [t.fingerprint, t]));
    expect(by.get(s.fingerprint)).toMatchObject({ cause: "suppress", to: "SUPPRESSED" });
    expect(by.get(u.fingerprint)).toMatchObject({ cause: "unsuppress", from: "SUPPRESSED", to: "OPEN" });
    expect(by.get(o.fingerprint)).toMatchObject({ cause: "unobserved", to: "UNOBSERVED" });
    expect(by.get(d.fingerprint)).toMatchObject({ cause: "accept_class", decision_seq: 41 });
    expect(by.get(gone.fingerprint)).toMatchObject({ cause: "unobserved", from: "PERSISTING", to: "UNOBSERVED" });
  });

  it("a finding whose account left the scope vanishes as scope_removed", () => {
    const g = { ...f({ key: "g", state: "PERSISTING" }), account: OTHER_ACCOUNT };
    const out = buildFacts(
      input({ run_id: R2, finished: AT2, prevBoard: [g], board: [], scope_accounts: new Set([ACCOUNT]) }),
    );
    expect(out.facts.transitions[0]).toMatchObject({ cause: "scope_removed", to: "UNOBSERVED" });
    expect(out.facts.episodes_closed).toMatchObject([{ close: "scope_removed", opened_run: null }]);
  });

  it("a log run does not read a state finding's absence as its loss", () => {
    const st = { ...f({ key: "st", state: "PERSISTING" }), mode: "state" as const };
    const out = buildFacts(input({ run_id: R2, profile: "log", finished: AT2, prevBoard: [st], board: [] }));
    expect(out.facts.transitions).toEqual([]);
  });

  it("a resolved finding that later leaves the board is no event", () => {
    const r = f({ key: "r", state: "RESOLVED" });
    const out = buildFacts(input({ run_id: R2, finished: AT2, prevBoard: [r], board: [] }));
    expect(out.facts.transitions).toEqual([]);
  });

  it("does not mutate its inputs", () => {
    const a = Object.freeze(f({ key: "frozen" }));
    expect(() => buildFacts(input({ board: Object.freeze([a]) }))).not.toThrow();
  });
});

describe("bounded, never biased", () => {
  it("critical and high are never trimmed; medium, low and info fill the rest in that order; overflow holds the rest", () => {
    const board: Finding[] = [];
    for (let i = 0; i < 30; i++) board.push(f({ key: `c${i}`, sev: i % 2 === 0 ? "critical" : "high" }));
    for (let i = 0; i < 6; i++) board.push(f({ key: `m${i}`, sev: "medium" }));
    for (let i = 0; i < 6; i++) board.push(f({ key: `l${i}`, sev: "low" }));
    for (let i = 0; i < 6; i++) board.push(f({ key: `i${i}`, sev: "info" }));
    const out = buildFacts(input({ board, budget: 40 }));
    const kept = out.facts.transitions;
    expect(kept.filter((t) => t.severity === "critical" || t.severity === "high")).toHaveLength(30);
    expect(kept.filter((t) => t.severity === "medium")).toHaveLength(6);
    expect(kept.filter((t) => t.severity === "low")).toHaveLength(4);
    expect(kept.filter((t) => t.severity === "info")).toHaveLength(0);
    expect(kept).toHaveLength(40);
    expect(out.facts.transitions_elided).toBe(8);
    expect(out.overflow).toHaveLength(8);
    for (const row of out.overflow) OverflowRow.parse(row);
    expect(Object.keys(one(out.overflow, 0)).sort()).toEqual(
      ["account", "fingerprint", "region", "rule_id", "severity", "tid", "to"].sort(),
    );
    expect(new Set([...kept.map((t) => t.tid), ...out.overflow.map((r) => r.tid)]).size).toBe(48);
  });

  it("critical and high past the budget are all kept", () => {
    const board = Array.from({ length: 12 }, (_, i) => f({ key: `h${i}`, sev: "high" }));
    board.push(f({ key: "m", sev: "medium" }));
    const out = buildFacts(input({ board, budget: 5 }));
    expect(out.facts.transitions).toHaveLength(12);
    expect(out.overflow.map((r) => r.severity)).toEqual(["medium"]);
  });

  it("the default budget is 20,000 rows", () => {
    expect(TRANSITION_BUDGET).toBe(20_000);
    const board = Array.from({ length: 20_003 }, (_, i) => f({ key: `x${i}`, sev: i < 3 ? "critical" : "info" }));
    const out = buildFacts(input({ board }));
    expect(out.facts.transitions).toHaveLength(20_000);
    expect(out.facts.transitions_elided).toBe(3);
    expect(out.facts.transitions.filter((t) => t.severity === "critical")).toHaveLength(3);
  });

  it("the same inputs in another order give identical bytes", () => {
    const board = Array.from({ length: 20 }, (_, i) =>
      f({ key: `o${i}`, sev: (["info", "low", "medium"] as const)[i % 3] }),
    );
    const a = buildFacts(input({ board, budget: 7 }));
    const b = buildFacts(input({ board: [...board].reverse(), budget: 7 }));
    expect(JSON.stringify(b)).toBe(JSON.stringify(a));
  });
});

describe("dimensions", () => {
  it("event citation: account and region from the event, service from its source, principal and first event time", () => {
    const d = dimsOf(finding(), sources());
    expect(d).toMatchObject({
      account: EVT.account,
      region: EVT.region,
      service: "iam",
      techniques: ["T1098.001"],
      principal_h: EVT.principal.arn_h,
      first_event_at: EVT.time,
      exposure: null,
    });
  });

  it("evidence citation: account and region from the record, service through COLLECTOR_SERVICE, resource hash", () => {
    const fx = { ...finding(), mode: "state" as const, evidence: [{ ref: EID, fields: [], ahash_at_eval: EV.ahash }] };
    const d = dimsOf(fx, sources());
    expect(d).toMatchObject({
      account: ACCOUNT,
      region: "global",
      service: COLLECTOR_SERVICE.iam,
      resource_h: EV.resource.stable_id_h,
      principal_h: null,
      first_event_at: null,
    });
  });

  it("what it cannot derive is null, never guessed from the finding's own text", () => {
    const fx = { ...finding(), rule_id: "V-999", evidence: [{ ref: EID, fields: [], ahash_at_eval: EV.ahash }] };
    const d = dimsOf(fx, sources({ evidence: () => undefined }));
    expect(d).toMatchObject({
      account: null,
      region: null,
      cluster: null,
      service: null,
      resource_h: null,
      techniques: [],
    });
  });

  it("every collector maps to a closed service token", () => {
    for (const v of Object.values(COLLECTOR_SERVICE)) expect(v).toMatch(/^[a-z0-9]+$/);
  });

  it("techniques come from the catalog's attck sources", () => {
    const t = techniquesFromCatalog({
      rules: [{ id: "V-004", sources: ["attck T1098.001", "aws ID-05", "attck T1078"] }],
    } as never);
    expect(t.get("V-004")).toEqual(["T1078", "T1098.001"]);
  });

  it("no name, tag or handle reaches a transition", () => {
    const out = buildFacts(input({ board: [finding()] }));
    const text = JSON.stringify(out);
    expect(text).not.toContain("user-7");
    expect(text).not.toContain(finding().title);
  });
});

describe("episodes", () => {
  function chain(boards: { run: string; at: string; board: Finding[] }[], decisions?: FactsInput["decisions"]) {
    let prev: Finding[] | null = null;
    let carry: EpisodeCarry | null = null;
    const outs = [];
    for (const b of boards) {
      const o = buildFacts(
        input({
          run_id: b.run,
          finished: b.at,
          board: b.board,
          prevBoard: prev,
          carry,
          ...(decisions ? { decisions } : {}),
        }),
      );
      EpisodeCarry.parse(o.carry);
      prev = b.board;
      carry = o.carry;
      outs.push(o);
    }
    return outs;
  }

  it("open to resolved: one episode with time to detect and time to resolve", () => {
    const a = f({ key: "ep", sev: "high" });
    const outs = chain([
      { run: R1, at: AT1, board: [a] },
      { run: R2, at: AT2, board: [at(a, "PERSISTING", { severity: { ...a.severity, assigned: "critical" } })] },
      { run: R3, at: AT3, board: [at(a, "RESOLVED", { resolved_at: AT3 })] },
    ]);
    expect(one(outs, 0).facts.episodes_closed).toEqual([]);
    const ep = one(one(outs, 2).facts.episodes_closed);
    expect(ep).toMatchObject({
      v: 1,
      fingerprint: a.fingerprint,
      opened_run: R1,
      closed_run: R3,
      closed_at: AT3,
      close: "resolved",
      severity_max: "critical",
      severity_close: "high",
      mark: "none",
      reopen_count: 0,
      event_time: EVT.time,
      detected_at: a.first_seen,
    });
    expect(ep.ttr_s).toBe((Date.parse(AT3) - Date.parse(a.first_seen)) / 1000);
  });

  it("a finding Warden stopped reading closes as lost_sight, never resolved, and has no time to resolve", () => {
    const a = f({ key: "ls", sev: "critical" });
    const outs = chain([
      { run: R1, at: AT1, board: [a] },
      { run: R2, at: AT2, board: [at(a, "UNOBSERVED")] },
    ]);
    const ep = one(one(outs, 1).facts.episodes_closed);
    expect(ep).toMatchObject({ close: "lost_sight" });
    expect(ep.ttr_s).toBeUndefined();
    expect(lostSightAlarms(one(outs, 1).facts.episodes_closed).map((e) => e.fingerprint)).toEqual([a.fingerprint]);
  });

  it("a finding that vanishes unread closes as lost_sight; a low one raises no alarm", () => {
    const a = f({ key: "vl", sev: "low" });
    const outs = chain([
      { run: R1, at: AT1, board: [a] },
      { run: R2, at: AT2, board: [] },
    ]);
    expect(one(outs, 1).facts.episodes_closed[0]).toMatchObject({ close: "lost_sight" });
    expect(lostSightAlarms(one(outs, 1).facts.episodes_closed)).toEqual([]);
  });

  it("an item demoted out of the open set without a recorded cause (shadow) closes as lost_sight", () => {
    const a = f({ key: "sh", sev: "high" });
    const outs = chain([
      { run: R1, at: AT1, board: [a] },
      { run: R2, at: AT2, board: [at(a, "SHADOW")] },
    ]);
    expect(lostSightAlarms(one(outs, 1).facts.episodes_closed).map((e) => e.close)).toEqual(["lost_sight"]);
  });

  it("suppressed, accepted, contained and scope_removed close as themselves", () => {
    const s = f({ key: "s1" });
    const acc = f({ key: "s2" });
    const c = f({ key: "s3" });
    const g = f({ key: "s4" });
    const outs = chain(
      [
        { run: R1, at: AT1, board: [s, acc, c, g] },
        {
          run: R2,
          at: AT2,
          board: [at(s, "SUPPRESSED"), at(acc, "SUPPRESSED"), at(c, "RESOLVED"), at(g, "UNOBSERVED")],
        },
      ],
      new Map([
        [acc.fingerprint, { cause: "accept_class", decision_seq: 7 }],
        [c.fingerprint, { cause: "contained", decision_seq: 8 }],
        [g.fingerprint, { cause: "scope_removed", decision_seq: 9 }],
      ]),
    );
    const by = new Map(one(outs, 1).facts.episodes_closed.map((e) => [e.fingerprint, e]));
    expect(by.get(s.fingerprint)?.close).toBe("suppressed");
    expect(by.get(acc.fingerprint)?.close).toBe("accepted");
    expect(by.get(c.fingerprint)?.close).toBe("contained");
    expect(by.get(g.fingerprint)?.close).toBe("scope_removed");
    for (const e of by.values()) expect(e.ttr_s).toBeUndefined();
  });

  it("a reopening opens a new episode counting the closes before it", () => {
    const a = f({ key: "re" });
    const outs = chain([
      { run: R1, at: AT1, board: [a] },
      { run: R2, at: AT2, board: [at(a, "RESOLVED")] },
      { run: R3, at: AT3, board: [at(a, "REOPENED")] },
      { run: R4, at: AT4, board: [at(a, "RESOLVED", { resolved_at: AT4 })] },
    ]);
    expect(one(outs, 1).facts.episodes_closed[0]).toMatchObject({ reopen_count: 0, opened_run: R1 });
    expect(one(outs, 3).facts.episodes_closed[0]).toMatchObject({ reopen_count: 1, opened_run: R3, detected_at: AT3 });
  });

  it("an episode open before facts began is seeded with no opening run and no times it cannot prove", () => {
    const a = f({ key: "seed", state: "PERSISTING" });
    const outs = chain([
      { run: R1, at: AT1, board: [a] },
      { run: R2, at: AT2, board: [at(a, "RESOLVED")] },
    ]);
    const ep = one(one(outs, 1).facts.episodes_closed, 0);
    expect(ep.opened_run).toBeNull();
    expect(ep.close).toBe("resolved");
    expect(ep.ttr_s).toBeUndefined();
  });

  it("the carry is bounded by the board: closed findings that left the board are dropped", () => {
    const a = f({ key: "drop" });
    const outs = chain([
      { run: R1, at: AT1, board: [a] },
      { run: R2, at: AT2, board: [at(a, "RESOLVED")] },
      { run: R3, at: AT3, board: [] },
    ]);
    expect(one(outs, 1).carry.entries).toHaveLength(1);
    expect(one(outs, 2).carry.entries).toHaveLength(0);
  });

  it("a carry from another run's predecessor is refused rather than folded", () => {
    const a = f({ key: "cc" });
    const first = buildFacts(input({ board: [a] }));
    expect(() =>
      buildFacts(input({ run_id: R1, finished: AT2, board: [a], prevBoard: [a], carry: first.carry })),
    ).toThrow();
  });
});

describe("schema", () => {
  it("RunFacts is strict and carries the run's identity", () => {
    const out = buildFacts(input({ board: [finding()] }));
    expect(out.facts).toMatchObject({ run_id: R1, profile: "full", finished: AT1 });
    expect(() => RunFacts.parse({ ...out.facts, extra: 1 })).toThrow();
    expect(RUN_ID).not.toBe(R1);
  });
});

// coverage vectors, unwatched places, techniques, drift, paths, the principal lists, marks and the Defend hook.
describe("coverage, paths and response facts", () => {
  const keyed = (v: string) => `${v.length.toString(16).padStart(2, "0")}${"c".repeat(30)}`;

  it("what the caller does not pass is empty or null, never guessed, and the record still parses", () => {
    const out = buildFacts(input({ board: [] })).facts;
    expect(out.coverage).toEqual([]);
    expect(out.unwatched).toEqual({ accounts: [], regions: [], clusters: [] });
    expect(out.techniques).toEqual([]);
    expect(out.drift).toEqual([]);
    expect(out.paths).toBeNull();
    expect(out.marks).toEqual([]);
    expect(out.defend).toBeNull();
    expect(out.principals).toEqual({
      score_v: 1,
      by_score: [],
      by_rise: [],
      first_privileged: [],
      over_150: 0,
      new_over_150: 0,
    });
    expect(RunFacts.safeParse(out).success).toBe(true);
  });

  it("carries the telemetry's coverage vectors and keys unwatched clusters with account and region", () => {
    const row: ScopeVector = {
      account: ACCOUNT,
      region: "us-east-1",
      cluster: null,
      status_by_collector: CollectorId.options.map((_, i) => (i === 0 ? 0 : -1)),
      expected: 1,
      ok: 1,
      worst: "OK",
      error_class: null,
    };
    const out = buildFacts(
      input({
        board: [],
        coverage: [row],
        unwatched: {
          places: {
            accounts: [OTHER_ACCOUNT],
            regions: [{ account: ACCOUNT, region: "eu-west-1" }],
            clusters: [{ account: ACCOUNT, region: "us-east-1", cluster: "payments" }],
          },
          keyed,
        },
      }),
    ).facts;
    expect(out.coverage).toEqual([row]);
    expect(out.unwatched.accounts).toEqual([OTHER_ACCOUNT]);
    expect(out.unwatched.clusters).toEqual([{ account: ACCOUNT, cluster_h: keyed(`${ACCOUNT}/us-east-1/payments`) }]);
    expect(JSON.stringify(out)).not.toContain("payments");
    expect(RunFacts.safeParse(out).success).toBe(true);
  });

  it("technique status: no_rule, shadow, unwatched, covered, partial, blind", () => {
    const rule = (o: { shadow?: boolean; scopes?: number; met?: number; missing?: string[] } = {}) => ({
      rule: "V-004",
      shadow: o.shadow ?? false,
      scopes: o.scopes ?? 2,
      scopes_met: o.met ?? 2,
      missing: o.missing ?? [],
    });
    const t = (rules: ReturnType<typeof rule>[], unwatched = false, technique = "T1098") => ({
      technique,
      tactic: "persistence",
      rules,
      unwatched,
    });
    const out = buildFacts(
      input({
        board: [],
        techniques: [
          t([], false, "T1001"),
          t([rule({ shadow: true })], false, "T1002"),
          t([rule()], true, "T1003"),
          t([rule()], false, "T1004"),
          t([rule({ met: 1, missing: ["ev:write_sample"] })], false, "T1005"),
          t([rule({ met: 0, missing: ["iam.role"] })], false, "T1006"),
        ],
      }),
    ).facts;
    expect(out.techniques.map((x) => [x.technique, x.status])).toEqual([
      ["T1001", "no_rule"],
      ["T1002", "shadow"],
      ["T1003", "unwatched"],
      ["T1004", "covered"],
      ["T1005", "partial"],
      ["T1006", "blind"],
    ]);
    expect(out.techniques[4]?.missing).toEqual(["ev:write_sample"]);
    expect(RunFacts.safeParse(out).success).toBe(true);
  });

  it("drift counts added, changed and gone per evidence kind with its service", () => {
    const out = buildFacts(
      input({
        board: [],
        changes: [
          { kind: "iam.role", change: "NEW" },
          { kind: "iam.role", change: "CHANGED" },
          { kind: "iam.role", change: "CHANGED" },
          { kind: "s3.bucket", change: "GONE" },
        ],
      }),
    ).facts;
    expect(out.drift).toEqual([
      { kind: "iam.role", service: COLLECTOR_SERVICE.iam, added: 1, changed: 2, gone: 0 },
      { kind: "s3.bucket", service: COLLECTOR_SERVICE.s3, added: 0, changed: 0, gone: 1 },
    ]);
  });

  it("paths: counts from the index, and the paths opened and closed since the previous run", () => {
    const J = "n/JEWEL00001" as const;
    const row = (path: string, certainty: "proven" | "conditional") => ({
      path: path as `q/${string}`,
      source: "n/SRC0000001" as const,
      source_class: "anyone" as const,
      jewel: J,
      edges: ["p/EDGE000001" as const],
      cost: 1,
      certainty,
    });
    const index = (paths: ReturnType<typeof row>[]) => ({
      v: 2 as const,
      run_id: R1,
      graph_sha256: "0".repeat(64),
      mechanisms: [],
      per_jewel: { [J]: { complete: true, reasons: [] } },
      nodes: 2,
      edges: 1,
      collapsed_groups: 0,
      paths,
      by_finding: {},
    });
    const jewels = [{ node: J, type: "kms_key" as const, basis: "self" as const, asset_class: "signing_key" as const }];
    const out = buildFacts(
      input({
        board: [],
        paths: {
          index: index([row("q/AAAA", "proven"), row("q/BBBB", "conditional")]),
          jewels,
          prev: index([row("q/AAAA", "proven"), row("q/CCCC", "proven")]),
        },
      }),
    ).facts;
    expect(out.paths).toEqual({
      complete_jewels: 1,
      incomplete_jewels: 0,
      open: { proven: 1, conditional: 1, unknown: 0 },
      to_self: 2,
      by_jewel_class: { signing_key: 2 },
      by_source_class: { internet: 0, anyone: 2, external_account: 0, exploitable_workload: 0, finding_subject: 0 },
      opened: ["q/BBBB"],
      closed: ["q/CCCC"],
    });
    expect(RunFacts.safeParse(out).success).toBe(true);
  });

  it("principals: the findings part from the open board, the rest from signals; a lost principal stays", () => {
    const board = [f({ sev: "critical" }), f({ sev: "high" }), f({ sev: "medium", state: "RESOLVED" })];
    const h = dimsOf(one(board), sources()).principal_h as string;
    expect(h).not.toBeNull();
    const out = buildFacts(
      input({
        board,
        principals: {
          proven_paths: new Map([[h, 5]]),
          first_privileged_7d: new Map([["d".repeat(32), 1]]),
          score_7d_ago: new Map([[h, 10]]),
          absent: new Set(["d".repeat(32)]),
          prev_over_150: new Set(),
        },
      }),
    ).facts;
    const top = out.principals.by_score[0];
    expect(top?.principal_h).toBe(h);
    expect(top?.parts).toEqual({ findings: 55, paths: 100, first_privileged: 0, anomalies: 0 });
    expect(top?.score).toBe(155);
    expect(top?.rise).toBe(145);
    expect(out.principals.over_150).toBe(1);
    expect(out.principals.new_over_150).toBe(1);
    expect(out.principals.first_privileged).toEqual([
      expect.objectContaining({ principal_h: "d".repeat(32), present: false, score: 5 }),
    ]);
    expect(RunFacts.safeParse(out).success).toBe(true);
  });

  it("the Defend fold hook: its acts since the previous facts, and null when it throws or lies", () => {
    const act = {
      act12: "0123456789ab",
      action: "role_quarantine",
      class: "identity",
      source: "manual" as const,
      t: { applied: AT1, renewed: [] },
      end: "live" as const,
    };
    const ok = buildFacts(
      input({
        board: [],
        defend: { since_seq: 4, hook: { fold: (s) => ({ since_seq: s, until_seq: 9, acts: [act] }) } },
      }),
    ).facts;
    expect(ok.defend).toEqual({ since_seq: 4, until_seq: 9, acts: [act] });
    expect(RunFacts.safeParse(ok).success).toBe(true);
    const thrown = buildFacts(
      input({
        board: [],
        defend: {
          since_seq: 4,
          hook: {
            fold: () => {
              throw new Error("ledger unread");
            },
          },
        },
      }),
    ).facts;
    expect(thrown.defend).toBeNull();
    const wrongSeq = buildFacts(
      input({ board: [], defend: { since_seq: 4, hook: { fold: () => ({ since_seq: 2, until_seq: 9, acts: [] }) } } }),
    ).facts;
    expect(wrongSeq.defend).toBeNull();
    const bad = buildFacts(
      input({
        board: [],
        defend: {
          since_seq: 4,
          hook: { fold: (s) => ({ since_seq: s, until_seq: 9, acts: [{ ...act, action: "has spaces" }] }) },
        },
      }),
    ).facts;
    expect(bad.defend).toBeNull();
  });
});
