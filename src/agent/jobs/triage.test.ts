import { describe, expect, it, vi } from "vitest";
import { admitSuppressionRow } from "../../console/authority/proposals.js";
import type { CaseStatement } from "../../intel/casefile.js";
import { buildEvidenceStore, type EvidenceStore } from "../../intel/store.js";
import { ACCOUNT, event, evidence, finding, KEY_ID, RUN_ID } from "../../model/__fixtures__/samples.js";
import { type BehavioralAggregates, type DailyAggregate, emptyDailyAggregate } from "../../model/aggregates.js";
import { DEFAULT_AGENT_CEILINGS, type ModelRole } from "../../model/config.js";
import type { EventRecord } from "../../model/event.js";
import { type Finding, findingIdFor } from "../../model/finding.js";
import { type FindingId, type Sev, sha256Hex } from "../../model/primitives.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import { LanePaused } from "../../run/agents/signed-model-runtime.js";
import { type AgentsStepInput, runAgentsStep } from "../../run/agents/step.js";
import type { AgentBudget } from "../ceilings.js";
import type { ProposalDraft, TriageCall } from "../turn.js";
import { CANARIES, LOCK, NOW, PRICES, reply, table } from "./__fixtures__/world.js";
import { NO_PREVIOUS_STEP } from "./schedule.js";
import {
  AGENT_TRIAGE_DEFERRED,
  type CaseMembership,
  checkedTriageStatement,
  firstUseStatements,
  historyFactWords,
  judgeUnit,
  neverProposed,
  reuseVerdict,
  seenBeforeStatements,
  TRIAGE_UNITS_MAX,
  type TriageRefuterInput,
  type TriageRefuterPorts,
  type TriageStatement,
  type TriageStatementInput,
  type TriageUnit,
  triageRole,
  triageUnits,
} from "./triage.js";

// TRIAGE. Units by lineage, units with no actor by rule and resource class, 40 a tick ranked by code;
// the triage role escalates to lead when code says; `matches_history` is a fact, never a judgement, and never on high,
// critical, case members or a first_use; suppression proposals are unsigned rows the refuter argues against; a cached
// verdict is bound to the hash of its unit's finding set.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): string => c.repeat(32);
const U7 = h("1");
const K7 = h("5");
const K9 = h("6");
const NET = h("c");
const USE_DAY = "2026-09-08";
const dayAgo = (i: number): string =>
  new Date(Date.parse(`${USE_DAY}T00:00:00Z`) - i * 86_400_000).toISOString().slice(0, 10);
const CONN = {
  tls: "TLSv1.3",
  cipher: "TLS_AES_128_GCM_SHA256",
  host: "regional",
  vpce: false,
  key: "long_term",
  console: false,
};

function ev(n: number, time: string, key = K7, arn = U7, handle = "user-7"): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time,
      event_name: "ListUsers",
      read_only: true,
      request: {},
      response_ref: undefined,
      resources: [],
      src: { ip_class: "unknown", ip_h: h("8"), net_h: NET },
      conn: CONN,
      principal: { ...base.principal, arn_h: arn, handle, access_key_h: key },
    }),
  ) as EventRecord;
}

const USE1 = ev(1, `${USE_DAY}T08:00:00.000Z`);
const USE2 = ev(2, `${USE_DAY}T08:05:00.000Z`);
const OTHER = ev(3, `${USE_DAY}T08:10:00.000Z`, K9, h("2"), "user-8");
const PRIOR = Array.from({ length: 22 }, (_, i) => ev(100 + i, `${dayAgo(i + 1)}T12:00:00.000Z`));
const EVID = evidence();

function day(): DailyAggregate {
  const d = emptyDailyAggregate();
  d.drained[`${ACCOUNT}|us-east-1|identity`] = 1;
  d.days_complete[`${ACCOUNT}|us-east-1|identity`] = 1;
  d.principal_net[`${U7}|${NET}`] = 2;
  return d;
}
function aggs(): BehavioralAggregates {
  const daily: Record<string, DailyAggregate> = {};
  for (let i = 1; i <= 22; i++) daily[dayAgo(i)] = day();
  return { fingerprint_key_id: KEY_ID, warm_days: 22, daily };
}

interface F {
  rule?: string;
  sev?: Sev;
  ref?: string;
  state?: Finding["state"];
  seed?: string;
  handle?: string;
  facts?: Finding["facts"];
}
function f(o: F = {}): Finding {
  const fp = sha256Hex(`${o.rule ?? "V-017a"}|${o.seed ?? o.ref ?? "x"}|${o.handle ?? ""}`);
  const ref = o.ref ?? USE1.tid;
  return {
    ...finding(),
    fingerprint: fp,
    finding_id: findingIdFor(fp),
    rule_id: o.rule ?? "V-017a",
    severity: { floor: "low", ceiling: "critical", assigned: o.sev ?? "medium", reasons: [] },
    state: o.state ?? "NEW",
    first_seen: `${USE_DAY}T08:30:00.000Z`,
    last_seen: `${USE_DAY}T08:30:00.000Z`,
    evidence: [{ ref, fields: ["principal.arn_h"], ahash_at_eval: sha256Hex("x") }],
    resources: [{ handle: o.handle ?? "res-2", type: "AWS::S3::Bucket", asset_class: "prod_db" }],
    facts: o.facts ?? {},
    ...(o.state === "RESOLVED" ? { resolved_at: `${USE_DAY}T08:40:00.000Z` } : {}),
  } as Finding;
}

function receipt(): CollectorReceipt {
  return {
    collector: "cloudtrail-events",
    account: ACCOUNT,
    region: "us-east-1",
    status: "OK",
    pages: 1,
    next_token_exhausted: true,
    items: 1,
    bytes: 1,
    api_calls: 1,
    duration_ms: 1,
    errors: [],
    controls: [],
    expected_actions_denied: [],
  } as CollectorReceipt;
}

function storeOf(findings: Finding[], extra: EventRecord[] = []): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: [EVID],
    events: [USE1, USE2, OTHER, ...PRIOR, ...extra],
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: aggs(),
    coverage: {
      receipts: [receipt()],
      controls: [],
      regions_by_account: { [ACCOUNT]: ["us-east-1"] },
      clusters: [],
    },
  });
}

const NO_CASES: CaseMembership = new Map();
const onlyUnit = (store: EvidenceStore): TriageUnit => {
  const u = triageUnits(store).units;
  expect(u).toHaveLength(1);
  return u[0] as TriageUnit;
};

// The code's statements for a unit, numbered s1.., plus any extra.
function statementsOf(unit: TriageUnit, store: EvidenceStore, extra: TriageStatementInput[] = []) {
  const all = [...seenBeforeStatements(unit, store), ...extra];
  return new Map(all.map((s, i) => [`s${i + 1}`, { ...s, id: `s${i + 1}` } as TriageStatement]));
}

const silentRefuter = (): TriageRefuterPorts & { calls: number } => {
  const r = {
    calls: 0,
    converse: () => {
      r.calls++;
      return Promise.resolve({ counter: [] });
    },
    query: async () => ({ ok: false }) as const,
    check: async () => ({ confirmed: false }) as const,
  };
  return r;
};

const mh = (because: string[]): TriageCall => ({ unit: "u1", call: "matches_history", because });
const sup = (o: Partial<Extract<ProposalDraft, { kind: "suppression" }>> = {}): ProposalDraft => ({
  kind: "suppression",
  rule: "V-017a",
  subject: "res-2",
  expires_days: 14,
  because: ["s1", "s2"],
  ...o,
});

describe("triage units", () => {
  it("groups by actor lineage first, and findings with no actor by rule and resource class", () => {
    const store = storeOf([
      f({ seed: "a" }),
      f({ seed: "b", ref: USE2.tid, rule: "V-013a" }),
      f({ seed: "c", ref: EVID.eid, rule: "V-031" }),
      f({ seed: "d", ref: EVID.eid, rule: "V-031", handle: "res-9" }),
      f({ seed: "e", ref: EVID.eid, rule: "V-032" }),
      f({ seed: "z", state: "RESOLVED", rule: "V-099" }),
    ]);
    const { units, deferred, signal } = triageUnits(store);
    expect(deferred).toBe(0);
    expect(signal).toBeNull();
    const byBasis = units.map((u) => `${u.basis}:${u.findings.length}`).sort();
    expect(byBasis).toEqual(["lineage:2", "rule_class:1", "rule_class:2"]);
  });

  it("takes at most 40 units a tick, ranked by jewel reach then severity, and counts the rest", () => {
    const many = Array.from({ length: 45 }, (_, i) =>
      f({ seed: `n${i}`, ref: EVID.eid, rule: `V-${String(100 + i)}`, sev: i === 44 ? "low" : "medium" }),
    );
    const high = f({ seed: "hi", ref: EVID.eid, rule: "V-200", sev: "high" });
    const store = storeOf([...many, high]);
    const reach = new Map<FindingId, number>([[many[44]?.finding_id as FindingId, 2]]);
    const r = triageUnits(store, { jewel_reach: reach });
    expect(r.units).toHaveLength(TRIAGE_UNITS_MAX);
    expect(r.deferred).toBe(6);
    expect(r.units[0]?.findings).toEqual([many[44]?.finding_id]);
    expect(r.units[1]?.findings).toEqual([high.finding_id]);
    expect(r.signal).toMatchObject({ code: AGENT_TRIAGE_DEFERRED, facts: { deferred: 6 } });
  });

  it("binds each unit to the hash of its finding set: a new finding changes it", () => {
    const a = onlyUnit(storeOf([f({ seed: "a" })]));
    const b = onlyUnit(storeOf([f({ seed: "a" }), f({ seed: "b", ref: USE2.tid })]));
    expect(a.finding_set_sha256).not.toBe(b.finding_set_sha256);
    expect(onlyUnit(storeOf([f({ seed: "a" })])).finding_set_sha256).toBe(a.finding_set_sha256);
  });
});

describe("triage role", () => {
  it("escalates to lead when code says: severity high or more, part of a case, or claims rejected", () => {
    const low = onlyUnit(storeOf([f()]));
    expect(triageRole(low, NO_CASES)).toBe("triage");
    expect(triageRole(onlyUnit(storeOf([f({ sev: "high" })])), NO_CASES)).toBe("lead");
    const cased: CaseMembership = new Map([[low.findings[0] as FindingId, { case_id: "c1", status: "suspected" }]]);
    expect(triageRole(low, cased)).toBe("lead");
    expect(triageRole(low, NO_CASES, { claims_rejected: true })).toBe("lead");
  });
});

describe("matches_history", () => {
  const store = storeOf([f()]);
  const unit = onlyUnit(store);
  const st = statementsOf(unit, store);

  it.each([false, true])(
    "requires matching counter rows to contest a verdict or proposal (matches %s)",
    async (matches) => {
      const ref: TriageRefuterPorts = {
        ...silentRefuter(),
        converse: async () => ({ counter: [{ query: { op: "entity", ref: "user-7" } }] }),
        query: async () => ({ ok: true, value: { rows: matches ? [{ seen: true }] : [] } }),
      };
      const j = await judgeUnit(
        {
          unit,
          store,
          statements: st,
          calls: [mh(["s1", "s2"])],
          proposals: [sup()],
          cases: NO_CASES,
          proposals_allowed: true,
        },
        ref,
      );
      expect(j.verdict?.contested).toBe(matches);
      expect(j.proposals[0]?.requires_counter_ack).toBe(matches);
    },
  );

  it("retains checked first use and requires a checked link to this unit for escalation", async () => {
    const statement = (claim: CaseStatement["claim"]): CaseStatement => ({
      claim,
      status: "confirmed",
      cites: [],
      proposed_by: "t4",
    });
    const first = statement({ t: "first_use", principal: USE1.tid, dimension: "region", value: USE1.tid });
    const firstUse = checkedTriageStatement("s3", first, store);
    expect(firstUse).toMatchObject({ kind: "first_use", confirmed: true, principal: U7 });
    const statements = new Map(st).set("s3", firstUse);
    const base = { unit, store, statements, proposals: [], cases: NO_CASES, proposals_allowed: true };
    const history = await judgeUnit({ ...base, calls: [mh(["s1", "s2"])] }, silentRefuter());
    expect(history.drops).toContain("excluded_first_use");
    const link = (s: CaseStatement) => {
      statements.set("s4", checkedTriageStatement("s4", s, store));
      return judgeUnit(
        { ...base, claims: new Map([["s4", s]]), calls: [{ unit: "u1", call: "escalate", because: ["s4"] }] },
        null,
      );
    };
    expect(
      (await link(statement({ t: "did", actor: "user-7", action: "ListUsers", at: "2026-09-08T08" }))).drops,
    ).toContain("no_link");
    expect((await link(statement({ t: "same_actor", a: OTHER.tid, b: USE2.tid, via: "credential" }))).drops).toContain(
      "no_link",
    );
    expect(
      (await link(statement({ t: "same_actor", a: USE1.tid, b: USE2.tid, via: "credential" }))).verdict?.call,
    ).toBe("escalate");
  });

  it("code builds confirmed seen_before statements on network and fingerprint for each principal", () => {
    const kinds = [...st.values()].map((s) => (s.kind === "seen_before" ? `${s.dimension}:${s.status}:${s.days}` : ""));
    expect(kinds).toEqual(["network:confirmed:22", "fingerprint:confirmed:22"]);
  });

  it("is shown only as a fact with the day counts, never as expected, after the refuter ran on it", async () => {
    const ref = silentRefuter();
    const j = await judgeUnit(
      {
        unit,
        store,
        statements: st,
        calls: [mh(["s1", "s2"])],
        proposals: [],
        cases: NO_CASES,
        proposals_allowed: true,
      },
      ref,
    );
    expect(ref.calls).toBe(1);
    expect(j.verdict?.call).toBe("matches_history");
    expect(j.verdict?.fact).toEqual({ kind: "seen_before", network_days: 22, fingerprint_days: 22, of_days: 30 });
    const words = historyFactWords(j.verdict?.fact ?? null);
    expect(words).toContain("22 of 30 days");
    expect(words).not.toMatch(/expected|safe|normal|benign/i);
  });

  it("needs both dimensions: a network statement alone is refused", async () => {
    const j = await judgeUnit(
      { unit, store, statements: st, calls: [mh(["s1"])], proposals: [], cases: NO_CASES, proposals_allowed: true },
      silentRefuter(),
    );
    expect(j.verdict).toBeNull();
    expect(j.drops).toContain("no_grounds");
  });

  it("never on a high or critical finding, a case member, or a first_use on another dimension", async () => {
    for (const sev of ["high", "critical"] as const) {
      const s2 = storeOf([f({ sev })]);
      const u2 = onlyUnit(s2);
      const j = await judgeUnit(
        {
          unit: u2,
          store: s2,
          statements: statementsOf(u2, s2),
          calls: [mh(["s1", "s2"])],
          proposals: [],
          cases: NO_CASES,
          proposals_allowed: true,
        },
        silentRefuter(),
      );
      expect(j.verdict, sev).toBeNull();
      expect(j.drops).toContain("excluded_severity");
    }
    const cased: CaseMembership = new Map([[unit.findings[0] as FindingId, { case_id: "c1", status: "suspected" }]]);
    const c = await judgeUnit(
      { unit, store, statements: st, calls: [mh(["s1", "s2"])], proposals: [], cases: cased, proposals_allowed: true },
      silentRefuter(),
    );
    expect(c.drops).toContain("excluded_case");
    const withFirstUse = statementsOf(unit, store, [
      { kind: "first_use", principal: U7, dimension: "region", confirmed: true },
    ]);
    const fu = await judgeUnit(
      {
        unit,
        store,
        statements: withFirstUse,
        calls: [mh(["s1", "s2"])],
        proposals: [],
        cases: NO_CASES,
        proposals_allowed: true,
      },
      silentRefuter(),
    );
    expect(fu.verdict).toBeNull();
    expect(fu.drops).toContain("excluded_first_use");
  });

  it("is withheld when the refuter cannot run: lowering attention needs the second check", async () => {
    const j = await judgeUnit(
      {
        unit,
        store,
        statements: st,
        calls: [mh(["s1", "s2"])],
        proposals: [sup()],
        cases: NO_CASES,
        proposals_allowed: true,
      },
      null,
    );
    expect(j.verdict).toBeNull();
    expect(j.proposals).toEqual([]);
    expect(j.refuter_off).toBe(true);
  });

  it("is contested, with the counter-fact, when code confirms a refuter's disconfirming claim", async () => {
    const ref: TriageRefuterPorts = {
      converse: async () => ({
        counter: [{ claim: { t: "denied_then_allowed", principal: "user-7", family: "identity" } }],
      }),
      query: async () => ({ ok: false }),
      check: async () => ({ confirmed: true, statement: "user-7" as never }),
    };
    const j = await judgeUnit(
      {
        unit,
        store,
        statements: st,
        calls: [mh(["s1", "s2"])],
        proposals: [sup()],
        cases: NO_CASES,
        proposals_allowed: true,
        closure: new Set(["user-7", "res-2"]),
      },
      ref,
    );
    expect(j.verdict?.contested).toBe(true);
    expect(j.verdict?.counter).toEqual([{ kind: "denied_then_allowed" }]);
    expect(j.proposals[0]?.contested).toBe(true);
    expect(j.proposals[0]?.requires_counter_ack).toBe(true);
  });

  it("drops a refuter counter that names a reference outside the closure", async () => {
    let checked = 0;
    const ref: TriageRefuterPorts = {
      converse: async () => ({ counter: [{ claim: { t: "revoked_then_used", principal: "user-99" } }] }),
      query: async () => ({ ok: false }),
      check: () => {
        checked++;
        return Promise.resolve({ confirmed: true, statement: "user-99" as never });
      },
    };
    const j = await judgeUnit(
      {
        unit,
        store,
        statements: st,
        calls: [mh(["s1", "s2"])],
        proposals: [],
        cases: NO_CASES,
        proposals_allowed: true,
        closure: new Set(["user-7"]),
      },
      ref,
    );
    expect(checked).toBe(0);
    expect(j.verdict?.contested).toBe(false);
  });
});

describe("suppression proposals", () => {
  const store = storeOf([f()]);
  const unit = onlyUnit(store);
  const st = statementsOf(unit, store);
  const run = (
    proposals: ProposalDraft[],
    o: { cases?: CaseMembership; allowed?: boolean; u?: TriageUnit; s?: EvidenceStore } = {},
  ) =>
    judgeUnit(
      {
        unit: o.u ?? unit,
        store: o.s ?? store,
        statements: o.s === undefined ? st : statementsOf(o.u as TriageUnit, o.s),
        calls: [mh(["s1", "s2"])],
        proposals,
        cases: o.cases ?? NO_CASES,
        proposals_allowed: o.allowed ?? true,
      },
      silentRefuter(),
    );

  it("becomes an unsigned row scoped to rule and exact subject, expiring within 30 days, citing its grounds", async () => {
    const j = await run([sup()]);
    expect(j.proposals).toEqual([
      expect.objectContaining({
        rule_id: "V-017a",
        subject: "res-2",
        expires_days: 14,
        because: ["s1", "s2"],
        contested: false,
        requires_counter_ack: false,
        unit_key: unit.key,
        finding_set_sha256: unit.finding_set_sha256,
      }),
    ]);
    // The row the console renders is exactly what triage built.
    expect(admitSuppressionRow(j.proposals[0], { tripped: false })).toEqual(j.proposals[0]);
  });

  it("is refused without the grounds, outside the unit, or when the signed policy does not allow suppression proposals", async () => {
    expect((await run([sup({ because: ["s1"] })])).proposals).toEqual([]);
    expect((await run([sup({ subject: "res-77" })])).proposals).toEqual([]);
    expect((await run([sup({ rule: "V-013a" })])).proposals).toEqual([]);
    const off = await run([sup()], { allowed: false });
    expect(off.proposals).toEqual([]);
    expect(off.drops).toContain("proposals_off");
  });

  it("is never proposed for an ember, tamper, alert-cut, bait or self finding, an active_attack case, or a critical", async () => {
    expect(neverProposed(f({ rule: "V-045" }))).toBe(true);
    expect(neverProposed(f({ rule: "V-002" }))).toBe(true);
    expect(neverProposed(f({ rule: "V-044" }))).toBe(true);
    expect(neverProposed(f({ rule: "V-024", facts: { check: "ALERT_CUT_EVENT" } }))).toBe(true);
    expect(neverProposed(f({ rule: "V-024", facts: { check: "SELF_ALARM_PATH_CUT" } }))).toBe(true);
    expect(neverProposed(f({ sev: "critical" }))).toBe(true);
    expect(neverProposed(f())).toBe(false);
    for (const rule of ["V-045", "V-002", "V-044"]) {
      const s = storeOf([f({ rule })]);
      const u = onlyUnit(s);
      const j = await run([sup({ rule })], { u, s });
      expect(j.proposals, rule).toEqual([]);
      expect(j.drops).toContain("never_proposed");
    }
    const active: CaseMembership = new Map([
      [unit.findings[0] as FindingId, { case_id: "c1", status: "active_attack" }],
    ]);
    expect((await run([sup()], { cases: active })).proposals).toEqual([]);
  });
});

// Every distinct network and fingerprint among the unit's cited calls is checked, and the refuter argues against each
// proposal on the proposal's own rule, subject and grounds.
describe("history grounds over every cited value, and a refuter pass per proposal", () => {
  // The bad call came first, from a network user-7 never used; the later call is from the usual one.
  const ODD = JSON.parse(
    JSON.stringify({ ...ev(4, `${USE_DAY}T07:50:00.000Z`), src: { ip_class: "unknown", ip_h: h("9"), net_h: h("d") } }),
  ) as EventRecord;

  it("checks each distinct value and denies the grounds when one is not seen before", async () => {
    const store = storeOf([f({ seed: "a", ref: ODD.tid }), f({ seed: "b", ref: USE2.tid })], [ODD]);
    const unit = onlyUnit(store);
    const all = seenBeforeStatements(unit, store);
    const nets = all.filter((x) => x.kind === "seen_before" && x.dimension === "network");
    expect(nets.map((x) => (x.kind === "seen_before" ? x.value : ""))).toEqual([ODD.tid, USE2.tid]);
    const statuses = nets.map((x) => (x.kind === "seen_before" ? x.status : ""));
    expect(statuses[0]).not.toBe("confirmed");
    expect(statuses[1]).toBe("confirmed");
    const st = statementsOf(unit, store);
    // Cite only the confirmed ones: the unseen network is still the unit's, so no history grounds.
    const confirmed = [...st.values()]
      .filter((x) => x.kind === "seen_before" && x.status === "confirmed")
      .map((x) => x.id);
    const j = await judgeUnit(
      { unit, store, statements: st, calls: [mh(confirmed)], proposals: [], cases: NO_CASES, proposals_allowed: true },
      silentRefuter(),
    );
    expect(j.verdict).toBeNull();
    expect(j.drops).toContain("no_grounds");
  });

  it("hands the refuter each proposal's rule, subject and own grounds, and contests it only by its own counters", async () => {
    const store = storeOf([f()]);
    const unit = onlyUnit(store);
    const st = statementsOf(unit, store, [
      { kind: "keeper_disposition", rule_id: "V-017a", subject: "res-2", signed: true },
    ]);
    const seen: TriageRefuterInput[] = [];
    const ref: TriageRefuterPorts = {
      converse: (input) => {
        seen.push(input);
        return Promise.resolve(
          input.argue.includes("suppression")
            ? { counter: [{ claim: { t: "denied_then_allowed", principal: "user-7", family: "identity" } }] }
            : { counter: [] },
        );
      },
      query: async () => ({ ok: false }),
      check: async () => ({ confirmed: true, statement: "user-7" as never }),
    };
    const j = await judgeUnit(
      {
        unit,
        store,
        statements: st,
        calls: [mh(["s1", "s2"])],
        proposals: [sup({ because: ["s3"] })],
        cases: NO_CASES,
        proposals_allowed: true,
        closure: new Set(["user-7", "res-2"]),
      },
      ref,
    );
    expect(seen).toHaveLength(2);
    expect(seen[0]).toMatchObject({ argue: ["matches_history"] });
    expect(seen[0]?.proposal).toBeUndefined();
    expect(seen[1]).toMatchObject({ argue: ["suppression"], proposal: { rule: "V-017a", subject: "res-2" } });
    expect(seen[1]?.statements.map((x) => x.kind)).toEqual(["keeper_disposition"]);
    expect(j.verdict?.contested).toBe(false);
    expect(j.proposals[0]).toMatchObject({ contested: true, requires_counter_ack: true });
    expect(j.proposals[0]?.counter).toEqual([{ kind: "denied_then_allowed" }]);
  });
});

describe("verdict reuse", () => {
  const store = storeOf([f()]);
  const unit = onlyUnit(store);
  const st = statementsOf(unit, store);

  it("reuses a verdict while its finding set and statements hold, and re-triages otherwise", async () => {
    const j = await judgeUnit(
      {
        unit,
        store,
        statements: st,
        calls: [mh(["s1", "s2"])],
        proposals: [],
        cases: NO_CASES,
        proposals_allowed: true,
      },
      silentRefuter(),
    );
    const mem = {
      unit_key: unit.key,
      finding_set_sha256: unit.finding_set_sha256,
      verdict: j.verdict as NonNullable<typeof j.verdict>,
      statements: [...st.values()],
    };
    expect(reuseVerdict(mem, unit, () => true)).toEqual(j.verdict);
    expect(reuseVerdict(mem, unit, () => false)).toBeNull();
    const grown = onlyUnit(storeOf([f(), f({ seed: "b", ref: USE2.tid })]));
    expect(reuseVerdict(mem, grown, () => true)).toBeNull();
  });
});

describe("triage in the scheduled step", () => {
  const done = { queries: [], reads: [], claims: [], done: true };
  const lower = { ...done, verdicts: [mh(["s1", "s2"])] };
  const step = (store: EvidenceStore, converse: AgentsStepInput["converse"]): AgentsStepInput => ({
    store,
    converse,
    lock: LOCK,
    prices: PRICES,
    canaries: CANARIES,
    run_id: RUN_ID,
    day: USE_DAY,
    now: () => NOW,
    policy: {
      ceilings: DEFAULT_AGENT_CEILINGS,
      max_cases: 6,
      models: {},
      allow_global_profile: false,
      home_region: "us-east-1",
      proposals: ["suppress", "harden"],
    },
    daySpend: { ok: true, day: USE_DAY, usd: 0, gb: 0, chats: new Map() },
    prevAttack: null,
    seeds: [],
    investigations: [],
    records: [],
    table: { ...table(), size: 4 },
    rng: () => 0.5,
    followup: {
      lookupEvents: async () => ({ events: [] }),
      insights: async () => ({ gb_scanned: 0 }),
      iamEntity: async () => ({ evidence: [] }),
      simulate: async () => ({ evidence: [] }),
      sweepCache: () => ({ evidence: [] }),
      storedEvents: () => [],
      lookupSlack: () => 0,
      keyed: () => h("1"),
    },
    resolve: { lookup: () => undefined, k8s_identities: new Set(), embers: new Set() },
    lexicon: null,
    code_only_prev: [],
    accused_prev: [],
    keyOf: (key) => store.handles.get(key),
    earlier: [],
    shadow_days: 7,
    wall_cap_ms: 60_000,
    prev_step: NO_PREVIOUS_STEP,
  });
  const posture = { ...f(), mode: "state" as const };
  const routine = storeOf([posture]);
  const ordinary: NonNullable<AgentsStepInput["converse"]> = async (_, role) =>
    reply(role === "triage" ? lower : role === "refuter" ? { counter: [] } : done, 1);

  it("excludes a new region even on a familiar network and fingerprint", async () => {
    const use = { ...ev(4, `${USE_DAY}T08:20:00.000Z`), region: "us-west-2" };
    const store = storeOf([f({ ref: use.tid })], [use]);
    const unit = onlyUnit(store);
    expect(seenBeforeStatements(unit, store)).toMatchObject([{ status: "confirmed" }, { status: "confirmed" }]);
    expect(firstUseStatements(unit, store)).toEqual([
      { kind: "first_use", principal: U7, dimension: "region", confirmed: true },
    ]);
    const calls = vi.fn(ordinary);
    const output = await runAgentsStep(step(store, calls));
    expect(output.counts.triaged).toBe(1);
    expect(output.triage).toEqual([]);
    expect(calls.mock.calls.map(([, role]) => role)).not.toContain("refuter");
  });

  it("moves the clean-history cutoff to a prior oddity and sizes the refuter at the serialized token estimate", async () => {
    const unusual = { ...ev(4, `${dayAgo(1)}T18:00:00.000Z`), region: "us-west-2" };
    const store = storeOf([f()], [unusual]);
    const calls = vi.fn(ordinary);
    const reservations: Parameters<AgentBudget["reserveCall"]>[0][] = [];
    const output = await runAgentsStep({
      ...step(store, calls),
      probe: (budget) => {
        const reserve = budget.reserveCall.bind(budget);
        vi.spyOn(budget, "reserveCall").mockImplementation((request) => {
          reservations.push(request);
          return reserve(request);
        });
        return Promise.resolve(new Set<ModelRole>());
      },
    });
    expect(output.triage[0]?.fact).toMatchObject({ fingerprint_days: 21, network_days: 21 });
    const req = calls.mock.calls.find(([, role]) => role === "refuter")?.[0];
    if (!req) throw new Error("expected a refuter request");
    const { system, messages, schema } = req;
    expect(system).toHaveLength(1);
    expect(reservations.find((r) => r.role === "refuter")?.tokens_in).toBe(
      Math.ceil(JSON.stringify({ system, messages, schema }).length / 2),
    );
  });

  it("skips roles refused by the probe and leaves paused daily work open", async () => {
    const calls = vi.fn(ordinary);
    const output = await runAgentsStep({
      ...step(routine, calls),
      probe: async () => new Set<ModelRole>(["triage", "hunt"]),
    });
    expect(calls).not.toHaveBeenCalled();
    expect(output.counts.triaged).toBe(0);
    expect(output.result.spend.usd).toBe(0);
    expect(output.result.schedule?.harden).toBe(false);
  });

  it("does not charge a refused refuter or accept a truncated counter reply", async () => {
    const paused = await runAgentsStep({
      ...step(routine, ordinary),
      probe: async () => new Set<ModelRole>(["refuter"]),
    });
    const refused = await runAgentsStep(
      step(routine, async (req, role) => {
        if (role === "refuter") throw new LanePaused("route");
        return await ordinary(req, role);
      }),
    );
    const truncated = await runAgentsStep(
      step(routine, async (req, role) => {
        const out = await ordinary(req, role);
        return role === "refuter" ? { ...out, stopReason: "max_tokens" } : out;
      }),
    );
    expect(refused.result.spend.usd).toBeCloseTo(paused.result.spend.usd, 12);
    expect(truncated.result.spend.usd).toBeGreaterThan(paused.result.spend.usd);
    for (const output of [paused, refused, truncated]) {
      expect(output.triage).toEqual([]);
      expect(output.result.self_codes).toContain("AGENT_REFUTER_UNAVAILABLE");
    }
  });

  it("stops before the next job on a refuter canary", async () => {
    const roles: (ModelRole | undefined)[] = [];
    const output = await runAgentsStep(
      step(routine, async (req, role) => {
        roles.push(role);
        return role === "refuter" ? reply({ counter: [], text: CANARIES.prompt_leak }, 1) : await ordinary(req, role);
      }),
    );
    expect(output.counts.jobs).toContain("harden");
    expect(roles).toEqual(["triage", "refuter"]);
    expect(output.result.self_codes).toContain("AGENT_CANARY_HIT");
    expect(output.result.canary_hits).toEqual([{ subject: "agents", kind: "prompt_leak" }]);
    expect(output.result.schedule?.harden).toBe(false);
    expect(output.triage).toEqual([]);
  });

  it.each(["refusal", "max_tokens", "schema"] as const)(
    "leaves daily work open after a first-turn %s",
    async (reason) => {
      const output = await runAgentsStep(
        step(routine, async (req, role) => {
          if (role !== "hunt") return await ordinary(req, role);
          return reason === "schema" ? reply({ done: true }, 1) : { ...reply(done, 1), stopReason: reason };
        }),
      );
      expect(output.result.block?.drops.schema).toBeGreaterThan(0);
      expect(output.result.schedule?.harden).toBe(false);
      expect(output.result.schedule?.hunt).toBeNull();
    },
  );
});
