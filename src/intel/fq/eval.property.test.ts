import { describe, expect, it } from "vitest";
import { ACCOUNT, aggregates, event, evidence, finding, RUN_ID, receipt } from "../../model/__fixtures__/samples.js";
import { type EventRecord, familyOf, IpClass } from "../../model/event.js";
import { type EvidenceRecord, eidFor } from "../../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { BUDGET_IDS } from "../../obs/contract.js";
import { LABEL_DOMAINS } from "../../obs/labels.js";
import { OP_BUDGET_IDS, OP_BUDGETS } from "../../run/budgets.js";
import { property, Rand } from "../../testing/rng.js";
import { buildEvidenceStore, type EvidenceStore, type EvidenceStoreInput } from "../store.js";
import { budgetRefusal, estimateCost, keyOf, resourceKey } from "./cost.js";
import { evaluate, type QueryResult } from "./eval.js";
import { BASELINE_DIMENSIONS, type EventsQ } from "./types.js";
import { isRefusal, type ValidatedQuery, validateQuery } from "./validate.js";

// (steps 2-3): FQ cost and evaluation, held by generated stores and queries. For every query the validator accepts: the
// visits evaluate counts never exceed estimateCost; totals equal a brute-force count; rows are sorted, cut at the limit
// and deterministic, whatever order the store was built from.

const HORIZON = "2026-09-08T06:00:00Z";
const AWS_NOW = "2026-09-08T06:20:00Z";
const NAMES: readonly [string, string][] = [
  ["iam.amazonaws.com", "CreateAccessKey"],
  ["cloudtrail.amazonaws.com", "StopLogging"],
  ["signin.amazonaws.com", "ConsoleLogin"],
  ["sts.amazonaws.com", "AssumeRole"],
  ["secretsmanager.amazonaws.com", "GetSecretValue"],
];
const hex = (n: number) => n.toString(16).padStart(32, "0");
const PRINCIPALS = [1, 2, 3, 4].map((i) => ({ handle: `user-${i}`, h: hex(100 + i) }));
const RESOURCES = [1, 2, 3, 4, 5].map((i) => ({ handle: `res-${i}`, h: hex(200 + i) }));
const KEYS = [1, 2, 3, 4, 5, 6].map((i) => hex(300 + i));
const REGIONS = ["us-east-1", "eu-west-1"];

function genEvent(r: Rand, i: number): EventRecord {
  const [source, name] = r.pick(NAMES);
  const p = r.pick(PRINCIPALS);
  const res = r.pick(RESOURCES);
  const base = event();
  const minutes = r.int(0, 3 * 24 * 60);
  const e: EventRecord = {
    ...base,
    tid: `t/${hex(i).slice(0, 8)}-1234-4abc-8def-${hex(i).slice(20)}`,
    time: new Date(Date.parse(HORIZON) - minutes * 60_000).toISOString().replace(".000Z", "Z"),
    region: r.pick(REGIONS),
    event_source: source,
    event_name: name,
    read_only: r.chance(0.3),
    principal: {
      ...base.principal,
      arn_h: p.h,
      handle: p.handle,
      access_key_h: r.pick(KEYS),
      ...(r.chance(0.4) ? { session_issuer_h: r.pick(KEYS) } : {}),
    },
    src: { ip_class: r.pick(IpClass.options), ip_h: r.pick(KEYS) },
    resources: r.chance(0.8) ? [{ type: "AWS::IAM::User", arn_h: res.h, handle: res.handle }] : [],
    ...(r.chance(0.3) ? { response_ref: { access_key_h: r.pick(KEYS) } } : { response_ref: undefined }),
    ...(r.chance(0.2) ? { error_code: "AccessDenied" } : {}),
  };
  return e;
}

function genEvidence(r: Rand, i: number): EvidenceRecord {
  const res = RESOURCES[i % RESOURCES.length] ?? (RESOURCES[0] as (typeof RESOURCES)[number]);
  return {
    ...evidence(),
    eid: eidFor("iam.user", ACCOUNT, "global", `AIDA${i}${r.int(0, 9)}`),
    resource: { type: "AWS::IAM::User", stable_id_h: res.h, handle: res.handle },
  };
}

function genFinding(r: Rand, i: number, ev: readonly EvidenceRecord[]): Finding {
  const fp = fingerprintFor("V-004", 1, [`k${i}`]);
  const cite = r.pick(ev);
  return {
    ...finding(),
    fingerprint: fp,
    finding_id: findingIdFor(fp),
    state: r.pick(["NEW", "PERSISTING"] as const),
    resources: [{ handle: cite.resource.handle, type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: [{ ref: cite.eid, fields: ["material.x"], ahash_at_eval: cite.ahash }],
  };
}

function genInput(r: Rand): EvidenceStoreInput {
  const events = Array.from({ length: r.int(0, 60) }, (_, i) => genEvent(r, i + 1));
  const ev = Array.from({ length: r.int(1, 8) }, (_, i) => genEvidence(r, i));
  const findings = Array.from({ length: r.int(0, 6) }, (_, i) => genFinding(r, i, ev));
  const agg = aggregates();
  const day = agg.daily["2026-09-08"];
  if (day !== undefined) {
    for (const p of PRINCIPALS) {
      if (r.chance(0.5)) day.principal_event[`${p.h}|CreateAccessKey`] = r.int(1, 9);
      if (r.chance(0.5)) day.first_seen[p.h] = HORIZON;
      if (r.chance(0.5)) day.principal_regions[`${p.h}|eu-west-1`] = r.int(1, 9);
    }
  }
  return {
    run_id: RUN_ID,
    profile: "full",
    aws_now: AWS_NOW,
    horizon: HORIZON,
    evidence: ev,
    events,
    findings,
    history: {
      baseline: findings.slice(0, 2),
      resolved: findings.map((f) => ({ fingerprint: f.fingerprint, resolved_at: HORIZON })),
    },
    aggregates: agg,
    coverage: {
      receipts: [receipt(), { ...receipt(), region: "eu-west-1" }],
      controls: [],
      regions_by_account: { [ACCOUNT]: REGIONS },
      clusters: [],
    },
  };
}

function closureOf(s: EvidenceStore): string[] {
  return [
    ...PRINCIPALS.map((p) => p.handle),
    ...RESOURCES.map((x) => x.handle),
    ...s.evidence.keys(),
    ...s.events.keys(),
  ];
}

function genEventsQ(r: Rand, s: EvidenceStore): EventsQ {
  const where: Record<string, unknown> = {};
  if (r.chance(0.4)) where.actor = r.pick(PRINCIPALS).handle;
  if (r.chance(0.3)) where.resource = r.chance(0.5) ? r.pick(RESOURCES).handle : r.pick([...s.evidence.keys()]);
  if (r.chance(0.3)) where.family = familyOf(...(r.pick(NAMES) as [string, string]));
  if (r.chance(0.3)) where.event_name = r.shuffle(NAMES.map((n) => n[1])).slice(0, r.int(1, 3));
  if (r.chance(0.3)) where.failed = r.chance(0.5);
  if (r.chance(0.3)) where.read_only = r.chance(0.5);
  if (r.chance(0.3)) where.ip_class = r.shuffle([...IpClass.options]).slice(0, r.int(1, 3));
  const q: Record<string, unknown> = { op: "events", where, limit: r.int(1, 50) };
  if (r.chance(0.3)) q.window = { from: "2026-09-06T12", to: r.pick(["2026-09-07T00", "2026-09-08T06"]) };
  return q as EventsQ;
}

function genQuery(r: Rand, s: EvidenceStore): unknown {
  const tids = [...s.events.keys()];
  switch (r.int(0, 7)) {
    case 0:
      return genEventsQ(r, s);
    case 1:
      return { op: "count", of: genEventsQ(r, s), by: r.pick(["event_name", "actor", "region", "hour", "ip_class"]) };
    case 2:
      return { op: "entity", ref: r.chance(0.5) ? r.pick(RESOURCES).handle : r.pick([...s.evidence.keys()]) };
    case 3:
      return {
        op: "lineage",
        from: tids.length > 0 && r.chance(0.6) ? r.pick(tids) : r.pick(PRINCIPALS).handle,
        kind: r.pick(["credential", "session"]),
        depth: r.int(1, 3),
      };
    case 4:
      return { op: "baseline", actor: r.pick(PRINCIPALS).handle, dimension: r.pick(BASELINE_DIMENSIONS) };
    case 5:
      return { op: "findings", where: r.chance(0.5) ? { subject: r.pick(RESOURCES).handle } : { state: ["NEW"] } };
    case 6:
      return { op: "history", finding: r.pick([...s.findings.keys(), finding().finding_id]), days: r.int(1, 30) };
    default:
      return { op: "coverage", scope: r.chance(0.5) ? { region: r.pick(REGIONS) } : {} };
  }
}

// An independent count of an events query's matches: every event, every filter, no index.
function bruteEvents(q: EventsQ, s: EvidenceStore): string[] {
  const w = q.where;
  const actor = keyOf(s, w.actor);
  const res = resourceKey(s, w.resource);
  return [...s.events.values()]
    .filter((e) => actor === undefined || e.principal.arn_h === actor)
    .filter((e) => res === undefined || e.resources.some((x) => x.arn_h === res))
    .filter((e) => w.family === undefined || familyOf(e.event_source, e.event_name) === w.family)
    .filter((e) => w.event_name === undefined || w.event_name.includes(e.event_name))
    .filter((e) => w.failed === undefined || (e.error_code !== undefined) === w.failed)
    .filter((e) => w.read_only === undefined || e.read_only === w.read_only)
    .filter((e) => w.ip_class === undefined || w.ip_class.includes(e.src.ip_class))
    .filter((e) => q.window?.from === undefined || e.time.slice(0, 13) >= q.window.from)
    .filter((e) => q.window?.to === undefined || e.time.slice(0, 13) <= q.window.to)
    .map((e) => e.tid);
}

function shuffledStore(r: Rand, input: EvidenceStoreInput): EvidenceStore {
  return buildEvidenceStore({
    ...input,
    events: r.shuffle(input.events),
    evidence: r.shuffle(input.evidence),
    findings: r.shuffle(input.findings),
  });
}

describe("FQ cost and evaluation (property)", () => {
  it("never visits more rows than the estimate, and matches a brute-force count", () => {
    let evaluated = 0;
    property({ seed: 4242, runs: 300 }, (r) => {
      const input = genInput(r);
      const s = buildEvidenceStore(input);
      const closure = closureOf(s);
      for (let i = 0; i < 6; i += 1) {
        const v = validateQuery(genQuery(r, s), { closure }, s);
        if (isRefusal(v)) continue;
        evaluated += 1;
        const out: QueryResult = evaluate(v, s);
        expect(out.visits).toBeLessThanOrEqual(estimateCost(v.query, s));
        expect(out.rows.length).toBe(Math.min(out.total, out.rows.length));
        expect(out.truncated).toBe(out.total > out.rows.length);
        // Deterministic, and independent of the order the store was built from.
        expect(evaluate(v, s)).toEqual(out);
        expect(evaluate(v, shuffledStore(r, input)).result_sha256).toBe(out.result_sha256);
        const q = v.query;
        if (q.op === "events") {
          const want = bruteEvents(q, s);
          expect(out.total).toBe(want.length);
          expect(out.rows.length).toBe(Math.min(q.limit, want.length));
          expect(out.rows).toEqual(want.slice(0, q.limit).map((tid) => ({ kind: "event", tid })));
        }
        if (q.op === "count") {
          const want = bruteEvents(q.of, s);
          const sum = out.rows.reduce((n, row) => n + (row.kind === "group" ? row.n : 0), 0);
          if (!out.truncated) expect(sum).toBe(want.length);
          const ns = out.rows.map((row) => (row.kind === "group" ? row.n : 0));
          expect(ns).toEqual([...ns].sort((a, b) => b - a));
        }
      }
    });
    // The generator must actually exercise the evaluator.
    expect(evaluated).toBeGreaterThan(800);
  });

  it("refuses a query over the phase's remaining budget with FQ_BUDGET", () => {
    expect(budgetRefusal(11, 10)).toEqual({ ok: false, code: "FQ_BUDGET" });
    expect(budgetRefusal(10, 10)).toBeNull();
  });

  it("evaluates only a ValidatedQuery the validator made", () => {
    const s = buildEvidenceStore(genInput(new Rand(7)));
    const v = validateQuery({ op: "coverage", scope: {} }, { closure: [] }, s) as ValidatedQuery;
    expect(evaluate(v, s).total).toBe(2);
    expect(() => evaluate({ query: v.query, ast_sha256: v.ast_sha256 } as unknown as ValidatedQuery, s)).toThrow();
  });
});

describe("BudgetId", () => {
  it("is the closed enum the contract, the telemetry label domain and the run's limits share", () => {
    expect([...OP_BUDGET_IDS]).toEqual(["graph_ops", "glob_ops", "phase_a_rows", "phase_b_rows", "nameform_ops"]);
    expect(BUDGET_IDS).toBe(OP_BUDGET_IDS);
    expect([...LABEL_DOMAINS.budget]).toEqual([...OP_BUDGET_IDS]);
    expect(OP_BUDGETS.phase_a_rows).toBe(4_000_000);
    expect(OP_BUDGETS.phase_b_rows).toBe(1_000_000);
  });
});
