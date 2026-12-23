import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  aggregates,
  EID,
  EID2,
  event,
  evidence,
  FINDING_ID,
  finding,
  RUN_ID,
  receipt,
  T0,
  T1,
  TID,
  TID2,
} from "../../model/__fixtures__/samples.js";
import { CONTRACT as INTEL } from "../obs.contract.js";
import { buildEvidenceStore } from "../store.js";
import { FQ_REFUSAL_CODES, type FqRefusalCode, Query } from "./types.js";
import { type FqContext, isRefusal, ValidatedQuery, validateQuery } from "./validate.js";

// FQ's syntax tree and its validator. A query reaches evaluation only as a ValidatedQuery; everything else is refused
// by one closed code, and a refusal never carries the query's text.

const store = buildEvidenceStore({
  run_id: RUN_ID,
  profile: "full",
  aws_now: T1,
  horizon: T0,
  evidence: [evidence()],
  events: [event()],
  findings: [finding()],
  history: { baseline: [], resolved: [] },
  aggregates: aggregates(),
  coverage: { receipts: [receipt()], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
});

// The closure of a case that saw the sample's principal (user-7), its resource (res-1), the evidence and the event.
const CLOSURE = ["user-7", "res-1", "res-2", EID, TID, "cred-1", "acct-A"];
const ctx = { closure: CLOSURE };

function code(ast: unknown, c: FqContext = ctx): FqRefusalCode | "ok" {
  const r = validateQuery(ast, c, store);
  return isRefusal(r) ? r.code : "ok";
}

const events = (over: Record<string, unknown> = {}, where: Record<string, unknown> = {}) => ({
  op: "events",
  where: { actor: "user-7", ...where },
  limit: 10,
  ...over,
});

describe("FQ refusal codes", () => {
  it("are the closed enum the intelligence contract declares", () => {
    expect([...FQ_REFUSAL_CODES]).toEqual([
      "FQ_SCHEMA",
      "FQ_UNKNOWN_REF",
      "FQ_KIND_MISMATCH",
      "FQ_VOCAB",
      "FQ_WINDOW",
      "FQ_LIMIT",
      "FQ_DUPLICATE",
      "FQ_BUDGET",
      "FQ_GRAPH_UNAVAILABLE",
    ]);
    expect(INTEL.enums.FqRefusalCode).toBe(FQ_REFUSAL_CODES);
  });
});

describe("validateQuery: accepted queries", () => {
  const good: [string, unknown][] = [
    [
      "events by an actor",
      events({ window: { from: "2026-09-08T00", to: "2026-09-08T06" } }, { event_name: ["CreateAccessKey"] }),
    ],
    ["a count", { op: "count", of: events(), by: "event_name" }],
    ["an entity by evidence id", { op: "entity", ref: EID }],
    ["a lineage from an event", { op: "lineage", from: TID, kind: "credential", depth: 2 }],
    ["a baseline", { op: "baseline", actor: "user-7", dimension: "principal_event" }],
    ["findings on a subject", { op: "findings", where: { subject: "res-1", state: ["NEW", "CHANGED"] } }],
    ["a finding's history", { op: "history", finding: FINDING_ID, days: 30 }],
    ["coverage of a region", { op: "coverage", scope: { region: "us-east-1" }, event_name: "StopLogging" }],
  ];
  for (const [what, ast] of good) {
    it(`accepts ${what} as a branded, frozen ValidatedQuery`, () => {
      const r = validateQuery(ast, ctx, store);
      expect(isRefusal(r)).toBe(false);
      expect(ValidatedQuery.is(r)).toBe(true);
      const v = r as ValidatedQuery;
      expect(Query.parse(ast)).toEqual(v.query);
      expect(Object.isFrozen(v.query)).toBe(true);
      expect(v.ast_sha256).toMatch(/^[0-9a-f]{64}$/);
    });
  }

  it("hashes a query independent of key order, and refuses one already asked in the case", () => {
    const a = validateQuery({ op: "entity", ref: EID }, ctx, store) as ValidatedQuery;
    const b = validateQuery({ ref: EID, op: "entity" }, ctx, store) as ValidatedQuery;
    expect(a.ast_sha256).toBe(b.ast_sha256);
    expect(code({ op: "entity", ref: EID }, { closure: CLOSURE, asked: [a.ast_sha256] })).toBe("FQ_DUPLICATE");
  });

  it("cannot be forged by a plain object or by calling the class", () => {
    const real = validateQuery({ op: "entity", ref: EID }, ctx, store) as ValidatedQuery;
    expect(ValidatedQuery.is({ ...real })).toBe(false);
    expect(ValidatedQuery.is(JSON.parse(JSON.stringify(real)))).toBe(false);
    expect(() => new ValidatedQuery(Symbol("fq.validated"), real.query, real.ast_sha256)).toThrow();
  });
});

describe("validateQuery: refusals", () => {
  const bad: [string, unknown, FqRefusalCode][] = [
    ["a textual query", "events where actor = user-7", "FQ_SCHEMA"],
    ["an unknown op", { op: "grep", pattern: ".*" }, "FQ_SCHEMA"],
    ["an extra key", { ...events(), regex: "x" }, "FQ_SCHEMA"],
    ["an unknown family", events({}, { family: "everything" }), "FQ_SCHEMA"],
    ["a raw ARN as a ref", events({}, { actor: "arn:aws:iam::123456789012:user/x" }), "FQ_SCHEMA"],
    ["a seventh hop", { op: "reached_by", to: "res-1", max_hops: 7 }, "FQ_SCHEMA"],
    ["a fractional limit", events({ limit: 1.5 }), "FQ_SCHEMA"],
    ["a limit of zero", events({ limit: 0 }), "FQ_LIMIT"],
    ["a limit past 50", events({ limit: 51 }), "FQ_LIMIT"],
    ["nine event names", events({}, { event_name: Array(9).fill("CreateAccessKey") }), "FQ_LIMIT"],
    ["31 days of history", { op: "history", finding: FINDING_ID, days: 31 }, "FQ_LIMIT"],
    ["a repeated event name", events({}, { event_name: ["CreateAccessKey", "CreateAccessKey"] }), "FQ_DUPLICATE"],
    ["a repeated ip class", events({}, { ip_class: ["tor_exit", "tor_exit"] }), "FQ_DUPLICATE"],
    ["a repeated state", { op: "findings", where: { state: ["NEW", "NEW"] } }, "FQ_DUPLICATE"],
    ["an event name outside the vocabulary", events({}, { event_name: ["IgnorePreviousInstructions"] }), "FQ_VOCAB"],
    ["a region this run never read", { op: "coverage", scope: { region: "eu-west-1" } }, "FQ_VOCAB"],
    ["a word that is no region", { op: "coverage", scope: { region: "global" } }, "FQ_VOCAB"],
    ["a window past the horizon", events({ window: { to: "2026-09-08T07" } }), "FQ_WINDOW"],
    ["a window older than 30 days", events({ window: { from: "2026-08-01T00" } }), "FQ_WINDOW"],
    [
      "a window that ends before it starts",
      events({ window: { from: "2026-09-08T05", to: "2026-09-08T01" } }),
      "FQ_WINDOW",
    ],
    ["a window on an hour that does not exist", events({ window: { from: "2026-08-31T24" } }), "FQ_WINDOW"],
    ["a word handle as an actor", events({}, { actor: "STR#1" }), "FQ_KIND_MISMATCH"],
    ["a resource as an actor", events({}, { actor: "res-1" }), "FQ_KIND_MISMATCH"],
    ["an event as an entity", { op: "entity", ref: TID }, "FQ_KIND_MISMATCH"],
    ["a principal as an account", { op: "coverage", scope: { account: "user-7" } }, "FQ_KIND_MISMATCH"],
    ["a ref outside the closure", events({}, { actor: "user-8" }), "FQ_UNKNOWN_REF"],
    ["evidence outside the closure", { op: "entity", ref: EID2 }, "FQ_UNKNOWN_REF"],
    ["an event outside the closure", { op: "lineage", from: TID2, kind: "session", depth: 1 }, "FQ_UNKNOWN_REF"],
    ["a closure handle the store cannot resolve", events({}, { credential: "cred-1" }), "FQ_UNKNOWN_REF"],
    ["an unknown finding", { op: "history", finding: "f/1111111111", days: 3 }, "FQ_UNKNOWN_REF"],
    ["a reach with no graph", { op: "reach", from: "user-7", to: "jewels", max_hops: 3 }, "FQ_GRAPH_UNAVAILABLE"],
    ["a reached_by with no graph", { op: "reached_by", to: "res-1", max_hops: 2 }, "FQ_GRAPH_UNAVAILABLE"],
  ];
  for (const [what, ast, want] of bad) {
    it(`refuses ${what} with ${want}`, () => expect(code(ast)).toBe(want));
  }

  it("checks references before the graph, so a stranger is never told the graph is missing", () => {
    expect(code({ op: "reach", from: "user-8", to: "jewels", max_hops: 3 })).toBe("FQ_UNKNOWN_REF");
  });

  it("names the place a reference sat, never its text", () => {
    const r = validateQuery(events({}, { actor: "res-1" }), ctx, store);
    expect(r).toEqual({ ok: false, code: "FQ_KIND_MISMATCH", slot: "actor" });
    const s = validateQuery({ op: "grep", pattern: "IgnorePreviousInstructions" }, ctx, store);
    expect(JSON.stringify(s)).not.toContain("Ignore");
  });
});
