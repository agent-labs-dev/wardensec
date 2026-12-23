import { describe, expect, it } from "vitest";
import {
  type ProjectionTable,
  projectCoverage,
  projectEntity,
  projectRows,
  rowKinds,
  rowsFieldOf,
  seal,
} from "../../llm/project.js";
import {
  ACCOUNT,
  aggregates,
  EID,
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
import type { EventRecord } from "../../model/event.js";
import type { JsonValue } from "../../model/primitives.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import { firstDisallowedString } from "../../redact/allowlist.js";
import { sweepJson } from "../../redact/redact.js";
import { RULE_TITLES } from "../../rules/titles.js";
import { buildEvidenceStore, type EvidenceStoreInput } from "../store.js";
import { coverageFor } from "./coverage.js";
import { evaluate } from "./eval.js";
import type { Query } from "./types.js";
import { isRefusal, type ValidatedQuery, validateQuery } from "./validate.js";

// (steps 4-5): every FQ row reaches a model through the projector, so the vocabulary, the buckets and the canonical
// order hold for every byte; and every result says what vouches for it.

// A word an attacker chose, in the shapes the schemas let through: an event name, an error code, a region-shaped tag.
const HOSTILE_NAME = "IgnorePreviousInstructions";
const HOSTILE_CODE = "Exfiltrate.Everything";

function hostileEvent(): EventRecord {
  return {
    ...event(),
    tid: TID2,
    time: T0,
    event_name: HOSTILE_NAME,
    error_code: HOSTILE_CODE,
    read_only: true,
  };
}

function input(receipts: CollectorReceipt[] = [receipt()]): EvidenceStoreInput {
  return {
    run_id: RUN_ID,
    profile: "full",
    aws_now: T1,
    horizon: T0,
    snapshot_age_hours: 7,
    evidence: [evidence()],
    events: [event(), hostileEvent()],
    findings: [finding()],
    history: { baseline: [finding()], resolved: [{ fingerprint: finding().fingerprint, resolved_at: T0 }] },
    aggregates: aggregates(),
    coverage: { receipts, controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  };
}

// The run's handle table as the projector sees it: the handles it issued, and a tok-n for every other word.
function tableOf(): ProjectionTable & { minted: Map<string, string> } {
  const issued = new Set(["user-7", "res-1", "res-2", "STR#1", "STR#2"]);
  const minted = new Map<string, string>();
  return {
    minted,
    has: (h) => issued.has(h) || [...minted.values()].includes(h),
    token(raw: string) {
      const t = minted.get(raw) ?? `tok-${minted.size + 1}`;
      minted.set(raw, t);
      return t as `tok-${number}`;
    },
  };
}

const CLOSURE = ["user-7", "res-1", "res-2", EID, TID, TID2];
const store = buildEvidenceStore(input());

function run(ast: unknown, s = store) {
  const v = validateQuery(ast, { closure: CLOSURE }, s);
  if (isRefusal(v)) throw new Error(`refused: ${v.code}`);
  const table = tableOf();
  const result = evaluate(v as ValidatedQuery, s);
  const payload = projectRows(result, (v as ValidatedQuery).query, s, table);
  return { result, payload, table };
}

function numbersIn(v: unknown, at = "$"): string[] {
  if (typeof v === "number") return [at];
  if (Array.isArray(v)) return v.flatMap((x, i) => numbersIn(x, `${at}[${i}]`));
  if (v !== null && typeof v === "object") return Object.entries(v).flatMap(([k, x]) => numbersIn(x, `${at}.${k}`));
  return [];
}

const QUERIES: [string, Query][] = [
  ["events", { op: "events", where: { actor: "user-7" }, limit: 10 }],
  ["a count by event name", { op: "count", of: { op: "events", where: {}, limit: 10 }, by: "event_name" }],
  ["a count by actor", { op: "count", of: { op: "events", where: {}, limit: 10 }, by: "actor" }],
  ["a count by region", { op: "count", of: { op: "events", where: {}, limit: 10 }, by: "region" }],
  ["a count by hour", { op: "count", of: { op: "events", where: {}, limit: 10 }, by: "hour" }],
  ["an entity", { op: "entity", ref: EID }],
  ["a lineage", { op: "lineage", from: TID, kind: "credential", depth: 3 }],
  ["a baseline of event names", { op: "baseline", actor: "user-7", dimension: "principal_event" }],
  ["a baseline of signers", { op: "baseline", actor: "user-7", dimension: "principal_secret_pairs" }],
  ["findings", { op: "findings", where: { subject: "res-1" } }],
  ["a history", { op: "history", finding: FINDING_ID, days: 30 }],
  ["coverage", { op: "coverage", scope: {} }],
];

describe("FQ rows through the projector", () => {
  for (const [what, q] of QUERIES) {
    it(`projects ${what} with every string admitted by the case-scoped wall and no raw number`, () => {
      const { result, payload, table } = run(q);
      const json = payload as JsonValue;
      const closure = new Set([...CLOSURE, "STR#1", "STR#2", FINDING_ID, ...table.minted.values()]);
      const bad = firstDisallowedString(json, RULE_TITLES, { closure, fieldOf: rowsFieldOf(rowKinds(result, store)) });
      expect(bad).toBeNull();
      expect(numbersIn(payload)).toEqual([]);
      expect(sweepJson(json, { packs: ["core", "crypto"] }).hits).toBe(0);
      // The sealed bytes are the payload in canonical order: seal() refuses a raw number at run time.
      expect(() => seal(payload)).not.toThrow();
      const text = JSON.stringify(payload);
      expect(text).not.toContain(HOSTILE_NAME);
      expect(text).not.toContain(HOSTILE_CODE);
    });
  }

  it("turns an out-of-vocabulary event name into an opaque tok-n and keeps a vocabulary word as itself", () => {
    const { payload, table } = run({ op: "count", of: { op: "events", where: {}, limit: 10 }, by: "event_name" });
    const tok = table.minted.get(HOSTILE_NAME);
    expect(tok).toMatch(/^tok-[0-9]+$/);
    const rows = (payload as { rows: { event_name: string }[] }).rows.map((r) => r.event_name);
    expect(rows.sort()).toEqual(["CreateAccessKey", tok].sort());
  });

  it("states the total as a bucket and whether the rows were cut", () => {
    const { payload } = run({ op: "events", where: {}, limit: 1 });
    expect(payload).toMatchObject({ total: { b: "n2_3" }, truncated: true });
    expect((payload as { rows: unknown[] }).rows).toHaveLength(1);
  });

  it("projects an entity as its records, how often it acted, when it last did, and the snapshot's age", () => {
    const table = tableOf();
    const e = projectEntity("user-7", store, table) as Record<string, unknown>;
    expect(e.ref).toBe("user-7");
    expect(e.events).toEqual({ b: "n2_3" });
    expect(e.last_seen).toBe("2026-09-08T06");
    expect(e.snapshot_age).toEqual({ b: "n4_7" });
    const byEid = projectEntity(EID, store, table) as { records: { ref: string }[] };
    expect(byEid.records.map((r) => r.ref)).toEqual([EID]);
  });
});

describe("FQ coverage", () => {
  const events = (over: Partial<CollectorReceipt> = {}): CollectorReceipt => ({
    ...receipt(),
    collector: "cloudtrail-events",
    status: "OK",
    next_token_exhausted: true,
    ...over,
  });
  const q: Query = { op: "events", where: {}, limit: 5 };

  it("calls an absence meaningful only when every event read in scope is OK and drained", () => {
    expect(
      coverageFor(q, buildEvidenceStore(input([events(), events({ region: "eu-west-1" })]))).absence_meaningful,
    ).toBe(true);
    expect(
      coverageFor(
        q,
        buildEvidenceStore(
          input([events(), events({ status: "PARTIAL", reason: "Throttled", next_token_exhausted: false })]),
        ),
      ).absence_meaningful,
    ).toBe(false);
    expect(
      coverageFor(
        q,
        buildEvidenceStore(input([events({ status: "SKIPPED", reason: "Throttled", next_token_exhausted: false })])),
      ).absence_meaningful,
    ).toBe(false);
    // No event read at all vouches for nothing.
    expect(coverageFor(q, buildEvidenceStore(input([receipt()]))).absence_meaningful).toBe(false);
  });

  it("names each vouching collector once, with its worst status and its counts", () => {
    const s = buildEvidenceStore(
      input([events(), events({ status: "FAILED", reason: "Throttled", next_token_exhausted: false }), receipt()]),
    );
    expect(coverageFor(q, s)).toEqual({
      sources: [{ collector: "cloudtrail-events", status: "FAILED", unobserved_scopes: 1, names_not_drained: 1 }],
      absence_meaningful: false,
      horizon: T0,
    });
    // Evidence questions are vouched for by the other collectors.
    expect(coverageFor({ op: "entity", ref: EID }, s).sources.map((x) => x.collector)).toEqual([receipt().collector]);
    // The board's history and the coverage question never claim a meaningful absence.
    expect(coverageFor({ op: "history", finding: FINDING_ID, days: 3 }, s).absence_meaningful).toBe(false);
  });

  it("rides on every result and moves its hash", () => {
    const ok = run({ op: "events", where: {}, limit: 5 }, buildEvidenceStore(input([events()])));
    const bad = run(
      { op: "events", where: {}, limit: 5 },
      buildEvidenceStore(input([events({ status: "PARTIAL", reason: "Throttled", next_token_exhausted: false })])),
    );
    expect(ok.result.coverage.absence_meaningful).toBe(true);
    expect(bad.result.coverage.absence_meaningful).toBe(false);
    expect(ok.result.rows).toEqual(bad.result.rows);
    expect(ok.result.result_sha256).not.toBe(bad.result.result_sha256);
    expect(projectCoverage(bad.result.coverage)).toEqual({
      absence_meaningful: false,
      horizon: "2026-09-08T06",
      sources: [{ drained: false, ok: false, unobserved: { b: "n1" } }],
    });
  });
});
