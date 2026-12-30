import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { rec } from "../diff/__fixtures__/records.js";
import { DailyAggregate, emptyDailyAggregate } from "../model/aggregates.js";
import { EvidenceRecord } from "../model/index.js";
import { baseInput, receipt } from "./__fixtures__/estate.js";
import { objectDataRead } from "./__fixtures__/V-027.js";
import { parseRuleCtxInput, RuleCtxInput } from "./ctx.js";
import { repoRoot } from "./fixtures.js";
import { RULES, runDetection } from "./index.js";

// The run's rules input is validated one record at a time and the records the schema hands back unchanged are the
// run's own objects, not copies (run/analyse.ts rulesStage). These tests hold the two promises that makes: the
// rules read exactly what RuleCtxInput.parse would have handed them, and nothing in the rules step writes to a
// record it reads, so sharing one with the rest of the run is safe.

function fixturePaths(): string[] {
  const out: string[] = [];
  for (const rule of RULES) {
    for (const kind of ["positive", "negative", "empty"] as const) out.push(...rule.fixtures[kind]);
  }
  return out;
}

function fixtureInput(path: string): RuleCtxInput {
  return (JSON.parse(readFileSync(resolve(repoRoot(), path), "utf8")) as { input: RuleCtxInput }).input;
}

// Every object and array reachable from `value`, frozen: a write anywhere throws (ES modules run strict).
function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}

describe("parseRuleCtxInput", () => {
  it.each(fixturePaths())("reads %s exactly as RuleCtxInput.parse does, key order included", (path) => {
    const raw = fixtureInput(path);
    const expected = RuleCtxInput.parse(raw);
    const { data } = parseRuleCtxInput(raw);
    expect(data).toStrictEqual(expected);
    expect(JSON.stringify(data)).toBe(JSON.stringify(expected));
  });

  it("hands the rules the run's own records when the schema returns them unchanged, and counts them", () => {
    // What a run holds: records the normaliser already validated, so the schema returns each one unchanged.
    const records = [rec("iam.user", "alice", { UserName: "alice" }), rec("iam.role", "ops", {})].map((e) =>
      EvidenceRecord.parse(e),
    );
    const input = baseInput({ evidence: records, receipts: [receipt("iam")] });
    const { data, records: counts } = parseRuleCtxInput(input);
    expect(data.evidence).toHaveLength(2);
    expect(data.evidence[0]).toBe(records[0]);
    expect(data.evidence[1]).toBe(records[1]);
    // A fresh array all the same: a rule that sorts its view never reorders the run's list.
    expect(data.evidence).not.toBe(input.evidence);
    expect(counts.evidence).toEqual({ shared: 2, copied: 0 });
    expect(data).toStrictEqual(RuleCtxInput.parse(input));
  });

  it("copies a record the schema would rewrite, so the rules read the parsed form and never the raw one", () => {
    const parsed = EvidenceRecord.parse(rec("iam.user", "alice", { UserName: "alice" }));
    // Same values, keys in another order: a rule iterating its keys would see a different order than the parse
    // hands back, so this record is not the parse's output and must not be shared.
    const { eid, ...rest } = parsed;
    const reordered = { ...rest, eid } as EvidenceRecord;
    const input = baseInput({ evidence: [reordered, parsed], receipts: [receipt("iam")] });
    const { data, records: counts } = parseRuleCtxInput(input);
    expect(data.evidence[0]).not.toBe(reordered);
    expect(JSON.stringify(data.evidence[0])).toBe(JSON.stringify(parsed));
    expect(data.evidence[1]).toBe(parsed);
    expect(counts.evidence).toEqual({ shared: 1, copied: 1 });
    expect(JSON.stringify(data)).toBe(JSON.stringify(RuleCtxInput.parse(input)));
  });

  it("shares the history and the event reads down to the values the schema would rewrite", () => {
    const { principal_event, ...later } = DailyAggregate.parse({
      ...emptyDailyAggregate(),
      drained: { "123456789012|us-east-1|key": 1 },
    });
    const { role_secret_pairs: _added, ...older } = later;
    const history = (day: object) => ({
      fingerprint_key_id: "0".repeat(16),
      warm_days: 1,
      daily: { "2026-09-08": day },
    });
    const scoped_history = {
      "123456789012|eu-west-1": history({ principal_event, ...later }),
      // The same day with its keys in another order, and one stored before a counter existed, which the schema adds.
      "123456789012|us-east-1": history({ ...later, principal_event }),
      "123456789012|us-east-2": history({ principal_event, ...older }),
    };
    const event_families = objectDataRead();
    const input = { ...baseInput({ receipts: [receipt("iam")], event_families }), scoped_history };
    const expected = RuleCtxInput.parse(input);
    const { data } = parseRuleCtxInput(input);
    expect(data.scoped_history).not.toBe(scoped_history);
    expect(data.scoped_history?.["123456789012|eu-west-1"]).toBe(scoped_history["123456789012|eu-west-1"]);
    for (const scope of ["123456789012|us-east-1", "123456789012|us-east-2"] as const) {
      const day = data.scoped_history?.[scope]?.daily["2026-09-08"];
      expect(day, scope).not.toBe(scoped_history[scope].daily["2026-09-08"]);
      expect(day?.drained, scope).toBe(later.drained);
      expect(day?.role_secret_pairs, scope).toEqual({});
    }
    expect(data.event_families).not.toBe(event_families);
    expect(data.event_families?.length).toBeGreaterThan(0);
    data.event_families?.forEach((read, i) => {
      expect(read).toBe(event_families[i]);
    });
    // Sharing changes neither a value nor the key order a rule reads.
    expect(data).toStrictEqual(expected);
    expect(JSON.stringify(data)).toBe(JSON.stringify(expected));
  });

  it("refuses an invalid record with the error RuleCtxInput.parse raises", () => {
    const bad = { ...rec("iam.user", "alice", {}), eid: "not-an-eid" };
    const input = baseInput({ evidence: [bad as EvidenceRecord], receipts: [receipt("iam")] });
    let expected: unknown;
    try {
      RuleCtxInput.parse(input);
    } catch (e) {
      expected = e;
    }
    expect(expected).toBeInstanceOf(Error);
    expect(() => parseRuleCtxInput(input)).toThrow((expected as Error).message);
  });
});

describe("the rules step and the records it reads", () => {
  it.each(fixturePaths())("never writes to a record of %s", (path) => {
    const { data } = parseRuleCtxInput(fixtureInput(path));
    deepFreeze(data);
    // The whole detect pipeline over a frozen input: rules, lifecycle hook, correlator, allowlists, calibration,
    // policy delta, suppressions, reminders, invariants and the meta rules. A write anywhere throws here.
    expect(() => runDetection({ ctx: data, lifecycle: (findings) => findings })).not.toThrow();
  });
});
