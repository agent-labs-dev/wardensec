import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { rec } from "../diff/__fixtures__/records.js";
import { EvidenceRecord } from "../model/index.js";
import { baseInput, receipt } from "./__fixtures__/estate.js";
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
