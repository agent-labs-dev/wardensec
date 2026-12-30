import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { entry } from "./__fixtures__/ctx.js";
import { rule } from "./__fixtures__/estate.js";
import {
  type CustomRulesFold,
  effectiveCustomRules,
  enabledIn,
  NO_CUSTOM_RULES,
  retiredRow,
  unreadRow,
} from "./effective.js";
import type { Wdc1Rule } from "./types.js";

// Which written rules a run knows to be enabled, and which open rows that leaves without a rule.

const BODY = rule({ over: "asset", kind: "ec2.instance", where: { exists: "id" } } as Wdc1Rule["match"]);
const fold = (rules: unknown): CustomRulesFold => ({
  policy: rules === undefined ? {} : { "rules.custom": rules },
  policy_changes: {},
  policy_by: {},
});
const row = (rule_id: string, rule_version = "1.0", over: Partial<Finding> = {}) =>
  ({ rule_id, rule_version, last_seen: "2026-10-01T00:00:00Z", facts: {}, ...over }) as Finding;

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const entryFor = (body: Wdc1Rule) => {
  const text = JSON.stringify(body);
  return { body: text, body_sha256: sha(text), status: "live", severity: body.severity };
};

describe("the written rules known to be enabled", () => {
  it("are unknown without a fold or with a damaged map, and none when the fold signs none", () => {
    expect(effectiveCustomRules(null).enabled).toBeNull();
    expect(NO_CUSTOM_RULES.enabled).toBeNull();
    for (const damaged of [null, [], "x"]) expect(effectiveCustomRules(fold(damaged)).enabled).toBeNull();
    expect(effectiveCustomRules(fold(undefined)).enabled).toEqual(new Map());
    expect(effectiveCustomRules(fold({})).enabled).toEqual(new Map());
  });

  it("are unknown while the ledger did not verify, whether or not the fold names rules", () => {
    for (const rules of [undefined, {}, { "CR-001": entryFor(BODY) }])
      expect(effectiveCustomRules({ ...fold(rules), degraded: { reason: "unread" } }).enabled).toBeNull();
    // The rules themselves still run.
    expect(
      effectiveCustomRules({ ...fold({ "CR-001": entryFor(BODY) }), degraded: { reason: "unread" } }).entries,
    ).toHaveLength(1);
  });

  it("keep a rule whose entry does not evaluate, at a version not known", () => {
    const { enabled, entries } = effectiveCustomRules(
      fold({ "CR-001": { body: "not a rule" }, "CR-002": null, x: {} }),
    );
    expect(entries).toEqual([]);
    expect(enabled).toEqual(
      new Map([
        ["CR-001", null],
        ["CR-002", null],
      ]),
    );
  });

  it("carry each loaded pack rule's version", () => {
    expect(enabledIn([entry({ ...BODY, id: "P-001", version: 3 })])).toEqual(new Map([["P-001", 3]]));
  });
});

describe("a row whose rule is not enabled as it was", () => {
  const enabled = { custom: new Map([["CR-001", 2]]), pack: new Map([["P-001", null]]) };

  it("is retired when the rule is off or at another version", () => {
    expect(retiredRow(row("CR-002"), enabled)).toBe(true);
    expect(retiredRow(row("CR-001", "1.0"), enabled)).toBe(true);
    expect(retiredRow(row("P-002"), enabled)).toBe(true);
  });

  it("stands when the version is the same or not known, when the group was not read, and for every other rule", () => {
    expect(retiredRow(row("CR-001", "2.0"), enabled)).toBe(false);
    expect(retiredRow(row("P-001", "7.0"), enabled)).toBe(false);
    expect(retiredRow(row("CR-002"), { custom: null, pack: null })).toBe(false);
    expect(retiredRow(row("V-001"), enabled)).toBe(false);
  });
});

describe("a rule edited under the version it kept", () => {
  const A = { ...BODY, id: "CR-001" } as Wdc1Rule;
  const B = { ...A, match: { over: "asset", kind: "ec2.instance", where: { exists: "InstanceId" } } } as Wdc1Rule;
  const T = (day: number) => Date.UTC(2026, 9, day);
  // Each step: the body signed (null turns the rule off) and the day it took effect.
  const history = (...steps: [Wdc1Rule | null, number][]) => {
    const last = steps.at(-1)?.[0] as Wdc1Rule;
    return effectiveCustomRules({
      policy: { "rules.custom": { "CR-001": entryFor(last) } },
      policy_changes: {
        "rules.custom": steps.map(([body]) => ({
          change: { subject: "CR-001", op: body ? "set" : "unset", ...(body ? { value: entryFor(body) } : {}) },
        })),
      },
      policy_by: { "rules.custom": steps.map((_, i) => sha(`record ${i}`)) },
      decisions: steps.map(([, day], i) => ({ body_sha256: sha(`record ${i}`), effective_at: T(day) })),
    });
  };
  const seen = (day: number) => row("CR-001", "1.0", { last_seen: new Date(T(day)).toISOString() });
  const event = (record: number) =>
    row("CR-001", "1.0", { mode: "log", facts: { custom_enabled_by: sha(`record ${record}`) } });
  const retired = (f: Finding, r: ReturnType<typeof history>) =>
    retiredRow(f, { custom: r.enabled, pack: null, edits: r.edits });

  it("retires the rows its earlier match made and keeps those of the present one", () => {
    const r = history([A, 1], [B, 5]);
    expect(retired(seen(4), r)).toBe(true);
    expect(retired(seen(6), r)).toBe(false);
    expect(retired(event(0), r)).toBe(true);
    expect(retired(event(1), r)).toBe(false);
  });

  it("is not an edit when only the words, the severity or the status changed, or the rule was off for a time", () => {
    const r = history([A, 1], [null, 3], [{ ...A, title: "Other words", severity: "low" }, 5]);
    expect(r.edits.size).toBe(0);
    expect(retired(seen(2), r)).toBe(false);
    expect(retired(event(0), r)).toBe(false);
  });

  it("counts from the first record of the present match, across other versions of the rule", () => {
    const r = history([A, 1], [B, 3], [{ ...A, version: 2 }, 5], [{ ...B, title: "Other words" }, 7]);
    expect(retired(seen(2), r)).toBe(true);
    expect(retired(seen(4), r)).toBe(false);
    expect(retired(event(1), r)).toBe(false);
  });

  it("retires nothing by time when the time is not known", () => {
    const r = history([A, 1], [B, 5]);
    const edits = new Map([
      ["CR-001", { since: null, replaced: r.edits.get("CR-001")?.replaced ?? new Set<string>() }],
    ]);
    expect(retiredRow(seen(4), { custom: r.enabled, pack: null, edits })).toBe(false);
    expect(retiredRow(event(0), { custom: r.enabled, pack: null, edits })).toBe(true);
  });
});

describe("a row whose rule may or may not be on", () => {
  it("is one of a group not read, or of a rule whose body was not", () => {
    const enabled = {
      custom: new Map([
        ["CR-001", null],
        ["CR-002", 1],
      ]),
      pack: null,
    };
    expect(unreadRow(row("CR-001"), enabled)).toBe(true);
    expect(unreadRow(row("CR-002"), enabled)).toBe(false);
    expect(unreadRow(row("CR-003"), enabled)).toBe(false);
    expect(unreadRow(row("P-001"), enabled)).toBe(true);
    expect(unreadRow(row("CR-001"), undefined)).toBe(true);
    expect(unreadRow(row("V-001"), undefined)).toBe(false);
  });
});
