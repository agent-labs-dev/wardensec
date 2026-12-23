import { describe, expect, it } from "vitest";
import { CwFilterError, fill, matchesEvent, matchesLine, parseFilterPattern, publish, sumOf } from "./cwfilter.js";

// The one CloudWatch Logs filter evaluator: creates it for the ledger group's metric filters, extends it for
// the audit filters. It models the JSON pattern subset the templates use, and refuses anything else rather than guess
// what CloudWatch would do with it.

const line = (o: unknown): string => JSON.stringify(o);

describe("JSON filter patterns", () => {
  it("compares strings exactly, with * as the only wildcard", () => {
    expect(matchesLine('{ $.profile = "full" }', line({ profile: "full" }))).toBe(true);
    expect(matchesLine('{ $.profile = "full" }', line({ profile: "fullx" }))).toBe(false);
    expect(matchesLine('{ $.profile = "fu*" }', line({ profile: "fuller" }))).toBe(true);
    expect(matchesLine('{ $.profile = "f.ll" }', line({ profile: "full" }))).toBe(false);
    expect(matchesLine('{ $.state != "FAILED" }', line({ state: "COMPLETE" }))).toBe(true);
    expect(matchesLine('{ $.state != "FAILED" }', line({ state: "FAILED" }))).toBe(false);
  });

  it("never matches a comparison on a field the event does not carry, or of another type", () => {
    expect(matchesLine('{ $.state != "FAILED" }', line({}))).toBe(false);
    expect(matchesLine('{ $.state != "FAILED" }', line({ state: 3 }))).toBe(false);
    expect(matchesLine("{ $.obs.v = 1 }", line({ obs: { v: "1" } }))).toBe(false);
    expect(matchesLine("{ $.obs.coverage_pct >= 0 }", line({ obs: {} }))).toBe(false);
  });

  it("compares numbers, so -1 is skipped by >= 0 and by > 0", () => {
    const at = (n: number) => line({ obs: { coverage_pct: n, self_critical_new: n } });
    expect(matchesLine("{ $.obs.coverage_pct >= 0 }", at(0))).toBe(true);
    expect(matchesLine("{ $.obs.coverage_pct >= 0 }", at(-1))).toBe(false);
    expect(matchesLine("{ $.obs.self_critical_new > 0 }", at(0))).toBe(false);
    expect(matchesLine("{ $.obs.self_critical_new > 0 }", at(-1))).toBe(false);
    expect(matchesLine("{ $.obs.self_critical_new > 0 }", at(2))).toBe(true);
    expect(matchesLine("{ $.n < 2.5 }", line({ n: 2 }))).toBe(true);
    expect(matchesLine("{ $.n <= -1 }", line({ n: -1 }))).toBe(true);
  });

  it("reads IS TRUE, IS FALSE and IS NULL as the value itself, and NOT EXISTS as an absent field", () => {
    expect(matchesLine("{ $.a.b IS TRUE }", line({ a: { b: true } }))).toBe(true);
    expect(matchesLine("{ $.a.b IS TRUE }", line({ a: { b: "true" } }))).toBe(false);
    expect(matchesLine("{ $.a.b IS FALSE }", line({ a: { b: false } }))).toBe(true);
    expect(matchesLine("{ $.a IS NULL }", line({ a: null }))).toBe(true);
    expect(matchesLine("{ $.a IS NULL }", line({}))).toBe(false);
    expect(matchesLine("{ $.msg NOT EXISTS }", line({}))).toBe(true);
    expect(matchesLine("{ $.msg NOT EXISTS }", line({ msg: null }))).toBe(false);
  });

  it("joins terms with && or ||, and with both only inside parentheses", () => {
    expect(matchesLine('{ $.a = 1 && $.b = "x" }', line({ a: 1, b: "x" }))).toBe(true);
    expect(matchesLine('{ $.a = 1 && $.b = "x" }', line({ a: 1, b: "y" }))).toBe(false);
    expect(matchesLine("{ $.a > 0 || $.b IS TRUE }", line({ a: 0, b: true }))).toBe(true);
    expect(matchesLine("{ ($.a = 1 || $.a = 2) && $.b IS TRUE }", line({ a: 2, b: true }))).toBe(true);
    expect(() => parseFilterPattern("{ $.a = 1 || $.a = 2 && $.b IS TRUE }")).toThrow(CwFilterError);
  });

  it("reads array elements by index", () => {
    expect(matchesLine('{ $.a[1].b = "x" }', line({ a: [{}, { b: "x" }] }))).toBe(true);
    expect(matchesLine('{ $.a[2].b = "x" }', line({ a: [{}, { b: "x" }] }))).toBe(false);
  });

  it("matches only JSON events with a JSON pattern", () => {
    for (const raw of ["", "not json", "[1,2]", '"full"', "42"]) {
      expect(matchesLine('{ $.profile = "full" }', raw), raw).toBe(false);
    }
  });

  it("refuses a pattern it does not model", () => {
    for (const bad of [
      "ERROR",
      "{ $.a = }",
      "{ $.a ~ 1 }",
      "{ $.a = 1",
      "{ $.a = 1 } extra",
      '{ $.a = "unterminated }',
      "{ $.a = %regex% }",
      "{ $.a = 1 && }",
      "{ $..a = 1 }",
      "{ $.a EXISTS }",
      '{ $.a > "x" }',
    ]) {
      expect(() => parseFilterPattern(bad), bad).toThrow(CwFilterError);
    }
  });
});

describe("metric points", () => {
  const counted = { pattern: '{ $.profile = "full" }', value: "1", defaultValue: 0 } as const;
  const valued = { pattern: "{ $.obs.coverage_pct >= 0 }", value: "$.obs.coverage_pct" } as const;

  it("publishes the value on a match, the default on a miss, and nothing on a miss without a default", () => {
    expect(publish(counted, [line({ profile: "full" }), line({ profile: "log" }), "text"])).toEqual([1, 0, 0]);
    expect(publish(valued, [line({ obs: { coverage_pct: 93 } }), line({ obs: { coverage_pct: -1 } })])).toEqual([93]);
  });

  it("publishes nothing for a match whose value field is not a number", () => {
    expect(publish({ pattern: "{ $.a = 1 }", value: "$.b" }, [line({ a: 1, b: "9" })])).toEqual([]);
  });

  it("sums a period's points, says no data for none, and FILL replaces only no data", () => {
    expect(sumOf([])).toBeNull();
    expect(sumOf([0, 0])).toBe(0);
    expect(sumOf([1, 2])).toBe(3);
    expect(fill(null, 0)).toBe(0);
    expect(fill(4, 0)).toBe(4);
  });

  it("refuses a metric value it does not model", () => {
    expect(() => publish({ pattern: "{ $.a = 1 }", value: "$.a + 1" }, [])).toThrow(CwFilterError);
  });
});

// the audit filters' exemption clause, `(name != gate) || (arn NOT EXISTS) || (arn != G)`, read the conservative way:
// an actor with no IAM field is not the gate, and neither is an actor who has the gate's name alone.
describe("missing-property semantics for the audit exemption (D-T4)", () => {
  const NOT_GATE =
    '{ ($.user.username != "wardensec-gate") || ($.user.extra.canonicalArn[0] NOT EXISTS) || ($.user.extra.canonicalArn[0] != "arn:aws:iam::1:role/G") }';

  it("exempts only the pair, and never an actor who lacks a field", () => {
    expect(
      matchesEvent(NOT_GATE, {
        user: { username: "wardensec-gate", extra: { canonicalArn: ["arn:aws:iam::1:role/G"] } },
      }),
    ).toBe(false);
    expect(matchesEvent(NOT_GATE, { user: { username: "wardensec-gate" } })).toBe(true);
    expect(matchesEvent(NOT_GATE, { user: { username: "wardensec-gate", extra: { canonicalArn: [] } } })).toBe(true);
    expect(
      matchesEvent(NOT_GATE, {
        user: { username: "wardensec-gate", extra: { canonicalArn: ["arn:aws:iam::1:role/X"] } },
      }),
    ).toBe(true);
    expect(matchesEvent(NOT_GATE, { user: { username: "system:serviceaccount:a:b" } })).toBe(true);
    // A user with no username at all: the first clause does not match, the second does.
    expect(matchesEvent(NOT_GATE, { user: {} })).toBe(true);
  });

  it("takes only an object as an event", () => {
    expect(matchesEvent("{ $.a NOT EXISTS }", {})).toBe(true);
    for (const v of [null, [], "x", 1]) expect(matchesEvent("{ $.a NOT EXISTS }", v)).toBe(false);
  });

  it("does not step into an array without an index", () => {
    expect(matchesEvent('{ $.user.groups = "x" }', { user: { groups: ["x"] } })).toBe(false);
    expect(matchesEvent('{ $.user.groups[0] = "x" }', { user: { groups: ["x"] } })).toBe(true);
  });
});
