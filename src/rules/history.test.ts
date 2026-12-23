import { describe, expect, it } from "vitest";
import { type Facts, type Finding, fingerprintFor } from "../model/index.js";
import { ACCOUNT, accessKeyRecord, baseInput, KEY_H, NOW, RUN_ID, receipt } from "./__fixtures__/estate.js";
import { cite, lastCallAt, makeFinding } from "./build.js";
import { buildRuleCtx, RuleCtxInput } from "./ctx.js";
import { runEngine } from "./engine.js";
import { checkInvariants } from "./invariants.js";
import type { Rule, RuleCtx } from "./types.js";

// History is decided once, in the engine, by the time of a finding's latest call: before the watch start it is shown
// at INFO (facts.before_install), whatever the rule's band; from it, the rule's own band. A finding with no call time is
// judged.

const KEY_REC = accessKeyRecord("AKIA0001", KEY_H, "Active");
const at = (min: number): string => new Date(Date.parse(NOW) + min * 60_000).toISOString();
const WATCH = at(-60);

function ruleEmitting(facts: Facts): Rule {
  const rule: Rule = {
    id: "V-004",
    version: "1.0",
    title: "Stub rule",
    pack: "core",
    mode: ["state", "log"],
    band: ["high", "critical"],
    sources: ["aws ID-01"],
    needs: ["iam.access_key"],
    controls: [],
    remediation: "R-04",
    fixtures: { positive: ["p"], negative: ["n"], empty: ["e"] },
    evaluate: (ctx: RuleCtx) => [
      makeFinding(rule, ctx.clock, {
        conditionKeys: ["k1"],
        mode: "log",
        account: ACCOUNT,
        region: "global",
        resources: [],
        evidence: [cite(KEY_REC, ["material.status"])],
        facts: { key: "k1", ...facts },
        attack: { attck: [], sources: ["aws ID-01"] },
        exposure: { internet: false, external_principal: false },
      }),
    ],
    fingerprint: (f) => fingerprintFor("V-004", 1, [String(f.facts.key)]),
  };
  return rule;
}

function run(facts: Facts, watching?: string): { found: Finding[]; rejected: number } {
  const input = RuleCtxInput.parse(
    baseInput({
      evidence: [KEY_REC],
      receipts: [receipt("iam")],
      ...(watching === undefined ? {} : { run: { run_id: RUN_ID, hub_account: ACCOUNT, watching_since: watching } }),
    }),
  );
  const out = runEngine([ruleEmitting(facts)], buildRuleCtx(input), "detect");
  return { found: out.findings, rejected: out.rejected.length };
}

const band = (f: Finding | undefined) => [
  f?.severity.floor,
  f?.severity.ceiling,
  f?.severity.assigned,
  f?.facts.before_install,
];

describe("history, decided in the engine by the time of the latest call", () => {
  it("shows a finding whose latest call is before the watch start at INFO, as history", () => {
    const { found, rejected } = run({ last_call_at: at(-61) }, WATCH);
    expect(rejected).toBe(0);
    expect(band(found[0])).toEqual(["info", "info", "info", true]);
  });

  it("does not let another rule preserve history severity by copying native provider facts", () => {
    const { found, rejected } = run(
      {
        last_call_at: at(-61),
        check: "GD_SEVERE",
        native_provider: "guardduty",
        native_open: true,
        native_priority: "critical",
      },
      WATCH,
    );
    expect(rejected).toBe(0);
    expect(band(found[0])).toEqual(["info", "info", "info", true]);
  });

  it("judges a finding whose latest call is at or after the watch start in the rule's band", () => {
    expect(band(run({ last_call_at: WATCH }, WATCH).found[0])).toEqual(["high", "critical", "high", undefined]);
    expect(band(run({ last_call_at: at(-5) }, WATCH).found[0])).toEqual(["high", "critical", "high", undefined]);
  });

  it("judges a finding with no call time (a posture row), and every finding while the watch start is unknown", () => {
    expect(band(run({}, WATCH).found[0])).toEqual(["high", "critical", "high", undefined]);
    expect(band(run({ last_call_at: at(-600) }).found[0])).toEqual(["high", "critical", "high", undefined]);
  });
});

describe("the band invariant", () => {
  const rule = ruleEmitting({});
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [KEY_REC], receipts: [receipt("iam")] })));
  const inv = {
    rule,
    coverage: ctx.coverage,
    history: ctx.history,
    now: ctx.clock.now,
    suppressions: ctx.policy.suppressions,
    approvals: ctx.policy.approvals,
    snapshot: ctx.snapshot,
    events: ctx.events,
  };
  const info = (facts: Facts, ceiling: "info" | "high" = "info"): Finding => {
    const [f] = rule.evaluate(ctx) as [Finding];
    return {
      ...f,
      facts: { ...f.facts, ...facts },
      severity: { floor: "info", ceiling, assigned: "info", reasons: [] },
    };
  };
  const contract = (f: Finding) =>
    checkInvariants(f, inv).filter((v) => v.detail === "severity band outside the rule band");

  it("admits floor and ceiling INFO on a finding that is history, and only there", () => {
    expect(contract(info({ before_install: true, last_call_at: at(-61) }))).toEqual([]);
    // History is always backed by the call time that makes it so.
    expect(contract(info({ before_install: true }))).toHaveLength(1);
    expect(contract(info({}))).toHaveLength(1);
    expect(contract(info({ before_install: false }))).toHaveLength(1);
    expect(contract(info({ before_install: true, last_call_at: at(-61) }, "high"))).toHaveLength(1);
  });
});

describe("the latest call", () => {
  it("is the latest of every time given, whatever their order, and absent with none", () => {
    expect(lastCallAt([at(-3), at(-1), undefined, at(-2)])).toEqual({ last_call_at: at(-1) });
    expect(lastCallAt([])).toEqual({});
    expect(lastCallAt([undefined, "not a time"])).toEqual({});
  });
});
