import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES, type EventFamilyCoverage, type Finding, fingerprintFor } from "../model/index.js";
import { ACCOUNT, accessKeyRecord, baseInput, CLUSTER, KEY_H, NOW, REGION, receipt } from "./__fixtures__/estate.js";
import { cite, makeFinding } from "./build.js";
import { buildRuleCtx, RuleCtxInput } from "./ctx.js";
import { checkCoverage, enforceInvariants, needsCoverage, runEngine, unobservedFromBaseline } from "./engine.js";
import type { Rule } from "./types.js";

const REC = accessKeyRecord("AKIA0001", KEY_H, "Active");

function rule(id: `V-${string}`, evaluate: Rule["evaluate"], overrides: Partial<Rule> = {}): Rule {
  return {
    id,
    version: "1.0",
    title: "Test rule",
    pack: "core",
    mode: ["state"],
    band: ["medium", "critical"],
    sources: ["aws ID-01"],
    needs: ["iam.access_key"],
    remediation: "R-04",
    fixtures: { positive: ["p"], negative: ["n"], empty: ["e"] },
    evaluate,
    fingerprint: (f) => fingerprintFor(id, 1, [String(f.facts.key)]),
    ...overrides,
  };
}

function emit(r: Rule, key = "k1"): Finding {
  return makeFinding(
    r,
    { now: NOW },
    {
      conditionKeys: [key],
      mode: "state",
      account: ACCOUNT,
      region: "global",
      resources: [],
      evidence: [cite(REC, ["material.status"])],
      facts: { key },
      attack: { attck: [], sources: ["aws ID-01"] },
      exposure: { internet: false, external_principal: false },
    },
  );
}

const ctx = (receipts = [receipt("iam")]) => buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [REC], receipts })));

describe("rule engine", () => {
  it("emits a valid finding and records the rule as evaluated", () => {
    const r = rule("V-004", () => [emit(r)]);
    const out = runEngine([r], ctx(), "detect");
    expect(out.findings).toHaveLength(1);
    expect(out.evaluated).toEqual(["V-004"]);
    expect(out.errors).toEqual([]);
  });

  it("turns a throwing rule into RULE_ERROR carrying the error class, never its message", () => {
    const r = rule("V-004", () => {
      throw new RangeError("secret AKIAIOSFODNN7EXAMPLE leaked in message");
    });
    const out = runEngine([r], ctx(), "detect");
    expect(out.errors).toEqual([{ rule_id: "V-004", error: "RangeError" }]);
    expect(JSON.stringify(out)).not.toContain("AKIA");
    expect(out.findings).toEqual([]);
  });

  it("skips a rule whose need has no usable receipt and reports every non-OK scope (I9)", () => {
    const r = rule("V-004", () => [emit(r)]);
    const none = runEngine([r], ctx([receipt("kms")]), "detect");
    expect(none.skipped).toEqual([{ rule_id: "V-004", missing: ["iam.access_key"] }]);
    expect(none.unobserved).toEqual([{ rule_id: "V-004", need: "iam.access_key", status: "ABSENT" }]);
    expect(none.findings).toEqual([]);
    const failed = runEngine([r], ctx([receipt("iam", { status: "FAILED", reason: "AccessDenied" })]), "detect");
    expect(failed.skipped).toHaveLength(1);
    expect(failed.unobserved[0]).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      scope: { account: ACCOUNT, region: "global" },
    });
    const partial = runEngine([r], ctx([receipt("iam", { status: "PARTIAL", reason: "Throttled" })]), "detect");
    expect(partial.skipped).toEqual([]);
    expect(partial.unobserved).toHaveLength(1);
    expect(partial.findings).toHaveLength(1);
    expect(
      needsCoverage(
        rule("V-025", () => [], { needs: [] }),
        ctx().coverage,
      ),
    ).toEqual({ missing: [], unobserved: [] });
  });

  it("rejects schema-invalid, duplicate and invariant-violating findings", () => {
    const r = rule("V-004", () => [
      { ...emit(r), title: "<@here>" },
      emit(r),
      emit(r),
      { ...emit(r, "k2"), facts: { key: "k3" } },
    ]);
    const out = runEngine([r], ctx(), "detect");
    expect(out.findings).toHaveLength(1);
    expect(out.rejected.map((x) => x.violations[0]?.detail)).toEqual([
      "finding fails the schema at title",
      "duplicate fingerprint",
      "fingerprint is not reproducible from the finding",
    ]);
  });

  it("refuses to evaluate a rule that breaks the rule contract", () => {
    const r = rule("V-004", () => [emit(r)], { fixtures: { positive: [], negative: [], empty: [] } });
    expect(runEngine([r], ctx(), "detect").errors).toEqual([{ rule_id: "V-004", error: "RuleContract" }]);
  });

  it("runs meta rules only in the meta phase", () => {
    const meta = rule("V-025", () => [], { mode: ["meta"], needs: [] });
    expect(runEngine([meta], ctx(), "detect").evaluated).toEqual([]);
    expect(runEngine([meta], ctx(), "meta").evaluated).toEqual(["V-025"]);
  });

  it("re-checks rewritten findings and rejects an unknown rule", () => {
    const r = rule("V-004", () => [emit(r)]);
    const f = emit(r);
    const out = enforceInvariants([f, { ...f, rule_id: "V-999" }], new Map([[r.id, r]]), ctx());
    expect(out.accepted).toHaveLength(1);
    expect(out.rejected[0]?.violations[0]?.detail).toBe("unknown rule");
  });

  it("turns baseline findings in an unobserved scope into UNOBSERVED, never RESOLVED", () => {
    const r = rule("V-001", () => [], { needs: ["k8s.workload", "k8s.pod"] });
    const stale: Finding = {
      ...emit(r),
      cluster: CLUSTER,
      region: undefined,
      state: "CHANGED",
      change: [{ path: "material.x", from_hash: "a".repeat(64), to_hash: "b".repeat(64) }],
      change_elided: 2,
    };
    const denied = receipt("k8s", { cluster: CLUSTER, status: "FAILED", reason: "AccessDenied" });
    const out = runEngine([r], ctx([denied, receipt("k8s", { cluster: "other-cluster" })]), "detect");
    const unobserved = unobservedFromBaseline([stale], [], out.unobserved);
    expect(unobserved).toHaveLength(1);
    expect(unobserved[0]).toMatchObject({ state: "UNOBSERVED", finding_id: stale.finding_id });
    expect(unobserved[0]?.change).toBeUndefined();
    expect(unobserved[0]?.change_elided).toBeUndefined();
    expect(unobservedFromBaseline([stale], [stale], out.unobserved)).toEqual([]);
    const other = { ...stale, cluster: "other-cluster" };
    expect(unobservedFromBaseline([other], [], out.unobserved)).toEqual([]);
    // With no cluster read at all the rule is skipped, and the other cluster's finding is unobserved with it (I9).
    const none = runEngine([r], ctx([denied]), "detect");
    expect(none.skipped).toHaveLength(1);
    expect(unobservedFromBaseline([other], [], none.unobserved)).toHaveLength(1);
  });

  // the other clusters of this estate are counted, named and held. A cluster the register excludes
  // holds its own findings alone (a declared, diffed gap); a cluster nobody read from inside holds the account's
  // cluster-less findings too, which is what makes a clean day unsayable over an unread cluster.
  it("a cluster the register excludes is unobserved for its own findings only, and an unread one for the account", () => {
    const r = rule("V-001", () => [], { needs: ["k8s.workload", "k8s.pod"] });
    const others = ["cluster-b", "cluster-c", "cluster-d", "cluster-e"];
    const resident = receipt("k8s", { cluster: CLUSTER });
    const skips = others.map((name) => receipt("k8s", { cluster: name, status: "SKIPPED", reason: "ByPolicy" }));
    const out = runEngine([r], ctx([resident, ...skips]), "detect");
    expect(out.skipped).toEqual([]);
    // The skips stay on the record as unobserved scopes, one per need: the receipt is the audit line, never silence.
    expect([...new Set(out.unobserved.map((u) => u.scope?.cluster))]).toEqual(others);
    expect(out.unobserved).toHaveLength(others.length * r.needs.length);
    const accountWide: Finding = { ...emit(r), region: undefined, state: "PERSISTING" };
    const onOther: Finding = { ...emit(r, "k2"), cluster: "cluster-c", region: undefined, state: "PERSISTING" };
    const onResident: Finding = { ...emit(r, "k3"), cluster: CLUSTER, region: undefined, state: "PERSISTING" };
    const board = [accountWide, onOther, onResident];
    const idsOf = (findings: readonly Finding[]) => findings.map((f) => f.finding_id);
    expect(idsOf(unobservedFromBaseline(board, [], out.unobserved))).toEqual([onOther.finding_id]);
    // The same four clusters observed from AWS and read by nobody: the account-wide claim is held with them.
    const unread = runEngine(
      [r],
      ctx([
        resident,
        ...others.map((name) => receipt("k8s", { cluster: name, status: "SKIPPED", reason: "NoInClusterReader" })),
      ]),
      "detect",
    );
    expect(idsOf(unobservedFromBaseline(board, [], unread.unobserved))).toEqual([
      accountWide.finding_id,
      onOther.finding_id,
    ]);
    // A cluster that failed to read is not an expected skip: it still covers the account's cluster-less findings.
    const failed = runEngine(
      [r],
      ctx([resident, receipt("k8s", { cluster: "cluster-c", status: "FAILED", reason: "AccessDenied" })]),
      "detect",
    );
    expect(idsOf(unobservedFromBaseline(board, [], failed.unobserved))).toEqual([
      accountWide.finding_id,
      onOther.finding_id,
    ]);
    // k8s off by policy: no cluster was read, so nothing of the rule is observed, the account-wide finding included.
    const off = runEngine(
      [r],
      ctx([CLUSTER, ...others].map((name) => receipt("k8s", { cluster: name, status: "SKIPPED", reason: "ByPolicy" }))),
      "detect",
    );
    expect(off.skipped).toHaveLength(1);
    expect(off.unobserved.at(-1)).toEqual({ rule_id: "V-001", need: "k8s.pod", status: "SKIPPED" });
    expect(idsOf(unobservedFromBaseline(board, [], off.unobserved))).toEqual(idsOf(board));
  });

  it("a region the config excluded is unobserved for its own findings only, as an excluded cluster is (I1)", () => {
    const r = rule("V-008", () => [], { needs: ["kms.key"] });
    const read = receipt("kms", { region: "us-west-2" });
    const excluded = receipt("kms", { region: "eu-west-1", status: "SKIPPED", reason: "ByPolicy" });
    const out = runEngine([r], ctx([read, excluded]), "detect");
    expect(out.skipped).toEqual([]);
    expect(out.unobserved).toEqual([
      {
        rule_id: "V-008",
        need: "kms.key",
        status: "SKIPPED",
        reason: "ByPolicy",
        scope: { account: ACCOUNT, region: "eu-west-1" },
      },
    ]);
    const global: Finding = { ...emit(r), state: "PERSISTING" };
    const inExcluded: Finding = { ...emit(r, "k2"), region: "eu-west-1", state: "PERSISTING" };
    const inRead: Finding = { ...emit(r, "k3"), region: "us-west-2", state: "PERSISTING" };
    const board = [global, inExcluded, inRead];
    const idsOf = (findings: readonly Finding[]) => findings.map((f) => f.finding_id);
    expect(idsOf(unobservedFromBaseline(board, [], out.unobserved))).toEqual([inExcluded.finding_id]);
    // A region that failed to read is dark, not excluded: it still holds the account's global findings.
    const dark = runEngine(
      [r],
      ctx([read, receipt("kms", { region: "eu-west-1", status: "FAILED", reason: "AccessDenied" })]),
      "detect",
    );
    expect(idsOf(unobservedFromBaseline(board, [], dark.unobserved))).toEqual([
      global.finding_id,
      inExcluded.finding_id,
    ]);
  });
});

// an event need is judged by the family the window covered, not by the cloudtrail-events receipt, so a tick whose only
// event source is the lane's objects still meets the checks its families cover.
describe("event needs judged per family", () => {
  const family = (f: "tamper" | "key", drained: boolean): EventFamilyCoverage => {
    const names = EVENT_FAMILIES[f].map((name) =>
      drained
        ? { name, pages: 1, rows: 0, exhausted: true }
        : { name, pages: 0, rows: 0, exhausted: false, stop: "NotForwarded" as const },
    );
    return drained
      ? { family: f, status: "OK", names }
      : { family: f, status: "PARTIAL", reason: "PaginationIncomplete", names };
  };
  const laneCtx = (families: EventFamilyCoverage[]) =>
    buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          receipts: [receipt("trail-stream", { region: REGION })],
          event_families: [{ account: ACCOUNT, region: REGION, families }],
        }),
      ),
    );
  const tamperCheck = { id: "TAMPER", mode: "log" as const, needs: ["ev:tamper/StopLogging" as const] };
  const keyCheck = { id: "KEY", mode: "log" as const, needs: ["ev:key/CreateAccessKey" as const] };
  const r = rule("V-004", () => [], {
    mode: ["log"],
    needs: ["ev:tamper/StopLogging", "ev:key/CreateAccessKey"],
    checkFact: "check",
    checks: [tamperCheck, keyCheck],
  });

  it("meets a check whose family the window drained, with no cloudtrail-events receipt at all", () => {
    const c = checkCoverage(r, laneCtx([family("tamper", true), family("key", true)]).coverage);
    expect(c.map((x) => [x.check, x.evaluable, x.unobserved.length])).toEqual([
      ["TAMPER", true, 0],
      ["KEY", true, 0],
    ]);
  });

  it("a family the lane read only in part leaves its scope unobserved for that check alone", () => {
    const c = checkCoverage(r, laneCtx([family("tamper", true), family("key", false)]).coverage);
    expect(c[0]).toMatchObject({ check: "TAMPER", evaluable: true, unobserved: [] });
    expect(c[1]).toMatchObject({ check: "KEY", evaluable: true });
    expect(c[1]?.unobserved).toEqual([
      expect.objectContaining({
        need: "ev:key/CreateAccessKey",
        scope: { account: ACCOUNT, region: REGION },
        status: "PARTIAL",
        reason: "PaginationIncomplete",
      }),
    ]);
  });

  it("a family the lane did not cover skips only the checks that need it", () => {
    const ctx = laneCtx([family("tamper", true)]);
    const c = checkCoverage(r, ctx.coverage);
    expect(c[0]).toMatchObject({ check: "TAMPER", evaluable: true, unobserved: [] });
    expect(c[1]).toMatchObject({ check: "KEY", evaluable: false, missing: ["ev:key/CreateAccessKey"] });
    expect(c[1]?.unobserved[0]).toMatchObject({ scope: { account: ACCOUNT, region: REGION }, status: "ABSENT" });
    const out = runEngine([r], ctx, "detect");
    expect(out.skipped).toEqual([{ rule_id: "V-004", check: "KEY", missing: ["ev:key/CreateAccessKey"] }]);
    expect(out.evaluated).toEqual(["V-004"]);
  });

  it("keeps the trail's receipt as the judge where the trail was read, whatever per-name receipts say beside it", () => {
    const withTrail = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          receipts: [receipt("cloudtrail-events", { region: REGION })],
          event_families: [{ account: ACCOUNT, region: REGION, families: [family("tamper", true)] }],
        }),
      ),
    );
    expect(checkCoverage(r, withTrail.coverage).every((x) => x.evaluable && x.unobserved.length === 0)).toBe(true);
    expect(withTrail.coverage.needStatus("ev:key/CreateAccessKey", { account: ACCOUNT, region: REGION })).toBe("OK");
    expect(
      laneCtx([family("tamper", true)]).coverage.needStatus("ev:key/CreateAccessKey", {
        account: ACCOUNT,
        region: REGION,
      }),
    ).toBe("ABSENT");
  });

  it("keeps the collector's receipt as the judge where a scope has no per-name receipts", () => {
    const ctxNoFamilies = buildRuleCtx(
      RuleCtxInput.parse(baseInput({ receipts: [receipt("cloudtrail-events", { region: REGION })] })),
    );
    expect(checkCoverage(r, ctxNoFamilies.coverage).every((x) => x.evaluable && x.unobserved.length === 0)).toBe(true);
  });
});
