import { describe, expect, it } from "vitest";
import { type ClassAcceptance, type Finding, fingerprintFor, Suppression } from "../model/index.js";
import { materialAhashOf } from "../policy/bind.js";
import {
  ACCOUNT,
  accessKeyRecord,
  baseInput,
  CLUSTER,
  control,
  KEY_H,
  NOW,
  REGION,
  receipt,
  workloadRecord,
} from "./__fixtures__/estate.js";
import { cite, makeFinding } from "./build.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "./ctx.js";
import { runEngine } from "./engine.js";
import { loadRuleFixture } from "./fixtures.js";
import { RULES } from "./index.js";
import { checkInvariants, type InvariantCtx, ruleContractViolations } from "./invariants.js";
import { FACT_SOURCE } from "./legend.js";
import { isMetaRule, type Rule, type RuleCtx } from "./types.js";

const KEY_REC = accessKeyRecord("AKIA0001", KEY_H, "Active");

function stubRule(id: `V-${string}`, overrides: Partial<Rule> = {}): Rule {
  return {
    id,
    version: "1.0",
    title: "Stub rule",
    pack: "core",
    mode: ["state", "log"],
    band: ["medium", "critical"],
    sources: ["aws ID-01"],
    needs: ["iam.access_key"],
    controls: ["C3"],
    remediation: "R-04",
    fixtures: { positive: ["p"], negative: ["n"], empty: ["e"] },
    evaluate: () => [],
    fingerprint: (f) => fingerprintFor(id, 1, [String(f.facts.key)]),
    ...overrides,
  };
}

const RULE = stubRule("V-004");

function ctxWith(
  input: Partial<Input> = {},
  receipts = [receipt("iam", { controls: [control("C3", "PASS")] })],
): RuleCtx {
  return buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [KEY_REC], receipts, ...input })));
}

function invCtx(ctx: RuleCtx, rule: Rule = RULE): InvariantCtx {
  return {
    rule,
    coverage: ctx.coverage,
    history: ctx.history,
    now: ctx.clock.now,
    suppressions: ctx.policy.suppressions,
    approvals: ctx.policy.approvals,
    snapshot: ctx.snapshot,
    events: ctx.events,
  };
}

function good(rule: Rule = RULE, overrides: Partial<Finding> = {}): Finding {
  return {
    ...makeFinding(
      rule,
      { now: NOW },
      {
        conditionKeys: ["k1"],
        mode: "state",
        account: ACCOUNT,
        region: "global",
        resources: [],
        evidence: [cite(KEY_REC, ["material.status"])],
        facts: { key: "k1" },
        attack: { attck: [], sources: ["aws ID-01"] },
        exposure: { internet: false, external_principal: false },
      },
    ),
    ...overrides,
  };
}

function ids(v: ReturnType<typeof checkInvariants>): string[] {
  return [...new Set(v.map((x) => x.invariant))].sort();
}

describe("rule contract", () => {
  it("accepts a well-formed finding", () => {
    expect(checkInvariants(good(), invCtx(ctxWith()))).toEqual([]);
  });

  it("rejects a finding whose fingerprint, rule, band or citation does not match", () => {
    const ctx = invCtx(ctxWith());
    expect(ids(checkInvariants(good(RULE, { fingerprint: "1".repeat(64) }), ctx))).toContain("CONTRACT");
    expect(ids(checkInvariants(good(RULE, { rule_id: "V-003" }), ctx))).toContain("CONTRACT");
    const wide = good(RULE, { severity: { floor: "low", ceiling: "critical", assigned: "low", reasons: [] } });
    expect(ids(checkInvariants(wide, ctx))).toContain("CONTRACT");
    const stale = good(RULE, { evidence: [{ ...cite(KEY_REC, ["material.status"]), ahash_at_eval: "2".repeat(64) }] });
    expect(checkInvariants(stale, ctx).map((v) => v.detail)).toContain("cites a stale evidence page");
    const missing = good(RULE, {
      evidence: [
        { ref: "t/4b1c9e0a-1234-4abc-8def-0123456789ab", fields: ["event_name"], ahash_at_eval: "3".repeat(64) },
      ],
    });
    expect(checkInvariants(missing, ctx).map((v) => v.detail)).toContain("cites an event absent from the window");
  });

  // An hourly check reads tens of thousands of events and its findings cite many: each citation is found by its id.
  it("reads the window's events once however many findings cite them", () => {
    const n = 5_000;
    const tid = (i: number) => `t/4b1c9e0a-1234-4abc-8def-${i.toString(16).padStart(12, "0")}`;
    const events = Array.from({ length: n }, (_, i) => ({ tid: tid(i) }));
    let reads = 0;
    const counted = new Proxy(events, {
      get(t, k, r) {
        if (typeof k === "string" && /^\d+$/.test(k)) reads++;
        return Reflect.get(t, k, r);
      },
    });
    const ctx = { ...invCtx(ctxWith()), events: counted as unknown as InvariantCtx["events"] };
    for (let i = 0; i < 200; i++) {
      const cited = good(RULE, {
        evidence: [{ ref: tid(n - 1 - i), fields: ["event_name"], ahash_at_eval: "3".repeat(64) }],
      });
      expect(checkInvariants(cited, ctx).map((v) => v.detail)).not.toContain("cites an event absent from the window");
    }
    expect(reads).toBeLessThanOrEqual(n);
  });

  it("checks citations only on findings evaluated this run: a held finding carried from the board keeps its pages", () => {
    // Yesterday's board entry, whose page has moved since (a fix): the lifecycle holds it UNOBSERVED, unchanged.
    const yesterday = new Date(Date.parse(NOW) - 86_400_000).toISOString();
    const moved = { ...cite(KEY_REC, ["material.status"]), ahash_at_eval: "2".repeat(64) };
    const board = good(RULE, { state: "PERSISTING", evidence: [moved], first_seen: yesterday, last_seen: yesterday });
    const ctx = { ...invCtx(ctxWith({ history: { baseline: [board] } })), lifecycled: true };
    const held: Finding = { ...board, state: "UNOBSERVED" };
    expect(checkInvariants(held, ctx).map((v) => v.detail)).not.toContain("cites a stale evidence page");
    // Evaluated this run, the same finding carries today's last_seen, and a stale page is a contract breach again.
    const evaluated: Finding = { ...held, last_seen: NOW };
    expect(checkInvariants(evaluated, ctx).map((v) => v.detail)).toContain("cites a stale evidence page");
    // Before the lifecycle nothing is carried.
    const detect = { ...ctx, lifecycled: false };
    expect(checkInvariants(held, detect).map((v) => v.detail)).toContain("cites a stale evidence page");
  });

  it("checks the rule object itself, including I3 and I9 fixture requirements", () => {
    expect(ruleContractViolations(RULE)).toEqual([]);
    expect(ruleContractViolations(stubRule("V-001", { needs: ["k8s.pod"] }))).toContain(
      "I3:needs k8s.pod and k8s.workload together",
    );
    expect(
      ruleContractViolations(stubRule("V-001", { fixtures: { positive: ["p"], negative: ["n"], empty: [] } })),
    ).toContain("I9:fixtures.empty");
    expect(ruleContractViolations(stubRule("V-001", { band: ["critical", "low"] }))).toContain("band");
    expect(ruleContractViolations(stubRule("V-001", { sources: ["INC-01"] }))).toContain("sources");
    expect(ruleContractViolations(stubRule("V-001", { eventWatch: ["NotAnEvent"] }))).toContain("eventWatch");
    expect(ruleContractViolations(stubRule("V-001", { warmDays: 30 }))).toContain("warmDays");
  });
});

describe("I1 coverage before clean", () => {
  it("rejects RESOLVED and absence-based findings on a non-OK receipt or a failed control", () => {
    const partial = invCtx(
      ctxWith({}, [receipt("iam", { status: "PARTIAL", reason: "Throttled", controls: [control("C3", "PASS")] })]),
    );
    expect(ids(checkInvariants(good(RULE, { state: "RESOLVED", resolved_at: NOW }), partial))).toContain("I1");
    expect(ids(checkInvariants(good(RULE, { facts: { key: "k1", absence_based: true } }), partial))).toContain("I1");
    const failedControl = invCtx(ctxWith({}, [receipt("iam", { controls: [control("C3", "FAIL")] })]));
    expect(ids(checkInvariants(good(RULE, { facts: { key: "k1", absence_based: true } }), failedControl))).toContain(
      "I1",
    );
    const massGone = invCtx(
      ctxWith({}, [receipt("iam", { controls: [control("C3", "PASS"), control("C4", "FAIL")] })]),
    );
    expect(
      checkInvariants(good(RULE, { state: "RESOLVED", resolved_at: NOW }), massGone).map((v) => v.detail),
    ).toContain("RESOLVED held while C4 (MassGone) failed");
    const noReceipt = invCtx(ctxWith({}, [receipt("iam", { account: "210987654321" })]));
    expect(ids(checkInvariants(good(RULE, { facts: { key: "k1", absence_based: true } }), noReceipt))).toContain("I1");
  });

  it("accepts an absence claim under a control that did not apply (NA) and rejects one whose control result is missing", () => {
    const na = invCtx(ctxWith({}, [receipt("iam", { controls: [control("C3", "NA")] })]));
    expect(checkInvariants(good(RULE, { facts: { key: "k1", absence_based: true } }), na)).toEqual([]);
    const absent = invCtx(ctxWith({}, [receipt("iam")]));
    expect(
      checkInvariants(good(RULE, { facts: { key: "k1", absence_based: true } }), absent).map((v) => v.detail),
    ).toContain("absence claimed while control C3 is ABSENT");
  });

  it("an account-granular collector's one receipt vouches for a finding in any region of the account", () => {
    const rule = stubRule("V-015a", { needs: ["s3.bucket", "iam.access_key"], controls: [] });
    const receipts = [receipt("iam"), receipt("s3", { region: REGION })];
    const elsewhere = good(rule, { region: "us-west-2", facts: { key: "k1", absence_based: true } });
    expect(checkInvariants(elsewhere, invCtx(ctxWith({}, receipts), rule))).toEqual([]);
    const partial = [receipt("iam"), receipt("s3", { region: REGION, status: "PARTIAL", reason: "Throttled" })];
    expect(ids(checkInvariants(elsewhere, invCtx(ctxWith({}, partial), rule)))).toContain("I1");
  });

  it("an expected skip vouches for nothing beyond its own scope: an excluded cluster does not hold the account's RESOLVED", () => {
    const rule = stubRule("V-001", { needs: ["k8s.workload", "iam.access_key"], controls: [] });
    const resident = [receipt("iam"), receipt("k8s", { cluster: CLUSTER })];
    // the exclusion is written down in the register, so it is the one cluster skip that holds only itself.
    const skipped = ["cluster-b", "cluster-c"].map((name) =>
      receipt("k8s", { cluster: name, status: "SKIPPED", reason: "ByPolicy" }),
    );
    const accountWide = good(rule, { region: undefined, state: "RESOLVED", resolved_at: NOW });
    expect(checkInvariants(accountWide, invCtx(ctxWith({}, [...resident, ...skipped]), rule))).toEqual([]);
    const onResident = good(rule, { cluster: CLUSTER, region: undefined, state: "RESOLVED", resolved_at: NOW });
    expect(checkInvariants(onResident, invCtx(ctxWith({}, [...resident, ...skipped]), rule))).toEqual([]);
    // The skipped cluster's own finding cannot resolve: nothing read it.
    const onOther = good(rule, { cluster: "cluster-b", region: undefined, state: "RESOLVED", resolved_at: NOW });
    expect(ids(checkInvariants(onOther, invCtx(ctxWith({}, [...resident, ...skipped]), rule)))).toContain("I1");
    // A cluster that failed to read is not an expected skip: it holds the account-wide RESOLVED as before.
    const failed = [...resident, receipt("k8s", { cluster: "cluster-b", status: "FAILED", reason: "AccessDenied" })];
    expect(ids(checkInvariants(accountWide, invCtx(ctxWith({}, failed), rule)))).toContain("I1");
    // Nor is a cluster nobody read from inside: the account-wide RESOLVED is refused over it.
    const unread = [
      ...resident,
      receipt("k8s", { cluster: "cluster-b", status: "SKIPPED", reason: "NoInClusterReader" }),
    ];
    expect(ids(checkInvariants(accountWide, invCtx(ctxWith({}, unread), rule)))).toContain("I1");
  });

  it("an OK receipt that declares the needed kind unread refuses an absence claim and still admits RESOLVED", () => {
    const rule = stubRule("V-010", { needs: ["kms.key"], controls: [] });
    const gap = { code: "KeyPolicyRefusedRead", subject: "keys", counted: 1, total: 3, members_hash: "e".repeat(64) };
    const declared = invCtx(
      ctxWith({}, [receipt("iam"), { ...receipt("kms", { region: REGION }), declared: [gap] }]),
      rule,
    );
    const absence = good(rule, { region: REGION, facts: { key: "k1", absence_based: true } });
    expect(ids(checkInvariants(absence, declared))).toContain("I1");
    expect(checkInvariants(good(rule, { region: REGION, state: "RESOLVED", resolved_at: NOW }), declared)).toEqual([]);
    // A subject the collector does not map is unread over every kind of that collector; the same word on the
    // collector that maps it leaves the kms claim standing.
    const other = invCtx(
      ctxWith({}, [
        receipt("iam"),
        { ...receipt("kms", { region: REGION }), declared: [{ ...gap, subject: "trail_bucket" }] },
      ]),
      rule,
    );
    expect(ids(checkInvariants(absence, other))).toContain("I1");
    const mapped = invCtx(
      ctxWith({}, [
        receipt("iam"),
        receipt("kms", { region: REGION }),
        { ...receipt("s3", { region: REGION }), declared: [{ ...gap, subject: "trail_bucket", total: 1 }] },
      ]),
      rule,
    );
    expect(checkInvariants(absence, mapped)).toEqual([]);
  });

  it("a declared gap withholds only the absence claim over its kind: the claim names the kind it is about", () => {
    const rule = stubRule("V-002", { needs: ["cloudtrail.trail", "s3.bucket"], controls: [] });
    const gap = { code: "TrailBucketRegionUnconfigured", subject: "trail_bucket", counted: 1, total: 1 };
    const ctx = invCtx(
      ctxWith({}, [
        receipt("iam"),
        receipt("cloudtrail-posture", { region: REGION }),
        { ...receipt("s3", { region: REGION }), declared: [{ ...gap, members_hash: "e".repeat(64) }] },
      ]),
      rule,
    );
    // "No multi-region trail" is silent about nothing the unread bucket would have shown.
    const trails = good(rule, {
      region: REGION,
      facts: { key: "k1", absence_based: true, absence_of: "cloudtrail.trail" },
    });
    expect(checkInvariants(trails, ctx)).toEqual([]);
    // A claim over the buckets is exactly what the unread bucket could contradict.
    const buckets = good(rule, { region: REGION, facts: { key: "k1", absence_based: true, absence_of: "s3.bucket" } });
    expect(ids(checkInvariants(buckets, ctx))).toContain("I1");
    // A claim that names no kind is held to every need the rule lists.
    const unnamed = good(rule, { region: REGION, facts: { key: "k1", absence_based: true } });
    expect(ids(checkInvariants(unnamed, ctx))).toContain("I1");
  });

  it("accepts RESOLVED when the receipt is OK and the controls passed, even though its cited page moved or is gone", () => {
    expect(checkInvariants(good(RULE, { state: "RESOLVED", resolved_at: NOW }), invCtx(ctxWith()))).toEqual([]);
    const moved = good(RULE, { state: "RESOLVED", resolved_at: NOW });
    moved.evidence = moved.evidence.map((c) => ({ ...c, ahash_at_eval: "f".repeat(64) }));
    expect(checkInvariants(moved, invCtx(ctxWith()))).toEqual([]);
    const gone = good(RULE, { state: "RESOLVED", resolved_at: NOW });
    expect(checkInvariants(gone, invCtx(ctxWith({ evidence: [] })))).toEqual([]);
  });
});

describe("I2 structural non-use", () => {
  const nonuse = {
    instance_profile: false,
    nodegroup_role: false,
    workload_env_ref: false,
    identity_ref: false,
    resource_policy_ref: false,
    off_estate_consumers: "unknown" as const,
    scope_complete: true,
  };

  it("rejects unused/dormant/removable claims without full structural evidence", () => {
    const ctx = invCtx(ctxWith());
    expect(ids(checkInvariants(good(RULE, { title: "Unused access key" }), ctx))).toContain("I2");
    expect(ids(checkInvariants(good(RULE, { facts: { key: "k1", claims_nonuse: true } }), ctx))).toContain("I2");
    const consumed = good(RULE, { structural_nonuse: { ...nonuse, workload_env_ref: true } });
    expect(ids(checkInvariants(consumed, ctx))).toContain("I2");
    const incomplete = good(RULE, {
      structural_nonuse: { ...nonuse, scope_complete: false },
      title: "No in-scope consumer found",
    });
    expect(ids(checkInvariants(incomplete, ctx))).toContain("I2");
  });

  it("accepts the strongest allowed claim and the incomplete-scope title", () => {
    const ctx = invCtx(ctxWith());
    const strongest = good(RULE, {
      structural_nonuse: nonuse,
      title: "No in-scope consumer found; off-estate consumers unknown",
    });
    expect(checkInvariants(strongest, ctx)).toEqual([]);
    const unknown = good(RULE, {
      structural_nonuse: { ...nonuse, scope_complete: false },
      title: "Access key: consumer status unknown",
    });
    expect(checkInvariants(unknown, ctx)).toEqual([]);
  });

  it("D3: a resource policy naming the identity is a grant to it, stated for the backup, never a consumer found", () => {
    const granted = good(RULE, {
      structural_nonuse: { ...nonuse, resource_policy_ref: true },
      title: "No in-scope consumer found; off-estate consumers unknown",
    });
    expect(checkInvariants(granted, invCtx(ctxWith()))).toEqual([]);
  });
});

describe("I3 union sources", () => {
  it("rejects fleets counted by anything but image", () => {
    const ctx = invCtx(ctxWith());
    expect(ids(checkInvariants(good(RULE, { facts: { key: "k1", fleet_size: 3, fleet_key: "name" } }), ctx))).toContain(
      "I3",
    );
    expect(checkInvariants(good(RULE, { facts: { key: "k1", fleet_size: 3, fleet_key: "image" } }), ctx)).toEqual([]);
  });
});

describe("I4 region completeness", () => {
  it("rejects a no-activity claim when an enabled region was not read", () => {
    const skipped = invCtx(
      ctxWith({ regions_by_account: { [ACCOUNT]: [REGION, "eu-west-1"] } }, [
        receipt("iam", { controls: [control("C3", "PASS")] }),
        receipt("cloudtrail-events", { region: REGION }),
        receipt("cloudtrail-events", { region: "eu-west-1", status: "SKIPPED", reason: "ByPolicy" }),
      ]),
    );
    expect(ids(checkInvariants(good(RULE, { facts: { key: "k1", no_activity: true } }), skipped))).toContain("I4");
    const complete = invCtx(
      ctxWith({ regions_by_account: { [ACCOUNT]: [REGION, "eu-west-1"] } }, [
        receipt("iam", { controls: [control("C3", "PASS")] }),
        receipt("cloudtrail-events", { region: REGION }),
        receipt("cloudtrail-events", { region: "eu-west-1" }),
      ]),
    );
    expect(checkInvariants(good(RULE, { facts: { key: "k1", no_activity: true } }), complete)).toEqual([]);
  });
});

describe("I5 attacker strings never discriminate", () => {
  it("rejects handles in titles, facts and unknown modifier reasons", () => {
    const ctx = invCtx(ctxWith());
    expect(ids(checkInvariants(good(RULE, { title: "Key on STR#12 looks bad" }), ctx))).toContain("I5");
    expect(ids(checkInvariants(good(RULE, { facts: { key: "k1", who: "user-3" } }), ctx))).toContain("I5");
    // A cluster may be named like a handle; no other fact, the title and the note may not.
    for (const name of ["payments-user-1", "shared-res-1"]) {
      const own = { key: "k1", cluster_key: name };
      expect(ids(checkInvariants(good(RULE, { cluster: name, facts: own }), ctx))).not.toContain("I5");
      // Only the finding's own cluster: not another one's name, and not one the finding does not name.
      expect(ids(checkInvariants(good(RULE, { cluster: "payments", facts: own }), ctx))).toContain("I5");
      expect(ids(checkInvariants(good(RULE, { facts: own }), ctx))).toContain("I5");
      expect(ids(checkInvariants(good(RULE, { facts: { key: "k1", cluster: name } }), ctx))).toContain("I5");
      expect(ids(checkInvariants(good(RULE, { cluster: name, facts: { ...own, who: name } }), ctx))).toContain("I5");
      expect(ids(checkInvariants(good(RULE, { title: `Cluster ${name}` }), ctx))).toContain("I5");
    }
    // Text that is no cluster name keeps no exemption, whatever the finding says its cluster is.
    const odd = "who is user-3";
    expect(
      ids(checkInvariants({ ...good(RULE, { facts: { key: "k1", cluster_key: odd } }), cluster: odd } as Finding, ctx)),
    ).toContain("I5");
    const reasons = good(RULE, {
      severity: { floor: "medium", ceiling: "critical", assigned: "high", reasons: ["name_looks_evil"] },
    });
    expect(ids(checkInvariants(reasons, ctx))).toContain("I5");
  });
});

describe("I6 revocation is a point in time", () => {
  const resolved = { fingerprint: good().fingerprint, resolved_at: "2026-09-03T00:00:00Z" };

  it("after the lifecycle: rejects a plain NEW for a fingerprint RESOLVED within 30 d, and REOPENED without one", () => {
    const withHistory = { ...invCtx(ctxWith({ history: { resolved: [resolved] } })), lifecycled: true };
    expect(ids(checkInvariants(good(), withHistory))).toContain("I6");
    expect(checkInvariants(good(RULE, { state: "REOPENED" }), withHistory)).toEqual([]);
    expect(
      ids(checkInvariants(good(RULE, { state: "REOPENED" }), { ...invCtx(ctxWith()), lifecycled: true })),
    ).toContain("I6");
    const old = {
      ...invCtx(ctxWith({ history: { resolved: [{ ...resolved, resolved_at: "2026-07-01T00:00:00Z" }] } })),
      lifecycled: true,
    };
    expect(checkInvariants(good(), old)).toEqual([]);
  });

  it("at emission every finding is NEW by construction: a re-detected fingerprint is not rejected before the lifecycle", () => {
    const atEmission = invCtx(ctxWith({ history: { resolved: [resolved] } }));
    expect(checkInvariants(good(), atEmission)).toEqual([]);
  });
});

describe("I7 deployer allowlist lowers, never exempts", () => {
  it("rejects the deployer modifier on tamper/logging and on key-lifecycle rules outside rotation", () => {
    const lowered: Finding["severity"] = {
      floor: "medium",
      ceiling: "critical",
      assigned: "medium",
      reasons: ["deployer:-1"],
    };
    const tamper = stubRule("V-002");
    expect(ids(checkInvariants(good(tamper, { severity: lowered }), invCtx(ctxWith(), tamper)))).toContain("I7");
    expect(ids(checkInvariants(good(RULE, { severity: lowered }), invCtx(ctxWith())))).toContain("I7");
    expect(
      checkInvariants(
        good(RULE, { severity: lowered, facts: { key: "k1", rotation_shaped: true } }),
        invCtx(ctxWith()),
      ),
    ).toEqual([]);
  });
});

describe("I8 suppression binding", () => {
  function sup(target: Finding, overrides: Partial<Suppression> = {}): Suppression {
    return Suppression.parse({
      id: "S-0001",
      rule_id: target.rule_id,
      fingerprint: target.fingerprint,
      ahash_at_suppression: materialAhashOf(target, ctxWith().snapshot),
      reason: "accepted_risk",
      note: "n",
      owner: "o",
      created: "2026-09-01T00:00:00Z",
      expires: "2026-10-01T00:00:00Z",
      max_severity: "medium",
      ...overrides,
    });
  }
  const suppressed = (t: Finding, s: Suppression): Finding => ({
    ...t,
    state: "SUPPRESSED",
    suppression: { id: s.id, expires: s.expires },
  });

  it("accepts a bound, unexpired, in-policy suppression", () => {
    const t = good();
    const s = sup(t);
    expect(checkInvariants(suppressed(t, s), invCtx(ctxWith({ policy: { suppressions: [s] } })))).toEqual([]);
  });

  it("rejects unknown, mismatched, expired or over-severity suppressions and any on a coverage finding", () => {
    const t = good();
    expect(ids(checkInvariants(suppressed(t, sup(t)), invCtx(ctxWith())))).toContain("I8");
    const mismatch = sup(t, { ahash_at_suppression: "4".repeat(64) });
    expect(
      ids(checkInvariants(suppressed(t, mismatch), invCtx(ctxWith({ policy: { suppressions: [mismatch] } })))),
    ).toContain("I8");
    const expired = sup(t, { created: "2026-06-01T00:00:00Z", expires: "2026-08-01T00:00:00Z" });
    expect(
      ids(checkInvariants(suppressed(t, expired), invCtx(ctxWith({ policy: { suppressions: [expired] } })))),
    ).toContain("I8");
    const hot = { ...t, severity: { ...t.severity, assigned: "high" as const } };
    const s = sup(t);
    expect(ids(checkInvariants(suppressed(hot, s), invCtx(ctxWith({ policy: { suppressions: [s] } }))))).toContain(
      "I8",
    );
    const meta = stubRule("V-025", { mode: ["meta"], needs: [], controls: [] });
    const m = good(meta, { mode: "meta", evidence: [] });
    const ms = sup(m);
    expect(
      ids(checkInvariants(suppressed(m, ms), invCtx(ctxWith({ policy: { suppressions: [ms] } }), meta))),
    ).toContain("I8");
  });

  it("holds a console CRITICAL suppression to the configured quorum, and a git one to its reviewed PR alone", () => {
    const base = good();
    const t: Finding = { ...base, severity: { ...base.severity, assigned: "critical" } };
    const one = { critical_suppress: 1, accept_class: 1, overlay: 1 };
    const pair = { critical_suppress: 2, accept_class: 2, overlay: 2 };
    const at = (s: Suppression, approvals = one) =>
      checkInvariants(suppressed(t, s), { ...invCtx(ctxWith()), suppressions: [s], approvals }).map((v) => v.detail);
    const solo = sup(t, {
      id: "D-01J9Q7AAAAAAAAAAAAAAAAAAAA",
      owner: "console",
      max_severity: "critical",
      approved_by: ["alice@example.com"],
    });
    expect(at(solo)).toEqual([]);
    expect(at(solo, pair)).toEqual(["CRITICAL console suppression below approvals.critical_suppress"]);
    expect(at({ ...solo, approved_by: ["alice@example.com", "bob@example.com"] }, pair)).toEqual([]);
    // a kernel record (`K-<seq>`) carries the quorum the fold counted; the git entry and its PR are retired.
    const signed = sup(t, { id: "K-7", max_severity: "critical" });
    expect(at(signed, { critical_suppress: 4, accept_class: 4, overlay: 4 })).toEqual([]);
    const unsigned: Suppression = { ...signed, id: "S-0007" };
    expect(at(unsigned)).toEqual(["CRITICAL suppression without a signed record"]);
  });

  // A class that quiets only what its keepers named (ClassAcceptance.only) quiets nothing else. Removing the
  // check in invariants.ts lets an unnamed match stay suppressed, and this test fails.
  it("refuses a class suppression of a finding the class does not name, and holds one it names", () => {
    const t = good();
    const bare = t.finding_id.startsWith("f/") ? t.finding_id.slice(2) : t.finding_id;
    const cls = (only?: string[]): ClassAcceptance => ({
      id: "K-9",
      rule_id: t.rule_id,
      facts: { ...t.facts },
      max_severity: "medium",
      expires: "2026-10-01T00:00:00Z",
      ...(only === undefined ? {} : { only }),
    });
    const at = (c: ClassAcceptance) =>
      checkInvariants(
        { ...t, state: "SUPPRESSED", suppression: { id: c.id, expires: c.expires } },
        { ...invCtx(ctxWith()), class_acceptances: [c] },
      ).map((v) => `${v.invariant} ${v.detail}`);
    expect(at(cls())).toEqual([]);
    expect(at(cls([bare]))).toEqual([]);
    expect(at(cls(["0".repeat(64)]))).toEqual(["I8 class does not name the finding"]);
    expect(at(cls([]))).toEqual(["I8 class does not name the finding"]);
  });
});

// no finding from an uncovered check. A rule that declares checks names each finding's check in facts[checkFact]; a
// check without a usable receipt for every need in the finding's account cannot have produced it, and a finding naming
// no declared check is refused outright.
describe("I11 no finding from an uncovered check", () => {
  const CHECKED = stubRule("V-004", {
    needs: ["iam.access_key", "kms.key"],
    checkFact: "check",
    checks: [
      { id: "KEY_ACTIVE", mode: "state", needs: ["iam.access_key"] },
      { id: "CMK_OPEN", mode: "state", needs: ["kms.key"] },
    ],
    fingerprint: (f) => fingerprintFor("V-004", 1, [String(f.facts.check), String(f.facts.key)]),
  });
  const named = (check: string | undefined): Finding =>
    makeFinding(
      CHECKED,
      { now: NOW },
      {
        conditionKeys: [check ?? "-", "k1"],
        mode: "state",
        account: ACCOUNT,
        region: "global",
        resources: [],
        evidence: [cite(KEY_REC, ["material.status"])],
        facts: check === undefined ? { key: "k1" } : { key: "k1", check },
        attack: { attck: [], sources: ["aws ID-01"] },
        exposure: { internet: false, external_principal: false },
      },
    );
  const iam = receipt("iam", { controls: [control("C3", "PASS")] });

  it("admits a finding from a check whose needs are read in its account", () => {
    expect(ids(checkInvariants(named("KEY_ACTIVE"), invCtx(ctxWith({}, [iam]), CHECKED)))).toEqual([]);
  });

  it("refuses a finding from a check with no usable receipt, and one naming no declared check", () => {
    const ctx = invCtx(ctxWith({}, [iam]), CHECKED);
    expect(checkInvariants(named("CMK_OPEN"), ctx).map((v) => [v.invariant, v.detail])).toContainEqual([
      "I11",
      "check CMK_OPEN has no usable receipt for kms.key in the finding's account",
    ]);
    const failed = invCtx(ctxWith({}, [iam, receipt("kms", { status: "FAILED", reason: "AccessDenied" })]), CHECKED);
    expect(ids(checkInvariants(named("CMK_OPEN"), failed))).toContain("I11");
    expect(checkInvariants(named(undefined), ctx).map((v) => v.detail)).toContain("finding names no declared check");
    expect(checkInvariants(named("OTHER"), ctx).map((v) => v.detail)).toContain("finding names no declared check");
  });

  it("does not apply to a rule without checks, or to a finding carried from the board", () => {
    expect(ids(checkInvariants(good(), invCtx(ctxWith({}, [iam]))))).toEqual([]);
    const yesterday = new Date(Date.parse(NOW) - 86_400_000).toISOString();
    const board = { ...named("CMK_OPEN"), state: "PERSISTING" as const, first_seen: yesterday, last_seen: yesterday };
    const ctx = { ...invCtx(ctxWith({ history: { baseline: [board] } }, [iam]), CHECKED), lifecycled: true };
    expect(ids(checkInvariants({ ...board, state: "UNOBSERVED" }, ctx))).not.toContain("I11");
  });
});

describe("I9 empty is not zero", () => {
  it("rejects evidence cited from a scope without a usable receipt", () => {
    const failed = invCtx(ctxWith({}, [receipt("iam", { status: "FAILED", reason: "AccessDenied" })]));
    expect(ids(checkInvariants(good(), failed))).toContain("I9");
    const partial = invCtx(
      ctxWith({}, [receipt("iam", { status: "PARTIAL", reason: "Throttled", controls: [control("C3", "PASS")] })]),
    );
    expect(ids(checkInvariants(good(), partial))).not.toContain("I9");
  });

  it("judges a cluster-scoped record by its own cluster receipt", () => {
    const rule = stubRule("V-001", { needs: ["k8s.workload", "k8s.pod"], controls: [] });
    const pod = workloadRecord("k8s.pod", "pod/x", [{ env: [{ inline: true, detector: "jwt", hmac: KEY_H }] }]);
    const cited = good(rule, {
      cluster: CLUSTER,
      region: undefined,
      evidence: [cite(pod, ["fingerprints.material.containers[0].env[0].value"])],
    });
    const skipped = invCtx(
      ctxWith({ evidence: [pod] }, [
        receipt("k8s", { cluster: CLUSTER, status: "SKIPPED", reason: "NoInClusterReader" }),
      ]),
      rule,
    );
    expect(ids(checkInvariants(cited, skipped))).toContain("I9");
    const partial = invCtx(
      ctxWith({ evidence: [pod] }, [receipt("k8s", { cluster: CLUSTER, status: "PARTIAL", reason: "ByteBudget" })]),
      rule,
    );
    expect(ids(checkInvariants(cited, partial))).not.toContain("I9");
  });
});

// I12 fact provenance replaces the refuter. A fact the legend says is read from a cited record names the citation and
// the field (rules/legend.ts FACT_SOURCE); the engine re-reads that field and refuses a finding whose fact says
// otherwise.
describe("I12 fact provenance", () => {
  const allFixtures = (rule: Rule): string[] => [
    ...rule.fixtures.positive,
    ...rule.fixtures.negative,
    ...rule.fixtures.empty,
  ];

  it("holds over every rule's fixtures: no finding any rule emits is refused for a sourced fact", () => {
    let checked = 0;
    for (const rule of RULES) {
      const sources = FACT_SOURCE[rule.id] ?? {};
      for (const path of allFixtures(rule)) {
        const ctx = buildRuleCtx(loadRuleFixture(path).input);
        const out = runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect");
        const i12 = out.rejected.flatMap((r) => r.violations).filter((v) => v.invariant === "I12");
        expect(i12, `${rule.id} ${path}`).toEqual([]);
        for (const f of out.findings) for (const k of Object.keys(sources)) if (k in f.facts) checked += 1;
      }
    }
    // A table nobody's fixture reaches would hold vacuously.
    expect(checked).toBeGreaterThan(100);
  });

  it("refuses a tampered fact: every sourced fact, changed after the rule emitted it, is an I12 violation", () => {
    let tampered = 0;
    for (const rule of RULES) {
      const sources = FACT_SOURCE[rule.id] ?? {};
      for (const path of allFixtures(rule)) {
        const ctx = buildRuleCtx(loadRuleFixture(path).input);
        const out = runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect");
        for (const f of out.findings) {
          for (const k of Object.keys(sources)) {
            const value = f.facts[k];
            if (value === undefined) continue;
            const forged = typeof value === "boolean" ? !value : typeof value === "number" ? value + 1 : `${value}x`;
            const violations = checkInvariants({ ...f, facts: { ...f.facts, [k]: forged } }, i12Ctx(rule, ctx));
            const i12 = violations.filter((v) => v.invariant === "I12");
            expect(i12.length, `${rule.id} ${k}`).toBe(1);
            // The detail names the fact and the field, never either value: a fact can carry estate text.
            expect(i12[0]?.detail).toBe(`fact ${k} differs from ${sources[k]?.field_path}`);
            tampered += 1;
          }
        }
      }
    }
    expect(tampered).toBeGreaterThan(100);
  });

  it("refuses a sourced fact whose citation is missing, and leaves a finding without the fact alone", () => {
    const rule = RULES.find((r) => r.id === "V-013a") as Rule;
    const path = rule.fixtures.positive[0] as string;
    const ctx = buildRuleCtx(loadRuleFixture(path).input);
    const f = runEngine([rule], ctx, "detect").findings.find((x) => x.facts.http_tokens !== undefined) as Finding;
    expect(f).toBeDefined();
    const uncited = checkInvariants({ ...f, evidence: [] }, i12Ctx(rule, ctx)).filter((v) => v.invariant === "I12");
    expect(uncited.map((v) => v.detail)).toContain("fact http_tokens cites no record at 0");
    const { http_tokens: _dropped, ...rest } = f.facts;
    const without = checkInvariants({ ...f, facts: rest }, i12Ctx(rule, ctx)).filter((v) => v.invariant === "I12");
    expect(without.map((v) => v.detail)).not.toContain(
      "fact http_tokens differs from material.MetadataOptions.HttpTokens",
    );
  });

  it("judges only what this run evaluated: a board finding carried RESOLVED keeps the board's facts", () => {
    const rule = RULES.find((r) => r.id === "V-013a") as Rule;
    const ctx = buildRuleCtx(loadRuleFixture(rule.fixtures.positive[0] as string).input);
    const f = runEngine([rule], ctx, "detect").findings.find((x) => x.facts.http_tokens !== undefined) as Finding;
    const resolved = {
      ...f,
      state: "RESOLVED" as const,
      resolved_at: f.last_seen,
      facts: { ...f.facts, http_tokens: "x" },
    };
    expect(checkInvariants(resolved, i12Ctx(rule, ctx)).filter((v) => v.invariant === "I12")).toEqual([]);
  });
});

function i12Ctx(rule: Rule, ctx: RuleCtx): InvariantCtx {
  return {
    rule,
    coverage: ctx.coverage,
    history: ctx.history,
    now: ctx.clock.now,
    suppressions: [],
    approvals: ctx.policy.approvals,
    snapshot: ctx.snapshot,
    events: ctx.events,
  };
}
