import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES, Finding as FindingSchema } from "../../model/index.js";
import { ACCOUNT, baseInput, healthyReceipts, NOW, OTHER_ACCOUNT, REGION, receipt } from "../__fixtures__/estate.js";
import {
  burst,
  FUNDS_KEY_H,
  kms,
  learningEstate,
  node,
  OUTSIDER_H,
  PLAIN_KEY_H,
  probeEstate,
  SIGNER_H,
  STOLEN_H,
  takeoverEstate,
  v005Fixtures,
  warmSigners,
} from "../__fixtures__/V-005.js";
import { catalogEntry, catalogMismatches, eventWatchGaps, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE, rulesForPacks } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { baselineOf, CHECKS, CODES, TITLES, V005, volumeBar, WARM_DAYS } from "./V-005.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V005], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const byCode = <T extends { facts: Record<string, unknown> }>(fs: readonly T[], code: string): T | undefined =>
  fs.find((f) => f.facts.code === code);

describe("V-005 KMS Sign behavior", () => {
  it("satisfies the rule contract, is registered in its pack, introduced here, and matches its catalog row", () => {
    expect(ruleContractViolations(V005)).toEqual([]);
    expect(RULES).toContain(V005);
    expect(rulesForPacks(["core"]).map((r) => r.id)).not.toContain("V-005");
    expect(rulesForPacks(["core", "crypto-signing"]).map((r) => r.id)).toContain("V-005");
    expect(RULES_INTRODUCED_HERE).toContain("V-005");
    expect(catalogMismatches(V005, catalogEntry(loadCatalog(), "V-005"))).toEqual([]);
    expect(CHECKS.map((c) => c.id)).toEqual(CODES);
    expect(CHECKS.flatMap((c) => c.titles ?? [])).toEqual(Object.values(TITLES));
  });

  it("watches only names of the sign family, which it owns", () => {
    expect(eventWatchGaps([V005]).extra).toEqual([]);
    for (const n of V005.eventWatch ?? []) expect(EVENT_FAMILIES.sign).toContain(n);
  });

  it("a new principal signing with the funds key is CRITICAL; with a plain key and in the organization, HIGH", () => {
    const out = run(takeoverEstate());
    const pair = byCode(out.findings, "SIGN_PAIR_NEW");
    expect(FindingSchema.safeParse(pair).success).toBe(true);
    expect(pair).toMatchObject({
      mode: "behavioral",
      state: "NEW",
      severity: { floor: "critical" },
      facts: { principal_h: STOLEN_H, calls: 1, keys: 1, funds_key: true, baseline_days: 10, learning: false },
      attack: { sources: ["aws CS-03"] },
    });
    // The nodes' pairs are new on the plain key as well, but no node is outside the organization or on a funds key.
    const plain = run({
      aggregates: warmSigners(10),
      events: [kms("Sign", PLAIN_KEY_H, { principal_h: node(1), type: "IAMUser" })],
    });
    expect(plain.findings.map((f) => [f.facts.code, f.severity.floor])).toEqual([["SIGN_PAIR_NEW", "high"]]);
  });

  it("an outside principal or the root user raises a plain key to CRITICAL; a failed signature is no new pair", () => {
    const outside = run({
      aggregates: warmSigners(10),
      events: [kms("Sign", PLAIN_KEY_H, { principal_h: OUTSIDER_H, in_org: false })],
    });
    expect(outside.findings[0]?.severity.floor).toBe("critical");
    const refused = run({
      aggregates: warmSigners(10),
      events: [kms("Sign", PLAIN_KEY_H, { error_code: "AccessDenied" })],
    });
    expect(refused.findings).toEqual([]);
  });

  it("a Tor exit or a listed address alone never raises the weight", () => {
    const out = run({
      aggregates: warmSigners(10),
      events: [kms("Sign", PLAIN_KEY_H, { ip_class: "tor_exit" })],
    });
    expect(out.findings[0]?.severity.floor).toBe("high");
  });

  it("the known signer's busiest hour past mean + 3σ (floor 20) is a spike; its usual range is not", () => {
    const out = run(takeoverEstate());
    expect(byCode(out.findings, "SIGN_VOLUME_SPIKE")).toMatchObject({
      facts: { principal_h: SIGNER_H, calls: 40, daily_mean: 10 },
    });
    const usual = run({
      aggregates: warmSigners(10),
      events: burst(20, 30, (_, time) => kms("Sign", FUNDS_KEY_H, { time, principal_h: SIGNER_H })),
    });
    expect(usual.findings).toEqual([]);
    expect(volumeBar([10, 10, 10])).toBe(20);
    expect(volumeBar([100, 100, 100, 100])).toBe(100);
    expect(volumeBar([0, 200])).toBeCloseTo(400);
  });

  it("three nodes in an even split on one key, two of them new to it, are one finding about the key", () => {
    const out = run(takeoverEstate());
    const split = byCode(out.findings, "SIGN_SPLIT");
    expect(split).toMatchObject({
      severity: { floor: "high" },
      facts: { key_h: PLAIN_KEY_H, principals: 3, new_principals: 3, calls: 15, funds_key: false },
    });
    expect(split?.facts.principal_h).toBeUndefined();
    expect(split?.resources[0]).toMatchObject({ type: "AWS::KMS::Key", asset_class: "signing_key" });
    // Lopsided (one node does most), too few each, or all already known: not a split.
    const lopsided = run({
      aggregates: warmSigners(10),
      events: [
        ...burst(20, 60, (_, time) => kms("Sign", PLAIN_KEY_H, { time, principal_h: node(0) })),
        ...burst(5, 30, (_, time) => kms("Sign", PLAIN_KEY_H, { time, principal_h: node(1) })),
        ...burst(5, 20, (_, time) => kms("Sign", PLAIN_KEY_H, { time, principal_h: node(2) })),
      ],
    });
    expect(lopsided.findings.map((f) => f.facts.code)).not.toContain("SIGN_SPLIT");
    const known = warmSigners(10);
    for (const day of Object.values(known.daily))
      for (let n = 0; n < 3; n++) day.key_signer[`${PLAIN_KEY_H}|${node(n)}:${ACCOUNT}:${REGION}`] = 5;
    const sharded = run({
      aggregates: known,
      events: burst(15, 60, (i, time) => kms("Sign", PLAIN_KEY_H, { time, principal_h: node(i % 3) })),
    });
    expect(sharded.findings.map((f) => f.facts.code)).not.toContain("SIGN_SPLIT");
  });

  it("more than twenty refusals an hour, Sign and Decrypt together, is a burst; twenty is not", () => {
    const out = run(probeEstate());
    expect(byCode(out.findings, "SIGN_REFUSED_BURST")).toMatchObject({
      mode: "log",
      severity: { floor: "critical" },
      facts: { principal_h: OUTSIDER_H, calls: 21, denied: 21, outside_org: true },
    });
    expect(byCode(out.findings, "SIGN_REFUSED_BURST")?.facts.learning).toBeUndefined();
    const twenty = run({
      aggregates: warmSigners(10),
      events: burst(20, 30, (_, time) => kms("Decrypt", PLAIN_KEY_H, { time, error_code: "AccessDenied" })),
    });
    expect(twenty.findings).toEqual([]);
  });

  it("public keys across eleven keys in an hour is an enumeration; ten is not; the same key again is one", () => {
    const out = run(probeEstate());
    expect(byCode(out.findings, "KEY_ENUMERATION")).toMatchObject({ mode: "log", facts: { keys: 11, calls: 11 } });
    const ten = run({
      events: burst(10, 20, (i, time) => kms("GetPublicKey", FUNDS_KEY_H.replace(/.$/, String(i)), { time })),
    });
    expect(ten.findings).toEqual([]);
    const same = run({ events: burst(30, 20, (_, time) => kms("GetPublicKey", FUNDS_KEY_H, { time })) });
    expect(same.findings).toEqual([]);
  });

  it("below WARM_DAYS of history a behavioral finding is LEARNING, a log finding never is", () => {
    const out = run(learningEstate());
    expect(out.findings[0]).toMatchObject({
      state: "LEARNING",
      facts: { code: "SIGN_PAIR_NEW", baseline_days: 2, learning: true },
    });
    const probe = run({ ...probeEstate(), aggregates: warmSigners(2) });
    expect(byCode(probe.findings, "SIGN_REFUSED_BURST")?.state).toBe("NEW");
  });

  it("counts only days on which the sign family was read in that account as baseline", () => {
    const aggs = warmSigners(WARM_DAYS + 3);
    expect(baselineOf(aggs, NOW, ACCOUNT, REGION).days).toBe(WARM_DAYS + 3);
    expect(baselineOf(aggs, NOW, OTHER_ACCOUNT, REGION).days).toBe(0);
    for (const day of Object.values(aggs.daily)) day.drained = {};
    expect(baselineOf(aggs, NOW, ACCOUNT, REGION).days).toBe(0);
  });

  it("never carries a key id, alias or address into a finding (I5)", () => {
    const serialised = JSON.stringify(run(takeoverEstate()).findings);
    expect(serialised).not.toMatch(/arn:|alias\/|1111aaaa|2222bbbb/);
  });

  it("an events collector that FAILED holds the rule UNOBSERVED", () => {
    const out = run({
      ...takeoverEstate(),
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
        receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(out.findings).toEqual([]);
    expect(out.unobserved.some((u) => u.rule_id === "V-005")).toBe(true);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V005.fixtures.positive, ...V005.fixtures.negative, ...V005.fixtures.empty].sort();
    const files = v005Fixtures();
    expect(files.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of files) {
      expect(runFixture(V005, RuleFixture.parse(fixture)).failures, path).toEqual([]);
      expect(runFixture(V005, loadRuleFixture(path)).failures, path).toEqual([]);
    }
  });
});
