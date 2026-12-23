import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES, Finding as FindingSchema, familyOf } from "../../model/index.js";
import { ACCOUNT, baseInput, healthyReceipts, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import { expectBurstBounded, expectRepeatFiledNew } from "../__fixtures__/repeat.js";
import { warmSigners } from "../__fixtures__/V-005.js";
import {
  admin,
  changeOf,
  editsEstate,
  FUNDS_KEY_H,
  inventoryEstate,
  keys,
  NOW,
  OPERATOR_H,
  OUTSIDER_H,
  PLAIN_KEY_H,
  STOLEN_H,
  UNUSED_KEY_H,
  v006Fixtures,
} from "../__fixtures__/V-006.js";
import { h } from "../__fixtures__/V-010.js";
import { catalogEntry, catalogMismatches, eventWatchGaps, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { CHECKS, CODES, TITLES, USE_DAYS, V006 } from "./V-006.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V006], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const byCheck = <T extends { facts: Record<string, unknown> }>(fs: readonly T[], check: string): T | undefined =>
  fs.find((f) => f.facts.check === check);

describe("V-006 Key control plane", () => {
  it("satisfies the rule contract, is registered, introduced here, and matches its catalog row", () => {
    expect(ruleContractViolations(V006)).toEqual([]);
    expect(RULES).toContain(V006);
    expect(RULES_INTRODUCED_HERE).toContain("V-006");
    expect(catalogMismatches(V006, catalogEntry(loadCatalog(), "V-006"))).toEqual([]);
    expect(CHECKS.map((c) => c.id)).toEqual(CODES);
    expect(CHECKS.flatMap((c) => c.titles ?? [])).toEqual(Object.values(TITLES));
  });

  it("watches only names of the families it owns, each filed under KMS", () => {
    expect(eventWatchGaps([V006]).extra).toEqual([]);
    expect(familyOf("kms.amazonaws.com", "UpdateAlias")).toBe("key_control");
    expect(familyOf("kms.amazonaws.com", "ReplicateKey")).toBe("key_control");
    expect(familyOf("kms.amazonaws.com", "ImportKeyMaterial")).toBe("key_control");
    expect(EVENT_FAMILIES.key_control).toEqual(["UpdateAlias", "ReplicateKey", "ImportKeyMaterial"]);
  });

  it("disabling the funds key, in use every day, is CRITICAL; the unused key's deletion is no finding", () => {
    const out = run(editsEstate());
    const f = byCheck(out.findings, "KEY_DISABLED_IN_USE");
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(f).toMatchObject({
      mode: "log",
      severity: { floor: "critical" },
      facts: { principal_h: STOLEN_H, calls: 1, keys_in_use: 1, use_known: true, funds_key: true, baseline_days: 10 },
      attack: { sources: ["aws CS-04"] },
    });
    expect(out.findings.filter((x) => x.facts.check === "KEY_DISABLED_IN_USE")).toHaveLength(1);
  });

  it("a key with too little history is 'use: unknown' and still filed, as HIGH on a plain key", () => {
    const out = run({
      aggregates: warmSigners(USE_DAYS - 1),
      evidence: keys(),
      events: [admin("DisableKey", UNUSED_KEY_H)],
    });
    expect(byCheck(out.findings, "KEY_DISABLED_IN_USE")).toMatchObject({
      severity: { floor: "high" },
      facts: { keys_in_use: 0, keys_use_unknown: 1, use_known: false },
    });
    const none = run({ aggregates: null, evidence: keys(), events: [admin("ScheduleKeyDeletion", PLAIN_KEY_H)] });
    expect(byCheck(none.findings, "KEY_DISABLED_IN_USE")?.facts.use_known).toBe(false);
  });

  it("retains a key-disable finding when only another Region has mature signing history", () => {
    const westKey = h(`arn:aws:kms:${REGION2}:${ACCOUNT}:key/mrk-example`);
    const result = run({
      aggregates: warmSigners(10),
      events: [admin("DisableKey", westKey, { region: REGION2 })],
      receipts: [...healthyReceipts(), receipt("cloudtrail-events", { region: REGION2 })],
      regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
    });
    expect(byCheck(result.findings, "KEY_DISABLED_IN_USE")).toMatchObject({
      severity: { floor: "high" },
      facts: { baseline_days: 0, keys_in_use: 0, keys_use_unknown: 1, use_known: false },
    });
  });

  it("keeps unscoped historical activity ambiguous even on a day without a local drain", () => {
    const aggregates = warmSigners(USE_DAYS + 1);
    const firstDay = Object.values(aggregates.daily)[0];
    if (firstDay === undefined) throw Error("Missing signing history fixture");
    delete firstDay.drained[`${ACCOUNT}|${REGION}|sign`];
    firstDay.key_signer[`${UNUSED_KEY_H}|${STOLEN_H}`] = 1;
    const result = run({ aggregates, events: [admin("DisableKey", UNUSED_KEY_H)] });
    expect(byCheck(result.findings, "KEY_DISABLED_IN_USE")).toMatchObject({
      severity: { floor: "high" },
      facts: { baseline_days: USE_DAYS, keys_in_use: 0, keys_use_unknown: 1 },
    });
  });

  it("recognizes a secp256k1 key change without KeyUsage in the stored inventory", () => {
    const [funds] = keys();
    if (funds === undefined) throw Error("Missing signing key fixture");
    const material = { ...funds.material };
    delete material.KeyUsage;
    const key = { ...funds, material };
    const result = run({ evidence: [key], changes: [changeOf(key, "CHANGED")] });
    expect(byCheck(result.findings, "SIGNING_KEY_CHANGED")).toMatchObject({
      severity: { floor: "critical" },
      facts: { funds_key: true, policy_changed: true },
    });
  });

  it("the other key edits are HIGH, CRITICAL when the caller is outside the organization", () => {
    const out = run(editsEstate());
    expect(byCheck(out.findings, "ALIAS_REPOINTED")?.severity.floor).toBe("high");
    expect(byCheck(out.findings, "KEY_REPLICATED")).toMatchObject({
      severity: { floor: "critical" },
      facts: { principal_h: OUTSIDER_H, outside_org: true },
    });
    expect(byCheck(out.findings, "KEY_MATERIAL_IMPORTED")?.facts.principal_h).toBe(OPERATOR_H);
    expect(byCheck(out.findings, "KEY_POLICY_REPLACED")?.severity.floor).toBe("high");
    expect(byCheck(out.findings, "SIGN_GRANT_CREATED")).toMatchObject({ facts: { calls: 1, principal_h: STOLEN_H } });
  });

  it("a policy rewrite on the funds key is CRITICAL whoever makes it", () => {
    const out = run({
      aggregates: warmSigners(10),
      evidence: keys(),
      events: [admin("PutKeyPolicy", FUNDS_KEY_H, { principal_h: OPERATOR_H, type: "IAMUser" })],
    });
    expect(out.findings[0]).toMatchObject({ severity: { floor: "critical" }, facts: { funds_key: true } });
  });

  it("only a call CloudFormation made for a deployer role is the pipeline's; the same role used directly is judged", () => {
    const base = { aggregates: warmSigners(10), evidence: keys() };
    expect(run({ ...base, events: [admin("DisableKey", FUNDS_KEY_H, { via: "iac" })] }).findings).toEqual([]);
    for (const via of ["direct", "iac_tainted"]) {
      const out = run({ ...base, events: [admin("DisableKey", FUNDS_KEY_H, { via })] });
      expect(out.findings[0]?.facts.direct_deployer).toBe(true);
    }
    // principal.is_deployer alone (V-008's test of the pipeline) does not exempt.
    expect(run({ ...base, events: [admin("DisableKey", FUNDS_KEY_H, { is_deployer: true })] }).findings).toHaveLength(
      1,
    );
  });

  it("a key disabled again by the same caller while the first is held is a new finding citing only that call", () => {
    const base = { aggregates: warmSigners(10), evidence: keys() };
    const later = new Date(Date.parse(NOW) - 5 * 60_000).toISOString();
    for (const name of ["DisableKey", "ScheduleKeyDeletion"]) {
      expectRepeatFiledNew(
        (events) => run({ ...base, events }).findings.filter((f) => f.facts.check === "KEY_DISABLED_IN_USE"),
        admin(name, FUNDS_KEY_H),
        admin(name, FUNDS_KEY_H, { time: later }),
        NOW,
      );
    }
    // A deployment identity's repeats are one finding, keyed as before.
    const deployer = run({
      ...base,
      events: [
        admin("DisableKey", FUNDS_KEY_H, { is_deployer: true }),
        admin("DisableKey", FUNDS_KEY_H, { is_deployer: true, time: later }),
      ],
    }).findings.filter((f) => f.facts.check === "KEY_DISABLED_IN_USE");
    expect(deployer.map((f) => f.facts.calls)).toEqual([2]);
  });

  it("a burst of key disables by one caller is ten findings and one gathering the rest", () => {
    const base = { aggregates: warmSigners(10), evidence: keys() };
    const calls = Array.from({ length: 1000 }, (_, n) =>
      admin("DisableKey", FUNDS_KEY_H, { time: new Date(Date.parse(NOW) - (1000 - n) * 1000).toISOString() }),
    );
    expectBurstBounded(
      (events) => run({ ...base, events }).findings.filter((f) => f.facts.check === "KEY_DISABLED_IN_USE"),
      calls,
    );
  });

  it("a grant is a signing grant only when it names Sign", () => {
    const base = { aggregates: warmSigners(10), evidence: keys() };
    expect(
      run({ ...base, events: [admin("CreateGrant", PLAIN_KEY_H, { request: { "operations.sign": false } })] }).findings,
    ).toEqual([]);
    expect(run({ ...base, events: [admin("CreateGrant", PLAIN_KEY_H)] }).findings).toEqual([]);
  });

  it("a new signing key and a changed one are filed from the inventory; an encryption key and the first run are not", () => {
    const out = run(inventoryEstate());
    expect(out.findings.map((f) => f.facts.check).sort()).toEqual([
      "SIGNING_KEY_ADDED",
      "SIGNING_KEY_CHANGED",
      "SIGNING_KEY_CHANGED",
    ]);
    const policy = out.findings.find((f) => f.facts.policy_changed === true);
    expect(policy).toMatchObject({ mode: "diff", severity: { floor: "critical" }, facts: { funds_key: true } });
    expect(policy?.evidence[0]?.fields).toEqual(["material.Policy"]);
    const state = out.findings.find((f) => f.facts.policy_changed === false);
    expect(state?.severity.floor).toBe("high");
    const boot = run({
      ...inventoryEstate(),
      run: { run_id: baseInput().run.run_id, hub_account: "123456789012", bootstrap: true },
    });
    expect(boot.findings).toEqual([]);
  });

  it("a volatile-only change of a signing key is no change", () => {
    const est = inventoryEstate();
    const plain = est.evidence[2];
    if (plain === undefined) throw new Error("fixture");
    const out = run({
      ...est,
      changes: [{ ...changeOf(plain, "CHANGED", "volatile.LastUsed") }],
    });
    expect(out.findings).toEqual([]);
  });

  it("never carries a key id, alias or policy text into a finding (I5)", () => {
    const serialised = JSON.stringify([...run(editsEstate()).findings, ...run(inventoryEstate()).findings]);
    expect(serialised).not.toMatch(/arn:|alias\/|1111aaaa|2222bbbb|"Statement"/);
  });

  it("failed collectors hold every check UNOBSERVED while healthy ones run", () => {
    const out = run({
      ...editsEstate(),
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
        receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(out.findings).toEqual([]);
    expect(out.unobserved.some((u) => u.rule_id === "V-006")).toBe(true);
    const keysFailed = run({
      ...inventoryEstate(),
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "kms"),
        receipt("kms", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(keysFailed.findings).toEqual([]);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V006.fixtures.positive, ...V006.fixtures.negative, ...V006.fixtures.empty].sort();
    const files = v006Fixtures();
    expect(files.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of files) {
      expect(runFixture(V006, RuleFixture.parse(fixture)).failures, path).toEqual([]);
      expect(runFixture(V006, loadRuleFixture(path)).failures, path).toEqual([]);
    }
  });
});
