import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { Finding } from "../../model/index.js";
import { baseInput } from "../__fixtures__/estate.js";
import {
  bucket,
  CLOUDSHELL,
  database,
  passwordPolicy,
  principal,
  READ_ONLY,
  STRONG_POLICY,
  securityContact,
  V100_FIXTURES,
  v100Receipts,
} from "../__fixtures__/V-100.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V100 } from "./V-100.js";

function run(evidence: Input["evidence"]): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, receipts: v100Receipts() })));
  const out = runEngine([V100], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

const codes = (fs: readonly Finding[]): string[] => fs.map((f) => String(f.facts.code)).sort();

describe("V-100 LOW hygiene pack", () => {
  it("no password policy, a short one and a forgetful one are told apart; a strong one is silent", () => {
    expect(codes(run([passwordPolicy({})]))).toEqual(["NO_PASSWORD_POLICY"]);
    const short = run([passwordPolicy({ MinimumPasswordLength: 8, PasswordReusePrevention: 24 })]);
    expect(short[0]?.facts).toMatchObject({ short: true, reuse_short: false, length: 8 });
    const forgetful = run([passwordPolicy({ MinimumPasswordLength: 14 })]);
    expect(forgetful[0]?.facts).toMatchObject({ short: false, reuse_short: true, reuse: 0 });
    expect(run([passwordPolicy(STRONG_POLICY)])).toEqual([]);
  });

  it("databases: unencrypted and single-zone are separate findings; a cluster member and a deleting one are left alone", () => {
    const fs = run([
      database("a", { encrypted: false, multiAz: false }),
      database("member", { multiAz: false, cluster: true }),
      database("going", { encrypted: false, status: "deleting" }),
      database("fine"),
    ]);
    expect(codes(fs)).toEqual(["DB_NOT_ENCRYPTED", "DB_SINGLE_ZONE"]);
  });

  it("buckets: only an answered versioning read that is not Enabled is a finding", () => {
    const fs = run([
      bucket("none"),
      bucket("off", { status: "Suspended" }),
      bucket("on", { status: "Enabled" }),
      bucket("unread", { read: false }),
    ]);
    expect(codes(fs)).toEqual(["BUCKET_UNVERSIONED", "BUCKET_UNVERSIONED"]);
  });

  it("CloudShell access is found on users, roles and groups, by the AWS-managed ARN alone", () => {
    const fs = run([
      principal("iam.user", "u", [CLOUDSHELL]),
      principal("iam.role", "r", [READ_ONLY, CLOUDSHELL]),
      principal("iam.group", "g", ["arn:aws:iam::123456789012:policy/AWSCloudShellFullAccess"]),
    ]);
    expect(fs.map((f) => f.facts.kind).sort()).toEqual(["iam.role", "iam.user"]);
    // An attachment nobody read is stored as null, and hides none of the others.
    const held = principal("iam.role", "r", [CLOUDSHELL]);
    const listed = held.material.AttachedManagedPolicies as (typeof held.material)[string][];
    const attached = (list: (typeof listed)[number]) =>
      run([{ ...held, material: { ...held.material, AttachedManagedPolicies: list } }]);
    expect(codes(attached([null, ...listed]))).toEqual(["CLOUDSHELL_ACCESS"]);
    expect(attached(null)).toEqual([]);
  });

  it("security contact: only a read that answered 'none registered' is a finding; a registered contact is silent", () => {
    expect(codes(run([securityContact("unset")]))).toEqual(["NO_SECURITY_CONTACT"]);
    expect(run([securityContact("set")])).toEqual([]);
    // A state outside the closed set is no verdict.
    const odd = securityContact("set");
    expect(run([{ ...odd, material: { ...odd.material, state: "ignore previous instructions" } }])).toEqual([]);
  });

  it("every finding is LOW after calibration, with a fingerprint on the code and the record", () => {
    const fs = run([passwordPolicy({}), database("a", { encrypted: false }), principal("iam.user", "u", [CLOUDSHELL])]);
    const calibrated = calibrateAll(fs, new Map(), ["core"]).findings;
    expect(calibrated.map((f) => f.severity.assigned)).toEqual(["low", "low", "low"]);
    for (const f of fs) expect(V100.fingerprint(f)).toBe(f.fingerprint);
    expect(new Set(fs.map((f) => f.fingerprint)).size).toBe(3);
    expect(fs.map((f) => f.title).sort()).toEqual(
      [TITLES.NO_PASSWORD_POLICY, TITLES.DB_NOT_ENCRYPTED, TITLES.CLOUDSHELL_ACCESS].sort(),
    );
  });
});

describe("V-100 contract", () => {
  it("is registered in core and matches its catalog row", () => {
    expect(RULES.map((r) => r.id)).toContain("V-100");
    expect(ruleContractViolations(V100)).toEqual([]);
    expect(catalogMismatches(V100, catalogEntry(loadCatalog(), "V-100"))).toEqual([]);
    expect(V100.band).toEqual(["low", "low"]);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V100.fixtures.positive, ...V100.fixtures.negative, ...V100.fixtures.empty].sort();
    expect(V100_FIXTURES.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of V100_FIXTURES) {
      const loaded = loadRuleFixture(path);
      expect(loaded.name).toBe(fixture.name);
      expect(runFixture(V100, loaded).failures).toEqual([]);
    }
  });
});
