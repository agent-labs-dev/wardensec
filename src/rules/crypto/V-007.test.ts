import { describe, expect, it } from "vitest";
import { Finding as FindingSchema } from "../../model/index.js";
import { baseInput, healthyReceipts, receipt } from "../__fixtures__/estate.js";
import { signingKeyRecord } from "../__fixtures__/privilege.js";
import {
  fundsKey,
  grantRecord,
  lockedKey,
  openKey,
  strangerEstate,
  v007Fixtures,
  wildcardEstate,
} from "../__fixtures__/V-007.js";
import {
  customerPolicyArn,
  doc,
  h,
  MFA_CONDITION,
  managedPolicyRecord,
  roleRecord,
  statement,
  userRecord,
} from "../__fixtures__/V-010.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE, rulesForPacks } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { CHECKS, CODES, TITLES, V007 } from "./V-007.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V007], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const byCheck = <T extends { facts: Record<string, unknown> }>(fs: readonly T[], check: string): T | undefined =>
  fs.find((f) => f.facts.check === check);

describe("V-007 Wildcard signing grants", () => {
  it("satisfies the rule contract, is registered in its pack, introduced here, and matches its catalog row", () => {
    expect(ruleContractViolations(V007)).toEqual([]);
    expect(RULES).toContain(V007);
    expect(rulesForPacks(["core"]).map((r) => r.id)).not.toContain("V-007");
    expect(rulesForPacks(["core", "crypto-signing"]).map((r) => r.id)).toContain("V-007");
    expect(RULES_INTRODUCED_HERE).toContain("V-007");
    expect(catalogMismatches(V007, catalogEntry(loadCatalog(), "V-007"))).toEqual([]);
    expect(CHECKS.map((c) => c.id)).toEqual(CODES);
    expect(CHECKS.flatMap((c) => c.titles ?? [])).toEqual(Object.values(TITLES));
  });

  it("a role that may sign with any key is CRITICAL when it reaches a secp256k1 key, one finding on the role", () => {
    const out = run(wildcardEstate());
    const f = byCheck(out.findings, "SIGN_ANY_KEY");
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(f).toMatchObject({
      mode: "state",
      severity: { floor: "critical" },
      facts: { principal_kind: "role", keys_reached: 2, funds_key: true, via_inline: true, via_group: false },
      attack: { sources: ["aws CS-01"] },
    });
    expect(out.findings.filter((x) => x.facts.check === "SIGN_ANY_KEY")).toHaveLength(1);
    // The scoped, MFA-gated, administrator and non-signing roles are silent.
    expect(out.findings).toHaveLength(2);
  });

  it("on a plain key the same grant is HIGH; a user and a group are read the same way", () => {
    const plain = signingKeyRecord("8d8d8d8d-0000-4000-8000-000000000004", { spec: "RSA_2048" });
    const out = run({
      evidence: [plain, userRecord("ops-user", { inline: [doc(statement(["kms:Sign"]))] })],
    });
    expect(out.findings.map((f) => [f.facts.check, f.severity.floor, f.facts.principal_kind])).toEqual([
      ["SIGN_ANY_KEY", "high", "user"],
    ]);
  });

  it("a key policy that lets everyone sign is CRITICAL; one that does so only under a condition is not", () => {
    const out = run({ evidence: [openKey()] });
    expect(byCheck(out.findings, "KEY_POLICY_ANYONE")).toMatchObject({
      severity: { floor: "critical" },
      facts: { statements: 1, funds_key: false },
      exposure: { internet: true },
    });
    const gated = signingKeyRecord("9e9e9e9e-0000-4000-8000-000000000005", {
      spec: "RSA_2048",
      policy: doc(statement(["kms:Sign"], { principal: { Any: true }, condition: MFA_CONDITION })),
    });
    expect(run({ evidence: [gated] }).findings).toEqual([]);
  });

  it("drops the alias check only when the permissions boundary stops both alias writes", () => {
    const at = (permitted: string[]) => {
      const arn = customerPolicyArn("kms-boundary");
      return run({
        evidence: [
          fundsKey(),
          managedPolicyRecord(arn, doc(statement(permitted))),
          roleRecord("ops", { inline: [doc(statement(["kms:*Alias"]))], boundary: arn }),
        ],
      }).findings.filter((f) => f.facts.check === "ALIAS_WRITE_ANY");
    };
    expect(at(["kms:UpdateAlias"])).toHaveLength(1);
    expect(at(["kms:CreateAlias"])).toHaveLength(1);
    expect(at(["kms:CreateAlias", "kms:UpdateAlias"])).toHaveLength(1);
    expect(at(["kms:DescribeKey"])).toEqual([]);
  });

  it("an administrator statement is V-010's, not a wildcard signing grant", () => {
    const out = run({ evidence: [fundsKey(), roleRecord("admin", { inline: [doc(statement(["*"]))] })] });
    expect(out.findings).toEqual([]);
  });

  it("an identity in an account whose keys delegate nothing to IAM reaches nothing", () => {
    const out = run({ evidence: [lockedKey(), roleRecord("ci-deploy", { inline: [doc(statement(["kms:Sign"]))] })] });
    expect(out.findings).toEqual([]);
  });

  it("a signing grant to a principal outside the inventory is found; a known grantee and a Decrypt grant are not", () => {
    const out = run(strangerEstate());
    expect(out.findings.filter((f) => f.facts.check === "SIGN_GRANT_UNEXPECTED")).toHaveLength(1);
    expect(byCheck(out.findings, "SIGN_GRANT_UNEXPECTED")).toMatchObject({
      severity: { floor: "critical" },
      facts: { funds_key: true, grantee_known: false },
      attack: { sources: ["aws CS-08"] },
    });
    expect(byCheck(out.findings, "ALIAS_WRITE_ANY")).toMatchObject({ severity: { floor: "high" } });
  });

  it("a grant on a key that does not sign is not this rule's", () => {
    const encrypt = signingKeyRecord("aeaeaeae-0000-4000-8000-000000000006", {
      usage: "ENCRYPT_DECRYPT",
      spec: "SYMMETRIC_DEFAULT",
    });
    const out = run({ evidence: [encrypt, grantRecord("g-1", encrypt, h("arn:outside"), ["Sign"])] });
    expect(out.findings).toEqual([]);
  });

  it("never carries a key id, alias, role name or policy text into a finding (I5)", () => {
    const serialised = JSON.stringify([...run(wildcardEstate()).findings, ...run(strangerEstate()).findings]);
    expect(serialised).not.toMatch(/arn:|alias\/|7a7a7a7a|ci-deploy|"Statement"/);
  });

  it("fingerprints a finding by its check and record, not by a per-run handle", () => {
    const a = run(wildcardEstate()).findings.map((f) => V007.fingerprint(f));
    const b = run(wildcardEstate()).findings.map((f) => V007.fingerprint(f));
    expect(a).toEqual(b);
    expect(new Set(a).size).toBe(a.length);
  });

  it("failed collectors hold every check UNOBSERVED", () => {
    const out = run({
      ...wildcardEstate(),
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "kms"),
        receipt("kms", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(out.findings).toEqual([]);
    expect(out.unobserved.some((u) => u.rule_id === "V-007")).toBe(true);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V007.fixtures.positive, ...V007.fixtures.negative, ...V007.fixtures.empty].sort();
    const files = v007Fixtures();
    expect(files.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of files) {
      expect(runFixture(V007, RuleFixture.parse(fixture)).failures, path).toEqual([]);
      expect(runFixture(V007, loadRuleFixture(path)).failures, path).toEqual([]);
    }
  });
});
