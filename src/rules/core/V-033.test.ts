import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { normalisePolicyDocument } from "../../normalise/evidence.js";
import { ACCOUNT, baseInput, healthyReceipts, receipt, resetCounters } from "../__fixtures__/estate.js";
import { h, managedPolicyRecord, roleRecord } from "../__fixtures__/V-010.js";
import {
  adminRole,
  BUILD_TRUST,
  credentialRecord,
  openEstate,
  projectRecord,
  scopedRole,
  secretsEstate,
  V033_FIXTURES,
  v033Input,
} from "../__fixtures__/V-033.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V033 } from "./V-033.js";

// V-033 CI/CD identity and project surface: CodeBuild projects and stored source credentials, with the IAM snapshot for
// the build role's grants.

function run(input: ReturnType<typeof v033Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V033], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();

describe("V-033 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V033)).toEqual([]);
    expect(RULES).toContain(V033);
    expect(RULES_INTRODUCED_HERE).toContain("V-033");
    expect(catalogMismatches(V033, catalogEntry(loadCatalog(), "V-033"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V033_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V033, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("the project checks", () => {
  it("files an administrator role on its project, citing the project and the role", () => {
    const { findings } = run(v033Input([adminRole("build-role"), projectRecord("api")]));
    expect(checks(findings)).toEqual(["role_admin"]);
    const f = findings[0] as Finding;
    expect(f.title).toBe(TITLES.ROLE_ADMIN);
    expect(f.severity.assigned).toBe("high");
    expect(f.evidence).toHaveLength(2);
    expect(f.evidence.map((e) => e.fields)).toEqual([["material.serviceRole_h"], ["material.Arn_h"]]);
  });

  it("does not call a role an administrator when its boundary leaves it only named or one kind of resource", () => {
    const policy = (Action: string | string[], Resource: string) => {
      const parsed = normalisePolicyDocument(
        JSON.stringify({ Statement: [{ Effect: "Allow", Action, Resource }] }),
        "Policy",
        h,
      );
      if (!parsed) throw new Error("policy expected");
      return parsed.policy;
    };
    const cap = `arn:aws:iam::${ACCOUNT}:policy/cap`;
    const role = roleRecord("build-role", { trust: BUILD_TRUST, inline: [policy("*", "*")], boundary: cap });
    const filed = (Resource: string) =>
      checks(
        run(
          v033Input([role, managedPolicyRecord(cap, policy(["s3:*", "iam:PassRole"], Resource)), projectRecord("api")]),
        ).findings,
      );
    expect(filed(`arn:aws:iam::${ACCOUNT}:role/*`)).toEqual([]);
    expect(filed("*")).toEqual(["role_admin"]);
  });

  it("keeps a build role high when a Deny or NotAction leaves broad IAM escalation", () => {
    const project = projectRecord("api");
    const check = (grant: { Action: string } | { NotAction: string[] }, denied?: string) => {
      const Statement = [
        { Effect: "Allow", ...grant, Resource: "*" },
        ...(denied ? [{ Effect: "Deny", Action: denied, Resource: "*" }] : []),
      ];
      const parsed = normalisePolicyDocument(JSON.stringify({ Statement }), "Policy", h);
      if (!parsed) throw new Error("policy expected");
      expect(parsed.dropped).toEqual([]);
      const role = roleRecord("build-role", { trust: BUILD_TRUST, inline: [parsed.policy] });
      return run(v033Input([role, project])).findings;
    };
    for (const findings of [
      check({ Action: "*" }, "iam:GetAccountSummary"),
      check({ NotAction: ["iam:GetAccountSummary"] }),
      check({ NotAction: ["iam:CreateUser", "iam:CreateAccessKey", "organizations:*"] }),
    ]) {
      expect(findings).toMatchObject([{ facts: { check: "role_admin" }, severity: { assigned: "high" } }]);
    }
    expect(check({ Action: "*" }, "iam:*")).toEqual([]);
    expect(check({ Action: "iam:PassRole" }, "iam:GetAccountSummary")).toEqual([]);
    expect(check({ NotAction: ["iam:*"] })).toEqual([]);
  });

  it("is silent about a role the snapshot does not hold and about a scoped role", () => {
    expect(run(v033Input([projectRecord("api", { role: "elsewhere" })])).findings).toEqual([]);
    expect(run(v033Input([scopedRole("build-role"), projectRecord("api")])).findings).toEqual([]);
  });

  it("does not call a role an administrator when the IAM read failed: the check is skipped, not clean", () => {
    const input = baseInput({
      evidence: [adminRole("build-role"), projectRecord("api")],
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "iam"),
        receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
        receipt("cicd-identity"),
      ],
    });
    const { findings, skipped } = run(input);
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped).not.toEqual([]);
  });

  it("files an open webhook once, noting an administrator role rather than filing a second finding", () => {
    const events = ["PULL_REQUEST_CREATED"];
    const open = { events, untrusted: true, gated: false };
    const a = run(v033Input([adminRole("build-role"), projectRecord("api", { webhook: open })]));
    expect(checks(a.findings)).toEqual(["role_admin", "webhook_open"]);
    expect(a.findings.find((f) => f.facts.check === "webhook_open")?.facts.role_admin).toBe(true);
    const b = run(v033Input([scopedRole("build-role"), projectRecord("api", { webhook: open })]));
    expect(b.findings.map((f) => f.facts)).toEqual([
      expect.objectContaining({ check: "webhook_open", role_admin: false, events: 1 }),
    ]);
  });

  it("files an open webhook for a webhook with no filter groups, which builds every push and pull request", () => {
    const { findings } = run(
      v033Input([
        scopedRole("build-role"),
        projectRecord("all", { webhook: { events: [], untrusted: true, gated: false } }),
      ]),
    );
    expect(checks(findings)).toEqual(["webhook_open"]);
  });

  it("files nothing for a gated webhook, a push-only webhook or no webhook", () => {
    const { findings } = run(
      v033Input([
        scopedRole("build-role"),
        projectRecord("gated", { webhook: { events: ["PULL_REQUEST_CREATED"], untrusted: true, gated: true } }),
        projectRecord("push", { webhook: { events: ["PUSH"], untrusted: false, gated: false } }),
        projectRecord("none"),
      ]),
    );
    expect(findings).toEqual([]);
  });

  it("files a public project and a plaintext secret each on their own", () => {
    const { findings } = run(
      v033Input([
        scopedRole("build-role"),
        projectRecord("a", { visibility: "PUBLIC_READ" }),
        projectRecord("b", { secretNamed: 3 }),
      ]),
    );
    expect(checks(findings)).toEqual(["plaintext_secret", "project_public"]);
    expect(findings.find((f) => f.facts.check === "plaintext_secret")?.severity.assigned).toBe("medium");
  });
});

describe("the credential check", () => {
  it("flags a personal access token and a password, not an OAuth app, a connection or a secret", () => {
    const { findings } = run(
      v033Input([
        credentialRecord("a", "PERSONAL_ACCESS_TOKEN"),
        credentialRecord("b", "BASIC_AUTH", "BITBUCKET"),
        credentialRecord("c", "OAUTH"),
        credentialRecord("d", "CODECONNECTIONS"),
        credentialRecord("e", "SECRETS_MANAGER"),
      ]),
    );
    expect(checks(findings)).toEqual(["static_credential", "static_credential"]);
  });
});

describe("coverage", () => {
  it("is UNOBSERVED, never clean, when the CodeBuild receipt is missing", () => {
    const input = baseInput({ evidence: [...openEstate(), ...secretsEstate()] });
    const { findings, skipped } = run(input);
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped).not.toEqual([]);
  });

  it("keeps a finding's fingerprint stable across runs and distinct per check and project", () => {
    const one = run(v033Input([scopedRole("r"), projectRecord("p", { visibility: "PUBLIC_READ", secretNamed: 1 })]));
    const two = run(v033Input([scopedRole("r"), projectRecord("p", { visibility: "PUBLIC_READ", secretNamed: 1 })]));
    expect(one.findings.map((f) => f.fingerprint)).toEqual(two.findings.map((f) => f.fingerprint));
    expect(new Set(one.findings.map((f) => f.fingerprint)).size).toBe(2);
  });
});
