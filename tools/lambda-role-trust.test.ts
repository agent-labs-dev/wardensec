import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnValue, parseTemplate } from "./cfn.js";
import { ROOT } from "./policy-docs.js";

// Lambda's assume of an execution role is held to the form proven live: aws:SourceAccount alone. The role's own
// OnlyOwnFunction deny is what confines it to its functions.

const CFN_DIR = "infra/cloudformation";
const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** A policy document as the template holds it: inline, or a JSON string under Fn::Sub. */
function doc(v: unknown): Record<string, unknown> | null {
  if (isRecord(v) && typeof v["Fn::Sub"] === "string") return JSON.parse(v["Fn::Sub"]) as Record<string, unknown>;
  if (typeof v === "string") return JSON.parse(v) as Record<string, unknown>;
  return isRecord(v) ? v : null;
}

function lambdaRoles(): { where: string; trust: Record<string, unknown>[]; policies: string }[] {
  const out: { where: string; trust: Record<string, unknown>[]; policies: string }[] = [];
  for (const file of readdirSync(join(ROOT, CFN_DIR)).filter((f) => f.endsWith(".yaml"))) {
    const t = parseTemplate(readFileSync(join(ROOT, CFN_DIR, file), "utf8"));
    const resources = (t.Resources ?? {}) as Record<string, CfnValue>;
    for (const [id, r] of Object.entries(resources)) {
      if (!isRecord(r) || r.Type !== "AWS::IAM::Role" || !isRecord(r.Properties)) continue;
      // A trust that differs by hosting is an Fn::If over two statement lists: every branch is held to the rule.
      const raw = doc(r.Properties.AssumeRolePolicyDocument)?.Statement ?? [];
      const branches = isRecord(raw) && Array.isArray(raw["Fn::If"]) ? raw["Fn::If"].slice(1) : [raw];
      if (!branches.every(Array.isArray))
        throw new Error(`${file} ${id}: a trust statement list this test cannot read`);
      const trust = (branches as unknown[][]).flat() as Record<string, unknown>[];
      const lambda = trust.filter(
        (s) => isRecord(s.Principal) && JSON.stringify(s.Principal.Service ?? "").includes("lambda.amazonaws.com"),
      );
      if (lambda.length === 0) continue;
      const policies: unknown[] = [...(Array.isArray(r.Properties.Policies) ? r.Properties.Policies : [])];
      for (const arn of Array.isArray(r.Properties.ManagedPolicyArns) ? r.Properties.ManagedPolicyArns : []) {
        const local = isRecord(arn) && typeof arn.Ref === "string" ? resources[arn.Ref] : undefined;
        if (isRecord(local) && local.Type === "AWS::IAM::ManagedPolicy" && isRecord(local.Properties)) {
          policies.push(local.Properties.PolicyDocument);
        }
      }
      out.push({ where: `${file} ${id}`, trust: lambda, policies: JSON.stringify(policies) });
    }
  }
  return out;
}

describe("Lambda execution role trust", () => {
  it("holds every Lambda role to its account alone, never to a function ARN, and to its own functions by a deny", () => {
    const roles = lambdaRoles();
    expect(roles.map((r) => r.where)).toContain("wardensec-defend.yaml VerifierRole");
    for (const r of roles) {
      for (const s of r.trust) {
        const keys = Object.values((s.Condition ?? {}) as Record<string, Record<string, unknown>>).flatMap((c) =>
          Object.keys(c),
        );
        expect(keys, r.where).toContain("aws:SourceAccount");
        expect(keys, r.where).not.toContain("aws:SourceArn");
      }
      expect(r.policies, r.where).toContain("OnlyOwnFunction");
    }
  });
});
