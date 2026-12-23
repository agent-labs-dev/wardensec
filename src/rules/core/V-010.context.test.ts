import { describe, expect, it } from "vitest";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { baseInput } from "../__fixtures__/estate.js";
import {
  ADMIN_ARN,
  EC2_TRUST,
  managedPolicyRecord,
  roleRecord,
  trust,
  WILDCARD_ADMIN_DOC,
} from "../__fixtures__/V-010.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { deployServiceTrust } from "./V-010.context.js";
import { V010 } from "./V-010.js";

function adminOf(evidence: EvidenceRecord[]): Finding | undefined {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence })));
  const out = runEngine([V010], ctx, "detect");
  expect(out.errors).toEqual([]);
  return out.findings.find((f) => f.facts.code === "ADMIN_MANAGED");
}

const admin = managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC);
const CFN_TRUST = trust({ service: ["cloudformation.amazonaws.com"] });

describe("V-010 administrator grant on a deployment tool's execution role", () => {
  it("grades a role only CloudFormation may assume one lower, naming the input", () => {
    const f = adminOf([roleRecord("cdk-cfn-exec-role", { trust: CFN_TRUST, attached: [ADMIN_ARN] }), admin]);
    expect(f?.title).toBe("Administrator-equivalent AWS-managed policy on a service principal");
    expect(f?.severity.assigned).toBe("medium");
    expect(f?.facts.lowered_by).toBe("deploy_service_trust");
  });

  it("keeps any other service role at High", () => {
    const f = adminOf([roleRecord("app", { trust: EC2_TRUST, attached: [ADMIN_ARN] }), admin]);
    expect(f?.severity.assigned).toBe("high");
    expect(f?.facts.lowered_by).toBeUndefined();
  });

  it("reads only a trust that admits nothing but a deployment service", () => {
    const mixed = trust({ service: ["cloudformation.amazonaws.com", "ec2.amazonaws.com"] });
    expect(deployServiceTrust(roleRecord("cfn", { trust: CFN_TRUST }))).toBe(true);
    expect(deployServiceTrust(roleRecord("mixed", { trust: mixed }))).toBe(false);
    expect(deployServiceTrust(roleRecord("ec2", { trust: EC2_TRUST }))).toBe(false);
  });
});
