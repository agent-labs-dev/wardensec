import { describe, expect, it } from "vitest";
import { extractPolicyDocuments, findPolicyDoc, normalise } from "./cfn.js";
import { loadTemplate, TEMPLATES } from "./policy-docs.js";
import { evaluate, type Policy } from "./policy-eval.js";

const ACCOUNT = "111122223333";
const PRINCIPAL = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Gate`;
const DEPLOY = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const FUSE = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-Fuse`;
const GRANT = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-1`;
const NONE: Policy = { Version: "2012-10-17", Statement: [] };

const policyWith = (op: string, pattern: string | readonly string[]): Policy => ({
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Action: "iam:AttachRolePolicy",
      Resource: DEPLOY,
      Condition: { [op]: { "iam:PolicyARN": pattern } },
    },
  ],
});

describe("policy-eval component-wise ARN condition operators", () => {
  it("rejects one-component patterns like *Deploy-* against real ARNs in ArnLike and ArnEquals", () => {
    for (const op of ["ArnLike", "ArnEquals"]) {
      const p = policyWith(op, "*Deploy-*");
      for (const arn of [FUSE, GRANT]) {
        expect(
          evaluate(
            NONE,
            p,
            {
              principal: PRINCIPAL,
              action: "iam:AttachRolePolicy",
              resource: DEPLOY,
              context: { "iam:PolicyARN": arn },
            },
            ACCOUNT,
          ).verdict,
          `${op} *Deploy-* vs ${arn}`,
        ).toBe("implicit deny");
      }
    }
  });

  it("evaluates ArnNotLike and ArnNotEquals with six-component semantics", () => {
    for (const op of ["ArnNotLike", "ArnNotEquals"]) {
      const broken = policyWith(op, "*Deploy-*");
      expect(
        evaluate(
          NONE,
          broken,
          {
            principal: PRINCIPAL,
            action: "iam:AttachRolePolicy",
            resource: DEPLOY,
            context: { "iam:PolicyARN": FUSE },
          },
          ACCOUNT,
        ).verdict,
        `${op} *Deploy-*`,
      ).toBe("allow");
      const exact = policyWith(op, `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-*`);
      expect(
        evaluate(
          NONE,
          exact,
          {
            principal: PRINCIPAL,
            action: "iam:AttachRolePolicy",
            resource: DEPLOY,
            context: { "iam:PolicyARN": FUSE },
          },
          ACCOUNT,
        ).verdict,
        `${op} six-part match`,
      ).toBe("implicit deny");
    }
  });

  it("matches valid six-component ARN patterns and does not allow wildcards to cross colon boundaries", () => {
    const p = policyWith("ArnLike", `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-*`);
    expect(
      evaluate(
        NONE,
        p,
        { principal: PRINCIPAL, action: "iam:AttachRolePolicy", resource: DEPLOY, context: { "iam:PolicyARN": FUSE } },
        ACCOUNT,
      ).verdict,
    ).toBe("allow");
    expect(
      evaluate(
        NONE,
        p,
        { principal: PRINCIPAL, action: "iam:AttachRolePolicy", resource: DEPLOY, context: { "iam:PolicyARN": GRANT } },
        ACCOUNT,
      ).verdict,
    ).toBe("allow");
    expect(
      evaluate(
        NONE,
        p,
        {
          principal: PRINCIPAL,
          action: "iam:AttachRolePolicy",
          resource: DEPLOY,
          context: { "iam:PolicyARN": "arn:aws:iam::222222222222:policy/Wardensec-Deploy-Fuse" },
        },
        ACCOUNT,
      ).verdict,
    ).toBe("implicit deny");
    // A wildcard in the account component cannot absorb ":policy/p" from the resource segment.
    const crossColon = policyWith("ArnLike", "arn:aws:iam::*:x");
    expect(
      evaluate(
        NONE,
        crossColon,
        {
          principal: PRINCIPAL,
          action: "iam:AttachRolePolicy",
          resource: DEPLOY,
          context: { "iam:PolicyARN": `arn:aws:iam::${ACCOUNT}:policy/a:x` },
        },
        ACCOUNT,
      ).verdict,
    ).toBe("implicit deny");
  });

  it("verifies GateBoundary DeployWindowPolicies uses a valid six-component ARN pattern for both hostings", () => {
    const owner = TEMPLATES.find((t) => t.name === "boundaries");
    if (!owner) throw new Error("missing boundaries template");
    const doc = findPolicyDoc(extractPolicyDocuments(loadTemplate(owner)), "GateBoundary");
    const boundary = normalise(doc, {
      ...owner.map,
      pseudo: { ...owner.map.pseudo, "AWS::Partition": "aws", "AWS::AccountId": ACCOUNT },
    }) as unknown as Policy;
    for (const arn of [
      GRANT,
      FUSE,
      `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-Ecs-1`,
      `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-Ecs-Fuse`,
    ]) {
      const verdict = evaluate(
        NONE,
        boundary,
        {
          principal: PRINCIPAL,
          action: "iam:AttachRolePolicy",
          resource: DEPLOY,
          context: { "iam:PolicyARN": arn },
        },
        ACCOUNT,
      ).verdict;
      expect(verdict, arn).toBe("allow");
    }
  });
});
