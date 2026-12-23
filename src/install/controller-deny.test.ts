import { describe, expect, it } from "vitest";
import { controllerDenyStatement } from "./controller-deny.js";

// The statements exactly as the item 1 prints them.
const PLAN_TEXT = `{"Sid":"KeepOffWardensecEdge","Effect":"Deny",
 "Action":["elasticloadbalancing:CreateListener","elasticloadbalancing:ModifyListener","elasticloadbalancing:DeleteListener",
   "elasticloadbalancing:CreateRule","elasticloadbalancing:ModifyRule","elasticloadbalancing:DeleteRule","elasticloadbalancing:SetRulePriorities",
   "elasticloadbalancing:AddListenerCertificates","elasticloadbalancing:RemoveListenerCertificates","elasticloadbalancing:ModifyLoadBalancerAttributes",
   "elasticloadbalancing:SetSecurityGroups","elasticloadbalancing:SetSubnets","elasticloadbalancing:SetIpAddressType","elasticloadbalancing:SetWebAcl",
   "elasticloadbalancing:DeleteLoadBalancer","elasticloadbalancing:ModifyTargetGroup","elasticloadbalancing:ModifyTargetGroupAttributes",
   "elasticloadbalancing:DeleteTargetGroup","elasticloadbalancing:AddTags","elasticloadbalancing:RemoveTags"],
 "Resource":["arn:aws:elasticloadbalancing:<region>:<acct>:loadbalancer/app/wardensec-*/*",
   "arn:aws:elasticloadbalancing:<region>:<acct>:listener/app/wardensec-*/*/*",
   "arn:aws:elasticloadbalancing:<region>:<acct>:listener-rule/app/wardensec-*/*/*/*",
   "arn:aws:elasticloadbalancing:<region>:<acct>:targetgroup/wardensec-*/*"]},
{"Sid":"KeepOffWardensecEdgeSgAndPool","Effect":"Deny",
 "Action":["ec2:AuthorizeSecurityGroupIngress","ec2:RevokeSecurityGroupIngress","ec2:AuthorizeSecurityGroupEgress",
   "ec2:RevokeSecurityGroupEgress","ec2:DeleteSecurityGroup","cognito-idp:DescribeUserPoolClient"],
 "Resource":["arn:aws:ec2:<region>:<acct>:security-group/<alb sg id>","<user pool arn>"]}`;

const INPUT = {
  region: "eu-central-1",
  account: "111111111111",
  albSecurityGroupId: "sg-0123456789abcdef0",
  userPoolArn: "arn:aws:cognito-idp:eu-central-1:111111111111:userpool/eu-central-1_Example123",
};

describe("controllerDenyStatement", () => {
  it("renders the plan's two statements with this edge's ARNs, byte for byte as the stack output", () => {
    const expected = PLAN_TEXT.replaceAll("<region>", INPUT.region)
      .replaceAll("<acct>", INPUT.account)
      .replaceAll("<alb sg id>", INPUT.albSecurityGroupId)
      .replaceAll("<user pool arn>", INPUT.userPoolArn)
      .replace(/\s+/g, "");
    const out = controllerDenyStatement(INPUT);
    expect(out).toBe(expected);
    const statements = JSON.parse(`[${out}]`) as { Sid: string; Action: string[] }[];
    expect(statements.map((s) => s.Sid)).toEqual(["KeepOffWardensecEdge", "KeepOffWardensecEdgeSgAndPool"]);
    // The controller keeps registering pods.
    for (const s of statements) {
      expect(s.Action).not.toContain("elasticloadbalancing:RegisterTargets");
      expect(s.Action).not.toContain("elasticloadbalancing:DeregisterTargets");
    }
  });

  it("refuses inputs from another region or account, or not in shape", () => {
    expect(() => controllerDenyStatement({ ...INPUT, region: "eu-central-1*" })).toThrow(/region/);
    expect(() => controllerDenyStatement({ ...INPUT, account: "*" })).toThrow(/account/);
    expect(() => controllerDenyStatement({ ...INPUT, albSecurityGroupId: "sg-*" })).toThrow(/sg-/);
    expect(() =>
      controllerDenyStatement({
        ...INPUT,
        userPoolArn: "arn:aws:cognito-idp:us-east-2:111111111111:userpool/us-east-2_Example123",
      }),
    ).toThrow(/same region and account/);
    expect(() =>
      controllerDenyStatement({
        ...INPUT,
        userPoolArn: "arn:aws:cognito-idp:eu-central-1:222222222222:userpool/eu-central-1_Example123",
      }),
    ).toThrow(/same region and account/);
  });
});
