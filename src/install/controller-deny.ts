// The Deny the platform owner adds to the load balancer controller's role (item 1, D9).

export const CONTROLLER_DENY_ELB_ACTIONS = [
  "elasticloadbalancing:CreateListener",
  "elasticloadbalancing:ModifyListener",
  "elasticloadbalancing:DeleteListener",
  "elasticloadbalancing:CreateRule",
  "elasticloadbalancing:ModifyRule",
  "elasticloadbalancing:DeleteRule",
  "elasticloadbalancing:SetRulePriorities",
  "elasticloadbalancing:AddListenerCertificates",
  "elasticloadbalancing:RemoveListenerCertificates",
  "elasticloadbalancing:ModifyLoadBalancerAttributes",
  "elasticloadbalancing:SetSecurityGroups",
  "elasticloadbalancing:SetSubnets",
  "elasticloadbalancing:SetIpAddressType",
  "elasticloadbalancing:SetWebAcl",
  "elasticloadbalancing:DeleteLoadBalancer",
  "elasticloadbalancing:ModifyTargetGroup",
  "elasticloadbalancing:ModifyTargetGroupAttributes",
  "elasticloadbalancing:DeleteTargetGroup",
  "elasticloadbalancing:AddTags",
  "elasticloadbalancing:RemoveTags",
] as const;

export const CONTROLLER_DENY_SG_AND_POOL_ACTIONS = [
  "ec2:AuthorizeSecurityGroupIngress",
  "ec2:RevokeSecurityGroupIngress",
  "ec2:AuthorizeSecurityGroupEgress",
  "ec2:RevokeSecurityGroupEgress",
  "ec2:DeleteSecurityGroup",
  "cognito-idp:DescribeUserPoolClient",
] as const;

export interface ControllerDenyInput {
  region: string;
  account: string;
  albSecurityGroupId: string;
  userPoolArn: string;
}

const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const ACCOUNT = /^[0-9]{12}$/;
const SECURITY_GROUP = /^sg-[0-9a-f]{8,17}$/;

export function controllerDenyStatement(p: ControllerDenyInput): string {
  if (!REGION.test(p.region)) throw new Error("the controller Deny needs an AWS region");
  if (!ACCOUNT.test(p.account)) throw new Error("the controller Deny needs a 12-digit account id");
  if (!SECURITY_GROUP.test(p.albSecurityGroupId))
    throw new Error("the controller Deny needs the load balancer's sg- id");
  const pool = new RegExp(`^arn:aws:cognito-idp:${p.region}:${p.account}:userpool/${p.region}_[A-Za-z0-9]+$`);
  if (!pool.test(p.userPoolArn)) {
    throw new Error("the controller Deny needs the user pool's ARN in the same region and account");
  }
  const elb = `arn:aws:elasticloadbalancing:${p.region}:${p.account}`;
  const edge = {
    Sid: "KeepOffWardensecEdge",
    Effect: "Deny",
    Action: CONTROLLER_DENY_ELB_ACTIONS,
    Resource: [
      `${elb}:loadbalancer/app/wardensec-*/*`,
      `${elb}:listener/app/wardensec-*/*/*`,
      `${elb}:listener-rule/app/wardensec-*/*/*/*`,
      `${elb}:targetgroup/wardensec-*/*`,
    ],
  };
  const sgAndPool = {
    Sid: "KeepOffWardensecEdgeSgAndPool",
    Effect: "Deny",
    Action: CONTROLLER_DENY_SG_AND_POOL_ACTIONS,
    Resource: [`arn:aws:ec2:${p.region}:${p.account}:security-group/${p.albSecurityGroupId}`, p.userPoolArn],
  };
  return `${JSON.stringify(edge)},${JSON.stringify(sgAndPool)}`;
}
