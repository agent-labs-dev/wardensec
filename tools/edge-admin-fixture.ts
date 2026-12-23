import { DEPLOY_ROLE_NAME } from "../src/install/deploy-window.js";
import type { SdkCall } from "../src/setup/__fixtures__/sdk.js";
import type { CfnValue } from "./cfn.js";
import { evaluate as iamEvaluate, type Request } from "./defend-iam.js";
import { DEFEND_VALUES, renderDefendOrg } from "./defend-scp.js";
import { guardCopy, INSTALL_VALUES, loadOrgJson, loadTemplate, placeholderDoc, TEMPLATES } from "./policy-docs.js";
import { evaluate, type Policy } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

const account = "111111111111";
const region = "us-east-1";
const install = "q2r3s4t5";
const principal = `arn:aws:iam::${account}:role/Admin`;
const values = {
  ...INSTALL_VALUES,
  HUB_ACCT: account,
  INSTALL_ID: install,
  IAC_DEPLOY_ROLE: DEPLOY_ROLE_NAME,
  REGION: region,
  ADMIN_DOOR_UNTIL: "2026-11-21T10:00:00Z",
};
export function orgRefusalsFor(account: string, install: string, region: string, doorUntil: string) {
  const params = {
    ...DEFEND_VALUES,
    HUB_ACCT: account,
    INSTALL_ID: install,
    REGION: region,
    IAC_DEPLOY_ROLE: DEPLOY_ROLE_NAME,
    STATE_BUCKET: `wardensec-state-${account}-${install}`,
    ADMIN_DOOR_UNTIL: doorUntil,
  };
  const render = (doc: unknown) => renderJson<Policy>(doc, params, { strict: true });
  const scps = [
    admin,
    render(guardCopy("hub")),
    render(guardCopy("member")),
    render(loadOrgJson("install")),
    renderDefendOrg("hold", params),
    renderDefendOrg("hub", params),
  ];
  const rcps = [
    { ...admin, Statement: [{ Effect: "Allow" as const, Principal: "*" as const, Action: "*", Resource: "*" }] },
    render(loadOrgJson("rcp")),
    renderDefendOrg("sts", params),
  ];
  return (req: Request) => {
    const decision = iamEvaluate({ identity: [admin], scps: [scps], rcps: [rcps] }, req);
    return [...decision.deniedBy, ...decision.missingAllow];
  };
}
const edge = TEMPLATES.find((t) => t.name === "edge");
if (!edge) throw new Error("missing edge template");
const resources = loadTemplate(edge).Resources as Record<string, { Properties: { PolicyDocument: CfnValue } }>;
const logDocument = resources.EdgeLogBucketPolicy?.Properties.PolicyDocument;
if (!logDocument) throw new Error("missing edge log policy");
const logPolicy = renderJson(placeholderDoc(logDocument, edge.map), values, { strict: true }) as Policy;
const empty: Policy = { Version: "2012-10-17", Statement: [] };
const admin: Policy = { ...empty, Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };

const orgRefusals = orgRefusalsFor(account, install, region, values.ADMIN_DOOR_UNTIL);

// Evaluate the public command's recorded calls, including each version in a multi-object delete.
// CloudFormation removes the edge log bucket policy with the stack, before the separate retained-bucket step.
export function edgeAdminRefusals(calls: readonly SdkCall[], stackId: (name: string) => string, doorOpen: boolean) {
  let logProtected = true;
  const refused: string[] = [];
  for (const { service, action, input } of calls) {
    const context: Record<string, string | readonly string[]> = {
      "aws:CurrentTime": doorOpen ? "2026-11-21T09:00:00Z" : "2026-11-21T11:00:00Z",
      "aws:PrincipalAccount": account,
      "aws:SecureTransport": "true",
    };
    let verb = action;
    let arns = ["*"];
    let bucket = empty;
    if (service === "iam") {
      arns = [`arn:aws:iam::${account}:role/${input.RoleName}`];
      if (input.PolicyArn) context["iam:PolicyARN"] = String(input.PolicyArn);
      if (Array.isArray(input.Tags)) context["aws:TagKeys"] = input.Tags.map((t) => String(t.Key));
      if (Array.isArray(input.TagKeys)) context["aws:TagKeys"] = input.TagKeys.map(String);
    } else if (service === "cloudformation") {
      const stack = String(input.StackName ?? "wardensec-edge");
      arns = [stack.startsWith("arn:") ? stack : stackId(stack)];
      if (String(input.ChangeSetName).startsWith("arn:")) arns.push(String(input.ChangeSetName));
    } else if (service === "s3") {
      if (action === "ListBuckets") verb = "ListAllMyBuckets";
      else {
        const name = `arn:aws:s3:::${input.Bucket}`;
        arns = [name];
        if (logProtected) bucket = logPolicy;
        if (action === "ListObjectVersions") verb = "ListBucketVersions";
        if (action === "DeleteObjects") {
          const objects = (input.Delete as { Objects: { Key: string; VersionId: string }[] }).Objects;
          verb = "DeleteObjectVersion";
          arns = objects.map((o) => `${name}/${o.Key}`);
        }
      }
    } else if (service === "route53") {
      arns = [`arn:aws:route53:::hostedzone/${input.HostedZoneId ?? input.ResourceId ?? input.Id}`];
    } else if (service === "elasticloadbalancing") arns = [String(input.LoadBalancerArn)];
    else if (service === "wafv2" && action === "GetWebACLForResource") arns = [String(input.ResourceArn)];
    else if (service === "wafv2" && action === "ListResourcesForWebACL") arns = [String(input.WebACLArn)];
    else if (service === "cognito-idp")
      arns = [`arn:aws:cognito-idp:${region}:${account}:userpool/${input.UserPoolId}`];
    else if (service !== "sts") throw new Error(`unmapped edge call: ${service}:${action}`);
    for (const resource of arns) {
      const req = { principal, resource, action: `${service}:${verb}`, context };
      const applied = evaluate(bucket, admin, req, account);
      const denies = orgRefusals(req);
      if (applied.verdict !== "allow" || denies.length)
        refused.push(`${req.action} ${resource} ${[...applied.deniedBy, ...denies].join(",")}`);
    }
    if (service === "cloudformation" && action === "DeleteStack" && input.StackName === stackId("wardensec-edge"))
      logProtected = false;
  }
  return refused;
}
