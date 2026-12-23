import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, extractPolicyDocuments, findPolicyDoc } from "./cfn.js";
import { loadTemplate, ROOT, TEMPLATES } from "./policy-docs.js";

function object(value: CfnValue | undefined): CfnObject {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("expected an object");
  return value;
}

type Branch = { value: CfnValue; when: string[] };

// Preserve the branch predicate and every original CloudFormation expression. In particular, substituting a single
// bucket name here could hide a change from a ReleaseBucket reference to a reconstructed physical name.
function branches(value: CfnValue, when: string[] = []): Branch[] {
  if (Array.isArray(value)) return value.flatMap((item) => branches(item, when));
  if (value === null || typeof value !== "object") return [{ value, when }];
  if (value.Ref === "AWS::NoValue") return [];
  if (value["Fn::Split"] !== undefined) {
    const split = value["Fn::Split"];
    if (!Array.isArray(split) || split.length !== 2 || typeof split[0] !== "string")
      throw new Error("expected a literal Fn::Split");
    const sub = object(split[1])["Fn::Sub"];
    if (!Array.isArray(sub) || sub.length !== 2 || typeof sub[0] !== "string")
      throw new Error("expected Fn::Sub inside Fn::Split");
    const vars = object(sub[1]);
    const expanded = sub[0].replace(/\$\{([A-Za-z0-9]+)\}/g, (match, key: string) => {
      const bound = vars[key];
      if (bound === undefined) return match;
      const inner = typeof bound === "string" ? bound : object(bound)["Fn::Sub"];
      if (typeof inner !== "string") throw new Error(`expected string or Fn::Sub for ${key}`);
      return inner;
    });
    return expanded.split(split[0]).map((part) => ({ value: { "Fn::Sub": part }, when }));
  }
  if (value["Fn::If"] === undefined) return [{ value, when }];
  const choice = value["Fn::If"];
  if (!Array.isArray(choice)) throw new Error("expected a conditional");
  const [name, yes, no] = choice;
  if (typeof name !== "string" || yes === undefined || no === undefined) throw new Error("invalid conditional");
  return [...branches(yes, [...when, name]), ...branches(no, [...when, `!${name}`])];
}

// AWS's IAM Service Authorization Reference limits the three IAM actions in the installer grouping to their
// respective ARN types. Other named resources added by grouping belong to a different service's ARN namespace.
function applicable(action: string, resource: CfnValue, installer = false): boolean {
  if (JSON.stringify(resource) === '{"Fn::GetAtt":["UserPool","Arn"]}') return action.startsWith("cognito-idp:");
  // An ARN supplied by a parameter has no fixed service; retain its complete action cross-product.
  if (resource && typeof resource === "object" && !Array.isArray(resource) && typeof resource.Ref === "string")
    return true;
  const sub = typeof resource === "object" && resource !== null ? object(resource)["Fn::Sub"] : resource;
  const arn = Array.isArray(sub) ? sub[0] : sub;
  if (typeof arn !== "string") throw new Error("expected a literal resource or Fn::Sub");
  if (arn === "*" || !arn.startsWith("arn:")) return true;
  // The colons inside AWS::Partition, AWS::Region and AWS::AccountId are not ARN separators.
  const [, service, name] = /^arn:[^:]+:([^:]+):[^:]*:[^:]*:(.*)$/.exec(arn.replace(/\$\{[^}]+\}/g, "<sub>")) ?? [];
  const actionService = action.split(":")[0]?.toLowerCase();
  if (service === undefined || actionService === undefined) return true;
  if (action === "sts:AssumeRole" && service === "iam") return name?.startsWith("role/") === true;
  if (actionService === service) {
    switch (action) {
      // ListBucketVersions authorizes a bucket, never an object key beneath it.
      case "s3:ListBucketVersions":
        return !installer || !name?.includes("/");
      case "iam:ListAttachedRolePolicies":
      case "iam:ListRolePolicies":
      case "iam:GetRole":
        return name?.startsWith("role/") === true;
      case "iam:GetOpenIDConnectProvider":
        return name?.startsWith("oidc-provider/") === true;
      case "iam:SimulatePrincipalPolicy":
        return /^(?:role|user|group)\//.test(name ?? "");
      case "eks:ListPodIdentityAssociations":
        return name?.startsWith("cluster/") === true;
      case "eks:DescribePodIdentityAssociation":
        return name?.startsWith("podidentityassociation/") === true;
      default:
        return true;
    }
  }
  // Keep wildcard or substituted service selectors. Only fixed, disjoint namespaces can be discarded.
  const fixed = /^[a-z0-9-]+$/;
  return !fixed.test(actionService) || !fixed.test(service);
}

const verifierConfiguration = `arn:\${AWS::Partition}:lambda:\${AWS::Region}:\${AWS::AccountId}:function:wardensec-defend`;

interface BoundaryAdjustment {
  readonly source: string;
  readonly added: readonly unknown[];
  readonly removed: readonly unknown[];
}

const adjustments: Readonly<Record<string, BoundaryAdjustment>> = JSON.parse(
  readFileSync(join(ROOT, "tools/__fixtures__/boundary-parity-deployment-adjustments.json"), "utf8"),
);

function authorization(template: CfnObject, boundary: string): string {
  const doc = object(findPolicyDoc(extractPolicyDocuments(template), boundary));
  if (!Array.isArray(doc.Statement)) throw new Error("expected a statement array");
  if (boundary === "GateBoundary") {
    const base = TEMPLATES.find((t) => t.name === "base");
    if (!base) throw new Error("missing administrator base");
    const reader = object(findPolicyDoc(extractPolicyDocuments(loadTemplate(base)), "GateMeasurementBoundary"));
    if (!Array.isArray(reader.Statement)) throw new Error("missing reader boundary");
    // Compare the transferred EC2 and SNS reads at their original scope along with the gate's own grants.
    doc.Statement = [
      ...doc.Statement,
      ...reader.Statement.flatMap((s) => {
        const statement = object(s);
        const actions = [statement.Action]
          .flat()
          .filter((a): a is string => typeof a === "string" && /^(ec2|sns):/.test(a));
        return actions.length === 0 ? [] : [{ ...statement, Action: actions }];
      }),
    ];
  }
  if (boundary === "InstallerBoundary") {
    const role = object(object(template.Resources).InstallerRole);
    expect(branches(object(role.Properties).Tags ?? null)).toContainEqual({
      value: { Key: "wd:eks", Value: { Ref: "InstallerClusterName" } },
      when: ["InstallerClusterNamed"],
    });
  }
  const rules = new Set<string>();
  for (const { value, when } of branches(doc.Statement)) {
    const statement = object(value);
    const { Action, Resource, Effect, Condition, ...rest } = statement;
    if (Object.keys(rest).some((key) => key !== "Sid") || Action === undefined || Resource === undefined)
      throw new Error("expected only identity statements with positive action and resource selectors");
    for (const { value: action, when: actionWhen } of branches(Action, when)) {
      if (typeof action !== "string") throw new Error("expected an action string");
      for (const { value: resource, when: leafWhen } of branches(Resource, actionWhen)) {
        const roleWithGeneration = "arn:${AWS::Partition}:iam::*:role/Wardensec-Deploy${DeployRoleSuffix}";
        const deployGeneration =
          boundary === "GateBoundary" && JSON.stringify(resource) === JSON.stringify({ "Fn::Sub": roleWithGeneration });
        if (deployGeneration) {
          const parameter = object(object(template.Parameters).DeployRoleSuffix);
          expect(parameter).toMatchObject({ Default: "", AllowedValues: ["", "V2"] });
        }
        if (boundary === "GateBoundary" && leafWhen.includes("SerialDeploy")) {
          if (!applicable(action, resource, false)) continue;
          expect([Effect, action, deployGeneration, Condition, leafWhen]).toEqual([
            "Allow",
            "iam:GetRole",
            true,
            undefined,
            ["SerialDeploy"],
          ]);
          continue;
        }
        // Deployment readback adds this one exact read. All pre-existing grants still match the original baseline.
        if (
          boundary === "GateBoundary" &&
          Effect === "Allow" &&
          action === "lambda:GetFunctionConfiguration" &&
          JSON.stringify(resource) === JSON.stringify({ "Fn::Sub": verifierConfiguration }) &&
          Condition === undefined &&
          leafWhen.length === 0
        )
          continue;
        // The CloudFormation parameter accepts only a concrete KMS key ARN.
        if (boundary === "GateBoundary" && JSON.stringify(resource) === '{"Ref":"SbomKeyArn"}') {
          const params = object(template.Parameters);
          const key = object(params.SbomKeyArn);
          expect(object(template.Conditions).HasExportKey).toEqual({
            "Fn::Not": [{ "Fn::Equals": [{ Ref: "SbomKeyArn" }, ""] }],
          });
          expect(leafWhen).toEqual(["HasExportKey"]);
          leafWhen.splice(0);
          expect(key.AllowedPattern).toBe("^$|^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-f0-9-]{36}$");
          if (!action.startsWith("kms:")) continue;
        }
        if (applicable(action, resource, boundary === "InstallerBoundary")) {
          const pinned = deployGeneration
            ? { "Fn::Sub": roleWithGeneration.replace("${DeployRoleSuffix}", "") }
            : resource;
          const rule = JSON.stringify([Effect, action, pinned, Condition ?? null, leafWhen.sort()]);
          const podRead =
            action === "eks:ListPodIdentityAssociations" || action === "eks:DescribePodIdentityAssociation";
          rules.add(boundary === "InstallerBoundary" && podRead ? rule.replace("wd:eks", "wd:cluster") : rule);
        }
      }
    }
  }
  const deployment = adjustments[boundary];
  if (!deployment) throw new Error(`No reviewed deployment delta for ${boundary}`);
  for (const row of deployment.added) {
    const key = JSON.stringify(row);
    expect(rules.delete(key), `${deployment.source} added ${key}`).toBe(true);
  }
  for (const row of deployment.removed) {
    const key = JSON.stringify(row);
    expect(rules.has(key), `${deployment.source} removed ${key}`).toBe(false);
    rules.add(key);
  }
  if (boundary === "InstallerBoundary") {
    for (const action of ["iam:ListGroups", "iam:ListPolicies", "elasticloadbalancing:DescribeLoadBalancers"])
      expect(rules.delete(JSON.stringify(["Allow", action, "*", null, []])), action).toBe(true);
    // Require the exact new resource selectors before comparing with the historical authorization.
    for (const action of [
      "cognito-idp:DescribeUserPool",
      "cognito-idp:AdminGetUser",
      "cognito-idp:GetWebACLForResource",
    ]) {
      const grant = JSON.stringify(["Allow", action, { "Fn::GetAtt": ["UserPool", "Arn"] }, null, []]);
      expect(rules.delete(grant), grant).toBe(true);
      const before =
        action === "cognito-idp:GetWebACLForResource"
          ? { "Fn::Sub": "arn:${AWS::Partition}:cognito-idp:*:${AWS::AccountId}:userpool/*" }
          : "*";
      const prior = JSON.stringify(["Allow", action, before, null, []]);
      expect(rules.has(prior), prior).toBe(false);
      rules.add(prior);
    }
    for (const action of ["route53:GetHostedZone", "route53:ListResourceRecordSets"]) {
      for (const [zone, when] of [
        ["PublicZone", ["OwnZone"]],
        ["ExistingPublicZoneId", ["!OwnZone", "ReuseZone"]],
      ] as const) {
        const grant = JSON.stringify([
          "Allow",
          action,
          { "Fn::Sub": `arn:\${AWS::Partition}:route53:::hostedzone/\${${zone}}` },
          null,
          when,
        ]);
        expect(rules.delete(grant), grant).toBe(true);
      }
      const prior = JSON.stringify(["Allow", action, "*", null, []]);
      expect(rules.has(prior), prior).toBe(false);
      rules.add(prior);
    }
  }
  // Verify the precise founding additions independently, then compare the rest with the original baseline.
  const added =
    boundary === "GateBoundary"
      ? [
          ["sts:AssumeRole", "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/wardensec/IAM"],
          ["s3:PutObject", "arn:${AWS::Partition}:s3:::${ReleaseBucket}/deploy-window.json"],
        ]
      : [
          [
            "s3:GetObject",
            "arn:${AWS::Partition}:s3:::wardensec-state-${AWS::AccountId}-${InstallId}/wardensec/${InstallId}/pair/*",
          ],
          [
            "lambda:InvokeFunction",
            "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:wardensec-authority-notary:found",
          ],
        ];
  for (const [action, arn] of added) {
    const rule = JSON.stringify(["Allow", action, { "Fn::Sub": arn }, null, []]);
    expect(rules.delete(rule), rule).toBe(true);
  }
  if (boundary === "GateBoundary") {
    for (const action of ["iam:ListRoles", "iam:ListUsers"]) {
      const moved = JSON.stringify(["Allow", action, "*", null, []]);
      expect(rules.has(moved)).toBe(false);
      rules.add(moved);
    }
  }
  return createHash("sha256")
    .update(JSON.stringify([doc.Version, [...rules].sort()]))
    .digest("hex");
}

describe("Installer and gate boundary authorization parity", () => {
  it("keeps named grants with CloudFormation pseudo parameters in their ARNs", () => {
    const role = { "Fn::Sub": `arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/*` };
    const provider = { "Fn::Sub": `arn:\${AWS::Partition}:iam::\${AWS::AccountId}:oidc-provider/*` };
    const store = { "Fn::Sub": `arn:\${AWS::Partition}:s3:::\${ReleaseBucket}/index/*` };
    expect(applicable("iam:ListRolePolicies", role)).toBe(true);
    expect(applicable("iam:ListRolePolicies", provider)).toBe(false);
    expect(applicable("iam:GetOpenIDConnectProvider", provider)).toBe(true);
    expect(applicable("s3:PutObject", store)).toBe(true);
    expect(applicable("s3:ListBucketVersions", store, true)).toBe(false);
    expect(applicable("s3:ListBucketVersions", "arn:aws:s3:::a-bucket", true)).toBe(true);
    expect(applicable("s3:PutObject", role)).toBe(false);
  });

  it.each([
    ["s3:PutObject", "s3:GetObject", "/pair/"],
    ["lambda:InvokeFunction", "lambda:GetAlias", ":function:wardensec-gate-kube"],
  ])("detects an installer fold that also grants %s on %s resources", (write, read, marker) => {
    const source = TEMPLATES.find((t) => t.name === "base");
    if (!source) throw new Error("missing administrator base");
    const template = loadTemplate(source);
    const before = authorization(template, "InstallerBoundary");
    const doc = object(findPolicyDoc(extractPolicyDocuments(template), "InstallerBoundary"));
    if (!Array.isArray(doc.Statement)) throw new Error("missing installer statements");
    const statement = doc.Statement.map(object).find(
      (s) => [s.Action].flat().includes(read) && JSON.stringify(branches(s.Resource ?? null)).includes(marker),
    );
    if (!statement || !Array.isArray(statement.Action)) throw new Error("missing folded read");
    expect(statement.Action).not.toContain(write);
    statement.Action.push(write);
    expect(authorization(template, "InstallerBoundary")).not.toBe(before);
  });

  // The gate pin includes the independently attested adjustments. The exact-topic SNS fold preserves
  // the effective fingerprint of its parent; gate-pager-fold.test.ts checks each new cartesian pair.
  it.each([
    // The base narrows association List to the embedded cluster and adds its scoped Describe.
    ["base", "InstallerBoundary", "a5ec77d564462d68b7d6002d66b6a9d4b15910ef979b63224c99efba8f6ab57b"],
    ["boundaries", "GateBoundary", "ab93160256d3e5f77e4e7a836c11de4ef31f88f7faf3accbd2b1e2079356da57"],
  ])("preserves every allow and deny in %s", (template, boundary, before) => {
    const source = TEMPLATES.find((entry) => entry.name === template);
    if (source === undefined) throw new Error(`no template for ${template}`);
    expect(authorization(loadTemplate(source), boundary)).toBe(before);
  });
});
