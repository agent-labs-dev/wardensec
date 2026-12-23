import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { NETWORK_DOCUMENT_BUDGET, NETWORK_DOCUMENTS } from "../src/install/approved-network.js";
import { FUSE_POLICY_NAMES, FUSE_TEMPLATE_DEADLINE_S, fuseDocument } from "../src/install/deploy-window.js";
import { ACCEPTED_PARTITIONS } from "../src/model/config.js";
import { RELEASE_FILES_V2 } from "../src/release/files.js";
import { INLINE_TEMPLATE_MAX } from "../src/release/manifest.js";
import { type CfnObject, type CfnValue, iamSize, parseTemplate } from "./cfn.js";
import { certificateRequest, idPins, loadResourceSchemas, NODE_ROLE } from "./deploy-pins.js";
import { deduplicateResources, providerTagScopes, shipSid, subtractCovered } from "./deploy-policy-split.js";
import { shippedTemplate } from "./release/shipped.js";

// Wardensec-Deploy's identity policy, generated. The deploy role is CloudFormation's service role for every wardensec-*
// stack but the base and its deploy-policy template (both the administrator's own), so it must hold exactly what
// CloudFormation calls for the resources the released templates declare: each resource type's handler permissions as
// AWS's registry schema lists them (data/iam/cfn-handlers.json), less what a stated property the templates never set
// would need, with iam:PassRole on exactly the roles the templates hand a service. IAM writes stay on Warden's own role
// and policy names, object reads on this install's release and signed-code buckets, secret calls on this install's
// secrets. DeployBoundary stays the ceiling (tools/deploy-policy.test.ts proves the policy a subset of it). The
// documents live in their own inline template, wardensec-base-deploy.yaml, between the BEGIN and END lines, created
// attached to no role: Wardensec-Deploy holds them only while the deploy window is open (src/install/deploy-window.ts
// attaches exactly DEPLOY_POLICY_COUNT of them). The base keeps the role and its boundary, so neither template's
// TemplateBody grows with the other's. `npx tsx tools/deploy-policy.ts --write` regenerates them, and check:iam fails
// when that template holds anything else or either ships too large.

// CloudFormation propagates the gate's release tag alongside its own keys. Bootstrap stacks can omit it.
const RELEASE_TAG = "wardensec:release";
const CLOUDFORMATION_TAG_KEYS = [
  "aws:cloudformation:logical-id",
  "aws:cloudformation:stack-id",
  "aws:cloudformation:stack-name",
] as const;
const STACK_TAG_KEYS = [RELEASE_TAG, ...CLOUDFORMATION_TAG_KEYS];

export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const BASE_FILE = "infra/cloudformation/wardensec-base.yaml";
/** The inline template that holds Wardensec-Deploy-1..n and nothing else. */
export const DEPLOY_POLICY_FILE = "infra/cloudformation/wardensec-base-deploy.yaml";
export const DEPLOY_POLICY_FILES = {
  eks: DEPLOY_POLICY_FILE,
  ecs: "infra/cloudformation/wardensec-base-deploy-ecs.yaml",
} as const;
/** The inline templates this generator sizes: each is created from its shipped bytes as a TemplateBody. */
export const INLINE_FILES = [
  BASE_FILE,
  "infra/cloudformation/wardensec-applier.yaml",
  "infra/cloudformation/wardensec-base-sign-in.yaml",
  "infra/cloudformation/wardensec-boundaries.yaml",
  ...Object.values(DEPLOY_POLICY_FILES),
  "infra/cloudformation/wardensec-release.yaml",
  "infra/cloudformation/wardensec-release-foundation.yaml",
] as const;
export const HANDLERS_FILE = "data/iam/cfn-handlers.json";
const DIR = "infra/cloudformation/";

/** The templates whose stacks CloudFormation creates, updates or deletes as Wardensec-Deploy. */
export const DEPLOY_TEMPLATES = [
  // the release store, which A02 creates and seals as this role inside the administrator's window.
  "wardensec-release.yaml",
  "wardensec-gate.yaml",
  "wardensec-hub.yaml",
  "wardensec-hub-global.yaml",
  "wardensec-cluster.yaml",
  "wardensec-address.yaml",
  "wardensec-edge.yaml",
  "wardensec-defend.yaml",
  // the hub account's own member-defend stack and every defend-cluster stack, planned by the gate.
  "wardensec-member-defend.yaml",
  "wardensec-defend-cluster.yaml",
  // Warden on ECS: its network, cluster and roles (A05e), then its tasks and schedule (A11e), planned by the gate.
  "wardensec-ecs.yaml",
] as const;

/** Deploy templates whose grants belong in the Defend documents, attached only while Defend is on. */
export const DEFEND_DEPLOY_TEMPLATES: ReadonlySet<string> = new Set([
  "wardensec-defend.yaml",
  "wardensec-member-defend.yaml",
  "wardensec-defend-cluster.yaml",
]);

export type DeploySlice = "all" | "watch" | "defend";

/** Every other released template, and whose credentials create it. */
export const NOT_UNDER_DEPLOY: Readonly<Record<string, string>> = {
  "wardensec-release-foundation.yaml": "The administrator owns the bucket and journal on a fresh estate.",
  "wardensec-applier.yaml": "The administrator owns the applier and its execution authority.",
  "wardensec-member-fence-admin.yaml":
    "The member administrator owns the retained deny policy outside the deployment door.",
  "wardensec-base.yaml":
    "created, updated and deleted under the account administrator's own session with no service role (src/setup/bootstrap/index.ts refuses one); it holds the deploy role, its boundary, the installer and Witness roles and the boundaries the role must never rewrite",
  "wardensec-base-deploy.yaml":
    "the deploy role's own managed policies, created and updated with the base under the administrator's own session",
  "wardensec-base-sign-in.yaml": "the administrator creates the sign-in firewall and branding inline",
  "wardensec-boundaries.yaml": "the administrator creates workload ceilings inline before opening a deploy window",
  "wardensec-base-deploy-ecs.yaml": "the administrator creates the default hosting deploy documents",
  "wardensec-org.yaml":
    "the organization's administrator applies it in the management account with their own credentials; no gate role reaches it",
  "wardensec-member.yaml": "StackSets roll it out; their execution roles create it in each watched account",
  "wardensec-spoke.yaml": "older installs' StackSet, which setup reads and replaces; nothing creates it",
  "wardensec-flowlogs.yaml":
    "launched by hand in the flow-log bucket's region (runbooks/R-flowlogs.md); the gate never applies it",
  "wardensec-witness.yaml": "the Witness account's own, created there by that account's administrator",
  "wardensec-witness-seed.yaml": "the Witness account's own, created there by that account's administrator",
};

export class DeployPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DeployPolicyError";
  }
}

// ---- what is withheld, and why -----------------------------------------------------------------------------------

/**
 * Handler permissions the role does not get, each with its one-line reason (data/iam/deploy-exclusions.json, which a
 * reviewer reads as a change to what the deploy role may do). `absent`: every listed property path is unset on every
 * resource of the type in every deploy template, so the handler never makes the call (the generator grants the actions
 * again the moment a template sets one). `boundary`: DeployBoundary denies the action on Warden's roles, and every role
 * that carries a boundary is one of them. `targets`: the actions serve other destinations, and the property names only
 * resources of the listed types (or only values matching the pattern). tools/deploy-policy.test.ts asks the finished
 * policy for every other create, update and delete action the schemas list.
 */
export interface Withhold {
  readonly actions: readonly string[];
  readonly reason: string;
  readonly absent?: readonly string[];
  readonly boundary?: true;
  /** Every resource of the type is kept on delete and on replacement, so CloudFormation never calls its delete. */
  readonly retained?: true;
  readonly targets?: {
    readonly path: string;
    readonly types?: readonly string[];
    readonly property?: readonly [string, string];
    readonly pattern?: RegExp;
  };
}

export const EXCLUSIONS_FILE = "data/iam/deploy-exclusions.json";

export function loadExclusions(root = ROOT): Readonly<Record<string, readonly Withhold[]>> {
  interface Raw {
    actions: string[];
    reason: string;
    absent?: string[];
    boundary?: true;
    retained?: true;
    targets?: { path: string; types?: string[]; property?: [string, string]; pattern?: string };
  }
  const doc = JSON.parse(readFileSync(resolve(root, EXCLUSIONS_FILE), "utf8")) as { types: Record<string, Raw[]> };
  const out: Record<string, Withhold[]> = {};
  for (const [type, list] of Object.entries(doc.types)) {
    out[type] = list.map((w) => ({
      actions: w.actions,
      reason: w.reason,
      ...(w.absent === undefined ? {} : { absent: w.absent }),
      ...(w.boundary === undefined ? {} : { boundary: w.boundary }),
      ...(w.retained === undefined ? {} : { retained: w.retained }),
      ...(w.targets === undefined
        ? {}
        : {
            targets: {
              path: w.targets.path,
              ...(w.targets.types === undefined ? {} : { types: w.targets.types }),
              ...(w.targets.property === undefined ? {} : { property: w.targets.property }),
              ...(w.targets.pattern === undefined ? {} : { pattern: new RegExp(w.targets.pattern) }),
            },
          }),
    }));
  }
  return out;
}

export const WITHHELD: Readonly<Record<string, readonly Withhold[]>> = loadExclusions();

/**
 * Calls a service makes with the caller's own permissions that its handler list leaves out, granted while a template
 * sets the property: Secrets Manager encrypts and decrypts a secret's value under its customer key as the caller, and
 * Lambda verifies a VPC-attached function's network as the caller who creates or updates it (the handler lists the
 * three Describe calls, not GetSecurityGroupsForVpc).
 */
export const EXTRA: Readonly<
  Record<string, readonly { readonly actions: readonly string[]; readonly when: string }[]>
> = {
  "AWS::Lambda::Function": [{ actions: ["ec2:GetSecurityGroupsForVpc"], when: "VpcConfig" }],
  "AWS::SecretsManager::Secret": [{ actions: ["kms:Decrypt", "kms:GenerateDataKey"], when: "KmsKeyId" }],
};

/**
 * Handler permissions never taken from the handlers: iam:PassRole is granted on the exact roles the templates pass
 * (passedRoles), and s3:REST.PUT.OBJECT is an S3 log operation name, not an IAM action.
 */
export const NEVER_FROM_HANDLERS: readonly string[] = ["iam:PassRole", "s3:REST.PUT.OBJECT"];

/**
 * Names the registry lists that IAM does not have: the IAM name that authorises the same call, which the type's handler
 * list already carries (so the mapping adds no permission), or null where nothing in IAM is called that. Access Analyzer's
 * validate-policy reports each as INVALID_ACTION or INVALID_SERVICE_IN_ACTION.
 */
export const NOT_IAM_ACTIONS: Readonly<Record<string, string | null>> = {
  "s3:DeleteBucketEncryption": "s3:PutEncryptionConfiguration",
  "s3:DeleteBucketLifecycle": "s3:PutLifecycleConfiguration",
  "s3:PutObjectLockConfiguration": "s3:PutBucketObjectLockConfiguration",
  "s3:GetBucketDefaultStorageClass": null,
  "s3:PutBucketDefaultStorageClass": null,
  "iam:DescribeOrganization": null,
  "payments:GetConnectedAccount": null,
  "resolverquerylogging:AssociateConfig": "route53resolver:AssociateResolverQueryLogConfig",
  "resolverquerylogging:CreateConfig": "route53resolver:CreateResolverQueryLogConfig",
  "resolverquerylogging:DeleteConfig": "route53resolver:DeleteResolverQueryLogConfig",
  "resolverquerylogging:DisassociateConfig": "route53resolver:DisassociateResolverQueryLogConfig",
  "resolverquerylogging:GetConfig": "route53resolver:GetResolverQueryLogConfig",
  "resolverquerylogging:GetConfigAssociation": "route53resolver:GetResolverQueryLogConfigAssociation",
  "resolverquerylogging:ListConfig": "route53resolver:ListResolverQueryLogConfigs",
  "resolverquerylogging:ListConfigAssociation": "route53resolver:ListResolverQueryLogConfigAssociations",
};

/** The properties, by resource type, whose value is a role the resource's service is handed (iam:PassRole). */
export const PASSED_ROLE_PROPERTIES: Readonly<Record<string, readonly string[]>> = {
  "AWS::Cognito::UserPool": ["SmsConfiguration.SnsCallerArn"],
  "AWS::Cognito::UserPoolClient": ["AnalyticsConfiguration.RoleArn"],
  "AWS::ECR::PullThroughCacheRule": ["CustomRoleArn"],
  // Each task's execution role (image pull, logs, the scanner's secret) and its task role.
  "AWS::ECS::TaskDefinition": ["ExecutionRoleArn", "TaskRoleArn"],
  // A service names a role only for a load balancer of the classic kind; Warden's name none, and ECS uses its own.
  "AWS::ECS::Service": ["Role"],
  "AWS::EKS::Addon": ["ServiceAccountRoleArn", "PodIdentityAssociations[].RoleArn"],
  "AWS::EKS::Nodegroup": ["NodeRole"],
  "AWS::EKS::PodIdentityAssociation": ["RoleArn"],
  "AWS::Events::Rule": ["RoleArn", "Targets[].RoleArn"],
  "AWS::Lambda::Function": ["Role"],
  "AWS::S3::Bucket": ["ReplicationConfiguration.Role"],
  "AWS::Scheduler::Schedule": ["Target.RoleArn"],
  "AWS::SNS::Subscription": ["SubscriptionRoleArn"],
};

/** The service IAM sees for each resource's PassRole request. */
export const PASSED_TO_SERVICE: Readonly<Record<string, string>> = {
  "AWS::Cognito::UserPool": "cognito-idp.amazonaws.com",
  "AWS::Cognito::UserPoolClient": "cognito-idp.amazonaws.com",
  "AWS::ECR::PullThroughCacheRule": "pullthroughcache.ecr.amazonaws.com",
  "AWS::ECS::Service": "ecs.amazonaws.com",
  "AWS::ECS::TaskDefinition": "ecs-tasks.amazonaws.com",
  "AWS::EKS::Addon": "pods.eks.amazonaws.com",
  "AWS::EKS::Nodegroup": "eks.amazonaws.com",
  "AWS::EKS::PodIdentityAssociation": "pods.eks.amazonaws.com",
  "AWS::Events::Rule": "events.amazonaws.com",
  "AWS::Lambda::Function": "lambda.amazonaws.com",
  "AWS::S3::Bucket": "s3.amazonaws.com",
  "AWS::Scheduler::Schedule": "scheduler.amazonaws.com",
  "AWS::SNS::Subscription": "sns.amazonaws.com",
};

// ---- reading the templates ---------------------------------------------------------------------------------------

export interface Handlers {
  readonly create?: readonly string[];
  readonly read?: readonly string[];
  readonly update?: readonly string[];
  readonly delete?: readonly string[];
}

export function loadHandlers(root = ROOT): Readonly<Record<string, Handlers>> {
  const doc = JSON.parse(readFileSync(resolve(root, HANDLERS_FILE), "utf8")) as { types: Record<string, Handlers> };
  return doc.types;
}

export interface DeployResource {
  readonly file: string;
  readonly logicalId: string;
  readonly type: string;
  readonly resource: CfnObject;
}

export type DeployHosting = "ecs" | "eks";

/** Restrict a template to the branches possible for the install's hosting. Other conditions stay unresolved. */
function forHosting(template: CfnObject, hosting?: DeployHosting): CfnObject {
  const definitions = isObj(template.Conditions) ? template.Conditions : {};
  const condition = (value: CfnValue | undefined): boolean | undefined => {
    if (!isObj(value)) return undefined;
    const named = value.Condition ?? value["Fn::Condition"];
    if (typeof named === "string") return condition(definitions[named]);
    const eq = value["Fn::Equals"];
    if (Array.isArray(eq) && eq.length === 2) {
      const operand = (v: CfnValue): string | undefined => {
        if (typeof v === "string") return v;
        if (!isObj(v)) return undefined;
        if (v.Ref === "Hosting") return hosting;
        if (v.Ref === "ClusterAuditLogGroup" && hosting === "ecs") return "";
        // Only the hub account's member-defend stack runs under this deploy role.
        if (
          (definitions.RemoteDefendIam !== undefined || definitions.HubAccount !== undefined) &&
          (v.Ref === "HubAccountId" || v.Ref === "AWS::AccountId")
        )
          return "hub-account";
        return undefined;
      };
      const left = operand(eq[0] as CfnValue);
      const right = operand(eq[1] as CfnValue);
      return left === undefined || right === undefined ? undefined : left === right;
    }
    const not = value["Fn::Not"];
    if (Array.isArray(not)) {
      const child = condition(not[0]);
      return child === undefined ? undefined : !child;
    }
    for (const [operator, shortCircuit] of [
      ["Fn::And", false],
      ["Fn::Or", true],
    ] as const) {
      const children = value[operator];
      if (!Array.isArray(children)) continue;
      const results = children.map(condition);
      if (results.includes(shortCircuit)) return shortCircuit;
      if (!results.includes(undefined)) return !shortCircuit;
    }
    return undefined;
  };

  const select = (value: CfnValue): CfnValue => {
    if (Array.isArray(value)) return value.map(select);
    if (!isObj(value)) return value;
    const branch = value["Fn::If"];
    if (Array.isArray(branch) && typeof branch[0] === "string") {
      const known = condition(definitions[branch[0]]);
      if (known !== undefined) return select(branch[known ? 1 : 2] as CfnValue);
    }
    return Object.fromEntries(Object.entries(value).map(([name, child]) => [name, select(child)]));
  };

  const resources = isObj(template.Resources) ? template.Resources : {};
  return {
    ...template,
    Resources: Object.fromEntries(
      Object.entries(resources).flatMap(([name, resource]) => {
        const when = isObj(resource) ? resource.Condition : undefined;
        return typeof when === "string" && condition(definitions[when]) === false ? [] : [[name, select(resource)]];
      }),
    ),
  };
}

export function loadDeployTemplates(
  root = ROOT,
  hosting?: DeployHosting,
  slice: DeploySlice = "all",
): ReadonlyMap<string, CfnObject> {
  const out = new Map<string, CfnObject>();
  for (const f of DEPLOY_TEMPLATES) {
    if (slice === "watch" && DEFEND_DEPLOY_TEMPLATES.has(f)) continue;
    if (slice === "defend" && !DEFEND_DEPLOY_TEMPLATES.has(f)) continue;
    if (hosting === "eks" && f === "wardensec-ecs.yaml") continue;
    if (hosting === "ecs" && (f === "wardensec-cluster.yaml" || f === "wardensec-defend-cluster.yaml")) continue;
    const template = parseTemplate(readFileSync(resolve(root, DIR + f), "utf8"));
    out.set(
      f,
      hosting === undefined && f !== "wardensec-member-defend.yaml" ? template : forHosting(template, hosting),
    );
  }
  return out;
}

const isObj = (v: CfnValue | undefined): v is CfnObject => v !== null && typeof v === "object" && !Array.isArray(v);

export function deployResources(templates: ReadonlyMap<string, CfnObject>): DeployResource[] {
  const out: DeployResource[] = [];
  for (const [file, t] of templates) {
    const resources = isObj(t.Resources) ? t.Resources : {};
    for (const [logicalId, r] of Object.entries(resources)) {
      if (!isObj(r) || typeof r.Type !== "string") throw new DeployPolicyError(`${file} ${logicalId}: no Type`);
      out.push({ file, logicalId, type: r.Type, resource: r });
    }
  }
  return out;
}

/** The values at a property path ("A.B", "A[].B"; "@X" is the resource's own attribute X), through Fn::If branches. */
export function valuesAt(resource: CfnObject, path: string): CfnValue[] {
  if (path.startsWith("@")) return resource[path.slice(1)] === undefined ? [] : [resource[path.slice(1)] as CfnValue];
  let here: CfnValue[] = [isObj(resource.Properties) ? resource.Properties : {}];
  for (const part of path.split(".")) {
    const many = part.endsWith("[]");
    const key = many ? part.slice(0, -2) : part;
    const next: CfnValue[] = [];
    for (const v of here.flatMap(branches)) {
      if (!isObj(v) || v[key] === undefined) continue;
      const got = v[key] as CfnValue;
      if (many) for (const b of branches(got)) next.push(...(Array.isArray(b) ? b : [b]));
      else next.push(got);
    }
    here = next;
  }
  return here.flatMap(branches).filter((v) => !(isObj(v) && v.Ref === "AWS::NoValue"));
}

function branches(v: CfnValue): CfnValue[] {
  if (isObj(v) && Array.isArray(v["Fn::If"]) && v["Fn::If"].length === 3) {
    return [...branches(v["Fn::If"][1] as CfnValue), ...branches(v["Fn::If"][2] as CfnValue)];
  }
  return [v];
}

// ---- what the role needs ------------------------------------------------------------------------------------------

/** A role the templates pass: a literal ARN in CloudFormation form, or the base's own NodeRoleArn parameter. */
export type PassedRole = { readonly sub: string } | { readonly baseParameter: "NodeRoleArn" };

const ROLE_SUB = /^arn:\$\{AWS::Partition\}:iam::\$\{AWS::AccountId\}:role\/[A-Za-z0-9+=,.@_-]{1,64}$/;

/** Every role a deploy template hands a service, resolved to its name; an unresolvable one is an error. */
export function passedRoles(templates: ReadonlyMap<string, CfnObject>, service?: string): PassedRole[] {
  const subs = new Set<string>();
  let nodeRole = false;
  for (const r of deployResources(templates)) {
    if (service !== undefined && PASSED_TO_SERVICE[r.type] !== service) continue;
    const t = templates.get(r.file) as CfnObject;
    const resources = (isObj(t.Resources) ? t.Resources : {}) as Record<string, CfnObject>;
    const params = (isObj(t.Parameters) ? t.Parameters : {}) as Record<string, CfnObject>;
    for (const path of PASSED_ROLE_PROPERTIES[r.type] ?? []) {
      for (const v of valuesAt(r.resource, path)) {
        const where = `${r.file} ${r.logicalId}.${path}`;
        if (isObj(v) && Array.isArray(v["Fn::GetAtt"]) && v["Fn::GetAtt"][1] === "Arn") {
          const role = resources[String(v["Fn::GetAtt"][0])];
          const name = role?.Type === "AWS::IAM::Role" && isObj(role.Properties) ? role.Properties.RoleName : undefined;
          const literal =
            typeof name === "string"
              ? name
              : isObj(name) && typeof name.Ref === "string" && typeof params[name.Ref]?.Default === "string"
                ? (params[name.Ref]?.Default as string)
                : undefined;
          if (literal === undefined) throw new DeployPolicyError(`${where}: the role has no fixed name`);
          subs.add(`arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/${literal}`);
        } else if (isObj(v) && typeof v["Fn::Sub"] === "string" && ROLE_SUB.test(v["Fn::Sub"])) {
          subs.add(v["Fn::Sub"]);
        } else if (isObj(v) && v.Ref === "NodeRoleArn") {
          // The cluster's borrowed node role: the base holds the same value once A06c (or setup) sets it.
          nodeRole = true;
        } else {
          throw new DeployPolicyError(`${where}: a passed role this generator cannot name: ${JSON.stringify(v)}`);
        }
      }
    }
  }
  return [
    ...[...subs].sort().map((sub) => ({ sub })),
    ...(nodeRole ? [{ baseParameter: "NodeRoleArn" as const }] : []),
  ];
}

/** Whether a withhold still applies to these templates: its properties unset, or its targets only the listed types. */
export function withholdHolds(w: Withhold, type: string, templates: ReadonlyMap<string, CfnObject>): boolean {
  if (w.boundary === true) return true;
  if (w.retained === true) {
    const h = loadHandlers()[type];
    const live = new Set([...(h?.create ?? []), ...(h?.update ?? [])]);
    // The WAF registry includes disassociation in every handler. This retained association can only
    // create a link to an ALB. The administrator retires it, and the generated role always denies detach.
    const retainedAlb =
      type === "AWS::WAFv2::WebACLAssociation" &&
      w.targets?.path === "ResourceArn" &&
      w.targets.types?.length === 1 &&
      w.targets.types[0] === "AWS::ElasticLoadBalancingV2::LoadBalancer" &&
      w.actions.every((a) => ["wafv2:DisassociateWebACL", "elasticloadbalancing:DeleteWebACLAssociation"].includes(a));
    if (!retainedAlb && w.actions.some((a) => live.has(a))) return false;
  }
  for (const r of deployResources(templates)) {
    if (r.type !== type) continue;
    if (w.retained === true && (r.resource.DeletionPolicy !== "Retain" || r.resource.UpdateReplacePolicy !== "Retain"))
      return false;
    if (w.absent?.some((p) => valuesAt(r.resource, p).length > 0)) return false;
    if (w.targets !== undefined) {
      const t = templates.get(r.file) as CfnObject;
      const resources = (isObj(t.Resources) ? t.Resources : {}) as Record<string, CfnObject>;
      for (const v of valuesAt(r.resource, w.targets.path)) {
        const id = isObj(v)
          ? typeof v.Ref === "string"
            ? v.Ref
            : Array.isArray(v["Fn::GetAtt"])
              ? v["Fn::GetAtt"][0]
              : null
          : null;
        if (w.targets.pattern !== undefined) {
          const text = typeof v === "string" ? v : isObj(v) && typeof v["Fn::Sub"] === "string" ? v["Fn::Sub"] : null;
          if (text === null || !w.targets.pattern.test(text)) return false;
          continue;
        }
        const target = typeof id === "string" ? resources[id]?.Type : undefined;
        if (typeof target !== "string" || !(w.targets.types ?? []).includes(target)) return false;
        if (w.targets.property) {
          const props = typeof id === "string" ? resources[id]?.Properties : undefined;
          if (!isObj(props) || props[w.targets.property[0]] !== w.targets.property[1]) return false;
        }
      }
    }
  }
  return true;
}

/** The actions one resource type needs from the role (iam:PassRole aside), sorted. */
export function typeActions(
  type: string,
  handlers: Readonly<Record<string, Handlers>>,
  templates: ReadonlyMap<string, CfnObject>,
  which: readonly (keyof Handlers)[] = ["create", "read", "update", "delete"],
): string[] {
  const h = handlers[type];
  if (h === undefined) {
    if (type === "AWS::CloudFormation::WaitConditionHandle") return [];
    throw new DeployPolicyError(`${type}: no handler permissions in ${HANDLERS_FILE}`);
  }
  const withheld = new Set<string>(NEVER_FROM_HANDLERS);
  for (const w of WITHHELD[type] ?? [])
    if (withholdHolds(w, type, templates)) for (const a of w.actions) withheld.add(a);
  const out = new Set<string>();
  for (const k of which) {
    for (const a of h[k] ?? []) {
      if (withheld.has(a)) continue;
      const real = a in NOT_IAM_ACTIONS ? NOT_IAM_ACTIONS[a] : a;
      if (real !== null && real !== undefined) out.add(real);
    }
  }
  const used = deployResources(templates).filter((r) => r.type === type);
  for (const e of EXTRA[type] ?? []) {
    if (used.some((r) => valuesAt(r.resource, e.when).length > 0)) for (const a of e.actions) out.add(a);
  }
  return [...out].sort(byteOrder);
}

/** Every action the deploy templates need, by the resource types they declare. */
export function neededActions(templates: ReadonlyMap<string, CfnObject>, handlers = loadHandlers()): string[] {
  const types = new Set(deployResources(templates).map((r) => r.type));
  const out = new Set<string>();
  for (const t of types) for (const a of typeActions(t, handlers, templates)) out.add(a);
  return [...out].sort(byteOrder);
}

// ---- scoping ------------------------------------------------------------------------------------------------------

const ARN = `arn:\${AWS::Partition}`;
const IAM = `${ARN}:iam::\${AWS::AccountId}`;

/** A condition in CloudFormation form: operator, key, and Fn::Sub strings. */
export type GeneratedCondition = Readonly<Record<string, Readonly<Record<string, readonly string[]>>>>;

export interface Scope {
  readonly when?: GeneratedStatement["condition"];
  readonly sid: string;
  readonly resources: readonly string[];
  readonly matches: (action: string) => boolean;
  readonly condition?: GeneratedCondition;
}

const IAM_ROLE_WRITES = new Set([
  "iam:CreateRole",
  "iam:DeleteRole",
  "iam:PutRolePermissionsBoundary",
  "iam:TagRole",
  "iam:UntagRole",
  "iam:UpdateAssumeRolePolicy",
  "iam:UpdateRole",
  "iam:UpdateRoleDescription",
]);
const ALARM_ACTIONS = new Set(["cloudwatch:DeleteAlarms", "cloudwatch:DescribeAlarms", "cloudwatch:PutMetricAlarm"]);
const DASHBOARD_ACTIONS = new Set([
  "cloudwatch:DeleteDashboards",
  "cloudwatch:GetDashboard",
  "cloudwatch:PutDashboard",
]);
const CLOUDWATCH_TAG_ACTIONS = new Set([
  "cloudwatch:ListTagsForResource",
  "cloudwatch:TagResource",
  "cloudwatch:UntagResource",
]);
const ECS_CLUSTER_ACTIONS = new Set([
  "ecs:CreateCluster",
  "ecs:DeleteCluster",
  "ecs:DescribeClusters",
  "ecs:PutClusterCapacityProviders",
  "ecs:UpdateCluster",
  "ecs:UpdateClusterSettings",
]);
const ECS_SERVICE_ACTIONS = new Set([
  "ecs:CreateService",
  "ecs:DeleteService",
  "ecs:DescribeServiceDeployments",
  "ecs:DescribeServices",
  "ecs:ListServiceDeployments",
  "ecs:StopServiceDeployment",
  "ecs:UpdateService",
]);
// These APIs authorize the operation at the regional endpoint. They do not accept a resource ARN.

const CERTIFICATE_WRITES = new Set(["acm:DeleteCertificate", "acm:UpdateCertificateOptions"]);
const CLOUD_MAP_CHANGES = new Set([
  "servicediscovery:DeleteNamespace",
  "servicediscovery:DeleteService",
  "servicediscovery:DeleteServiceAttributes",
  "servicediscovery:UpdatePrivateDnsNamespace",
  "servicediscovery:UpdateService",
  "servicediscovery:UpdateServiceAttributes",
]);
const ECR_REGISTRY_ACTIONS = new Set([
  "ecr:CreatePullThroughCacheRule",
  "ecr:DeletePullThroughCacheRule",
  "ecr:DescribePullThroughCacheRules",
]);
const LAMBDA_FUNCTION_READS = new Set([
  "lambda:GetAlias",
  "lambda:GetFunction",
  "lambda:GetFunctionCodeSigningConfig",
  "lambda:GetFunctionConfiguration",
  "lambda:GetFunctionRecursionConfig",
  "lambda:GetFunctionScalingConfig",
  "lambda:GetFunctionEventInvokeConfig",
  "lambda:GetPolicy",
  "lambda:GetProvisionedConcurrencyConfig",
  "lambda:GetRuntimeManagementConfig",
  "lambda:ListAliases",
  "lambda:ListVersionsByFunction",
]);
const IAM_ROLE_INLINE = new Set(["iam:DeleteRolePolicy", "iam:PutRolePolicy"]);
const IAM_ROLE_ATTACH = new Set(["iam:AttachRolePolicy", "iam:DetachRolePolicy"]);
const IAM_POLICY_WRITES = new Set([
  "iam:CreatePolicy",
  "iam:CreatePolicyVersion",
  "iam:DeletePolicy",
  "iam:DeletePolicyVersion",
  // A stack update of an owned managed policy lists and reads its versions first.
  "iam:GetPolicy",
  "iam:GetPolicyVersion",
  "iam:ListEntitiesForPolicy",
  "iam:ListPolicyVersions",
  "iam:TagPolicy",
  "iam:UntagPolicy",
]);
const OIDC = /^iam:[A-Za-z]*OpenIDConnectProvider[A-Za-z]*$/;

/** Warden's own managed policies: at the root path, and at /wardensec/ (the Defend containment documents). */
const WATCH_STACK_ROLE_POLICIES = [`${IAM}:policy/Wardensec-*`] as const;
const DEFEND_STACK_ROLE_POLICIES = [
  `${IAM}:policy/wardensec/Wardensec-Defend-Guard-Act`,
  `${IAM}:policy/wardensec/Wardensec-Defend-Actions-?`,
] as const;
const STACK_ROLE_POLICIES = [...WATCH_STACK_ROLE_POLICIES, ...DEFEND_STACK_ROLE_POLICIES] as const;

export const OWN_POLICIES = [
  ...STACK_ROLE_POLICIES,
  `${IAM}:policy/wardensec/Wardensec-Defend-DenyAll`,
  `${IAM}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`,
  `${IAM}:policy/wardensec/Wardensec-Defend-Perimeter`,
] as const;
const WARDEN_ROLE = /^Wardensec-[\w+=,.@-]{1,53}$/;
const AWS_MANAGED = /^arn:\$\{AWS::Partition\}:iam::aws:policy\/[\w+=,.@/-]{1,512}$/;

/** One role a deploy template creates: its name, whether it carries a boundary, its inline and AWS managed policies. */
export interface TemplateRole {
  readonly file: string;
  readonly logicalId: string;
  readonly name: string;
  readonly bounded: boolean;
  readonly inline: boolean;
  /** The AWS managed policies its ManagedPolicyArns name, in CloudFormation form. */
  readonly awsManaged: readonly string[];
}

/**
 * Every role the deploy templates create. A name is a literal or a parameter whose pattern admits only Wardensec-
 * names (tools/deploy-policy.test.ts holds the pattern); a Wardensec- role always carries a boundary (DeployBoundary
 * refuses one without); any other role is named exactly, and one without a boundary takes no inline policy and no
 * managed policy but the AWS ones its template names, or the generator stops.
 */
export function templateRoles(templates: ReadonlyMap<string, CfnObject>): TemplateRole[] {
  const out: TemplateRole[] = [];
  for (const r of deployResources(templates)) {
    if (r.type !== "AWS::IAM::Role") continue;
    const where = `${r.file} ${r.logicalId}`;
    const p = (isObj(r.resource.Properties) ? r.resource.Properties : {}) as CfnObject;
    const t = templates.get(r.file) as CfnObject;
    const params = (isObj(t.Parameters) ? t.Parameters : {}) as Record<string, CfnObject>;
    const raw = p.RoleName;
    const name =
      typeof raw === "string"
        ? raw
        : isObj(raw) && typeof raw.Ref === "string" && String(params[raw.Ref]?.AllowedPattern).startsWith("^Wardensec-")
          ? String(params[raw.Ref]?.Default)
          : null;
    if (name === null || (typeof raw !== "string" && !WARDEN_ROLE.test(name)))
      throw new DeployPolicyError(`${where}: a role whose name the deploy role cannot be scoped to`);
    if (p.Path !== undefined && p.Path !== "/") throw new DeployPolicyError(`${where}: a role off the root path`);
    const awsManaged: string[] = [];
    for (const v of valuesAt(r.resource, "ManagedPolicyArns[]")) {
      if (isObj(v) && typeof v["Fn::Sub"] === "string" && AWS_MANAGED.test(v["Fn::Sub"])) awsManaged.push(v["Fn::Sub"]);
    }
    const bounded = p.PermissionsBoundary !== undefined;
    const inline = valuesAt(r.resource, "Policies[]").length > 0;
    if (!WARDEN_ROLE.test(name) && !bounded) {
      const own = valuesAt(r.resource, "ManagedPolicyArns[]").length !== awsManaged.length;
      if (own) throw new DeployPolicyError(`${where}: a role with no boundary that takes a Warden managed policy`);
    }
    out.push({
      file: r.file,
      logicalId: r.logicalId,
      name,
      bounded,
      inline,
      awsManaged: [...new Set(awsManaged)].sort(),
    });
  }
  return out;
}

/** A policy name can be written only if a released deploy template declares it. */
function templatePolicyArns(templates: ReadonlyMap<string, CfnObject>): string[] {
  return uniq(
    deployResources(templates)
      .filter((r) => r.type === "AWS::IAM::ManagedPolicy")
      .map((r) => {
        const p = r.resource.Properties as CfnObject;
        const name = p.ManagedPolicyName;
        const path = p.Path ?? "/";
        if (
          typeof name !== "string" ||
          !/^Wardensec-[\w+=,.@-]+$/.test(name) ||
          (path !== "/" && path !== "/wardensec/")
        )
          throw new DeployPolicyError(
            `${r.file} ${r.logicalId}: a managed policy without a fixed Warden name and path`,
          );
        return `${IAM}:policy${path}${name}`;
      }),
  );
}

const roleArn = (name: string): string => (WARDEN_ROLE.test(name) ? `${IAM}:role/Wardensec-*` : `${IAM}:role/${name}`);
const uniq = (xs: readonly string[]): string[] => [...new Set(xs)].sort(byteOrder);

export const SERVICE_REFERENCE_FILE = "data/iam/service-reference.json";

/**
 * One action as AWS's service reference lists it: whether it writes, the resource types it names with the condition keys
 * AWS lists for the action on each, and the action's own condition keys.
 */
export interface ReferenceAction {
  readonly write: boolean;
  readonly resources: Readonly<Record<string, readonly string[]>>;
  readonly conditions: readonly string[];
}

/** One service's actions and resource types (each type's ARN formats and condition keys) as the reference lists them. */
export interface ServiceReference {
  readonly actions: Readonly<Record<string, ReferenceAction>>;
  readonly resourceTypes: Readonly<
    Record<string, { readonly arns: readonly string[]; readonly conditions: readonly string[] }>
  >;
}

const lowerNames = new WeakMap<object, Map<string, string>>();

/**
 * One action as the reference lists it. IAM action names are case-insensitive and the registry's are not the
 * reference's (the registry lists elasticloadbalancing:SetWebACL, the reference SetWebAcl), so a lookup by exact name
 * would read a listed action as unknown.
 */
export function referenceAction(
  reference: Readonly<Record<string, ServiceReference>>,
  action: string,
): ReferenceAction | undefined {
  const at = action.indexOf(":");
  const svc = reference[action.slice(0, at)];
  if (svc === undefined) return undefined;
  const name = action.slice(at + 1);
  const exact = svc.actions[name];
  if (exact !== undefined) return exact;
  let index = lowerNames.get(svc.actions);
  if (index === undefined) {
    index = new Map(Object.keys(svc.actions).map((n) => [n.toLowerCase(), n]));
    lowerNames.set(svc.actions, index);
  }
  const real = index.get(name.toLowerCase());
  return real === undefined ? undefined : svc.actions[real];
}

export function loadServiceReference(root = ROOT): Readonly<Record<string, ServiceReference>> {
  const doc = JSON.parse(readFileSync(resolve(root, SERVICE_REFERENCE_FILE), "utf8")) as {
    services: Record<string, ServiceReference>;
  };
  return doc.services;
}

const OWN = (svc: string, rest: string): string => `${ARN}:${svc}:*:\${AWS::AccountId}:${rest}`;

/**
 * The services whose writes are pinned to Warden's own names: each resource type the deploy templates write, with
 * the ARN patterns every such resource of theirs matches (tools/deploy-policy.test.ts simulates each call on its real
 * ARN). A write is pinned when every resource type the service reference lists for it is named here; one that also
 * names a type with no Warden name (a code signing config's id, a log delivery) stays on "*". `except` keeps a
 * write on "*" where a template writes it on the account's own resource, with the reason.
 */
export const SERVICE_PINS: Readonly<
  Record<
    string,
    { readonly types: Readonly<Record<string, readonly string[]>>; readonly except?: Readonly<Record<string, string>> }
  >
> = {
  lambda: {
    types: {
      function: [OWN("lambda", "function:wardensec-*")],
      "function alias": [OWN("lambda", "function:wardensec-*")],
      "function version": [OWN("lambda", "function:wardensec-*")],
    },
  },
  logs: {
    types: {
      "log-group": [
        OWN("logs", "log-group:/wardensec/*"),
        OWN("logs", "log-group:/aws/lambda/wardensec-*"),
        OWN("logs", "log-group:aws-waf-logs-wardensec-*"),
      ],
    },
    except: {
      PutMetricFilter: "the hub's metric filters read the account's trail group and the cluster's audit group",
      DeleteMetricFilter: "the hub's metric filters read the account's trail group and the cluster's audit group",
    },
  },
  events: {
    types: {
      "rule-on-default-event-bus": [OWN("events", "rule/wardensec-*")],
      "rule-on-custom-event-bus": [OWN("events", "rule/wardensec-*")],
      "event-bus": [OWN("events", "event-bus/wardensec-*")],
      "event-busv2": [OWN("events", "event-busv2/wardensec-*")],
    },
  },
  sns: { types: { topic: [OWN("sns", "wardensec-*")] } },
  sqs: { types: { queue: [OWN("sqs", "wardensec-*")] } },
  scheduler: {
    types: {
      schedule: [OWN("scheduler", "schedule/wardensec-*")],
      "schedule-group": [OWN("scheduler", "schedule-group/wardensec-*")],
    },
  },
};

/** The ARN patterns one write is pinned to, or null when it stays on "*". */
export function pinOf(action: string, reference: Readonly<Record<string, ServiceReference>>): string[] | null {
  const svc = action.slice(0, action.indexOf(":"));
  const name = action.slice(action.indexOf(":") + 1);
  const pin = SERVICE_PINS[svc];
  const ref = referenceAction(reference, action);
  const types = ref === undefined ? [] : Object.keys(ref.resources);
  if (pin === undefined || ref === undefined || !ref.write || types.length === 0) return null;
  if (pin.except?.[name] !== undefined) return null;
  if (!types.every((t) => pin.types[t] !== undefined)) return null;
  return uniq(types.flatMap((t) => pin.types[t] as readonly string[]));
}

/**
 * Where each action may act. Role writes only on Wardensec- roles and the exact other names the templates create;
 * inline policies only on Wardensec- roles and the other roles a template writes one for; a managed policy is
 * attached only if it is Warden's own or an AWS managed policy a template names for that role (a role without a
 * boundary takes only its own). Policy writes only on Warden's own policy names, object reads only on the release
 * and signed code buckets of this install (a function's code), bucket configuration only on this install's buckets, secret
 * calls only on this install's secrets; every other action on "*", as its service's handler calls it.
 */
export function scopes(templates: ReadonlyMap<string, CfnObject>, root = ROOT): Scope[] {
  const roles = templateRoles(templates);
  const bounded = roles.filter((r) => WARDEN_ROLE.test(r.name));
  const literal = roles.filter((r) => !WARDEN_ROLE.test(r.name));
  const alarm = OWN("cloudwatch", "alarm:wardensec-*");
  const dashboard = `${ARN}:cloudwatch::\${AWS::AccountId}:dashboard/wardensec-health`;
  const install = `\${InstallId}`;
  const installed = { StringEquals: { "aws:ResourceTag/wardensec:install": [install] } };
  const resources = deployResources(templates);
  const bucketArns = resources
    .filter(({ type }) => type === "AWS::S3::Bucket")
    .map(({ file, logicalId, resource }) => {
      const [name] = valuesAt(resource, "BucketName");
      const pattern = isObj(name) ? name["Fn::Sub"] : undefined;
      if (
        typeof pattern !== "string" ||
        !pattern.startsWith("wardensec-") ||
        !pattern.includes("${AWS::AccountId}") ||
        !pattern.includes(install) ||
        /[*?]/.test(pattern)
      ) {
        throw new DeployPolicyError(`${file} ${logicalId}: deploy buckets need an account- and install-bound name`);
      }
      // Recovery can advance the authority generation without editing the deploy policy. Its suffix is two digits.
      const pin = pattern.replace("${AuthorityGeneration}", "??");
      if (/\$\{(?!AWS::AccountId\}|AWS::Region\}|InstallId\})/.test(pin)) {
        throw new DeployPolicyError(`${file} ${logicalId}: deploy policy cannot resolve bucket name ${pattern}`);
      }
      return `${ARN}:s3:::${pin}`;
    });
  const linkedServices = (
    [
      ["AWS::AccessAnalyzer::Analyzer", "access-analyzer.amazonaws.com"],
      ["AWS::ECS::Cluster", "ecs.amazonaws.com"],
      ["AWS::EKS::Nodegroup", "eks-nodegroup.amazonaws.com"],
      ["AWS::ElasticLoadBalancingV2::LoadBalancer", "elasticloadbalancing.amazonaws.com"],
    ] as const
  )
    .filter(([type]) => resources.some((resource) => resource.type === type))
    .map(([, service]) => service);
  const region = { "aws:RequestedRegion": [`\${AWS::Region}`] };
  const created = {
    StringEquals: { "aws:RequestTag/wardensec:install": [install] },
    "ForAllValues:StringEquals": {
      "aws:TagKeys": ["wardensec:install", "wardensec:edge", "product", "managed-by", ...STACK_TAG_KEYS],
    },
  };
  const certificate = certificateRequest(templates);
  const cloudMap = [OWN("servicediscovery", "namespace/*"), OWN("servicediscovery", "service/*")];
  const regionalCloudMap = `${ARN}:servicediscovery:\${AWS::Region}:\${AWS::AccountId}`;
  const createCloudMapService = {
    "ForAllValues:StringEquals": { "aws:TagKeys": ["wardensec:install", "product", ...STACK_TAG_KEYS] },
    StringEquals: {
      ...created.StringEquals,
      ...region,
      "aws:RequestTag/aws:cloudformation:stack-name": ["wardensec-ecs"],
      "aws:RequestTag/aws:cloudformation:logical-id": ["ProxyDiscovery"],
      "aws:RequestTag/product": ["wardensec"],
    },
  };
  const tags = (svc: string, action: string): boolean =>
    action === `${svc}:TagResource` || action === `${svc}:UntagResource`;
  const metricFilter = (a: string): boolean => a === "logs:PutMetricFilter" || a === "logs:DeleteMetricFilter";
  const ownGroup = (name: string): string => `${ARN}:logs:\${AWS::Region}:\${AWS::AccountId}:log-group:${name}:*`;
  const hasDefend = [...templates.keys()].some((f) => DEFEND_DEPLOY_TEMPLATES.has(f));
  const out: Scope[] = [
    { sid: "AttachFoundationWebAcl", matches: (a) => a === "wafv2:AssociateWebACL", resources: ["${EdgeWebAclArn}"] },
    {
      sid: "FoundationUserOperations",
      matches: (a) => a.startsWith("cognito-idp:Admin") || a === "cognito-idp:ListUsers",
      resources: ["${EdgeUserPoolArn}"],
    },
    {
      sid: "LedgerProtection",
      resources: [ownGroup("/wardensec/ledger/${InstallId}")],
      matches: (a) => a === "logs:PutLogGroupDeletionProtection",
    },
    {
      sid: "OwnMetricFilters",
      resources: [
        ...(templates.has("wardensec-hub.yaml")
          ? [ownGroup("/wardensec/ledger/${InstallId}"), ownGroup("/wardensec/dns-queries")]
          : []),
        ...(templates.has("wardensec-defend.yaml") ? [ownGroup("/wardensec/ledger-defend")] : []),
      ],
      matches: metricFilter,
    },
    {
      sid: "TrailMetricFilters",
      resources: ["${ApprovedTrailLogGroupArn}"],
      matches: metricFilter,
      when: "HasTrailGroup",
    },
    ...(templates.has("wardensec-cluster.yaml")
      ? [
          {
            sid: "AuditMetricFilters",
            resources: ["${ApprovedEksAuditLogGroupArn}"],
            matches: metricFilter,
            when: "HasAuditGroup" as const,
          },
        ]
      : []),
    {
      sid: "CreatedWithInstallTag",
      resources: ["*"],
      matches: (a) => a === "lambda:CreateCodeSigningConfig",
      condition: created,
    },
    ...(certificate === null
      ? []
      : [
          {
            sid: "RequestConsoleCertificate",
            resources: ["*"],
            matches: (a: string) => a === "acm:RequestCertificate",
            condition: { ...certificate, StringEquals: { ...certificate.StringEquals, ...region } },
          },
        ]),
    {
      sid: "PutHubSigningProfile",
      resources: ["*"],
      matches: (a) => a === "signer:PutSigningProfile",
      condition: {
        StringEquals: {
          ...created.StringEquals,
          ...region,
          "aws:RequestTag/aws:cloudformation:stack-name": ["wardensec-hub"],
          "aws:RequestTag/aws:cloudformation:logical-id": ["CodeSigningProfile"],
          "aws:RequestTag/product": ["wardensec"],
          "aws:RequestTag/managed-by": ["cloudformation"],
        },
        "ForAllValues:StringEquals": {
          "aws:TagKeys": ["wardensec:install", "product", "managed-by", ...STACK_TAG_KEYS],
        },
      },
    },
    {
      sid: "PrivateNamespaceZone",
      resources: ["*"],
      matches: (a) => a === "route53:CreateHostedZone" && templates.has("wardensec-ecs.yaml"),
      condition: {
        "ForAnyValue:StringEquals": { "aws:CalledVia": ["servicediscovery.amazonaws.com"] },
        StringEquals: { "aws:RequestedRegion": ["us-east-1"] },
      },
    },
    {
      sid: "CreatePrivateNamespace",
      resources: ["*"],
      matches: (a) => a === "servicediscovery:CreatePrivateDnsNamespace",
      condition: { ...created, StringEquals: { ...created.StringEquals, ...region } },
    },
    ...providerTagScopes(
      OWN("acm", "certificate/*"),
      { ...created, StringEquals: { ...created.StringEquals, ...region } },
      installed.StringEquals,
    ),
    {
      sid: "TagCloudMapMetadata",
      resources: ["*"],
      matches: (a) => a === "servicediscovery:TagResource",
      condition: {
        StringEquals: { ...region, "aws:RequestTag/managed-by": ["cloudformation"] },
        "ForAllValues:StringEquals": { "aws:TagKeys": ["managed-by", ...STACK_TAG_KEYS] },
        Null: { "aws:TagKeys": ["false"] },
      },
    },
    {
      sid: "RemoveCloudMapMetadataTags",
      resources: ["*"],
      matches: (a) => a === "servicediscovery:UntagResource",
      condition: {
        StringEquals: { "aws:RequestedRegion": [`\${AWS::Region}`] },
        "ForAllValues:StringEquals": { "aws:TagKeys": ["product", "managed-by", RELEASE_TAG] },
        "ForAllValues:StringNotEquals": { "aws:TagKeys": ["wardensec:install"] },
        Null: { "aws:TagKeys": ["false"] },
      },
    },
    {
      sid: "OwnUserPoolSecrets",
      resources: [OWN("cognito-idp", "userpool/*")],
      matches: (a) => a === "cognito-idp:ListUserPoolClientSecrets",
      condition: installed,
    },
    {
      sid: "OwnCertificates",
      resources: [OWN("acm", "certificate/*")],
      matches: (a) => CERTIFICATE_WRITES.has(a),
      condition: installed,
    },
    {
      sid: "OwnSigningProfiles",
      resources: [OWN("signer", "/signing-profiles/*")],
      matches: (a) => a === "signer:CancelSigningProfile" || a === "signer:TagResource",
      condition: installed,
    },
    {
      sid: "OwnSigningProfileUntag",
      resources: [OWN("signer", "/signing-profiles/*")],
      matches: (a) => a === "signer:UntagResource",
      condition: { ...installed, "ForAllValues:StringNotEquals": { "aws:TagKeys": ["wardensec:install"] } },
    },
    {
      sid: "OwnCertificateUntag",
      resources: [OWN("acm", "certificate/*")],
      matches: (a) => a === "acm:RemoveTagsFromCertificate",
      condition: {
        StringEquals: { ...installed.StringEquals, "aws:RequestedRegion": [`\${AWS::Region}`] },
        "ForAllValues:StringNotEquals": { "aws:TagKeys": ["wardensec:install"] },
        Null: { "aws:TagKeys": ["false"] },
      },
    },
    {
      sid: "AttachCodeSigningConfig",
      resources: [OWN("lambda", "function:wardensec-*"), OWN("lambda", "code-signing-config:*")],
      matches: (a) => a === "lambda:PutFunctionCodeSigningConfig",
      condition: installed,
    },
    {
      sid: "OwnFunctionTags",
      resources: [OWN("lambda", "function:wardensec-*")],
      matches: (a) => a === "lambda:TagResource",
      condition: { StringEqualsIfExists: { "aws:RequestTag/wardensec:install": [install] } },
    },
    {
      sid: "OwnFunctionUntag",
      resources: [OWN("lambda", "function:wardensec-*")],
      matches: (a) => a === "lambda:UntagResource",
      condition: { "ForAllValues:StringNotEquals": { "aws:TagKeys": ["wardensec:install"] } },
    },
    {
      sid: "OwnCodeSigningTags",
      resources: [OWN("lambda", "code-signing-config:*")],
      matches: (a) => a === "lambda:TagResource",
      condition: { ...installed, StringEqualsIfExists: { "aws:RequestTag/wardensec:install": [install] } },
    },
    {
      sid: "OwnCodeSigningUntag",
      resources: [OWN("lambda", "code-signing-config:*")],
      matches: (a) => a === "lambda:UntagResource",
      condition: { ...installed, "ForAllValues:StringNotEquals": { "aws:TagKeys": ["wardensec:install"] } },
    },
    {
      sid: "OwnCodeSigningConfig",
      resources: [OWN("lambda", "code-signing-config:*")],
      matches: (a) => a === "lambda:DeleteCodeSigningConfig" || a === "lambda:UpdateCodeSigningConfig",
      condition: installed,
    },
    {
      sid: "OwnCloudMapChanges",
      resources: cloudMap,
      matches: (a) => CLOUD_MAP_CHANGES.has(a),
      condition: installed,
    },
    {
      sid: "CreateCloudMapService",
      resources: [`${regionalCloudMap}:service/srv-*`],
      matches: (a) => a === "servicediscovery:CreateService",
      condition: createCloudMapService,
    },
    {
      sid: "CreateCloudMapServiceInOwnNamespace",
      resources: [`${regionalCloudMap}:namespace/ns-*`],
      matches: (a) => a === "servicediscovery:CreateService",
      condition: {
        ...createCloudMapService,
        StringEquals: { ...createCloudMapService.StringEquals, ...installed.StringEquals },
      },
    },
    {
      sid: "OwnLogTags",
      resources: [...(SERVICE_PINS.logs?.types["log-group"] ?? [])],
      matches: (a) => tags("logs", a),
    },
    {
      sid: "OwnEventTags",
      resources: uniq(Object.values(SERVICE_PINS.events?.types ?? {}).flat()),
      matches: (a) => tags("events", a),
    },
    {
      sid: "CreateQueryLogConfig",
      resources: [OWN("route53resolver", "resolver-query-log-config/*")],
      matches: (a) => a === "route53resolver:CreateResolverQueryLogConfig",
      condition: created,
    },
    {
      sid: "OwnQueryLogConfigs",
      resources: [OWN("route53resolver", "resolver-query-log-config/*")],
      matches: (a) =>
        [
          "route53resolver:AssociateResolverQueryLogConfig",
          "route53resolver:DeleteResolverQueryLogConfig",
          "route53resolver:DisassociateResolverQueryLogConfig",
          "route53resolver:TagResource",
        ].includes(a),
      condition: installed,
    },
    {
      sid: "OwnQueryLogUntag",
      resources: [OWN("route53resolver", "resolver-query-log-config/*")],
      matches: (a) => a === "route53resolver:UntagResource",
      condition: { ...installed, "ForAllValues:StringNotEquals": { "aws:TagKeys": ["wardensec:install"] } },
    },
    {
      sid: "OwnAnalyzer",
      resources: [OWN("access-analyzer", "analyzer/wardensec-unused-access")],
      matches: (a) => a.startsWith("access-analyzer:") && a !== "access-analyzer:ListAnalyzers",
    },
    {
      sid: "OwnEcsCluster",
      resources: [OWN("ecs", "cluster/wardensec")],
      matches: (a) => ECS_CLUSTER_ACTIONS.has(a),
    },
    {
      sid: "OwnEcsServices",
      resources: [
        OWN("ecs", "service/wardensec/wardensec-*"),
        OWN("ecs", "service-deployment/wardensec/wardensec-*/*"),
      ],
      matches: (a) => ECS_SERVICE_ACTIONS.has(a),
    },
    {
      sid: "OwnEcsTaskDefinitions",
      resources: [OWN("ecs", "task-definition/wardensec-*:*")],
      matches: (a) => a === "ecs:RegisterTaskDefinition",
    },
    {
      sid: "OwnEcsTags",
      resources: [
        OWN("ecs", "cluster/wardensec"),
        OWN("ecs", "service/wardensec/wardensec-*"),
        OWN("ecs", "task-definition/wardensec-*:*"),
      ],
      matches: (a) => a === "ecs:TagResource" || a === "ecs:UntagResource" || a === "ecs:ListTagsForResource",
    },
    {
      sid: "OwnCloudWatch",
      resources: [alarm, dashboard],
      matches: (a) => ALARM_ACTIONS.has(a) || DASHBOARD_ACTIONS.has(a) || CLOUDWATCH_TAG_ACTIONS.has(a),
    },
    {
      sid: "OwnRepositories",
      resources: [OWN("ecr", `repository/wardensec/\${InstallId}/*`)],
      matches: (a) => a.startsWith("ecr:") && !ECR_REGISTRY_ACTIONS.has(a),
    },
    {
      sid: "OwnFunctionReadback",
      resources: [OWN("lambda", "function:wardensec-*")],
      matches: (a) => LAMBDA_FUNCTION_READS.has(a),
    },
    { sid: "IamOwnRoles", resources: uniq(roles.map((r) => roleArn(r.name))), matches: (a) => IAM_ROLE_WRITES.has(a) },
    {
      sid: "IamOwnRoleInline",
      resources: uniq(roles.filter((r) => WARDEN_ROLE.test(r.name) || r.inline).map((r) => roleArn(r.name))),
      matches: (a) => IAM_ROLE_INLINE.has(a),
    },
    {
      sid: "IamOwnRoleAttach",
      resources: uniq(bounded.map((r) => roleArn(r.name))),
      matches: (a) => IAM_ROLE_ATTACH.has(a),
      condition: {
        ArnLike: {
          "iam:PolicyARN": uniq([
            ...(templates.has("wardensec-hub.yaml") ? WATCH_STACK_ROLE_POLICIES : []),
            ...(hasDefend ? DEFEND_STACK_ROLE_POLICIES : []),
            ...bounded.flatMap((r) => r.awsManaged),
          ]),
        },
      },
    },
  ];
  // Lowercase roles take only the AWS managed policies their own templates name.
  const sets = new Map<string, TemplateRole[]>();
  for (const r of literal.filter((x) => x.awsManaged.length > 0)) {
    const k = r.awsManaged.join(" ");
    sets.set(k, [...(sets.get(k) ?? []), r]);
  }
  let n = 0;
  for (const [, rs] of [...sets].sort((a, b) => byteOrder(a[0], b[0]))) {
    out.push({
      sid: `IamLiteralRoleAttach${++n}`,
      resources: uniq(rs.map((r) => roleArn(r.name))),
      matches: (a) => IAM_ROLE_ATTACH.has(a),
      condition: { ArnEquals: { "iam:PolicyARN": [...(rs[0] as TemplateRole).awsManaged] } },
    });
  }
  out.push(
    { sid: "IamOwnPolicies", resources: templatePolicyArns(templates), matches: (a) => IAM_POLICY_WRITES.has(a) },
    {
      sid: "IamClusterOidc",
      resources: [`${IAM}:oidc-provider/oidc.eks.*`],
      matches: (a) => OIDC.test(a) && a !== "iam:GetOpenIDConnectProvider" && a !== "iam:ListOpenIDConnectProviderTags",
    },
    {
      sid: "IamServiceLinkedRoles",
      resources: [`${IAM}:role/aws-service-role/*`],
      matches: (a) => a === "iam:CreateServiceLinkedRole",
      condition: { StringEquals: { "iam:AWSServiceName": linkedServices } },
    },
    {
      sid: "FunctionCode",
      resources: [
        ...(templates.has("wardensec-hub.yaml") || templates.has("wardensec-gate.yaml")
          ? [
              `${ARN}:s3:::wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}/code/*`,
              `${ARN}:s3:::wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}/member-code/*`,
              `${ARN}:s3:::wardensec-release-\${AWS::AccountId}-\${InstallId}/*`,
            ]
          : []),
        ...(templates.has("wardensec-defend.yaml")
          ? [`${ARN}:s3:::wardensec-signed-\${AWS::AccountId}-\${InstallId}/*`]
          : templates.has("wardensec-edge.yaml")
            ? [`${ARN}:s3:::wardensec-signed-\${AWS::AccountId}-\${InstallId}/signed/wardensec-signer/*`]
            : []),
      ],
      matches: (a) => a === "s3:GetObject" || a === "s3:GetObjectVersion",
    },
    { sid: "OwnBuckets", resources: uniq(bucketArns), matches: (a) => a.startsWith("s3:") },
    {
      sid: "OwnSecrets",
      resources: [`${ARN}:secretsmanager:*:\${AWS::AccountId}:secret:wardensec/\${InstallId}/*`],
      matches: (a) => a.startsWith("secretsmanager:") && a !== "secretsmanager:GetRandomPassword",
    },
    // Secrets Manager encrypts and decrypts a secret's value with the caller's own KMS permissions; nothing else does.
    {
      sid: "SecretsKeys",
      resources: ["*"],
      matches: (a) => (EXTRA["AWS::SecretsManager::Secret"] ?? []).some((e) => e.actions.includes(a)),
      condition: { StringLike: { "kms:ViaService": ["secretsmanager.*.amazonaws.com"] } },
    },
  );
  // Writes in the pinned services, one statement per set of patterns.
  const reference = loadServiceReference(root);
  const groups = new Map<string, string[]>();
  for (const svc of Object.keys(SERVICE_PINS)) {
    for (const name of Object.keys(reference[svc]?.actions ?? {})) {
      const p = pinOf(`${svc}:${name}`, reference);
      if (p !== null) groups.set(p.join(" "), p);
    }
  }
  const count = new Map<string, number>();
  for (const [key, patterns] of [...groups].sort((a, b) => byteOrder(a[0], b[0]))) {
    const svc = /^arn:\$\{AWS::Partition\}:([a-z0-9-]+):/.exec(patterns[0] as string)?.[1] as string;
    const n = (count.get(svc) ?? 0) + 1;
    count.set(svc, n);
    out.push({
      sid: `Own${svc.charAt(0).toUpperCase()}${svc.slice(1)}${n}`,
      resources: patterns,
      matches: (a) => pinOf(a, reference)?.join(" ") === key,
    });
  }
  return out;
}

/** The scopes an action falls in (an IAM attach may fall in several), or [] for "*". */
export function scopesOf(action: string, all: readonly Scope[]): Scope[] {
  const first = all.find((s) => s.matches(action));
  return first === undefined
    ? []
    : all.filter(
        (s) =>
          s.matches(action) &&
          (s.sid === first.sid ||
            s.sid === "TagCloudMapMetadata" ||
            s.sid === "CreateCloudMapServiceInOwnNamespace" ||
            s.when === "HasTrailGroup" ||
            s.when === "HasAuditGroup" ||
            IAM_ROLE_ATTACH.has(action) ||
            action === "lambda:TagResource" ||
            action === "lambda:UntagResource"),
      );
}

// ---- the documents ------------------------------------------------------------------------------------------------

export interface GeneratedStatement {
  readonly Sid: string;
  readonly Effect: "Allow";
  readonly Action: readonly string[];
  /** CloudFormation form: Fn::Sub strings, or the base's NodeRoleArn parameter. */
  readonly Resource:
    | "*"
    | readonly (
        | string
        | {
            readonly Ref:
              | "NodeRoleArn"
              | "ApprovedEksSubnetArns"
              | "ApprovedEksRouteTableArns"
              | `ApprovedEksNetwork${number}`;
          }
      )[];
  readonly Condition?: GeneratedCondition;
  /** Present only on the node-role statement: kept only while the base names a node role. */
  readonly condition?:
    | "HasNodeRole"
    | "HasPublicZone"
    | "HasTrailGroup"
    | "HasAuditGroup"
    | "InstallerClusterNamed"
    | `Net${number}`;
}

/** Packing keeps headroom below IAM's 6,144-character managed-policy limit. */
export const DOCUMENT_BUDGET = NETWORK_DOCUMENT_BUDGET;
/** IAM's default managed-policy attachments per role is 10; the base's own documents stay well under. */
export const MAX_DOCUMENTS = NETWORK_DOCUMENTS;

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const service = (a: string): string => a.slice(0, a.indexOf(":"));

/** The read verbs a service's needed reads may be granted by, as `<service>:<verb>*`. */
export const READ_VERBS = ["Describe", "Get", "List"] as const;

/**
 * Services whose reads stay exact, because a wildcard read there returns data rather than configuration: objects,
 * secret values, log events, user records, registry credentials and layers, key material, sampled web requests, and
 * (ec2:Get*) an instance's password.
 */
export const EXACT_READS: Readonly<Record<string, readonly string[]>> = {
  s3: READ_VERBS,
  secretsmanager: READ_VERBS,
  logs: ["Get", "List"],
  "cognito-idp": READ_VERBS,
  ecr: READ_VERBS,
  ecs: READ_VERBS,
  lambda: READ_VERBS,
  kms: READ_VERBS,
  wafv2: ["Get"],
  ec2: ["Get"],
};

/** The verb a read action starts with, or null for a write. */
export function readVerb(action: string): (typeof READ_VERBS)[number] | null {
  const name = action.slice(action.indexOf(":") + 1);
  return READ_VERBS.find((v) => name.startsWith(v) && /^[A-Z]/.test(name.slice(v.length))) ?? null;
}

/**
 * One service's actions on "*" with its reads folded to `<service>:<verb>*` where two or more share a verb and the
 * service's reads of that verb return configuration only. The role is CloudFormation's alone (its trust names
 * cloudformation.amazonaws.com for wardensec-* stacks), so a read it holds is a read a handler makes; every write
 * stays exact.
 */
export function withReadGlobs(actions: readonly string[]): string[] {
  const svc = service(actions[0] ?? ":");
  const exact = EXACT_READS[svc] ?? [];
  const out = new Set<string>();
  for (const a of actions) {
    const v = readVerb(a);
    const folds = v !== null && !exact.includes(v) && actions.filter((b) => readVerb(b) === v).length >= 2;
    out.add(folds ? `${svc}:${v}*` : a);
  }
  return [...out].sort(byteOrder);
}

/** The pins on the services that name resources by generated ids (tools/deploy-pins.ts), for these templates. */
export function deployPins(
  root = ROOT,
  templates = loadDeployTemplates(root),
  hosting?: DeployHosting,
  slice: DeploySlice = "all",
): ReturnType<typeof idPins> {
  const handlers = loadHandlers(root);
  const all = scopes(templates, root);
  return idPins({
    slice,
    ...(hosting === undefined ? {} : { hosting }),
    templates,
    reference: loadServiceReference(root),
    schemas: loadResourceSchemas(root),
    actions: neededActions(templates, handlers).filter(
      (a) =>
        readVerb(a) === null &&
        scopesOf(a, all).length === 0 &&
        (hosting === "eks" || templates.has("wardensec-cluster.yaml") || !a.startsWith("eks:")),
    ),
    callsOf: (type) => typeActions(type, handlers, templates),
  });
}

/** A shared EKS VPC is not an ownership boundary. Narrow only the borrowed resources of its handlers;
 * the other statements still require the ownership tag on resources Warden creates in the same VPC. */
function borrowedNetworkStatements(
  statements: readonly GeneratedStatement[],
  reference: Readonly<Record<string, ServiceReference>>,
): GeneratedStatement[] {
  return statements.flatMap((s) => {
    if (!s.Sid.startsWith("IdUnpinned") || s.Resource === "*") return [s];
    const out: GeneratedStatement[] = [],
      resources: Exclude<GeneratedStatement["Resource"], "*">[number][] = [];
    for (const res of s.Resource) {
      if (typeof res !== "string" || !res.includes(":ec2:")) {
        resources.push(res);
        continue;
      }
      const type = res.slice(res.lastIndexOf(":") + 1).split("/")[0];
      if (type === "route-table" || type === "subnet") {
        const actions = s.Action.filter(
          (a) => a.startsWith("ec2:") && Object.hasOwn(referenceAction(reference, a)?.resources ?? {}, type),
        );
        if (actions.length)
          out.push({
            ...s,
            Sid: s.Sid + (type === "subnet" ? "Subnets" : "Routes"),
            Action: actions,
            Resource: [{ Ref: type === "subnet" ? "ApprovedEksSubnetArns" : "ApprovedEksRouteTableArns" }],
          });
      } else if (type === "vpc" || type === "security-group")
        resources.push(
          res.replace(/\/\*$/u, type === "vpc" ? "/${ApprovedEksVpcId}" : "/${ApprovedEksSecurityGroupId}"),
        );
      else resources.push(res);
    }
    if (resources.length) out.push({ ...s, Resource: resources });
    return out;
  });
}

/** The statements, in a fixed order: scoped ones, the generated-id pins, one per service on "*", the passed roles. */
export function deployStatements(
  root = ROOT,
  hosting?: DeployHosting,
  slice: DeploySlice = "all",
): GeneratedStatement[] {
  const templates = loadDeployTemplates(root, hosting, slice);
  const actions = neededActions(templates, loadHandlers(root));
  if (actions.includes("logs:PutResourcePolicy") || actions.includes("logs:DeleteResourcePolicy"))
    throw new DeployPolicyError("Only the administrator foundation may manage log delivery policies");
  if (actions.includes("events:PutPermission") || actions.includes("events:RemovePermission"))
    throw new DeployPolicyError("Only the administrator foundation may manage event bus permissions");
  if (
    actions.some((a) =>
      [
        "wafv2:DisassociateWebACL",
        "elasticloadbalancing:DeleteWebACLAssociation",
        "cognito-idp:AssociateWebACL",
        "cognito-idp:DisassociateWebACL",
      ].includes(a),
    )
  )
    throw new DeployPolicyError(
      "Only the administrator may detach an edge firewall or manage the pool firewall association",
    );
  if (actions.some((a) => ["logs:CreateLogDelivery", "logs:UpdateLogDelivery", "logs:DeleteLogDelivery"].includes(a)))
    throw new DeployPolicyError("Only the administrator may configure DNS or firewall log delivery");
  if (actions.includes("ecs:DeregisterTaskDefinition"))
    throw new DeployPolicyError("Task revision retirement requires the administrator removal session");
  if (actions.includes("logs:PutQueryDefinition") || actions.includes("logs:DeleteQueryDefinition"))
    throw new DeployPolicyError("Only the administrator foundation may manage saved queries");
  if (actions.some((action) => action.startsWith("ecs:PutAccountSetting")))
    throw new DeployPolicyError("A deployment template requires an ECS account setting change");
  if (hosting === "ecs" && actions.some((a) => a.startsWith("eks:")))
    throw new DeployPolicyError("Fargate deployment templates require an EKS action");
  const all = scopes(templates, root);
  const out: GeneratedStatement[] = [];
  for (const s of all) {
    const mine = actions.filter((a) => scopesOf(a, all).includes(s));
    if (mine.length === 0) continue;
    out.push({
      Sid: s.sid,
      Effect: "Allow",
      Action: mine,
      Resource: s.resources.map((r) => r),
      ...(s.condition === undefined ? {} : { Condition: s.condition }),
      ...(s.when === undefined ? {} : { condition: s.when }),
    });
  }
  // The generated-id services' writes, pinned by install tag, name and the templates' condition values.
  const pins = deployPins(root, templates, hosting, slice);
  out.push(
    ...(hosting === "eks" ? borrowedNetworkStatements(pins.statements, loadServiceReference(root)) : pins.statements),
  );
  if (templates.has("wardensec-cluster.yaml")) {
    // The tagged CreateNodegroup request authorizes its dependent tag write on the resident cluster.
    out.push({
      Sid: "TagApprovedNodegroupCluster",
      Effect: "Allow",
      Action: ["eks:TagResource"],
      Resource: [`${ARN}:eks:\${AWS::Region}:\${AWS::AccountId}:cluster/\${InstallerClusterName}`],
      condition: "InstallerClusterNamed",
      Condition: {
        StringEquals: {
          "aws:RequestTag/wardensec:install": ["${InstallId}"],
          "aws:RequestTag/product": ["wardensec"],
          "aws:RequestTag/wardensec:edge": ["wardensec-edge"],
        },
        StringEqualsIfExists: {
          "aws:ResourceTag/wardensec:install": ["${InstallId}"],
          "aws:ResourceTag/product": ["wardensec"],
          "aws:ResourceTag/wardensec:edge": ["wardensec-edge"],
        },
        "ForAllValues:StringEquals": {
          "aws:TagKeys": ["wardensec:install", "wardensec:edge", "product", ...CLOUDFORMATION_TAG_KEYS],
        },
        Null: { "aws:TagKeys": ["false"] },
      },
    });
  }
  const open = actions.filter((a) => scopesOf(a, all).length === 0 && !pins.pinned.has(a));
  const reads = open.filter((a) => readVerb(a) !== null);
  const writes = open.filter((a) => readVerb(a) === null);
  const folded = [...new Set(reads.map(service))]
    .sort(byteOrder)
    .flatMap((svc) => withReadGlobs(reads.filter((a) => service(a) === svc)));
  if (folded.length > 0) out.push({ Sid: "ResourceReads", Effect: "Allow", Action: folded, Resource: "*" });
  if (writes.length > 0) out.push({ Sid: "ResourceWrites", Effect: "Allow", Action: writes, Resource: "*" });
  for (const [index, service] of uniq(Object.values(PASSED_TO_SERVICE)).entries()) {
    const roles = passedRoles(templates, service);
    const fixed = roles.flatMap((r) => ("sub" in r ? [r.sub] : []));
    const condition = { StringEquals: { "iam:PassedToService": [service] } };
    if (fixed.length > 0)
      out.push({
        Sid: `PassOwnRoles${index + 1}`,
        Effect: "Allow",
        Action: ["iam:PassRole"],
        Resource: fixed,
        Condition: condition,
      });
    if (roles.some((r) => "baseParameter" in r))
      out.push({
        Sid: "PassNodeRole",
        Effect: "Allow",
        Action: ["iam:PassRole"],
        Resource: [{ Ref: "NodeRoleArn" }],
        Condition: condition,
        condition: "HasNodeRole",
      });
  }
  return out;
}

/** Measure fixed-width parameters at their rendered width. Unbounded substitutions keep their template form. */
function plain(s: GeneratedStatement): unknown {
  const scalar = (values: string[]) => (values.length === 1 ? values[0] : values);
  const nodeRoleArn = `arn:aws:iam::000000000000:role/${"a".repeat(512)}`;
  // A CFN parameter value is at most 4,096 bytes. Account for JSON quotes around each exact network ARN.
  const fixedWidth = (value: string) =>
    value
      .replaceAll("${InstallerClusterName}", "c".repeat(100))
      .replaceAll("${ApprovedEksVpcId}", "vpc-" + "0".repeat(17))
      .replaceAll("${ApprovedEksSecurityGroupId}", "sg-" + "0".repeat(17))
      .replaceAll(
        "${EdgeWebAclArn}",
        "arn:aws:wafv2:ap-southeast-4:000000000000:regional/webacl/wardensec-edge/" + "a".repeat(36),
      )
      .replaceAll(
        "${EdgeUserPoolArn}",
        "arn:aws:cognito-idp:ap-southeast-4:000000000000:userpool/ap-southeast-4_" + "a".repeat(32),
      )
      .replaceAll(NODE_ROLE, nodeRoleArn)
      .replaceAll(`\${AWS::AccountId}`, "000000000000")
      .replaceAll(`\${AWS::Region}`, "ap-southeast-4")
      .replaceAll(`\${InstallId}`, "aaaaaaaa")
      .replaceAll(
        "${ApprovedTrailLogGroupArn}",
        "arn:aws:logs:ap-southeast-4:000000000000:log-group:" + "g".repeat(58) + ":*",
      )
      .replaceAll(
        "${ApprovedEksAuditLogGroupArn}",
        "arn:aws:logs:ap-southeast-4:000000000000:log-group:/aws/eks/" + "g".repeat(100) + "/cluster:*",
      );
  return {
    ...(shipSid(s) ? { Sid: s.Sid } : {}),
    Effect: s.Effect,
    Action: s.Action,
    Resource:
      s.Resource === "*"
        ? "*"
        : scalar(
            s.Resource.map((r) =>
              typeof r === "string"
                ? fixedWidth(r)
                : r.Ref === "NodeRoleArn"
                  ? nodeRoleArn
                  : "arn:aws:ec2:ap-southeast-4:000000000000:subnet/subnet-00000000000000000",
            ),
          ),
    ...(s.Condition === undefined
      ? {}
      : {
          Condition: Object.fromEntries(
            Object.entries(s.Condition).map(([operator, entries]) => [
              operator,
              Object.fromEntries(Object.entries(entries).map(([key, values]) => [key, scalar(values.map(fixedWidth))])),
            ]),
          ),
        }),
  };
}

const docSize = (statements: readonly GeneratedStatement[]): number =>
  iamSize({ Version: "2012-10-17", Statement: statements.map(plain) });

/** The Watch-only statements packed into Wardensec-Deploy-1..6 (or Wardensec-Deploy-Ecs-1..6). */
export function deployDocuments(root = ROOT, hosting?: DeployHosting): GeneratedStatement[][] {
  const statements = deployStatements(root, hosting, "watch");
  if (hosting === "eks") {
    const shared = (s: GeneratedStatement) =>
      s.Resource !== "*" && s.Resource.some((r) => typeof r !== "string" && r.Ref.startsWith("ApprovedEks"));
    const external = [...statements, ...deployStatements(root, hosting, "defend")].filter(shared),
      actions = uniq(external.flatMap((s) => s.Action));
    const reference = loadServiceReference(root);
    for (const action of actions)
      for (const [type, ref] of [
        ["subnet", "ApprovedEksSubnetArns"],
        ["route-table", "ApprovedEksRouteTableArns"],
      ] as const) {
        if (
          Object.hasOwn(referenceAction(reference, action)?.resources ?? {}, type) &&
          !external.some(
            (s) =>
              s.Action.includes(action) &&
              s.Resource !== "*" &&
              s.Resource.some((r) => typeof r !== "string" && r.Ref === ref),
          )
        )
          throw new DeployPolicyError(`Unapproved shared ${type} action ${action}`);
      }
    // Pack the fixed grants first. Only documents that have room for network ARNs need the shared statement.
    const docs = packDocuments(
      statementPieces(statements.filter((s) => !shared(s))),
      Array.from({ length: NETWORK_DOCUMENTS }, () => []),
    );
    // Leave room for at least one approved ARN, including its JSON quotes and separator.
    const arnRoom = "arn:aws:ec2:ap-southeast-4:000000000000:route-table/rtb-00000000000000000".length + 3;
    return docs.map((doc, i) => {
      const network: GeneratedStatement = {
        Sid: "ApprovedEksNetwork",
        Effect: "Allow",
        Action: actions,
        Resource: [{ Ref: `ApprovedEksNetwork${i + 1}` }],
        condition: `Net${i + 1}`,
      };
      return approvedNetworkCapacity([...doc, network]) >= arnRoom ? [...doc, network] : doc;
    });
  }
  const docs = packDocuments(statementPieces(statements));
  // The deployment window verifies and attaches six stable physical policy ARNs on both hostings.
  while (docs.length < MAX_DOCUMENTS) {
    const largest = docs.reduce((a, b) => (a.length >= b.length ? a : b));
    if (largest.length < 2) throw new DeployPolicyError("Not enough statements for the deployment window");
    docs.push(largest.splice(Math.ceil(largest.length / 2)));
  }
  return docs;
}

/** The Defend-only deploy grants packed into separate managed policy documents, attached only while Defend is on. */
export function defendDeployDocuments(root = ROOT, hosting?: DeployHosting): GeneratedStatement[][] {
  const watch = deployStatements(root, hosting, "watch");
  const defend = deployStatements(root, hosting, "defend");
  const delta = subtractCovered(defend, watch, hosting).map(deduplicateResources);
  return packDocuments(
    statementPieces(delta).map((piece, i) =>
      piece.Sid === "IamOwnPolicies" ? piece : { ...piece, Sid: `IdDefend${i + 1}` },
    ),
  );
}

/** A single supported partition can be written literally in the deployed documents. */
function fixedPartition(statement: GeneratedStatement): GeneratedStatement {
  if (ACCEPTED_PARTITIONS.length !== 1) return statement;
  const write = (value: string): string => value.replaceAll(`\${AWS::Partition}`, ACCEPTED_PARTITIONS[0] as string);
  const resource =
    statement.Resource === "*" ? "*" : statement.Resource.map((v) => (typeof v === "string" ? write(v) : v));
  if (statement.Condition === undefined) return { ...statement, Resource: resource };
  const condition = Object.fromEntries(
    Object.entries(statement.Condition).map(([operator, entries]) => [
      operator,
      Object.fromEntries(Object.entries(entries).map(([key, values]) => [key, values.map(write)])),
    ]),
  );
  return { ...statement, Resource: resource, Condition: condition };
}

function statementPieces(statements: readonly GeneratedStatement[]): GeneratedStatement[] {
  const pieces: GeneratedStatement[] = [];
  const merged = new Map<string, GeneratedStatement>();
  for (const statement of statements) {
    const fixed = fixedPartition(statement);
    // The id-pinned scopes can contain both a service ARN ending in :* and children of that same ARN. IAM already
    // admits those children through the broader entry in this statement. Leave room for the approved network list.
    const resources = fixed.Resource;
    const s =
      resources === "*"
        ? fixed
        : {
            ...fixed,
            Resource: resources.filter(
              (resource) =>
                typeof resource !== "string" ||
                !resources.some(
                  (parent) =>
                    typeof parent === "string" &&
                    parent !== resource &&
                    parent.endsWith(":*") &&
                    !/[*?]/.test(parent.slice(0, -1)) &&
                    resource.startsWith(parent.slice(0, -1)),
                ),
            ),
          };
    const key = JSON.stringify([
      s.Resource,
      s.Condition,
      s.condition,
      s.Resource === "*" && s.Condition === undefined ? s.Sid : null,
    ]);
    const held = merged.get(key);
    merged.set(key, held === undefined ? s : { ...held, Action: uniq([...held.Action, ...s.Action]) });
  }
  for (const s of merged.values()) {
    if (docSize([s]) <= DOCUMENT_BUDGET) {
      pieces.push(s);
      continue;
    }
    let part: string[] = [];
    let n = 1;
    for (const a of s.Action) {
      const next = [...part, a];
      if (part.length > 0 && docSize([{ ...s, Sid: `${s.Sid}${n}`, Action: next }]) > DOCUMENT_BUDGET) {
        pieces.push({ ...s, Sid: `${s.Sid}${n}`, Action: part });
        n++;
        part = [a];
      } else part = next;
    }
    pieces.push({ ...s, Sid: `${s.Sid}${n}`, Action: part });
  }
  return pieces;
}

function packDocuments(
  pieces: readonly GeneratedStatement[],
  docs: GeneratedStatement[][] = [],
): GeneratedStatement[][] {
  for (const p of [...pieces].sort((a, b) => docSize([b]) - docSize([a]))) {
    const existing = docs.find((doc) => docSize([...doc, p]) <= DOCUMENT_BUDGET);
    if (existing !== undefined) existing.push(p);
    else docs.push([p]);
  }
  if (docs.length > MAX_DOCUMENTS)
    throw new DeployPolicyError(
      `${docs.length} documents > ${MAX_DOCUMENTS} (${docs.map((d) => docSize(d)).join(", ")} IAM characters with the approved list bounds)`,
    );
  return docs;
}

// ---- the deploy policies' template block -------------------------------------------------------------------------

export const BEGIN =
  "  # BEGIN tools/deploy-policy.ts: Wardensec-Deploy's grants, generated from the released templates. Do not edit;";
const BEGIN_2 = "  # regenerate with `npx tsx tools/deploy-policy.ts --write`.";
export const END = "  # END tools/deploy-policy.ts";
const ITEM = "          - ";

const token = (r: string | { readonly Ref: string }): string =>
  typeof r !== "string"
    ? `!Ref ${r.Ref}`
    : r === NODE_ROLE
      ? "!Ref NodeRoleArn"
      : r.includes("${")
        ? `!Sub "${r}"`
        : `"${r}"`;
const list = (xs: readonly (string | { readonly Ref: string })[]): string =>
  xs.length === 1 ? token(xs[0] as string) : `[${xs.map(token).join(", ")}]`;

/** A condition operator as a YAML key: quoted where YAML would read it as null or split it at its colon. */
const operatorKey = (op: string): string => (/^[A-Za-z]+$/.test(op) && op !== "Null" ? op : `"${op}"`);

/**
 * One statement as one flow item on one line. Its template ships inline as a TemplateBody (51,200 bytes), so the block
 * spends no byte on wrapping; the generator, not the block, is what a reviewer reads.
 */
function statementBody(s: GeneratedStatement): string {
  const resource = s.Resource === "*" ? '"*"' : list(s.Resource);
  // The EKS tag proofs bind the exact substitutions. Elsewhere a direct reference saves inline space.
  const compact = !s.Action.some((action) => action.startsWith("eks:"));
  const conditionValue = (v: readonly string[]) =>
    compact && v.length === 1 && v[0] === "${InstallId}" ? "!Ref InstallId" : list(v);
  const condition =
    s.Condition === undefined
      ? ""
      : `, Condition: {${Object.entries(s.Condition)
          .map(
            ([op, keys]) =>
              `${operatorKey(op)}: {${Object.entries(keys)
                .map(([k, v]) => `"${k}": ${conditionValue(v)}`)
                .join(", ")}}`,
          )
          .join(", ")}}`;
  const sid = shipSid(s) ? `Sid: ${s.Sid}, ` : "";
  return `{${sid}Effect: Allow, Resource: ${resource}, Action: [${s.Action.join(", ")}]${condition}}`;
}

function statementLine(s: GeneratedStatement): string {
  const body = statementBody(s);
  return s.condition === undefined ? ITEM + body : `${ITEM}!If [${s.condition}, ${body}, !Ref AWS::NoValue]`;
}

// Allow approved ARNs to use part of the headroom above the fixed grants' packing budget. Keep 124 characters
// below IAM's limit after sizing every fixed ARN at its maximum and reserving the list statement's frame.
const EKS_NETWORK_POLICY_BUDGET = 6020;

function approvedNetworkCapacity(doc: readonly GeneratedStatement[]): number {
  const network = doc.at(-1);
  if (network?.Sid !== "ApprovedEksNetwork") return 0;
  const frame = JSON.stringify({ Sid: network.Sid, Effect: network.Effect, Action: network.Action, Resource: [] });
  return Math.max(0, EKS_NETWORK_POLICY_BUDGET - docSize(doc.slice(0, -1)) - frame.length);
}

/**
 * The fuse's resource lines: the window's timed Deny (src/install/deploy-window.ts builds its document), created
 * attached to no role with its template deadline in the past. It is not packed from the templates and never joins
 * the generated Allow set; it rides in the same block so both hostings create it with the base-deploy stack.
 */
export function fuseBlockLines(hosting: DeployHosting): string[] {
  const [timed, missing] = fuseDocument(FUSE_TEMPLATE_DEADLINE_S).Statement;
  const at = timed?.Condition.DateGreaterThan["aws:CurrentTime"];
  const lines = [
    "  DeployFusePolicy:",
    "    Type: AWS::IAM::ManagedPolicy",
    "    Properties:",
    `      ManagedPolicyName: ${FUSE_POLICY_NAMES[hosting]}`,
    "      PolicyDocument:",
    '        Version: "2012-10-17"',
    "        Statement:",
    `          - {Sid: FuseTime, Effect: Deny, Action: "*", Resource: "*", Condition: {DateGreaterThan: {"aws:CurrentTime": "${at}"}}}`,
    `          - {Sid: FuseMissing, Effect: Deny, Action: "*", Resource: "*", Condition: {"Null": {"aws:CurrentTime": "${missing?.Condition.Null["aws:CurrentTime"]}"}}}`,
  ];
  return lines;
}

/** The generated block creates only the chosen hosting's documents, attached to no role. */
export function renderBlock(root = ROOT, hosting: DeployHosting = "eks"): string {
  const lines = [BEGIN, BEGIN_2];
  const emitDoc = (logicalId: string, policyName: string, doc: readonly GeneratedStatement[]) => {
    lines.push(
      `  ${logicalId}:`,
      "    Type: AWS::IAM::ManagedPolicy",
      ...(hosting === "eks" && !logicalId.includes("Defend")
        ? [`    Metadata: {ApprovedNetworkCapacity: ${approvedNetworkCapacity(doc)}}`]
        : []),
      "    Properties:",
      `      ManagedPolicyName: ${policyName}`,
      "      PolicyDocument:",
      '        Version: "2012-10-17"',
      "        Statement:",
    );
    for (const statement of doc) {
      if (statement.Sid === "OwnCloudMapChanges")
        lines.push("          # The removal path handles failed creates whose namespace has no install tag.");
      if (statement.Sid === "PrivateNamespaceZone")
        lines.push("          # Route 53 reports us-east-1 in the only supported partition, aws.");
      lines.push(statementLine(statement));
    }
  };
  deployDocuments(root, hosting).forEach((doc, i) => {
    const n = i + 1;
    emitDoc(`DeployPolicy${n}`, `Wardensec-Deploy-${hosting === "ecs" ? "Ecs-" : ""}${n}`, doc);
  });
  defendDeployDocuments(root, hosting).forEach((doc, i) => {
    const n = i + 1;
    emitDoc(`DeployPolicyDefend${n}`, `Wardensec-Deploy-${hosting === "ecs" ? "Ecs-" : ""}Defend-${n}`, doc);
  });
  lines.push(...fuseBlockLines(hosting));
  lines.push(END);
  return lines.join("\n");
}

/** The template text with its block replaced; the block must already be there exactly once. */
export function withBlock(text: string, block: string): string {
  const at = text.indexOf(`${BEGIN}\n`);
  const end = text.indexOf(END);
  if (at < 0 || end < at || text.indexOf(BEGIN, at + 1) >= 0) {
    throw new DeployPolicyError(`${DEPLOY_POLICY_FILE}: no single generated block`);
  }
  return text.slice(0, at) + block + text.slice(end + END.length);
}

/** An inline template's size issue: its shipped bytes over CloudFormation's TemplateBody limit. */
export function inlineIssues(file: string, bytes: Uint8Array): string[] {
  const shipped = shippedTemplate(bytes).byteLength;
  if (file.endsWith("/wardensec-base.yaml") && shipped > 43_008)
    return [`${file}: ships at ${shipped} bytes > 43008, the base template limit`];
  return shipped > INLINE_TEMPLATE_MAX
    ? [`${file}: ships at ${shipped} bytes > ${INLINE_TEMPLATE_MAX}, CloudFormation's TemplateBody limit`]
    : [];
}

/**
 * check:iam's issues: the deploy policies' template holds the block this generator renders, the base holds none, each
 * inline template ships under the TemplateBody limit, and every released template is accounted.
 */
export function deployPolicyIssues(root = ROOT): string[] {
  const issues: string[] = [];
  for (const hosting of ["eks", "ecs"] as const) {
    const file = DEPLOY_POLICY_FILES[hosting];
    try {
      const text = readFileSync(resolve(root, file), "utf8");
      if (withBlock(text, renderBlock(root, hosting)) !== text) {
        issues.push(`${file}: the deploy role's policy differs from tools/deploy-policy.ts; run it with --write`);
      }
    } catch (e) {
      issues.push(e instanceof Error ? e.message : String(e));
    }
  }
  if (readFileSync(resolve(root, BASE_FILE), "utf8").includes(BEGIN)) {
    issues.push(`${BASE_FILE}: holds a generated block; the deploy policies live in ${DEPLOY_POLICY_FILE}`);
  }
  // The bootstrap tree creates both from their shipped bytes as a TemplateBody, before any bucket exists to launch
  // them from.
  for (const f of INLINE_FILES) issues.push(...inlineIssues(f, readFileSync(resolve(root, f))));
  for (const f of RELEASE_FILES_V2.filter((n) => n.endsWith(".yaml"))) {
    const under = (DEPLOY_TEMPLATES as readonly string[]).includes(f);
    if (under === (NOT_UNDER_DEPLOY[f] !== undefined)) {
      issues.push(`${f}: name it in exactly one of DEPLOY_TEMPLATES and NOT_UNDER_DEPLOY (tools/deploy-policy.ts)`);
    }
  }
  return issues;
}

export function main(argv: readonly string[], out: (s: string) => void): number {
  if (argv.includes("--write")) {
    for (const hosting of ["eks", "ecs"] as const) {
      const path = resolve(ROOT, DEPLOY_POLICY_FILES[hosting]);
      writeFileSync(path, withBlock(readFileSync(path, "utf8"), renderBlock(ROOT, hosting)));
    }
  }
  const issues = deployPolicyIssues();
  for (const i of issues) out(`FAIL ${i}\n`);
  return issues.length === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
