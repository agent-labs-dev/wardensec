import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  DEFEND_DEPLOY_POLICY_NAMES,
  DEPLOY_POLICY_COUNT,
  DEPLOY_POLICY_NAMES,
  deployPolicyArns,
  ECS_DEFEND_DEPLOY_POLICY_NAMES,
  ECS_DEPLOY_POLICY_COUNT,
  FUSE_POLICY_NAMES,
  FUSE_TEMPLATE_DEADLINE_S,
  fuseDocumentText,
  hostingPolicyArns,
  parseFuseDocument,
} from "../src/install/deploy-window.js";
import { RELEASE_FILES_V2 } from "../src/release/files.js";
import { SEAL_CHANGES } from "../src/setup/bootstrap/index.js";
import { releaseHosting } from "./acts/index.js";
import { type CfnObject, type CfnValue, parseTemplate } from "./cfn.js";
import {
  HANDLER_CALLS,
  HOSTNAME_FORMS,
  ID_SERVICES,
  ID_TYPES,
  INSTALL_TAG,
  idTypesUsed,
  loadResourceSchemas,
  NAMED,
  referredResource,
  serviceOf,
  TAG_CALLS,
  tagged,
  tagPath,
  tagsOnCreate,
} from "./deploy-pins.js";
import {
  BASE_FILE,
  BEGIN,
  DEPLOY_POLICY_FILE,
  DEPLOY_POLICY_FILES,
  DEPLOY_TEMPLATES,
  type DeployHosting,
  DeployPolicyError,
  type DeployResource,
  deployDocuments,
  deployPins,
  deployPolicyIssues,
  deployResources,
  EXACT_READS,
  type Handlers,
  INLINE_FILES,
  inlineIssues,
  loadDeployTemplates,
  loadExclusions,
  loadHandlers,
  loadServiceReference,
  NEVER_FROM_HANDLERS,
  NOT_IAM_ACTIONS,
  NOT_UNDER_DEPLOY,
  neededActions,
  PASSED_ROLE_PROPERTIES,
  PASSED_TO_SERVICE,
  passedRoles,
  pinOf,
  ROOT,
  readVerb,
  referenceAction,
  renderBlock,
  SERVICE_PINS,
  SERVICE_REFERENCE_FILE,
  typeActions,
  valuesAt,
  WITHHELD,
  withBlock,
  withholdHolds,
} from "./deploy-policy.js";
import { CREATE_TAG_TIMING, SYSTEM_REQUEST_TAG_ACTIONS } from "./deploy-tag-timing.js";
import { BASE_MAP, INSTALL_VALUES, loadOrgJson, placeholderDoc, sizedTemplateDocs } from "./policy-docs.js";
import { asList, evaluate, glob, globsOverlap, type Policy, type Request } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

// Wardensec-Deploy carries the grants its stacks need, generated from the released templates, inside its
// boundary, and nothing they do not need.

const ACCOUNT = "000000000000";
const INSTALL = "abcdefgh";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;

import { LONGEST_REGION } from "./proof-sizes.js";

const templates = loadDeployTemplates();
/** The base and its deploy-policy template: the administrator's own stacks, which hold the role and its documents. */
const baseTemplates: ReadonlyMap<string, CfnObject> = new Map(
  ["wardensec-base.yaml", "wardensec-base-deploy.yaml"].map((f) => [
    f,
    parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation", f), "utf8")),
  ]),
);
const handlers = loadHandlers();
const rendered = sizedTemplateDocs({ ...INSTALL_VALUES, REGION: "us-east-1" });
const boundary = rendered.find((d) => d.template === "base" && d.logicalId === "DeployBoundary")?.doc as Policy;
const baseResources = baseTemplates.get("wardensec-base.yaml")?.Resources as Record<string, CfnObject>;
const boundaryProperties = baseResources.DeployBoundary?.Properties as CfnObject | undefined;
const rawDeployBoundary = boundaryProperties?.PolicyDocument as CfnValue;
const renderEcsBoundary = (region: string): Policy =>
  renderJson(
    placeholderDoc(rawDeployBoundary, { ...BASE_MAP, conditions: { ...BASE_MAP.conditions, IsEks: false } }),
    { ...INSTALL_VALUES, REGION: region },
    { strict: true },
  ) as Policy;
const ecsBoundary = renderEcsBoundary("us-east-1");
// The generated Allow grants; each base-deploy template also carries the window fuse, a timed Deny that is not a
// grant and is held to its own tests below.
const grants = rendered.filter((d) => d.template === "base-deploy" && d.logicalId !== "DeployFusePolicy");
const ecsGrants = rendered.filter(
  (d) => d.template === "base-deploy-ecs" && d.logicalId !== "DeployFusePolicy" && d.logicalId !== "EcsPreviewBoundary",
);
const hostings = [
  ["eks", grants, boundary],
  ["ecs", ecsGrants, ecsBoundary],
] as const;
const docOf = (docs: typeof grants): Policy => ({
  Version: "2012-10-17",
  Statement: docs.flatMap((d) => (d.doc as Policy).Statement),
});
const policyWrites = [
  "iam:CreatePolicy",
  "iam:CreatePolicyVersion",
  "iam:DeletePolicy",
  "iam:DeletePolicyVersion",
  "iam:SetDefaultPolicyVersion",
] as const;

function boundaryArns(policy: Policy, sid: string, operator: "ArnNotEqualsIfExists" | "ArnNotLikeIfExists"): string[] {
  const statement = policy.Statement.find((s) => s.Sid === sid);
  const arns = asList(statement?.Condition?.[operator]?.["iam:PermissionsBoundary"]);
  expect(arns.length, sid).toBeGreaterThan(0);
  return arns;
}

const orgGuard = renderJson(loadOrgJson("scp"), INSTALL_VALUES, { strict: true }) as Policy;

describe("accepted permissions boundaries stay outside Deploy's policy writes", () => {
  it.each([
    ["EKS DeployBoundary", boundary, "WardensecRolesCarryABoundary", "ArnNotEqualsIfExists"],
    ["ECS DeployBoundary", ecsBoundary, "WardensecRolesCarryABoundary", "ArnNotEqualsIfExists"],
    ["organization SCP", orgGuard, "RequireBoundary", "ArnNotLikeIfExists"],
  ] as const)("holds for the %s allowlist", (_name, policy, sid, operator) => {
    const accepted = boundaryArns(policy, sid, operator);
    for (const { doc, logicalId } of [...grants, ...ecsGrants]) {
      for (const statement of (doc as Policy).Statement) {
        if (statement.Effect !== "Allow") continue;
        for (const action of policyWrites) {
          const grantsAction =
            asList(statement.Action).some((pattern) => glob(pattern, action, true)) ||
            (statement.NotAction !== undefined &&
              !asList(statement.NotAction).some((pattern) => glob(pattern, action, true)));
          if (!grantsAction) continue;
          expect(statement.NotResource, `${logicalId} ${statement.Sid} ${action}`).toBeUndefined();
          for (const arn of accepted) {
            expect(
              asList(statement.Resource).some((pattern) => globsOverlap(pattern, arn)),
              `${logicalId} ${statement.Sid} ${action} overlaps ${arn}`,
            ).toBe(false);
          }
        }
      }
    }
  });
});

const identity: Policy = {
  Version: "2012-10-17",
  Statement: [
    ...new Map(
      [...grants, ...ecsGrants].flatMap((d) => (d.doc as Policy).Statement).map((s) => [JSON.stringify(s), s]),
    ).values(),
  ],
};
const NOBODY: Policy = { Version: "2012-10-17", Statement: [] };
/** Every IAM write that could change what an administrator's pod role is, may do, or may become. */
const POD_ROLE_WRITES = [
  "iam:UpdateAssumeRolePolicy",
  "iam:PutRolePolicy",
  "iam:DeleteRolePolicy",
  "iam:AttachRolePolicy",
  "iam:DetachRolePolicy",
  "iam:PutRolePermissionsBoundary",
  "iam:DeleteRolePermissionsBoundary",
  "iam:TagRole",
  "iam:UntagRole",
  "iam:UpdateRole",
  "iam:DeleteRole",
  "iam:CreateRole",
];
const POD_BOUNDARY_WRITES = [
  "iam:CreatePolicyVersion",
  "iam:SetDefaultPolicyVersion",
  "iam:DeletePolicyVersion",
  "iam:DeletePolicy",
  "iam:TagPolicy",
  "iam:UntagPolicy",
];

/** Identity policy and boundary together, as IAM evaluates a role's own request. */
type Context = Record<string, string | readonly string[]>;

function roleAllows(
  action: string,
  resource: string,
  context: Context = {},
  policy = identity,
  ceiling = boundary,
): boolean {
  const req: Request = {
    principal: ROLE,
    action,
    resource,
    context: { "aws:RequestedRegion": "us-east-1", ...context },
  };
  return (
    evaluate(NOBODY, policy, req, ACCOUNT).verdict === "allow" &&
    evaluate(NOBODY, ceiling, req, ACCOUNT).verdict === "allow"
  );
}

const isObj = (v: CfnValue | undefined): v is CfnObject => v !== null && typeof v === "object" && !Array.isArray(v);
const stackOf = (file: string): string => file.replace(/\.yaml$/, "");
const cloudFormationTags = (stack: string, logicalId: string): Record<string, string> => ({
  "aws:cloudformation:logical-id": logicalId,
  "aws:cloudformation:stack-id": `arn:aws:cloudformation:us-east-1:${ACCOUNT}:stack/${stack}/01234567-0123-0123-0123-0123456789ab`,
  "aws:cloudformation:stack-name": stack,
});

/** A template value as a stack with representative parameters would hold it; null when it cannot be named. */
function value(v: CfnValue | undefined, file: string, deployRegion?: string): string | null {
  const t = templates.get(file) as CfnObject;
  const params = (isObj(t.Parameters) ? t.Parameters : {}) as Record<string, CfnObject>;
  const named: Record<string, string> = {
    "AWS::AccountId": ACCOUNT,
    "AWS::Partition": "aws",
    "AWS::Region": deployRegion ?? (file === "wardensec-defend.yaml" ? String(INSTALL_VALUES.REGION) : "us-east-1"),
    "AWS::StackName": stackOf(file),
    InstallId: INSTALL,
    EdgeGeneration: "1",
    HubAccountId: ACCOUNT,
    HubRegion: deployRegion ?? "us-east-1",
    FenceWriterSignedKey: `member-code/${"a".repeat(64)}`,
    TrailLogGroupName: "/trail/approved",
    ClusterAuditLogGroup: "/aws/eks/reference-cluster/cluster",
    ReleaseBucket: `wardensec-release-${ACCOUNT}-${INSTALL}`,
    SignedCodeBucket: `wardensec-signed-${ACCOUNT}-${INSTALL}`,
    SignerSignedKey: `signed/wardensec-signer/${"a".repeat(64)}/example.zip`,
    VerifierSignedKey: `code/${"a".repeat(64)}`,
  };
  const ref = (n: string): string | null =>
    named[n] ??
    (typeof params[n]?.Default === "string" && params[n]?.Default !== "" ? String(params[n]?.Default) : null);
  if (typeof v === "string") return v;
  if (!isObj(v)) return null;
  if (typeof v.Ref === "string") return ref(v.Ref);
  if (typeof v["Fn::Sub"] === "string") {
    const names = [...v["Fn::Sub"].matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1] as string);
    if (names.some((n) => ref(n) === null)) return null;
    return v["Fn::Sub"].replace(/\$\{([^}]+)\}/g, (_m, n: string) => ref(n) as string);
  }
  if (Array.isArray(v["Fn::If"])) return value(v["Fn::If"][1] as CfnValue, file, deployRegion);
  return null;
}

it("resolves the fence writer object in the hub account and Region", () => {
  const file = "wardensec-member-defend.yaml";
  const code = resourceProps(file, "FenceWriterFunction").Code;
  if (!isObj(code)) throw new Error("missing fence writer code");
  expect(value(code.S3Bucket, file, "eu-central-1")).toBe(`wardensec-templates-${ACCOUNT}-eu-central-1-${INSTALL}`);
  expect(value(code.S3Key, file)).toBe(`member-code/${"a".repeat(64)}`);
});

function resourceProps(file: string, logicalId: string): CfnObject {
  const t = templates.get(file) as CfnObject;
  const r = (t.Resources as Record<string, CfnObject>)[logicalId] as CfnObject;
  return (isObj(r.Properties) ? r.Properties : {}) as CfnObject;
}

function bucketName(file: string, logicalId: string): string {
  const named = value(resourceProps(file, logicalId).BucketName, file);
  // CloudFormation names an unnamed bucket after its stack and logical id.
  return named ?? `${stackOf(file)}-${logicalId.toLowerCase()}-1a2b3c4d5e6f`;
}

/** The ARN an action of one resource's handler acts on, for the actions the policy scopes; "*" scope otherwise. */
function arnFor(action: string, r: ReturnType<typeof deployResources>[number]): string[] {
  const p = isObj(r.resource.Properties) ? r.resource.Properties : {};
  if (r.type === "AWS::Cognito::UserPoolUser" && action.startsWith("cognito-idp:"))
    return [`arn:aws:cognito-idp:us-east-1:${ACCOUNT}:userpool/us-east-1_${INSTALL_VALUES.POOL_SUFFIX}`];
  if (r.type === "AWS::WAFv2::WebACLAssociation" && action === "wafv2:AssociateWebACL")
    return [`arn:aws:wafv2:us-east-1:${ACCOUNT}:regional/webacl/wardensec-edge/${INSTALL_VALUES.UUID}`];
  const iam = `arn:aws:iam::${ACCOUNT}`;
  const roleName = (id: string): string =>
    value(resourceProps(r.file, id).RoleName, r.file) ?? `${stackOf(r.file)}-${id}-ABC`;
  // An IAM ARN carries the resource's path (IAM identifiers: arn:aws:iam::<account>:policy/<path><name>).
  const path = (id: string): string => {
    const v = value(resourceProps(r.file, id).Path, r.file);
    return v === null || v === "" ? "/" : v;
  };
  if (action.startsWith("iam:") && r.type === "AWS::IAM::Role")
    return [`${iam}:role${path(r.logicalId)}${roleName(r.logicalId)}`];
  if (action.startsWith("iam:") && r.type === "AWS::IAM::ManagedPolicy") {
    if (/Role/.test(action)) {
      return valuesAt(r.resource, "Roles").flatMap((x) => {
        const v = x as CfnValue;
        if (isObj(v) && typeof v.Ref === "string" && v.Ref !== "DeployRole") return [`${iam}:role/${roleName(v.Ref)}`];
        if (isObj(v) && v.Ref === "DeployRole") return [ROLE];
        const lit = value(v, r.file);
        return lit === null ? [] : [`${iam}:role/${lit}`];
      });
    }
    return [`${iam}:policy${path(r.logicalId)}${value(p.ManagedPolicyName, r.file)}`];
  }
  if (action === "servicediscovery:CreateService") {
    const cloudMap = `arn:aws:servicediscovery:us-east-1:${ACCOUNT}`;
    return [`${cloudMap}:namespace/ns-id`, `${cloudMap}:service/srv-id`];
  }
  if (
    ["route53:CreateHostedZone", "servicediscovery:CreatePrivateDnsNamespace", "signer:PutSigningProfile"].includes(
      action,
    )
  )
    return ["*"];
  if (action.startsWith("iam:") && r.type === "AWS::IAM::OIDCProvider") {
    return [`${iam}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/0123456789ABCDEF`];
  }
  if (action === "iam:CreateServiceLinkedRole") {
    const services: Readonly<Record<string, string>> = {
      "AWS::AccessAnalyzer::Analyzer": "access-analyzer",
      "AWS::ECS::Cluster": "ecs",
      "AWS::EKS::Nodegroup": "eks-nodegroup",
      "AWS::ElasticLoadBalancingV2::LoadBalancer": "elasticloadbalancing",
    };
    const service = services[r.type];
    if (!service) throw new Error(`${r.type}: service-linked role request needs a service name`);
    return [`${iam}:role/aws-service-role/${service}.amazonaws.com/AWSServiceRole`];
  }
  if (action === "s3:GetObject" || action === "s3:GetObjectVersion") {
    const code = isObj(p.Code) ? p.Code : {};
    return [`arn:aws:s3:::${value(code.S3Bucket, r.file, "us-east-1")}/${value(code.S3Key, r.file) ?? "code.zip"}`];
  }
  if (action.startsWith("s3:") && r.type === "AWS::S3::Bucket")
    return [`arn:aws:s3:::${bucketName(r.file, r.logicalId)}`];
  if (action.startsWith("s3:") && r.type === "AWS::S3::BucketPolicy") {
    const b = p.Bucket;
    const name =
      isObj(b) && typeof b.Ref === "string" && isObj(resourcePropsOrNull(r.file, b.Ref))
        ? bucketName(r.file, b.Ref)
        : value(b, r.file);
    return [`arn:aws:s3:::${name}`];
  }
  if (action.startsWith("secretsmanager:") && r.type === "AWS::SecretsManager::Secret") {
    return [`arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:${value(p.Name, r.file)}-AbCdEf`];
  }
  if (action.startsWith("secretsmanager:") && r.type === "AWS::SecretsManager::ResourcePolicy") {
    return [`arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:wardensec/${INSTALL}/scanner-AbCdEf`];
  }
  // Only groups configured with this property call the protection API.
  if (action === "logs:PutLogGroupDeletionProtection" && p.DeletionProtectionEnabled === undefined) return [];
  const pinned = pinnedArn(action, r);
  if (pinned !== null) return [pinned];
  return [`arn:aws:${action.slice(0, action.indexOf(":"))}:us-east-1:${ACCOUNT}:any/thing`];
}

/** A property naming another resource of the template (Ref) or a literal, as the name that resource carries. */
function nameOf(v: CfnValue | undefined, file: string, key: string): string | null {
  if (isObj(v) && typeof v.Ref === "string") {
    const target = resourcePropsOrNull(file, v.Ref);
    if (target === null) return value(v, file);
    const props = resourceProps(file, v.Ref);
    // a Lambda alias's Ref is its function's name and the alias's.
    if ((target as CfnObject).Type === "AWS::Lambda::Alias")
      return `${nameOf(props.FunctionName, file, "FunctionName")}:${value(props.Name, file)}`;
    return value(props[key], file);
  }
  return value(v, file);
}

/**
 * The ARN a write of a pinned service acts on, from the resource's own name (AWS's service reference formats), or null
 * for an action or resource type the pins do not cover: those are asked on a placeholder, which only "*" admits.
 */
function pinnedArn(action: string, r: ReturnType<typeof deployResources>[number]): string | null {
  const svc = action.slice(0, action.indexOf(":"));
  const p = (isObj(r.resource.Properties) ? r.resource.Properties : {}) as CfnObject;
  const at = (rest: string) => `arn:aws:${svc}:us-east-1:${ACCOUNT}:${rest}`;
  const fn = (v: CfnValue | undefined) => nameOf(v, r.file, "FunctionName");
  switch (`${svc} ${r.type}`) {
    case "acm AWS::CertificateManager::Certificate":
      return at("certificate/id");
    case "signer AWS::Signer::SigningProfile":
      return at("/signing-profiles/id");
    case "route53resolver AWS::Route53Resolver::ResolverQueryLoggingConfig":
    case "route53resolver AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation":
      return at("resolver-query-log-config/rqlc-id");
    case "servicediscovery AWS::ServiceDiscovery::PrivateDnsNamespace":
      return at("namespace/ns-id");
    case "servicediscovery AWS::ServiceDiscovery::Service":
      return at("service/srv-id");
    case "access-analyzer AWS::AccessAnalyzer::Analyzer":
      return at(`analyzer/${value(p.AnalyzerName, r.file)}`);
    case "ecs AWS::ECS::Cluster":
      return at(`cluster/${value(p.ClusterName, r.file)}`);
    case "ecs AWS::ECS::Service":
      return at(`service/wardensec/${value(p.ServiceName, r.file)}`);
    case "ecs AWS::ECS::TaskDefinition":
      return at(`task-definition/${value(p.Family, r.file)}:1`);
    case "cloudwatch AWS::CloudWatch::Alarm":
      return at(`alarm:${value(p.AlarmName, r.file)}`);
    case "cloudwatch AWS::CloudWatch::Dashboard":
      return `arn:aws:cloudwatch::${ACCOUNT}:dashboard/${value(p.DashboardName, r.file)}`;
    case "ecr AWS::ECR::Repository":
      return at(`repository/${value(p.RepositoryName, r.file)}`);
    case "lambda AWS::Lambda::CodeSigningConfig":
      return at("code-signing-config:csc-id");
    case "lambda AWS::Lambda::Function":
      return at(`function:${value(p.FunctionName, r.file)}`);
    case "lambda AWS::Lambda::Alias":
    case "lambda AWS::Lambda::Version":
    case "lambda AWS::Lambda::Permission":
      return at(`function:${fn(p.FunctionName)}`);
    // an asynchronous delivery config is set on the qualified function (the orders function's live alias).
    case "lambda AWS::Lambda::EventInvokeConfig":
      return at(`function:${fn(p.FunctionName)}:${value(p.Qualifier, r.file)}`);
    case "logs AWS::Logs::LogGroup":
      return at(`log-group:${value(p.LogGroupName, r.file)}:*`);
    case "logs AWS::Logs::MetricFilter":
      return at(`log-group:${nameOf(p.LogGroupName, r.file, "LogGroupName") ?? "trail-group"}:*`);
    case "events AWS::Events::Rule": {
      const bus = p.EventBusName === undefined ? null : nameOf(p.EventBusName, r.file, "Name");
      return at(`rule/${bus === null ? "" : `${bus}/`}${value(p.Name, r.file)}`);
    }
    case "events AWS::Events::EventBus":
      return at(`event-bus/${value(p.Name, r.file)}`);
    case "sns AWS::SNS::Topic":
      return at(`${value(p.TopicName, r.file)}`);
    case "sns AWS::SNS::Subscription":
      return at(`${nameOf(p.TopicArn, r.file, "TopicName")}`);
    case "sns AWS::SNS::TopicPolicy":
      return at(`${nameOf(valuesAt(r.resource, "Topics[]")[0], r.file, "TopicName")}`);
    case "sqs AWS::SQS::Queue":
      return at(`${value(p.QueueName, r.file)}`);
    case "sqs AWS::SQS::QueuePolicy":
      return at(`${nameOf(valuesAt(r.resource, "Queues[]")[0], r.file, "QueueName")}`);
    case "scheduler AWS::Scheduler::Schedule":
      return at(`schedule/${nameOf(p.GroupName, r.file, "Name") ?? "default"}/${value(p.Name, r.file)}`);
    case "scheduler AWS::Scheduler::ScheduleGroup":
      // deleting a group deletes the schedules in it, each by its own ARN.
      return action === "scheduler:DeleteSchedule"
        ? at(`schedule/${value(p.Name, r.file)}/a-schedule`)
        : at(`schedule-group/${value(p.Name, r.file)}`);
    default:
      return null;
  }
}

function resourcePropsOrNull(file: string, id: string): CfnObject | null {
  const t = templates.get(file) as CfnObject;
  const r = (t.Resources as Record<string, CfnObject>)[id];
  return r === undefined ? null : (r as CfnObject);
}

/** The context a create carries that the boundary's conditions read. */
const contextFor = (action: string): Record<string, string> =>
  action === "iam:CreateRole" || action === "iam:PutRolePermissionsBoundary"
    ? { "iam:PermissionsBoundary": `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Boundary-Gate` }
    : {};

/** A managed policy's ARN, path included, as a template names it: a Ref to its own policy, or a Sub. */
function policyArn(v: CfnValue, file: string): string | null {
  if (isObj(v) && typeof v.Ref === "string") {
    const id = v.Ref;
    const props = resourcePropsOrNull(file, id);
    if (props === null || (props as CfnObject).Type !== "AWS::IAM::ManagedPolicy") return null;
    const p = resourceProps(file, id);
    const path = value(p.Path, file) ?? "/";
    return `arn:aws:iam::${ACCOUNT}:policy${path === "" ? "/" : path}${value(p.ManagedPolicyName, file)}`;
  }
  return value(v, file);
}

/**
 * Every context one handler action of one resource carries: a role's create names its boundary, and each attach or
 * detach names the policy (a role's ManagedPolicyArns, or a managed policy's own ARN for each role it lists).
 */
function contextsFor(
  action: string,
  resource: string,
  r: DeployResource,
  phase: "create" | "update" | "delete",
): Context[] {
  if (action === "iam:CreateServiceLinkedRole") {
    const service = /:role\/aws-service-role\/([^/]+)\//.exec(resource)?.[1];
    return service === undefined ? [] : [{ "iam:AWSServiceName": service }];
  }
  if (action === "route53:CreateHostedZone" && r.type === "AWS::ServiceDiscovery::PrivateDnsNamespace") {
    return [
      {
        "aws:CalledVia": ["servicediscovery.amazonaws.com"],
        "aws:RequestedRegion": "us-east-1",
      },
    ];
  }
  if (phase === "update" && r.type === "AWS::ServiceDiscovery::PrivateDnsNamespace") {
    const owned = resourceTags({ [INSTALL_TAG]: INSTALL });
    if (action === "servicediscovery:TagResource")
      return [{ ...owned, ...requestTags({ "managed-by": "cloudformation" }) }];
    if (action === "servicediscovery:UntagResource") return [{ ...owned, "aws:TagKeys": ["managed-by"] }];
  }
  const p = (isObj(r.resource.Properties) ? r.resource.Properties : {}) as CfnObject;
  if (action === "lambda:PutFunctionCodeSigningConfig" && p.CodeSigningConfigArn === undefined) return [];
  if (
    ["iam:CreateRole", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy"].includes(action) &&
    r.type === "AWS::IAM::Role"
  ) {
    if (action === "iam:PutRolePolicy" && valuesAt(r.resource, "Policies[]").length === 0) return [];
    if (p.PermissionsBoundary === undefined) return [{}];
    const b = policyArn(p.PermissionsBoundary as CfnValue, r.file);
    return [{ "iam:PermissionsBoundary": b as string }];
  }
  if (action === "iam:AttachRolePolicy" || action === "iam:DetachRolePolicy") {
    const arns =
      r.type === "AWS::IAM::Role"
        ? valuesAt(r.resource, "ManagedPolicyArns[]").map((v) => policyArn(v, r.file))
        : r.type === "AWS::IAM::ManagedPolicy"
          ? [policyArn({ Ref: r.logicalId }, r.file)]
          : [];
    // A resource that attaches nothing makes no attach or detach call.
    return arns.map((a) => ({
      "iam:PolicyARN": a as string,
      ...(action !== "iam:AttachRolePolicy"
        ? {}
        : {
            "iam:PermissionsBoundary":
              policyArn(p.PermissionsBoundary as CfnValue, r.file) ??
              (contextFor("iam:CreateRole")["iam:PermissionsBoundary"] as string),
          }),
    }));
  }
  if (
    ["acm", "signer", "servicediscovery"].includes(serviceOf(action)) ||
    (serviceOf(action) === "lambda" && ["AWS::Lambda::CodeSigningConfig", "AWS::Lambda::Function"].includes(r.type))
  ) {
    const declaredTags = (resource: CfnObject) =>
      Object.fromEntries(
        valuesAt(resource, "Tags[]").flatMap((tag) => {
          if (!isObj(tag) || typeof tag.Key !== "string") return [];
          const rendered = value(tag.Value, r.file);
          return rendered === null ? [] : [[tag.Key, rendered]];
        }),
      );
    const held = declaredTags(r.resource);
    const removesTags = [
      "signer:UntagResource",
      "lambda:UntagResource",
      "acm:RemoveTagsFromCertificate",
      "servicediscovery:UntagResource",
    ].includes(action);
    if (removesTags) return [{ ...resourceTags(held), "aws:TagKeys": ["product"] }];
    // A create whose tags come in a later call carries none; the certificate's request names its hostnames instead.
    if (CREATE_TAG_TIMING[action]?.when === "after")
      return [
        {
          "acm:DomainNames": [
            ...valuesAt(r.resource, "DomainName"),
            ...valuesAt(r.resource, "SubjectAlternativeNames[]"),
          ]
            .map((v) => resolved(v, r.file))
            .filter((v): v is string => v !== null),
          "acm:ValidationMethod": String(p.ValidationMethod),
        },
      ];
    const request = {
      ...(serviceOf(action) === "servicediscovery" ? { product: "wardensec" } : {}),
      ...held,
      ...cloudFormationTags(stackOf(r.file), r.logicalId),
    };
    // The tag call right after an untagged create finds a certificate with no tags yet. As the live call shows, its
    // aws:TagKeys lists CloudFormation's aws:* keys while aws:RequestTag carries none of them.
    if (action === "acm:AddTagsToCertificate" && phase === "create")
      return [
        {
          ...requestTags(Object.fromEntries(Object.entries(request).filter(([k]) => !k.startsWith("aws:")))),
          "aws:TagKeys": Object.keys(request),
        },
      ];
    if (action === "servicediscovery:CreateService") {
      const parent =
        resource.includes(":namespace/") && isObj(p.NamespaceId) && typeof p.NamespaceId.Ref === "string"
          ? resourcePropsOrNull(r.file, p.NamespaceId.Ref)
          : null;
      return [{ ...resourceTags(parent === null ? {} : declaredTags(parent)), ...requestTags(request) }];
    }
    return [{ ...resourceTags(held), ...requestTags(request) }];
  }
  if (serviceOf(action) === "route53resolver") {
    return [
      {
        ...resourceTags({ [INSTALL_TAG]: INSTALL }),
        ...requestTags({ [INSTALL_TAG]: INSTALL }),
        ...(action === "route53resolver:UntagResource" ? { "aws:TagKeys": ["product"] } : {}),
      },
    ];
  }
  // Secrets Manager asks KMS with the caller's permissions, as itself.
  if ((action === "kms:Decrypt" || action === "kms:GenerateDataKey") && r.type === "AWS::SecretsManager::Secret")
    return [{ "kms:ViaService": "secretsmanager.us-east-1.amazonaws.com" }];
  // A role with no inline policy makes no inline-policy call.
  if ((action === "iam:PutRolePolicy" || action === "iam:DeleteRolePolicy") && r.type === "AWS::IAM::Role")
    return valuesAt(r.resource, "Policies[]").length === 0 ? [] : [{}];
  return [contextFor(action)];
}

// ---- handler-shaped requests on the generated-id services ---------------------------------------------------------

const reference = loadServiceReference();
const schemas = loadResourceSchemas(ROOT);
const pins = deployPins();
const OTHER_INSTALL = "zzzzzzzz";
// The gate sets these on CREATE. CloudFormation retains the stack tags on UPDATE.
const gateTags = { [INSTALL_TAG]: INSTALL, "wardensec:release": "a".repeat(64) };
const ZONE = "example.com";
/** The values a stack is given that the templates name by parameter and that carry no default. */
const PARAMS: Record<string, string> = {
  ClusterName: "reference-cluster",
  NodeGroupName: "wardensec",
  ConsoleHostname: `console.${ZONE}`,
  SigningHostname: `sign.${ZONE}`,
};
const CUSTOMER = "c0ffee0c0ffee0c0f";

/** A one-request check: the action, the ARN it names, the request context. */
interface Check {
  readonly action: string;
  readonly resource: string;
  readonly context: Context;
  readonly what: string;
}

const resolved = (v: CfnValue | undefined, file: string): string | null => {
  if (isObj(v) && typeof v.Ref === "string" && PARAMS[v.Ref] !== undefined) return PARAMS[v.Ref] as string;
  return value(v, file);
};

/** A resource's own tags as the template gives them, values resolved; unresolvable values are left out. */
function tagsOf(r: DeployResource, spec?: string): Record<string, string> {
  const out: Record<string, string> = {};
  const lists =
    r.type === "AWS::EC2::LaunchTemplate"
      ? valuesAt(r.resource, spec === undefined ? "TagSpecifications[]" : "LaunchTemplateData.TagSpecifications[]")
          .filter((x) => isObj(x) && x.ResourceType === (spec ?? "launch-template"))
          .map((x) => (x as CfnObject).Tags as CfnValue)
      : tagged(r.type, schemas)
        ? valuesAt(r.resource, tagPath(r.type, schemas) as string)
        : [];
  for (const tags of lists) {
    if (Array.isArray(tags)) {
      for (const t of tags) {
        const v = isObj(t) ? resolved(t.Value as CfnValue, r.file) : null;
        if (isObj(t) && typeof t.Key === "string" && v !== null) out[t.Key] = v;
      }
    } else if (isObj(tags)) {
      for (const [k, x] of Object.entries(tags)) {
        const v = resolved(x as CfnValue, r.file);
        if (v !== null) out[k] = v;
      }
    }
  }
  // CloudFormation puts its reserved stack tags on every EKS object a stack makes, in the create request too.
  if (r.type.startsWith("AWS::EKS::") && spec === undefined) {
    const stack =
      r.file === "wardensec-defend-cluster.yaml" ? `wardensec-defend-cluster-${PARAMS.ClusterName}` : stackOf(r.file);
    Object.assign(out, cloudFormationTags(stack, r.logicalId));
  }
  return out;
}

const requestTags = (tags: Record<string, string>): Context => ({
  ...Object.fromEntries(Object.entries(tags).map(([k, v]) => [`aws:RequestTag/${k}`, v])),
  "aws:TagKeys": Object.keys(tags),
});
const resourceTags = (tags: Record<string, string>): Context =>
  Object.fromEntries(Object.entries(tags).map(([k, v]) => [`aws:ResourceTag/${k}`, v]));
/** A tag request as services outside SYSTEM_REQUEST_TAG_ACTIONS evaluate it: aws:* keys in aws:TagKeys only. */
const liveRequestTags = (tags: Record<string, string>): Context => ({
  ...requestTags(Object.fromEntries(Object.entries(tags).filter(([k]) => !k.startsWith("aws:")))),
  "aws:TagKeys": Object.keys(tags),
});

/** A member stack's own resources receive stack tags. Cross-service calls (for example, the code read)
 * and resources without tag support retain their original context. */
function memberStackContext(r: DeployResource, action: string, context: Context): Context {
  if (!tagged(r.type, schemas) || serviceOf(action) !== r.type.split("::")[1]?.toLowerCase()) return context;
  const tags = { ...tagsOf(r), ...gateTags, ...cloudFormationTags(stackOf(r.file), r.logicalId) };
  // Keep non-tag conditions such as the role boundary. A create cannot rely on existing ownership.
  const other = Object.fromEntries(
    Object.entries(context).filter(([key]) => !/^aws:(RequestTag\/|ResourceTag\/|TagKeys$)/.test(key)),
  );
  if (/:Create/.test(action)) return { ...other, ...liveRequestTags(tags) };
  const held = { ...other, ...resourceTags(tags) };
  if (/:Tag/.test(action)) return { ...held, ...liveRequestTags(tags) };
  if (/:Untag/.test(action)) return { ...held, "aws:TagKeys": ["wardensec:release"] };
  return held;
}

/** An ARN of one reference resource type, its variables filled from `vars` and generated ids elsewhere. */
function arnOf(svc: string, type: string, vars: Record<string, string> = {}): string {
  const format = reference[svc]?.resourceTypes[type]?.arns[0];
  if (format === undefined) throw new Error(`${svc}:${type}: no ARN format`);
  return format
    .replace("${Partition}", "aws")
    .replace("${Region}", "us-east-1")
    .replace("${Account}", ACCOUNT)
    .replace(
      /\$\{([A-Za-z]+)\}/g,
      (_m, k: string) => vars[k] ?? `${type.replace(/\W/g, "").slice(0, 8)}-0123456789abcdef0`,
    );
}

const resourcesIn = (file: string): Record<string, CfnObject> =>
  ((templates.get(file) as CfnObject).Resources ?? {}) as Record<string, CfnObject>;
const byId = (file: string, id: string): DeployResource => ({
  file,
  logicalId: id,
  type: (resourcesIn(file)[id] as CfnObject).Type as string,
  resource: resourcesIn(file)[id] as CfnObject,
});

/** The ARN variables a template resource's own ARN takes: its names, the names of what it sits under. */
function varsOf(r: DeployResource): Record<string, string> {
  const p = (isObj(r.resource.Properties) ? r.resource.Properties : {}) as CfnObject;
  const parent = (path: string): DeployResource | null => {
    const v = valuesAt(r.resource, path)[0];
    const id = v === undefined ? null : referredResource(v, resourcesIn(r.file));
    return id === null ? null : byId(r.file, id);
  };
  const lb = (x: DeployResource | null): string =>
    resolved((x?.resource.Properties as CfnObject)?.Name, r.file) ?? "lb";
  switch (r.type) {
    case "AWS::ElasticLoadBalancingV2::LoadBalancer":
      return { LoadBalancerName: lb(r) };
    case "AWS::ElasticLoadBalancingV2::Listener":
      return { LoadBalancerName: lb(parent("LoadBalancerArn")) };
    case "AWS::ElasticLoadBalancingV2::ListenerRule": {
      const listener = parent("ListenerArn");
      const v = listener === null ? undefined : valuesAt(listener.resource, "LoadBalancerArn")[0];
      const id = v === undefined ? null : referredResource(v, resourcesIn(r.file));
      return { LoadBalancerName: lb(id === null ? null : byId(r.file, id)) };
    }
    case "AWS::ElasticLoadBalancingV2::TargetGroup":
      return { TargetGroupName: resolved(p.Name, r.file) ?? "tg" };
    case "AWS::WAFv2::WebACL":
    case "AWS::WAFv2::IPSet":
      return { Name: resolved(p.Name, r.file) ?? "x", Scope: p.Scope === "CLOUDFRONT" ? "global" : "regional" };
    case "AWS::KMS::Alias":
      return { Alias: (resolved(p.AliasName, r.file) ?? "alias/x").replace(/^alias\//, "") };
    case "AWS::EKS::AccessEntry": {
      const principal = principalOf(r);
      return {
        ClusterName: PARAMS.ClusterName as string,
        IamIdentityType: "role",
        IamIdentityAccountID: principal.split(":")[4] ?? ACCOUNT,
        IamIdentityName: principal.slice(principal.lastIndexOf("/") + 1),
      };
    }
    case "AWS::EKS::Addon":
      return { ClusterName: PARAMS.ClusterName as string, AddonName: resolved(p.AddonName, r.file) ?? "x" };
    case "AWS::EKS::Nodegroup":
      return { ClusterName: PARAMS.ClusterName as string, NodegroupName: resolved(p.NodegroupName, r.file) ?? "x" };
    case "AWS::EKS::PodIdentityAssociation":
      return { ClusterName: PARAMS.ClusterName as string };
    default:
      return {};
  }
}

/** An access entry's principal as the stack would hold it; a break-glass entry names a role of another account. */
function principalOf(r: DeployResource): string {
  const v = valuesAt(r.resource, "PrincipalArn")[0] as CfnValue;
  const id = referredResource(v, resourcesIn(r.file));
  if (id !== null)
    return `arn:aws:iam::${ACCOUNT}:role/${resolved((byId(r.file, id).resource.Properties as CfnObject).RoleName, r.file)}`;
  return resolved(v, r.file) ?? "arn:aws:iam::999988887777:role/breakglass-person";
}

/** The ARN of a template resource of a generated-id type, as its own service names it. */
function ownArn(r: DeployResource): string {
  const id = ID_TYPES[r.type];
  return arnOf(serviceOf(id?.create?.action ?? `${serviceOfType(r.type)}:x`), id?.resource as string, varsOf(r));
}
const serviceOfType = (t: string): string =>
  ({
    EC2: "ec2",
    KMS: "kms",
    EKS: "eks",
    Cognito: "cognito-idp",
    Route53: "route53",
    ElasticLoadBalancingV2: "elasticloadbalancing",
    WAFv2: "wafv2",
  })[t.split("::")[1] as string] as string;

const keysFor = (action: string, type: string): readonly string[] => {
  const a = referenceAction(reference, action);
  return [...(a?.conditions ?? []), ...(a?.resources[type] ?? [])];
};

/** The extra keys a call carries from the template: the access entry's principal and groups, its policies, the log group. */
function extraContexts(action: string, r: DeployResource): Context[] {
  if (action === "eks:CreateAccessEntry") {
    const groups = valuesAt(r.resource, "KubernetesGroups[]").map((g) => String(g));
    return [{ "eks:principalArn": principalOf(r), "eks:kubernetesGroups": groups, "eks:accessEntryType": "STANDARD" }];
  }
  if (action === "eks:AssociateAccessPolicy" || action === "eks:DisassociateAccessPolicy")
    return valuesAt(r.resource, "AccessPolicies[].PolicyArn").map((v) => ({
      "eks:policyArn": resolved(v, r.file) as string,
    }));
  if (action === "wafv2:PutLoggingConfiguration")
    return valuesAt(r.resource, "LogDestinationConfigs[]").map((v) => ({
      "wafv2:LogDestinationResource": resolved(v, r.file) as string,
    }));
  return [{}];
}

/** The record writes one resource's handler makes, with Route 53's record keys. */
function recordChecks(r: DeployResource): Check[] {
  const zone = arnOf("route53", "hostedzone", { Id: "Z0123456789ABCDEFGHIJ" });
  const rec = (type: string, name: string): Check => ({
    action: "route53:ChangeResourceRecordSets",
    resource: zone,
    context: {
      "route53:ChangeResourceRecordSetsRecordTypes": [type],
      "route53:ChangeResourceRecordSetsNormalizedRecordNames": [name],
      "route53:ChangeResourceRecordSetsActions": ["UPSERT"],
    },
    what: `${r.file} ${r.logicalId} ${type} ${name}`,
  });
  if (r.type === "AWS::Route53::RecordSet")
    return [rec(String(valuesAt(r.resource, "Type")[0]), resolved(valuesAt(r.resource, "Name")[0], r.file) as string)];
  if (r.type === "AWS::ServiceDiscovery::PrivateDnsNamespace") return [];
  return valuesAt(r.resource, "DomainValidationOptions[]").map((o, i) =>
    rec("CNAME", `_3639ac514e785e898d2646601fa95${i}d5.${resolved((o as CfnObject).DomainName, r.file)}`),
  );
}

const tagCallOf = (svc: string): { tag: string; untag: string | null } | undefined =>
  (TAG_CALLS as Record<string, { tag: string; untag: string | null }>)[svc];
const CREATE_ACTION: Record<string, string> = {
  ec2: "ec2:CreateAction",
  elasticloadbalancing: "elasticloadbalancing:CreateAction",
};

/**
 * Every request one handler call of one template resource makes, as CloudFormation would send it: a create with the
 * resource's own tags; its tag permission at create (with the create call where the service names it); a change on the
 * resource and on what it sits under, each with the tags it carries; the estate's own resources with none.
 */
const borrowedIds: Readonly<Record<string, string>> = {
  vpc: "vpc-0123456789abcdef0",
  "security-group": "sg-0123456789abcdef0",
  subnet: "subnet-0123456789abcdef0",
  "route-table": "rtb-0123456789abcdef0",
};
function estateArn(svc: string, type: string, hosting?: DeployHosting) {
  const id = borrowedIds[type];
  return svc === "ec2" && hosting !== "ecs" && id
    ? `arn:aws:ec2:us-east-1:${ACCOUNT}:${type}/${id}`
    : arnOf(svc, type, { ClusterName: PARAMS.ClusterName as string });
}
function handlerChecks(
  action: string,
  r: DeployResource,
  phase: "create" | "update" | "delete",
  hosting?: DeployHosting,
): Check[] {
  const svc = serviceOf(action);
  if (action === "route53:ChangeResourceRecordSets") return recordChecks(r);
  const ref = referenceAction(reference, action);
  if (ref === undefined) return [];
  const names = Object.keys(ref.resources);
  const id = ID_TYPES[r.type];
  const own = id?.resource !== undefined && serviceOfType(r.type) === svc ? ownArn(r) : null;
  const mine = tagsOf(r);
  const makes = id?.create?.action === action;
  const out: Check[] = [];
  const push = (resource: string, context: Context, what: string): void => {
    const ec2Type = resource.split(":")[5]?.split("/")[0] ?? "";
    const vpcContext: Context =
      hosting === "ecs" && svc === "ec2" && ref.resources[ec2Type]?.includes("ec2:Vpc")
        ? { "ec2:Vpc": arnOf("ec2", "vpc") }
        : {};
    for (const extra of extraContexts(action, r))
      out.push({
        action,
        resource,
        context: {
          ...context,
          ...vpcContext,
          ...extra,
          ...(svc === "ec2" && context[`aws:ResourceTag/${INSTALL_TAG}`] === INSTALL
            ? { "aws:ResourceTag/aws:cloudformation:stack-name": stackOf(r.file) }
            : {}),
        },
        what: `${r.file} ${r.logicalId} ${what}`,
      });
  };
  const calls = tagCallOf(svc);
  if (calls !== undefined && (action === calls.tag || action === calls.untag)) {
    if (action === calls.untag) {
      if (own !== null) push(own, { ...resourceTags(mine), "aws:TagKeys": ["product"] }, "untag");
      else if (r.type === "AWS::EKS::Nodegroup" && action === "ec2:DeleteTags") {
        // EKS takes its own tags off the instances, volumes and interfaces the launch template tagged.
        const lt = launchTemplateOf(r);
        for (const t of HANDLER_CALLS["AWS::EKS::Nodegroup"]?.["ec2:RunInstances"]?.new ?? [])
          push(arnOf("ec2", t), { ...resourceTags(tagsOf(lt, t)), "aws:TagKeys": ["product"] }, `untag on launch ${t}`);
      }
      return out;
    }
    if (r.type === "AWS::EKS::Nodegroup" && action === "ec2:CreateTags") {
      const lt = launchTemplateOf(r);
      for (const t of HANDLER_CALLS["AWS::EKS::Nodegroup"]?.["ec2:RunInstances"]?.new ?? [])
        push(
          arnOf("ec2", t),
          { ...requestTags(tagsOf(lt, t)), "ec2:CreateAction": "RunInstances" },
          `tag on launch ${t}`,
        );
      return out;
    }
    if (own === null) return out;
    if (phase === "create") {
      const createKey = CREATE_ACTION[svc];
      push(
        own,
        {
          // EKS omits CloudFormation's aws:* keys from aws:RequestTag during evaluation.
          ...(svc === "eks" ? liveRequestTags(mine) : requestTags(mine)),
          ...(createKey === undefined ? {} : { [createKey]: (id?.create?.action ?? "").split(":")[1] as string }),
        },
        "tag at create",
      );
    } else push(own, { ...resourceTags(mine), ...requestTags(mine) }, "re-tag");
    return out;
  }
  // A create that names no resource type (kms:CreateKey, cognito-idp:CreateUserPool) is asked on "*", with its request tags.
  if (makes && names.length === 0) {
    const req = tagsOnCreate(r.type, schemas) && keysFor(action, "").includes("aws:RequestTag/${TagKey}");
    push("*", req ? requestTags(mine) : {}, "create");
  }
  if (own !== null && id?.resource !== undefined && names.includes(id.resource)) {
    const req =
      makes && tagsOnCreate(r.type, schemas) && keysFor(action, id.resource).includes("aws:RequestTag/${TagKey}");
    push(own, makes ? (req ? requestTags(mine) : {}) : resourceTags(mine), makes ? "create" : "change");
  }
  for (const [path, target] of Object.entries(id?.refs ?? {})) {
    for (const v of valuesAt(r.resource, path)) {
      const other = referredResource(v, resourcesIn(r.file));
      // The hub's dedicated endpoint group is created and tagged by the ECS network stack.
      const ofOther =
        r.file === "wardensec-hub.yaml" &&
        r.logicalId === "SignedModelEndpoint" &&
        isObj(v) &&
        v.Ref === "EcsEndpointSecurityGroupId"
          ? byId("wardensec-ecs.yaml", "EndpointsGroup")
          : other === null
            ? null
            : byId(r.file, other);
      const type = target === "@target" ? (ID_TYPES[ofOther?.type ?? ""]?.resource ?? "") : target.type;
      if (!names.includes(type)) continue;
      // WAFv2 checks what a web ACL references (AWS's managed rule groups, the account's rule groups, IP sets and
      // regex pattern sets) with no request-tag key: only the ACL being made carries the tags (live, Run 23: the create
      // was refused on regional/managedruleset/*/* by a statement that wanted aws:RequestTag).
      const req =
        svc !== "wafv2" &&
        makes &&
        tagsOnCreate(r.type, schemas) &&
        keysFor(action, type).includes("aws:RequestTag/${TagKey}")
          ? requestTags(mine)
          : {};
      if (ofOther !== null && ID_TYPES[ofOther.type] !== undefined) {
        push(ownArn(ofOther), { ...resourceTags(tagsOf(ofOther)), ...req }, `on ${ofOther.logicalId}`);
        // An association's resources are named by checks that carry no tag (live, Run 24: the pool carried the
        // install tag and cognito-idp:AssociateWebACL was refused under aws:ResourceTag). Ask each without it as well.
        if (id?.implicit === true) push(ownArn(ofOther), { ...req }, `on ${ofOther.logicalId} (association, no tag)`);
      } else if (target !== "@target" && target.aws === true)
        push(
          arnOf(svc, type, { Name: "AWSManagedRulesKnownBadInputsRuleSet", Scope: "regional" }).replace(ACCOUNT, "aws"),
          req,
          `on AWS's ${type}`,
        );
      else {
        const owned =
          hosting === "ecs" &&
          (r.file === "wardensec-edge.yaml" || r.file === "wardensec-hub.yaml") &&
          isObj(v) &&
          (v.Ref === "VpcId" || v.Ref === "RouteTableIds" || v.Ref === "ClusterSecurityGroupId");
        push(
          estateArn(svc, type, hosting),
          owned ? { ...req, ...resourceTags({ [INSTALL_TAG]: INSTALL }) } : req,
          `on the account's ${type}`,
        );
      }
    }
  }
  const handled = HANDLER_CALLS[r.type]?.[action];
  if (handled !== undefined) {
    const lt = launchTemplateOf(r);
    for (const t of handled.new.filter((x) => names.includes(x)))
      push(arnOf(svc, t), requestTags(tagsOf(lt, t)), `launch ${t}`);
    for (const t of handled.estate.filter((x) => names.includes(x)))
      push(
        t === "image" ? `arn:aws:ec2:us-east-1::image/ami-${CUSTOMER}` : estateArn(svc, t, hosting),
        {},
        `launch on ${t}`,
      );
    push(ownArn(lt), resourceTags(tagsOf(lt)), "launch template");
  }
  return out;
}

function launchTemplateOf(r: DeployResource): DeployResource {
  const v = valuesAt(r.resource, "LaunchTemplate.Id")[0] as CfnValue;
  return byId(r.file, referredResource(v, resourcesIn(r.file)) as string);
}

/** Whether a pinned call of a resource legitimately makes no request: the handler never makes it for this resource. */
const skipsRequest = (action: string, r: DeployResource): boolean => {
  // An access entry with no access policy associates and disassociates none.
  if (
    /^eks:(Associate|Disassociate)AccessPolicy$/.test(action) &&
    valuesAt(r.resource, "AccessPolicies[].PolicyArn").length === 0
  )
    return true;
  // An association's calls name its own target's type: the other targets' calls are made for other resources.
  if (ID_TYPES[r.type]?.implicit === true) {
    const ref = referenceAction(reference, action);
    const target = valuesAt(r.resource, "ResourceArn")[0];
    const other = target === undefined ? null : referredResource(target, resourcesIn(r.file));
    const type = other === null ? null : (ID_TYPES[byId(r.file, other).type]?.resource ?? null);
    return ref !== undefined && type !== null && ![type, "webacl"].some((t) => t in ref.resources);
  }
  return false;
};

/** Whether a handler call is one the generated-id pins hold, and so must be asked on its real ARNs. */
const pinnedCall = (action: string): boolean =>
  (ID_SERVICES as readonly string[]).includes(serviceOf(action)) && pins.pinned.has(action);

function handlerRequests(
  action: string,
  r: DeployResource,
  phase: "create" | "update" | "delete",
  hosting?: DeployHosting,
): Check[] {
  if (pinnedCall(action)) return handlerChecks(action, r, phase, hosting);
  return arnFor(action, r).flatMap((resource) =>
    contextsFor(action, resource, r, phase).map((context) => ({
      action,
      resource,
      context,
      what: `${r.file} ${r.logicalId}`,
    })),
  );
}

/**
 * The requests a statement's condition admits: one per value of each key, every other key at its first value. A set
 * operator's key is a list; a negated one carries some other value; Null false only asks that the key be there.
 */
function admitted(condition: Record<string, Record<string, string | string[]>> | undefined): Context[] {
  const ops = Object.entries(condition ?? {});
  if (ops.length === 0) return [];
  const one = (op: string, v: string): string | string[] => {
    const plain = v.replace(/\*/g, "x");
    if (/Not/.test(op)) return op.startsWith("ForAllValues:") ? ["x-other"] : "x-other";
    return op.startsWith("ForAllValues:") || op.startsWith("ForAnyValue:") ? [plain] : plain;
  };
  const base: Context = {};
  const variants: [string, string | string[]][] = [];
  for (const [op, keys] of ops) {
    if (op === "Null") continue;
    for (const [k, v] of Object.entries(keys)) {
      const vs = Array.isArray(v) ? v : [v];
      const permitted = condition?.["ForAllValues:StringEquals"]?.[k];
      if (op === "ForAllValues:StringNotEquals" && permitted !== undefined) {
        // Exercise each actual allowed value under its positive operator. A fabricated negative
        // example such as x-other would violate that simultaneous allowlist.
        for (const value of Array.isArray(permitted) ? permitted : [permitted]) expect(vs).not.toContain(value);
        continue;
      }
      base[k] = one(op, vs[0] as string);
      for (const x of vs.slice(1)) variants.push([k, one(op, x)]);
    }
  }
  for (const [k, v] of Object.entries(condition?.Null ?? {}))
    if ((Array.isArray(v) ? v : [v]).includes("false") && base[k] === undefined) base[k] = ["x"];
  return [base, ...variants.map(([k, v]) => ({ ...base, [k]: v }))];
}

/** The edge template with a web ACL whose rules reference an IP set of the install's, and rule groups and pattern sets of the account's, nested. */
function edgeWithEveryReference(): { templates: ReadonlyMap<string, CfnObject>; rg: string; rx: string } {
  const ARN = (rest: string): string => `arn:aws:wafv2:us-east-1:${ACCOUNT}:${rest}`;
  const edge = structuredClone(templates.get("wardensec-edge.yaml") as CfnObject);
  const res = edge.Resources as Record<string, CfnObject>;
  res.WebAcl = structuredClone(
    (
      parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-base-sign-in.yaml"), "utf8"))
        .Resources as CfnObject
    ).WebAcl as CfnObject,
  );
  const props = res.WebAcl.Properties as CfnObject;
  res.EdgeBlockSet = {
    Type: "AWS::WAFv2::IPSet",
    Properties: {
      Name: "wardensec-edge-block",
      Scope: "REGIONAL",
      IPAddressVersion: "IPV4",
      Addresses: [],
      Tags: [{ Key: INSTALL_TAG, Value: { Ref: "InstallId" } }],
    },
  };
  const rg = ARN("regional/rulegroup/customer-rules/0123");
  const rx = ARN("regional/regexpatternset/customer-patterns/0123");
  const vis = { SampledRequestsEnabled: true, CloudWatchMetricsEnabled: true, MetricName: "x" };
  const rule = (name: string, priority: number, statement: CfnValue): CfnValue => ({
    Name: name,
    Priority: priority,
    Action: { Block: {} },
    Statement: statement,
    VisibilityConfig: vis,
  });
  (props.Rules as CfnValue[]).push(
    rule("Block", 10, { IPSetReferenceStatement: { Arn: { "Fn::GetAtt": ["EdgeBlockSet", "Arn"] } } }),
    rule("Group", 11, { RuleGroupReferenceStatement: { Arn: rg } }),
    rule("Nested", 12, {
      NotStatement: {
        Statement: {
          AndStatement: {
            Statements: [
              {
                RegexPatternSetReferenceStatement: { Arn: rx, FieldToMatch: { UriPath: {} }, TextTransformations: [] },
              },
              { RuleGroupReferenceStatement: { Arn: rg } },
            ],
          },
        },
      },
    }),
  );
  const synthetic = new Map(templates);
  synthetic.set("wardensec-edge.yaml", edge);
  return { templates: synthetic, rg, rx };
}

describe("the generated deploy policy", () => {
  // Two full renders of the generated policy (check:iam's and this case's own).
  it("is what wardensec-base-deploy.yaml holds, and check:iam has nothing to say", { timeout: 180_000 }, () => {
    expect(deployPolicyIssues()).toEqual([]);
    const held = readFileSync(resolve(ROOT, DEPLOY_POLICY_FILE), "utf8");
    expect(withBlock(held, renderBlock())).toBe(held);
    // The base holds no block: its inline bytes stay its own resources'.
    expect(readFileSync(resolve(ROOT, BASE_FILE), "utf8")).not.toContain(BEGIN);
    const expectedEksIds = [
      ...Array.from({ length: DEPLOY_POLICY_COUNT }, (_, i) => `DeployPolicy${i + 1}`),
      ...Array.from({ length: DEFEND_DEPLOY_POLICY_NAMES.length }, (_, i) => `DeployPolicyDefend${i + 1}`),
    ];
    expect(grants.map((d) => d.logicalId)).toEqual(expectedEksIds);
    expect(grants.length).toBeGreaterThan(0);
    for (const d of grants) {
      expect(d.type).toBe("AWS::IAM::ManagedPolicy");
    }
  });

  it("keeps 100 characters free in every deploy policy in the longest Region", () => {
    // sizedTemplateDocs also renders longestMap's parameter maxima and each conditional rendering.
    const deploy = sizedTemplateDocs({ ...INSTALL_VALUES, REGION: LONGEST_REGION }).filter(
      (d) => d.template === "base-deploy" || d.template === "base-deploy-ecs",
    );
    // The two fuse documents and the separate ECS preview boundary are sized with the rest.
    expect(deploy).toHaveLength(
      DEPLOY_POLICY_COUNT +
        ECS_DEPLOY_POLICY_COUNT +
        DEFEND_DEPLOY_POLICY_NAMES.length +
        ECS_DEFEND_DEPLOY_POLICY_NAMES.length +
        3,
    );
    for (const d of deploy)
      expect(d.cap - d.size, `${d.template}/${d.logicalId} in ${LONGEST_REGION}`).toBeGreaterThanOrEqual(100);
  });

  it("creates every document attached to no role, each Wardensec-Deploy-<n>, exactly the set the window attaches", () => {
    const t = baseTemplates.get("wardensec-base-deploy.yaml") as CfnObject;
    const res = t.Resources as Record<string, CfnObject>;
    expect(grants.length).toBe(DEPLOY_POLICY_COUNT + DEFEND_DEPLOY_POLICY_NAMES.length);
    expect(
      grants.map((d) => (res[d.logicalId] as CfnObject).Properties as CfnObject).map((p) => p.ManagedPolicyName),
    ).toEqual([...DEPLOY_POLICY_NAMES, ...DEFEND_DEPLOY_POLICY_NAMES]);
    for (const d of grants) {
      // A base update changes nothing on these but the documents: no Roles, Users or Groups, ever.
      expect(Object.keys((res[d.logicalId] as CfnObject).Properties as CfnObject).sort()).toEqual([
        "ManagedPolicyName",
        "PolicyDocument",
      ]);
    }
    expect(deployPolicyArns("aws", ACCOUNT)).toEqual(
      DEPLOY_POLICY_NAMES.map((n) => `arn:aws:iam::${ACCOUNT}:policy/${n}`),
    );
    expect(
      hostingPolicyArns(
        deployPolicyArns("aws", ACCOUNT),
        { "wardensec:hosting": "eks", "wardensec:defend": "defend" },
        { hosting: "eks" },
      ),
    ).toEqual(
      [...DEPLOY_POLICY_NAMES, ...DEFEND_DEPLOY_POLICY_NAMES, FUSE_POLICY_NAMES.eks].map(
        (n) => `arn:aws:iam::${ACCOUNT}:policy/${n}`,
      ),
    );
  });

  it.each([
    ["eks", "base-deploy", "wardensec-base-deploy.yaml"],
    ["ecs", "base-deploy-ecs", "wardensec-base-deploy-ecs.yaml"],
  ] as const)(
    "creates the %s window fuse attached to no role, holding exactly the constructor's past-deadline document",
    (hosting, templateName, file) => {
      const t = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation", file), "utf8")) as CfnObject;
      const res = (t.Resources as Record<string, CfnObject>).DeployFusePolicy as CfnObject;
      expect(res.Type).toBe("AWS::IAM::ManagedPolicy");
      const props = res.Properties as CfnObject;
      expect(Object.keys(props).sort()).toEqual(["ManagedPolicyName", "PolicyDocument"]);
      expect(props.ManagedPolicyName).toBe(FUSE_POLICY_NAMES[hosting]);
      const held = rendered.find((d) => d.template === templateName && d.logicalId === "DeployFusePolicy");
      expect(held).toBeDefined();
      expect(JSON.stringify(held?.doc)).toBe(fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S));
      expect(parseFuseDocument(JSON.stringify(held?.doc))).toEqual({ deadlineS: FUSE_TEMPLATE_DEADLINE_S });
    },
  );

  it.each([
    ["EKS", grants],
    ["Fargate", ecsGrants],
  ] as const)("admits the propagated stack keys in every %s deploy tag allowlist", (_hosting, documents) => {
    const systemKeys = Object.keys(cloudFormationTags("wardensec-hub", "CodeSigningProfile"));
    const failures: string[] = [];
    for (const document of documents) {
      for (const statement of (document.doc as Policy).Statement) {
        const keys = statement.Condition?.["ForAllValues:StringEquals"]?.["aws:TagKeys"];
        if (keys === undefined) continue;
        const actions = typeof statement.Action === "string" ? [statement.Action] : (statement.Action ?? []);
        const removal = actions.every((action) => /:(?:Untag|RemoveTags)/i.test(action));
        const required =
          statement.Sid === "TagApprovedNodegroupCluster"
            ? systemKeys
            : removal
              ? ["wardensec:release"]
              : ["wardensec:release", ...systemKeys];
        const allowed = typeof keys === "string" ? [keys] : keys;
        for (const key of required)
          if (!allowed.includes(key)) failures.push(`${document.logicalId}/${statement.Sid}: ${key}`);
      }
    }
    expect(failures).toEqual([]);
  });

  it.each(hostings)("checks the gate's release tag on every %s restricted tag request", (hosting, docs, ceiling) => {
    const policy = docOf(docs);
    const check = (action: string, arn: string, tags: Record<string, string>, supported = true, held: Context = {}) => {
      const request = action in SYSTEM_REQUEST_TAG_ACTIONS ? requestTags : liveRequestTags;
      const allows = (sent: Record<string, string>) =>
        roleAllows(action, arn, { ...held, ...request(sent) }, policy, ceiling);
      const label = `${action} ${arn} ${tags["aws:cloudformation:logical-id"]}`;
      expect(allows(tags), label).toBe(supported);
      expect(allows({ ...tags, "evil:tag": "other" }), label).toBe(false);
      expect(allows({ ...tags, [INSTALL_TAG]: OTHER_INSTALL }), label).toBe(false);
      if (INSTALL_TAG in tags) {
        const missing = { ...tags };
        delete missing[INSTALL_TAG];
        expect(allows(missing), label).toBe(false);
      }
    };
    const stack = (name: string, id: string) => ({
      ...tagsOf(byId(`${name}.yaml`, id)),
      ...gateTags,
      ...cloudFormationTags(name, id),
    });
    for (const [name, id] of [
      ["wardensec-member-defend", "FenceWriterCodeSigningConfig"],
      ["wardensec-hub", "CodeSigningConfig"],
    ] as const) {
      const tags = stack(name, id);
      check("lambda:CreateCodeSigningConfig", "*", tags);
      check("lambda:CreateCodeSigningConfig", "*", { ...tags, product: "wardensec", "managed-by": "cloudformation" });
    }
    check("signer:PutSigningProfile", "*", stack("wardensec-hub", "CodeSigningProfile"));
    check(
      "acm:AddTagsToCertificate",
      `arn:aws:acm:us-east-1:${ACCOUNT}:certificate/id`,
      stack("wardensec-edge", "Certificate"),
    );
    // The dependent tag on the resident cluster belongs to bootstrap. It receives no gate release tag.
    const cluster = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/${INSTALL_VALUES.CLUSTER}`;
    const nodeTags = { ...tagsOf(byId("wardensec-cluster.yaml", "NodeGroup")), product: "wardensec" };
    check("eks:TagResource", cluster, nodeTags, hosting === "eks");
    expect(roleAllows("eks:TagResource", cluster, liveRequestTags({ ...nodeTags, ...gateTags }), policy, ceiling)).toBe(
      false,
    );

    const ecs = hosting === "ecs";
    const cloudMap = `arn:aws:servicediscovery:us-east-1:${ACCOUNT}`;
    const namespace = `${cloudMap}:namespace/ns-id`;
    const service = `${cloudMap}:service/srv-id`;
    const space = { ...stack("wardensec-ecs", "ProxyNamespace"), product: "wardensec" };
    const proxy = { ...stack("wardensec-ecs", "ProxyDiscovery"), product: "wardensec" };
    check("servicediscovery:CreatePrivateDnsNamespace", "*", space, ecs);
    check("servicediscovery:CreateService", service, proxy, ecs);
    check("servicediscovery:CreateService", namespace, proxy, ecs, resourceTags(gateTags));
    check("servicediscovery:TagResource", namespace, space, ecs);
    check("servicediscovery:TagResource", service, proxy, ecs);
    // Metadata updates do not resend the ownership tag. Cloud Map supplies no resource tags on these calls.
    check(
      "servicediscovery:TagResource",
      namespace,
      {
        "managed-by": "cloudformation",
        "wardensec:release": gateTags["wardensec:release"],
        ...cloudFormationTags("wardensec-ecs", "ProxyNamespace"),
      },
      ecs,
    );
    const untag = (...keys: string[]) =>
      roleAllows(
        "servicediscovery:UntagResource",
        namespace,
        { "aws:TagKeys": ["wardensec:release", ...keys] },
        policy,
        ceiling,
      );
    expect(untag()).toBe(ecs);
    expect(untag("product", "managed-by")).toBe(ecs);
    expect(untag("evil:tag")).toBe(false);
    expect(untag(INSTALL_TAG)).toBe(false);
  });

  it("limits deletion protection to the retained ledger under both deployment roles", () => {
    for (const docs of [grants, ecsGrants]) {
      const rules = docs
        .flatMap((d) => (d.doc as Policy).Statement)
        .filter((s) => [s.Action].flat().includes("logs:PutLogGroupDeletionProtection"));
      expect(rules).toEqual([
        {
          Effect: "Allow",
          Action: ["logs:PutLogGroupDeletionProtection"],
          Resource: `arn:aws:logs:us-east-1:${ACCOUNT}:log-group:/wardensec/ledger/${INSTALL}:*`,
        },
      ]);
    }
  });
  it("packs only Fargate handler grants in the default hosting documents", () => {
    expect(ecsGrants).toHaveLength(ECS_DEPLOY_POLICY_COUNT + ECS_DEFEND_DEPLOY_POLICY_NAMES.length);
    const ecsNames = ecsGrants.map((d) => d.logicalId);
    expect(ecsNames).toEqual([
      ...Array.from({ length: ECS_DEPLOY_POLICY_COUNT }, (_, i) => `DeployPolicy${i + 1}`),
      ...Array.from({ length: ECS_DEFEND_DEPLOY_POLICY_NAMES.length }, (_, i) => `DeployPolicyDefend${i + 1}`),
    ]);
    for (const d of ecsGrants) {
      for (const statement of (d.doc as Policy).Statement) {
        const actions = typeof statement.Action === "string" ? [statement.Action] : (statement.Action ?? []);
        expect(actions.filter((a) => a.startsWith("eks:"))).toEqual([]);
      }
    }
    expect(
      hostingPolicyArns(
        deployPolicyArns("aws", ACCOUNT),
        { "wardensec:hosting": "ecs", "wardensec:defend": "defend" },
        { hosting: "ecs" },
      ),
    ).toEqual([
      ...Array.from(
        { length: ECS_DEPLOY_POLICY_COUNT },
        (_, i) => `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-Ecs-${i + 1}`,
      ),
      ...ECS_DEFEND_DEPLOY_POLICY_NAMES.map((n) => `arn:aws:iam::${ACCOUNT}:policy/${n}`),
      `arn:aws:iam::${ACCOUNT}:policy/${FUSE_POLICY_NAMES.ecs}`,
    ]);
  });

  it("keeps Defend-only deploy grants off the Watch policies on both hostings until Defend documents are attached", () => {
    const watchEks: Policy = {
      Version: "2012-10-17",
      Statement: grants
        .filter((d) => !d.logicalId.startsWith("DeployPolicyDefend"))
        .flatMap((d) => (d.doc as Policy).Statement),
    };
    const watchEcs: Policy = {
      Version: "2012-10-17",
      Statement: ecsGrants
        .filter((d) => !d.logicalId.startsWith("DeployPolicyDefend"))
        .flatMap((d) => (d.doc as Policy).Statement),
    };
    const fullEks: Policy = { Version: "2012-10-17", Statement: grants.flatMap((d) => (d.doc as Policy).Statement) };
    const fullEcs: Policy = { Version: "2012-10-17", Statement: ecsGrants.flatMap((d) => (d.doc as Policy).Statement) };
    const ipSet = `arn:aws:wafv2:us-east-1:${ACCOUNT}:regional/ipset/wardensec-fence/00000000-0000-0000-0000-000000000001`;
    const defendPolicy = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-Actions-1`;
    const verifier = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Verifier`;
    for (const [label, watch, full, ceil] of [
      ["eks", watchEks, fullEks, boundary],
      ["ecs", watchEcs, fullEcs, ecsBoundary],
    ] as const) {
      expect(roleAllows("wafv2:CreateIPSet", ipSet, requestTags({ [INSTALL_TAG]: INSTALL }), watch, ceil), label).toBe(
        false,
      );
      expect(roleAllows("wafv2:CreateIPSet", ipSet, requestTags({ [INSTALL_TAG]: INSTALL }), full, ceil), label).toBe(
        true,
      );
      expect(roleAllows("iam:CreatePolicy", defendPolicy, {}, watch, ceil), label).toBe(false);
      expect(roleAllows("iam:CreatePolicy", defendPolicy, {}, full, ceil), label).toBe(true);
      expect(
        roleAllows("iam:PassRole", verifier, { "iam:PassedToService": "lambda.amazonaws.com" }, watch, ceil),
        label,
      ).toBe(false);
      expect(
        roleAllows("iam:PassRole", verifier, { "iam:PassedToService": "lambda.amazonaws.com" }, full, ceil),
        label,
      ).toBe(true);
    }
  });

  it.each([
    ["EKS", grants, boundary],
    ["Fargate", ecsGrants, ecsBoundary],
  ] as const)("keeps customer KMS key creation and tagging off the %s deploy role", (_hosting, documents, ceiling) => {
    const policy: Policy = { Version: "2012-10-17", Statement: documents.flatMap((d) => (d.doc as Policy).Statement) };
    const foreign = `arn:aws:kms:us-east-1:${ACCOUNT}:key/00000000-0000-4000-8000-000000000999`;
    for (const [action, resource] of [
      ["kms:CreateKey", "*"],
      ["kms:TagResource", foreign],
      ["kms:ScheduleKeyDeletion", foreign],
    ] as const)
      expect(
        roleAllows(action, resource, { "aws:RequestTag/wardensec:install": INSTALL }, policy, ceiling),
        action,
      ).toBe(false);
  });

  it("refuses writes on an unapproved shared route table and security group even with a copied install tag", () => {
    const policy: Policy = { Version: "2012-10-17", Statement: grants.flatMap((d) => (d.doc as Policy).Statement) };
    for (const [action, type] of [
      ["ec2:CreateRoute", "route-table"],
      ["ec2:DeleteRoute", "route-table"],
      ["ec2:AuthorizeSecurityGroupIngress", "security-group"],
      ["ec2:CreateSubnet", "vpc"],
    ]) {
      const own = estateArn("ec2", type as string, "eks"),
        other = own.replace("0123456789abcdef0", "fffffffffffffffff");
      expect(roleAllows(action as string, own, {}, policy, boundary), own).toBe(true);
      for (const ctx of [
        {},
        resourceTags({ [INSTALL_TAG]: INSTALL }),
        resourceTags({ [INSTALL_TAG]: INSTALL, "aws:cloudformation:stack-name": "customer-application" }),
      ])
        expect(roleAllows(action as string, other, ctx, policy, boundary), other).toBe(false);
    }
  });

  const tags = (install: string): Record<string, string> => ({ product: "wardensec", [INSTALL_TAG]: install });
  const ARN = (svc: string, rest: string): string => `arn:aws:${svc}:us-east-1:${ACCOUNT}:${rest}`;

  it("offers embedded hosting once no deploy grant can tag, change or pass a role to any Pod Identity association", () => {
    const association = (cluster: string, id: string) =>
      `arn:aws:eks:us-east-1:${ACCOUNT}:podidentityassociation/${cluster}/a-${id}`;
    const docs = (d: typeof grants): Policy => ({
      Version: "2012-10-17",
      Statement: d.flatMap((x) => (x.doc as Policy).Statement),
    });
    // Another workload's association on the install's cluster, one on another cluster, one another install tagged, one
    // carrying a copy of this install's tag, and the administrator's own, which CloudFormation stamped with its stack.
    const targets: [string, string, Context][] = [
      ["same cluster", association("reference-cluster", "11111111111111111"), resourceTags({ team: "payments" })],
      ["other cluster", association("customer-cluster", "22222222222222222"), {}],
      ["other install", association("reference-cluster", "33333333333333333"), resourceTags(tags(OTHER_INSTALL))],
      ["copied tag", association("reference-cluster", "44444444444444444"), resourceTags(tags(INSTALL))],
      [
        "administrator's",
        association("reference-cluster", "55555555555555555"),
        resourceTags(cloudFormationTags("wardensec-base-sign-in", "ScannerPodIdentity")),
      ],
    ];
    const request = requestTags({ [INSTALL_TAG]: INSTALL, product: "wardensec" });
    const asked: string[] = [];
    for (const [hosting, policy, ceiling] of [
      ["EKS", docs(grants), boundary],
      ["Fargate", docs(ecsGrants), ecsBoundary],
    ] as const) {
      for (const [what, arn, held] of targets) {
        for (const [action, context] of [
          ["eks:TagResource", { ...held, ...request }],
          ["eks:TagResource", { ...held, ...requestTags(cloudFormationTags("wardensec-gate", "HandsAccessEntry")) }],
          ["eks:UntagResource", { ...held, "aws:TagKeys": ["team"] }],
          ["eks:UpdatePodIdentityAssociation", held],
          ["eks:DeletePodIdentityAssociation", held],
        ] as const)
          if (roleAllows(action, arn, context, policy, ceiling)) asked.push(`${hosting} ${what} ${action}`);
      }
      for (const cluster of ["reference-cluster", "customer-cluster"])
        if (roleAllows("eks:CreatePodIdentityAssociation", ARN("eks", `cluster/${cluster}`), request, policy, ceiling))
          asked.push(`${hosting} ${cluster} eks:CreatePodIdentityAssociation`);
      for (const name of ["Wardensec-Hub-ReadOnly", "Wardensec-Console"])
        if (
          roleAllows(
            "iam:PassRole",
            `arn:aws:iam::${ACCOUNT}:role/${name}`,
            { "iam:PassedToService": "pods.eks.amazonaws.com" },
            policy,
            ceiling,
          )
        )
          asked.push(`${hosting} pass ${name} to Pod Identity`);
    }
    // The administrator's pod roles and their boundaries: no change to either from the deploy role on any hosting.
    for (const [hosting, policy, ceiling] of [
      ["EKS", docs(grants), boundary],
      ["Fargate", docs(ecsGrants), ecsBoundary],
    ] as const) {
      for (const pod of ["wardensec-pod-scanner", "wardensec-pod-console"]) {
        const arn = `arn:aws:iam::${ACCOUNT}:role/${pod}`;
        for (const action of POD_ROLE_WRITES)
          if (roleAllows(action, arn, {}, policy, ceiling)) asked.push(`${hosting} ${action} ${pod}`);
        if (roleAllows("iam:PassRole", arn, { "iam:PassedToService": "pods.eks.amazonaws.com" }, policy, ceiling))
          asked.push(`${hosting} pass ${pod}`);
      }
      for (const name of ["wardensec-pod-boundary-scanner", "wardensec-pod-boundary-console"])
        for (const action of POD_BOUNDARY_WRITES)
          if (roleAllows(action, `arn:aws:iam::${ACCOUNT}:policy/${name}`, {}, policy, ceiling))
            asked.push(`${hosting} ${action} ${name}`);
    }
    expect(asked).toEqual([]);
    // No generated statement names an action on an association, and the signed catalogue offers both hostings.
    for (const s of deployDocuments(ROOT, "eks").flat())
      expect(
        s.Action.filter((a) => /PodIdentityAssociation/.test(a)),
        s.Sid,
      ).toEqual([]);
    expect(releaseHosting(ROOT, [])).toEqual(["ecs", "eks"]);
    // The shipped holds stay until the live walk proves the shared network and the controller identity.
    expect(releaseHosting(ROOT, ["shared-network"])).toEqual(["ecs"]);
  }, 120_000);

  it("lets the install tag onto an EKS object no other install tagged, and changes only those carrying it", () => {
    const policy: Policy = { Version: "2012-10-17", Statement: grants.flatMap((d) => (d.doc as Policy).Statement) };
    const own = (stack: string, id: string) => ({ ...tags(INSTALL), ...cloudFormationTags(stack, id) });
    const objects: [string, string, string][] = [
      ["nodegroup/reference-cluster/wardensec/0123", "wardensec-cluster", "NodeGroup"],
      ["addon/reference-cluster/eks-pod-identity-agent/0123", "wardensec-cluster", "PodIdentityAgent"],
      [`access-entry/reference-cluster/role/${ACCOUNT}/Wardensec-Gate-Kube/0123`, "wardensec-gate", "HandsAccessEntry"],
      [
        `access-entry/other/role/${ACCOUNT}/Wardensec-Defend-K8s/0123`,
        "wardensec-defend-cluster-other",
        "DefendAccessEntry",
      ],
    ];
    const change = (arn: string) =>
      arn.includes(":nodegroup/")
        ? "eks:UpdateNodegroupConfig"
        : arn.includes(":addon/")
          ? "eks:DeleteAddon"
          : "eks:UpdateAccessEntry";
    for (const [path, stack, id] of objects) {
      const arn = ARN("eks", path);
      const mine = own(stack, id);
      expect(roleAllows("eks:TagResource", arn, liveRequestTags(mine), policy), `${path} create`).toBe(true);
      expect(roleAllows(change(arn), arn, resourceTags(mine), policy), `${path} change`).toBe(true);
      // EKS drops the stack tag from aws:RequestTag, so another workload's object takes the install tag: the
      // stated residual (tagGrants' bypassable). Untagged, the deploy role can neither change nor untag it.
      for (const theirs of [{ team: "payments" }, { team: "payments", ...cloudFormationTags("payments", id) }]) {
        expect(
          roleAllows("eks:TagResource", arn, { ...resourceTags(theirs), ...requestTags(tags(INSTALL)) }, policy),
          `${path} tag`,
        ).toBe(true);
        // Another install's object keeps its tag.
        expect(
          roleAllows(
            "eks:TagResource",
            arn,
            { ...resourceTags({ ...theirs, ...tags(OTHER_INSTALL) }), ...requestTags(tags(INSTALL)) },
            policy,
          ),
          `${path} retag another install's`,
        ).toBe(false);
        expect(roleAllows(change(arn), arn, resourceTags(theirs), policy), `${path} change theirs`).toBe(false);
        expect(roleAllows("eks:UntagResource", arn, { ...resourceTags(theirs), "aws:TagKeys": ["team"] }, policy)).toBe(
          false,
        );
      }
      expect(
        roleAllows("eks:UntagResource", arn, { ...resourceTags(mine), "aws:TagKeys": [INSTALL_TAG] }, policy),
      ).toBe(false);
    }
  });

  it("leaves client secret management with the administrator", () => {
    const action = "cognito-idp:ListUserPoolClientSecrets";
    const arn = `arn:aws:cognito-idp:us-east-1:${ACCOUNT}:userpool/us-east-1_abc123`;
    expect(roleAllows(action, arn)).toBe(false);
    expect(roleAllows(action, arn, resourceTags({ [INSTALL_TAG]: OTHER_INSTALL }))).toBe(false);
    expect(roleAllows(action, arn, resourceTags({ [INSTALL_TAG]: INSTALL }))).toBe(false);
  });

  it.each([
    ["EKS", grants, boundary],
    ["Fargate", ecsGrants, ecsBoundary],
  ] as const)("limits %s signing-profile creation to the tagged hub resource", (_hosting, documents, ceiling) => {
    const policy: Policy = { Version: "2012-10-17", Statement: documents.flatMap((d) => (d.doc as Policy).Statement) };
    const tags = {
      ...cloudFormationTags("wardensec-hub", "CodeSigningProfile"),
      [INSTALL_TAG]: INSTALL,
      product: "wardensec",
      "managed-by": "cloudformation",
    };
    const allows = (context: Context) => roleAllows("signer:PutSigningProfile", "*", context, policy, ceiling);
    expect(allows(requestTags(tags))).toBe(true);
    for (const [key, wrong] of Object.entries({
      "aws:cloudformation:stack-name": "wardensec-edge",
      "aws:cloudformation:logical-id": "OtherProfile",
      [INSTALL_TAG]: OTHER_INSTALL,
      product: "other",
      "managed-by": "other",
      unexpected: "value",
    })) {
      expect(allows(requestTags({ ...tags, [key]: wrong })), key).toBe(false);
    }
    expect(allows({ ...requestTags(tags), "aws:RequestedRegion": "us-west-2" })).toBe(false);
  });

  it("requires the install tag on both sides of a code signing config attachment", () => {
    const action = "lambda:PutFunctionCodeSigningConfig";
    const tags = resourceTags({ [INSTALL_TAG]: INSTALL });
    for (const name of ["function:wardensec-defend", "code-signing-config:csc-id"]) {
      const arn = `arn:aws:lambda:us-east-1:${ACCOUNT}:${name}`;
      expect(roleAllows(action, arn)).toBe(false);
      expect(roleAllows(action, arn, tags)).toBe(true);
    }
  });

  it("protects ownership tags and keeps provider tagging in the install Region", () => {
    const cert = `arn:aws:acm:us-east-1:${ACCOUNT}:certificate/id`;
    const namespace = `arn:aws:servicediscovery:us-east-1:${ACCOUNT}:namespace/ns-id`;
    for (const [action, arn, stack, logicalId] of [
      ["acm:AddTagsToCertificate", cert, "wardensec-edge", "Certificate"],
      ["servicediscovery:TagResource", namespace, "wardensec-ecs", "ProxyNamespace"],
    ] as const) {
      const full = { [INSTALL_TAG]: INSTALL, ...cloudFormationTags(stack, logicalId) };
      const request =
        action === "acm:AddTagsToCertificate"
          ? { "aws:RequestTag/wardensec:install": INSTALL, "aws:TagKeys": Object.keys(full) }
          : requestTags(full);
      expect(roleAllows(action, arn, request)).toBe(true);
      expect(roleAllows(action, arn, requestTags({ [INSTALL_TAG]: OTHER_INSTALL }))).toBe(false);
      expect(roleAllows(action, arn, { ...request, "aws:RequestedRegion": "us-west-2" })).toBe(false);
      expect(roleAllows(action, arn, requestTags({ [INSTALL_TAG]: INSTALL, unexpected: "value" }))).toBe(false);
    }
    expect(
      roleAllows("acm:AddTagsToCertificate", cert, {
        ...requestTags({ [INSTALL_TAG]: INSTALL }),
        ...resourceTags({ [INSTALL_TAG]: OTHER_INSTALL }),
      }),
    ).toBe(false);
    for (const [action, arn] of [
      ["acm:RemoveTagsFromCertificate", cert],
      ["servicediscovery:UntagResource", namespace],
    ] as const) {
      const held = resourceTags({ [INSTALL_TAG]: INSTALL });
      const metadata = { ...held, "aws:TagKeys": ["product"] };
      expect(roleAllows(action, arn, metadata)).toBe(true);
      // Cloud Map's untag API supplies tag keys, while ACM also supplies the resource's current install tag.
      expect(roleAllows(action, arn, { "aws:TagKeys": ["product"] })).toBe(action === "servicediscovery:UntagResource");
      expect(roleAllows(action, arn, { ...metadata, "aws:RequestedRegion": "us-west-2" })).toBe(false);
      expect(roleAllows(action, arn, { ...held, "aws:TagKeys": [INSTALL_TAG, "product"] })).toBe(false);
    }
  });

  it("prevents Fargate writes to untagged security groups and route tables", () => {
    const fargate: Policy = { Version: "2012-10-17", Statement: ecsGrants.flatMap((d) => (d.doc as Policy).Statement) };
    for (const [action, type] of [
      ["ec2:AuthorizeSecurityGroupIngress", "security-group"],
      ["ec2:DeleteRoute", "route-table"],
    ]) {
      const resource = `arn:aws:ec2:us-east-1:${ACCOUNT}:${type}/ab12345678`;
      const request = { principal: ROLE, action: action as string, resource };
      expect(evaluate(NOBODY, fargate, request, ACCOUNT).verdict, action).not.toBe("allow");
      expect(
        evaluate(
          NOBODY,
          fargate,
          { ...request, context: { ...resourceTags({ [INSTALL_TAG]: INSTALL }), "ec2:Vpc": arnOf("ec2", "vpc") } },
          ACCOUNT,
        ).verdict,
        action,
      ).toBe("allow");
    }
  });

  it("holds no identity policy at rest: a stack operation with no window is refused every handler call", () => {
    const res = Object.assign(
      {},
      ...["wardensec-base.yaml", "wardensec-base-deploy.yaml"].map(
        (f) => (baseTemplates.get(f) as CfnObject).Resources,
      ),
    ) as Record<string, CfnObject>;
    const namesDeploy = (v: CfnValue | undefined) =>
      Array.isArray(v) && v.some((x) => (isObj(x) && x.Ref === "DeployRole") || x === "Wardensec-Deploy");
    // Every statement the base or its deploy-policy template gives role/Wardensec-Deploy before a window opens.
    const atRest: Policy = {
      Version: "2012-10-17",
      Statement: Object.values(res).flatMap((r) => {
        const p = (isObj(r.Properties) ? r.Properties : {}) as CfnObject;
        if (r.Type === "AWS::IAM::ManagedPolicy" || r.Type === "AWS::IAM::Policy")
          return namesDeploy(p.Roles) ? ((p.PolicyDocument as unknown as Policy).Statement ?? []) : [];
        return [];
      }),
    };
    const role = res.DeployRole?.Properties as CfnObject;
    expect(role.ManagedPolicyArns).toBeUndefined();
    expect(role.Policies).toBeUndefined();
    expect(atRest.Statement).toEqual([]);
    let asked = 0;
    for (const r of deployResources(templates)) {
      for (const a of typeActions(r.type, handlers, templates, ["create", "update", "delete"])) {
        for (const arn of arnFor(a, r)) {
          asked++;
          const req: Request = { principal: ROLE, action: a, resource: arn, context: {} };
          expect(evaluate(NOBODY, atRest, req, ACCOUNT).verdict, `${r.logicalId} ${a}`).not.toBe("allow");
        }
      }
    }
    expect(asked).toBeGreaterThan(100);
  });

  it("creates every document attached to no identity and names each Watch or Defend document", () => {
    const t = baseTemplates.get("wardensec-base-deploy.yaml") as CfnObject;
    const res = t.Resources as Record<string, CfnObject>;
    // The window fuse is the template's one further resource; it is no grant and is named separately.
    expect(Object.keys(res)).toEqual([...grants.map((d) => d.logicalId), "DeployFusePolicy"]);
    const expectedNames = [...DEPLOY_POLICY_NAMES, ...DEFEND_DEPLOY_POLICY_NAMES];
    grants.forEach((d, i) => {
      const props = res[d.logicalId]?.Properties as CfnObject;
      expect(props.ManagedPolicyName).toBe(expectedNames[i]);
      for (const k of ["Roles", "Users", "Groups"]) expect(props[k], `${d.logicalId}.${k}`).toBeUndefined();
    });
  });

  it("size-gates the base, the release store and the template it writes, each at CloudFormation's TemplateBody limit", () => {
    expect(INLINE_FILES).toEqual([
      BASE_FILE,
      "infra/cloudformation/wardensec-applier.yaml",
      "infra/cloudformation/wardensec-base-sign-in.yaml",
      "infra/cloudformation/wardensec-boundaries.yaml",
      ...Object.values(DEPLOY_POLICY_FILES),
      "infra/cloudformation/wardensec-release.yaml",
      "infra/cloudformation/wardensec-release-foundation.yaml",
    ]);
    for (const f of INLINE_FILES) expect(inlineIssues(f, readFileSync(resolve(ROOT, f))), f).toEqual([]);
    // Comments ship stripped, so only what ships counts; one byte over the limit is an issue.
    const over = Buffer.from(`# ${"c".repeat(60_000)}\nResources:\n  X: {Type: "${"x".repeat(51_200)}"}\n`);
    expect(inlineIssues(DEPLOY_POLICY_FILE, over)).toEqual([
      `${DEPLOY_POLICY_FILE}: ships at ${over.length - 60_003} bytes > 51200, CloudFormation's TemplateBody limit`,
    ]);
    expect(inlineIssues(DEPLOY_POLICY_FILE, Buffer.from(`# ${"c".repeat(60_000)}\nResources: {}\n`))).toEqual([]);
  });

  it("accounts for every released template: under the deploy role, or someone else's with a reason", () => {
    for (const f of RELEASE_FILES_V2.filter((n) => n.endsWith(".yaml"))) {
      const under = (DEPLOY_TEMPLATES as readonly string[]).includes(f);
      expect(under !== (NOT_UNDER_DEPLOY[f] !== undefined), f).toBe(true);
    }
  });

  // The release store is its own stack, created, sealed, rolled back and deleted as Wardensec-Deploy, so the
  // role holds every call its four resources' handlers make on this install's store; and the base stays the
  // administrator's, so the role's boundary keeps it off its own role, the base's other roles and the base's policies,
  // and nobody who can only run a stack operation inside a window can make themselves the installer.
  it("holds every call the release store's stack makes, and no write on itself or the base's roles and boundaries", () => {
    const repos = ["wardensec", "charts/wardensec"].map(
      (r) => `arn:aws:ecr:us-east-1:${ACCOUNT}:repository/wardensec/${INSTALL}/${r}`,
    );
    const bucket = `arn:aws:s3:::wardensec-release-${ACCOUNT}-${INSTALL}`;
    const on: Record<string, readonly string[]> = {
      ChartRepository: [repos[1] as string],
      ImageRepository: [repos[0] as string],
      ReleaseBucket: [bucket],
      ReleaseBucketPolicy: [bucket],
    };
    const store = templates.get("wardensec-release.yaml") as CfnObject;
    const ids = Object.keys(store.Resources as CfnObject).sort();
    expect(ids).toEqual(Object.keys(on).sort());
    for (const id of SEAL_CHANGES) expect(ids, id).toContain(id);
    for (const id of ids) {
      const type = String(((store.Resources as Record<string, CfnObject>)[id] as CfnObject).Type);
      // What the generator grants the type, less KMS (the store is AES256-encrypted: no key, so no handler makes a KMS
      // call) and the calls that name no one resource.
      const calls = typeActions(type, handlers, templates).filter(
        (a) => !a.startsWith("kms:") && !/^(s3:ListAllMyBuckets|ecr:DescribeRepositories)$/.test(a),
      );
      expect(calls.length, id).toBeGreaterThan(0);
      for (const a of calls) for (const arn of on[id] ?? []) expect(roleAllows(a, arn), `${id} ${a}`).toBe(true);
    }
    const iam = `arn:aws:iam::${ACCOUNT}`;
    const roleWrites = [
      "iam:AttachRolePolicy",
      "iam:DeleteRole",
      "iam:DeleteRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePermissionsBoundary",
      "iam:PutRolePolicy",
      "iam:TagRole",
      "iam:UntagRole",
      "iam:UpdateAssumeRolePolicy",
      "iam:UpdateRole",
      "iam:UpdateRoleDescription",
    ];
    for (const role of ["Wardensec-Deploy", "Wardensec-Installer"]) {
      for (const a of roleWrites) expect(roleAllows(a, `${iam}:role/${role}`), `${a} ${role}`).toBe(false);
    }
    for (const a of ["iam:CreatePolicyVersion", "iam:DeletePolicy"]) {
      for (const p of ["Wardensec-Boundary-Deploy", "Wardensec-Boundary-Installer", "Wardensec-Deploy-1"]) {
        expect(roleAllows(a, `${iam}:policy/${p}`), `${a} ${p}`).toBe(false);
      }
    }
    // The base declares no resource the role may write, and says so.
    expect(NOT_UNDER_DEPLOY["wardensec-base.yaml"]).toContain("no service role");
    expect(Object.keys((baseTemplates.get("wardensec-base.yaml") as CfnObject).Resources as CfnObject)).not.toContain(
      "ReleaseBucket",
    );
  });

  // A stack update of a managed policy the install owns lists and reads its versions, so a window opened
  // by hand with Deploy-1 alone (the document that carries the policy writes) must therefore hold the reads too, on
  // the same two name patterns, and the boundary must not stand in their way.
  it("lets the generated policy scope read versions of the exact managed policies declared by the templates", () => {
    const statements = identity.Statement.filter((s) => s.Sid === "IamOwnPolicies");
    expect(statements).toHaveLength(3);
    const alone: Policy = { Version: "2012-10-17", Statement: statements };
    const iam = `arn:aws:iam::${ACCOUNT}`;
    const own = [`${iam}:policy/Wardensec-Deny-DataPlane`, `${iam}:policy/wardensec/Wardensec-Defend-DenyAll`];
    for (const action of [
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
      "iam:ListEntitiesForPolicy",
      "iam:ListPolicyVersions",
    ]) {
      for (const resource of own) {
        const req: Request = { principal: ROLE, action, resource, context: {} };
        expect(evaluate(NOBODY, alone, req, ACCOUNT).verdict, `${action} ${resource}`).toBe("allow");
        expect(evaluate(NOBODY, boundary, req, ACCOUNT).verdict, `boundary ${action} ${resource}`).toBe("allow");
      }
      // Every managed policy a stack the deploy role updates declares (gate, hub, edge, defend, member-defend...).
      for (const r of deployResources(templates).filter((x) => x.type === "AWS::IAM::ManagedPolicy")) {
        const [arn] = arnFor("iam:CreatePolicy", r);
        const req: Request = { principal: ROLE, action, resource: arn as string, context: {} };
        expect(evaluate(NOBODY, alone, req, ACCOUNT).verdict, `${action} ${r.file} ${r.logicalId}`).toBe("allow");
      }
      // Reads of a policy outside Warden's names stay off Deploy-1.
      const other: Request = { principal: ROLE, action, resource: `${iam}:policy/Customer-Policy`, context: {} };
      expect(evaluate(NOBODY, alone, other, ACCOUNT).verdict, `${action} other`).not.toBe("allow");
    }
  });

  it("covers every resource type the deploy templates declare, from AWS's handler permissions", () => {
    const types = new Set(deployResources(templates).map((r) => r.type));
    for (const t of types) {
      if (t === "AWS::CloudFormation::WaitConditionHandle") continue;
      expect(handlers[t], t).toBeDefined();
      expect(typeActions(t, handlers, templates).length, t).toBeGreaterThan(0);
    }
  });

  it("fails on a resource type it has no handler permissions for", () => {
    expect(() => typeActions("AWS::Example::Unknown", handlers, templates)).toThrow(DeployPolicyError);
  });

  it("grants every needed action, and nothing a template does not need", () => {
    const needed = neededActions(templates, handlers);
    const granted = identity.Statement.flatMap((s) =>
      typeof s.Action === "string" ? [s.Action] : [...(s.Action ?? [])],
    );
    for (const a of needed)
      expect(
        granted.some((g) => glob(g, a, true)),
        a,
      ).toBe(true);
    for (const g of granted) {
      if (g === "iam:PassRole") continue;
      if (!g.endsWith("*")) {
        expect(needed, g).toContain(g);
        continue;
      }
      // A wildcard is only ever a configuration read of a service whose same-verb reads are needed, twice or more.
      const m = /^([a-z0-9-]+):(Describe|Get|List)\*$/.exec(g);
      expect(m, g).not.toBeNull();
      const [, svc, verb] = m as RegExpExecArray;
      expect(EXACT_READS[svc as string] ?? [], g).not.toContain(verb);
      expect(needed.filter((a) => a.startsWith(`${svc}:`) && readVerb(a) === verb).length, g).toBeGreaterThanOrEqual(2);
    }
    expect(granted.some((g) => /^(s3|secretsmanager|kms|ecr):(Get|List|Describe)\*$/.test(g))).toBe(false);
    expect(granted.some((g) => g === "*" || /:\*$/.test(g))).toBe(false);
  });

  it("withholds only what a stated reason covers, and names only real handler actions", () => {
    const stale: string[] = [];
    for (const [type, list] of Object.entries(WITHHELD)) {
      const all = new Set(Object.values(handlers[type] ?? {}).flat());
      for (const w of list) {
        if (!withholdHolds(w, type, templates)) stale.push(`${type}: ${w.actions.join(" ")} is needed`);
        for (const a of w.actions) if (!all.has(a)) stale.push(`${type}: ${a} is not a handler action`);
      }
    }
    expect(stale).toEqual([]);
  });

  it("is a subset of the boundary: every grant on its own resources is allowed by both", { timeout: 120_000 }, () => {
    const failures: string[] = [];
    for (const s of identity.Statement) {
      for (const a of typeof s.Action === "string" ? [s.Action] : (s.Action ?? [])) {
        if (a.endsWith("*")) continue;
        for (const res of typeof s.Resource === "string" ? [s.Resource] : (s.Resource ?? [])) {
          const concrete =
            res === "*" ? `arn:aws:${a.split(":")[0]}:us-east-1:${ACCOUNT}:any/thing` : res.replace(/\*/g, "x");
          // A conditioned grant, asked with each value its condition admits, every other key it reads held.
          const conditioned = admitted(s.Condition as Record<string, Record<string, string | string[]>> | undefined);
          for (const ctx of conditioned.length === 0 ? [{}] : conditioned)
            if (!roleAllows(a, concrete, { ...contextFor(a), ...contextFor("iam:CreateRole"), ...ctx }))
              failures.push(`${s.Sid} ${a} ${concrete} ${JSON.stringify(ctx)}`);
        }
      }
    }
    expect(failures).toEqual([]);
  });

  it("grants nothing the boundary denies", () => {
    const own = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Gate`;
    const req = (action: string, resource: string): Request => ({ principal: ROLE, action, resource });
    // The identity policy itself never asks for these, so the boundary is never the only thing in the way.
    expect(evaluate(NOBODY, identity, req("iam:DeleteRolePermissionsBoundary", own), ACCOUNT).verdict).not.toBe(
      "allow",
    );
    for (const bucket of ["state", "authority"]) {
      for (const action of ["s3:PutObject", "s3:DeleteObject", "s3:RestoreObject", "s3:ReplicateObject"]) {
        const object = `arn:aws:s3:::wardensec-${bucket}-${ACCOUNT}-${INSTALL}/runs/x`;
        expect(evaluate(NOBODY, identity, req(action, object), ACCOUNT).verdict, `${action} ${bucket}`).not.toBe(
          "allow",
        );
      }
    }
    // A Warden role without a Warden boundary stays refused, by the boundary.
    expect(roleAllows("iam:CreateRole", own)).toBe(false);
    // Every role a deploy template bounds is a Wardensec- role, so the withheld boundary removal is never needed.
    for (const r of deployResources(templates).filter((x) => x.type === "AWS::IAM::Role")) {
      const p = r.resource.Properties as CfnObject;
      expect(p.PermissionsBoundary, r.logicalId).toBeDefined();
    }
  });

  // No stack runs the base or base-deploy as the deploy role, so nothing it deploys needs to write its own role, its
  // own policies or the base's boundaries; a stack operator inside an open window must not be able to leave it a grant
  // the window's close never takes off.
  it("never writes its own role, its own policies or the base's boundaries", () => {
    const iam = `arn:aws:iam::${ACCOUNT}`;
    const self = `${iam}:role/Wardensec-Deploy`;
    const own = (n: string) => ({ "iam:PolicyARN": `${iam}:policy/${n}` });
    for (const action of ["iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:TagRole", "iam:UntagRole"]) {
      expect(roleAllows(action, self), action).toBe(false);
    }
    for (const action of ["iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:UpdateRoleDescription"]) {
      expect(roleAllows(action, self), action).toBe(false);
    }
    for (const n of ["Wardensec-Anything", "Wardensec-Deploy-1", "wardensec/Wardensec-Defend-x"]) {
      expect(roleAllows("iam:AttachRolePolicy", self, own(n)), n).toBe(false);
      expect(roleAllows("iam:DetachRolePolicy", self, own(n)), n).toBe(false);
    }
    const names = ["Wardensec-Deploy-1", "Wardensec-Deploy-7", "Wardensec-Boundary-Deploy"];
    for (const n of [...names, "Wardensec-Boundary-Installer"]) {
      for (const action of ["iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion"]) {
        expect(roleAllows(action, `${iam}:policy/${n}`), `${action} ${n}`).toBe(false);
      }
      expect(
        evaluate(
          NOBODY,
          boundary,
          { principal: ROLE, action: "iam:SetDefaultPolicyVersion", resource: `${iam}:policy/${n}` },
          ACCOUNT,
        ).verdict,
        n,
      ).toBe("deny");
    }
    // the stacks' own roles and policies stay writable
    expect(roleAllows("iam:PutRolePolicy", `${iam}:role/Wardensec-Gate`, contextFor("iam:CreateRole"))).toBe(true);
    const retireBoundary = `${iam}:policy/Wardensec-Boundary-Gate-Retire`;
    expect(roleAllows("iam:CreatePolicy", retireBoundary)).toBe(false);
    expect(roleAllows("iam:DeletePolicy", retireBoundary)).toBe(false);
    expect(
      roleAllows("iam:PutRolePermissionsBoundary", `${iam}:role/Wardensec-Gate-Retire`, {
        "iam:PermissionsBoundary": retireBoundary,
      }),
    ).toBe(true);
    expect(roleAllows("iam:CreatePolicyVersion", `${iam}:policy/Wardensec-Boundary-Gate`)).toBe(false);
  });

  it("denies new boundary names and reuse of window policies", () => {
    const iam = `arn:aws:iam::${ACCOUNT}`;
    for (const [name, boundaryName] of [
      ["wardensec-node", "Node"],
      ["wardensec-signer", "Signer"],
      ["wardensec-secrets-reader", "SecretsReader"],
    ]) {
      const resource = `${iam}:role/${name}`;
      expect(roleAllows("iam:CreateRole", resource)).toBe(false);
      expect(
        roleAllows("iam:CreateRole", resource, {
          "iam:PermissionsBoundary": `${iam}:policy/Wardensec-Boundary-${boundaryName}`,
        }),
      ).toBe(true);
    }
    for (const action of ["iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicy"]) {
      expect(roleAllows(action, `${iam}:policy/Wardensec-Boundary-Test`)).toBe(false);
    }
    for (const role of ["Wardensec-Gate", "Wardensec-Console", "wardensec-node"]) {
      expect(
        roleAllows("iam:AttachRolePolicy", `${iam}:role/${role}`, {
          "iam:PolicyARN": `${iam}:policy/Wardensec-Deploy-1`,
        }),
      ).toBe(false);
    }
  });

  it("limits repository, alarm, dashboard and function operations", () => {
    const checks = [
      [
        "ecr:DeleteRepository",
        `arn:aws:ecr:us-east-1:${ACCOUNT}:repository/wardensec/${INSTALL}/wardensec`,
        `arn:aws:ecr:us-east-1:${ACCOUNT}:repository/wardensec/${OTHER_INSTALL}/wardensec`,
      ],
      [
        "cloudwatch:DeleteAlarms",
        `arn:aws:cloudwatch:us-east-1:${ACCOUNT}:alarm:wardensec-deadman`,
        `arn:aws:cloudwatch:us-east-1:${ACCOUNT}:alarm:payments-deadman`,
      ],
      [
        "cloudwatch:DeleteDashboards",
        `arn:aws:cloudwatch::${ACCOUNT}:dashboard/wardensec-health`,
        `arn:aws:cloudwatch::${ACCOUNT}:dashboard/payments-health`,
      ],
      [
        "lambda:GetFunction",
        `arn:aws:lambda:us-east-1:${ACCOUNT}:function:wardensec-gate`,
        `arn:aws:lambda:us-east-1:${ACCOUNT}:function:payments`,
      ],
    ] as const;
    for (const [action, own, foreign] of checks) {
      expect(roleAllows(action, own), own).toBe(true);
      expect(roleAllows(action, foreign), foreign).toBe(false);
    }
  });

  it("deletes no hosted zone: the product zone is kept, and the withholding lapses if it is not", () => {
    for (const zone of ["ZPRODUCT", "ZFOREIGN"])
      expect(roleAllows("route53:DeleteHostedZone", `arn:aws:route53:::hostedzone/${zone}`), zone).toBe(false);
    const kept = (WITHHELD["AWS::Route53::HostedZone"] ?? []).find((w) => w.retained === true);
    expect(kept?.actions).toEqual(["route53:DeleteHostedZone"]);
    const zone = (policy?: string): ReadonlyMap<string, CfnObject> =>
      new Map([
        [
          "wardensec-address.yaml",
          {
            Resources: {
              Zone: {
                Type: "AWS::Route53::HostedZone",
                DeletionPolicy: "Retain",
                ...(policy === undefined ? {} : { UpdateReplacePolicy: policy }),
                Properties: { Name: "console.example.com" },
              },
            },
          },
        ],
      ]);
    expect(withholdHolds(kept as NonNullable<typeof kept>, "AWS::Route53::HostedZone", zone("Retain"))).toBe(true);
    expect(withholdHolds(kept as NonNullable<typeof kept>, "AWS::Route53::HostedZone", zone("Delete"))).toBe(false);
    expect(withholdHolds(kept as NonNullable<typeof kept>, "AWS::Route53::HostedZone", zone())).toBe(false);
  });

  // An attacker holding role/Wardensec-Deploy inside a deploy window, on each hosting's own documents and boundary.
  describe("refuses the deploy-window attacks on each hosting", () => {
    const iam = `arn:aws:iam::${ACCOUNT}`;

    it("confines load-balancer writes to the ARN namespace declared by the edge in this account and Region", () => {
      const edge = templates.get("wardensec-edge.yaml") as CfnObject;
      const alb = (edge.Resources as Record<string, CfnObject>).Alb as CfnObject;
      const name = (alb.Properties as CfnObject).Name;
      const numbered = typeof name !== "string";
      if (numbered) expect(name).toEqual({ "Fn::Sub": "wardensec-${InstallId}-e${EdgeGeneration}" });
      else expect(name).toBe("wardensec-edge");
      const target = (n: string) =>
        `arn:aws:elasticloadbalancing:us-east-1:${ACCOUNT}:loadbalancer/app/${n}/50dc6c495c0c9188`;
      const owned = target(numbered ? `wardensec-${INSTALL}-e2` : "wardensec-edge");
      for (const [hosting, docs, ceiling] of hostings) {
        for (const action of [
          "elasticloadbalancing:CreateWebACLAssociation",
          "elasticloadbalancing:ModifyLoadBalancerAttributes",
          "elasticloadbalancing:DeleteLoadBalancer",
        ]) {
          const allows = (resource: string) =>
            roleAllows(action, resource, { "aws:ResourceTag/wardensec:install": INSTALL }, docOf(docs), ceiling);
          expect(allows(owned), `${hosting} ${action}`).toBe(true);
          for (const foreign of [
            target("wardensec-edge-other"),
            target("wardensec-zzzz2345-e2"),
            target(`wardensec-${INSTALL}x-e2`),
            owned.replace("us-east-1", "eu-west-1"),
            owned.replace(ACCOUNT, "999999999999"),
          ])
            expect(allows(foreign), `${hosting} ${action} ${foreign}`).toBe(false);
          if (numbered) expect(allows(target("wardensec-edge"))).toBe(false);
        }
      }
    });

    it("mints no role without an allowlisted boundary, whatever its name", () => {
      for (const [hosting, docs, ceiling] of hostings) {
        const policy = docOf(docs);
        for (const name of ["Wardensec-Gate", "Wardensec-Attacker", "wardensec-node", "payments-admin"]) {
          const role = `${iam}:role/${name}`;
          for (const action of ["iam:CreateRole", "iam:PutRolePermissionsBoundary"]) {
            for (const context of [
              {} as Context,
              { "iam:PermissionsBoundary": `${iam}:policy/Wardensec-Boundary-Deploy` },
              { "iam:PermissionsBoundary": `${iam}:policy/Wardensec-Boundary-Attacker` },
              { "iam:PermissionsBoundary": "arn:aws:iam::aws:policy/AdministratorAccess" },
            ])
              expect(roleAllows(action, role, context, policy, ceiling), `${hosting} ${action} ${name}`).toBe(false);
          }
          for (const action of ["iam:PutRolePolicy", "iam:AttachRolePolicy"])
            expect(roleAllows(action, role, {}, policy, ceiling), `${hosting} ${action} ${name}`).toBe(false);
        }
      }
    });

    it("refuses role writes below the workload root path even with an approved boundary", () => {
      for (const [, docs, ceiling] of hostings) {
        const policy = docOf(docs);
        const role = `${iam}:role/Wardensec-team/nested`;
        for (const action of [
          "iam:CreateRole",
          "iam:PutRolePolicy",
          "iam:PutRolePermissionsBoundary",
          "iam:AttachRolePolicy",
        ])
          expect(
            roleAllows(
              action,
              role,
              {
                "iam:PermissionsBoundary": `${iam}:policy/Wardensec-Boundary-Gate`,
                "iam:PolicyARN": `${iam}:policy/Wardensec-Example`,
              },
              policy,
              ceiling,
            ),
          ).toBe(false);
      }
    });

    it("configures Container Insights on the Fargate cluster without ECS account writes", () => {
      const hosted = loadDeployTemplates(ROOT, "ecs");
      const policy = docOf(ecsGrants);
      const cluster = `arn:aws:ecs:us-east-1:${ACCOUNT}:cluster/wardensec`;
      for (const [phase, action] of [
        ["create", "ecs:CreateCluster"],
        ["update", "ecs:UpdateClusterSettings"],
      ] as const) {
        expect(typeActions("AWS::ECS::Cluster", handlers, hosted, [phase])).toContain(action);
        expect(roleAllows(action, cluster, {}, policy, ecsBoundary)).toBe(true);
      }
      for (const action of ["ecs:PutAccountSetting", "ecs:PutAccountSettingDefault"])
        expect(roleAllows(action, "*", {}, policy, ecsBoundary)).toBe(false);
    });

    it("creates only tagged private Cloud Map namespaces in the install Region", () => {
      const docs = docOf(ecsGrants);
      const scope = requestTags({
        [INSTALL_TAG]: INSTALL,
        product: "wardensec",
        ...cloudFormationTags("wardensec-ecs", "ProxyNamespace"),
      });
      const create = "servicediscovery:CreatePrivateDnsNamespace";
      expect(roleAllows(create, "*", scope, docs, ecsBoundary)).toBe(true);
      expect(roleAllows(create, "*", {}, docs, ecsBoundary)).toBe(false);
      expect(roleAllows(create, "*", { ...scope, "aws:RequestedRegion": "us-west-2" }, docs, ecsBoundary)).toBe(false);
      for (const action of ["servicediscovery:CreateHttpNamespace", "servicediscovery:CreatePublicDnsNamespace"])
        expect(roleAllows(action, "*", scope, docs, ecsBoundary)).toBe(false);
    });

    it("requires both the proxy service request tags and ownership of its parent namespace", () => {
      const policy = docOf(ecsGrants);
      const cloudMap = `arn:aws:servicediscovery:us-east-1:${ACCOUNT}`;
      const namespace = `${cloudMap}:namespace/ns-id`;
      const service = `${cloudMap}:service/srv-id`;
      const tags = {
        ...cloudFormationTags("wardensec-ecs", "ProxyDiscovery"),
        [INSTALL_TAG]: INSTALL,
        product: "wardensec",
      };
      const requestCondition = {
        "aws:RequestTag/wardensec:install": INSTALL,
        "aws:RequestedRegion": "us-east-1",
        "aws:RequestTag/aws:cloudformation:stack-name": "wardensec-ecs",
        "aws:RequestTag/aws:cloudformation:logical-id": "ProxyDiscovery",
        "aws:RequestTag/product": "wardensec",
      };
      const statement = (Sid: string, Resource: string, StringEquals: Record<string, string>) => ({
        Sid,
        Effect: "Allow",
        Resource,
        Action: ["servicediscovery:CreateService"],
        Condition: {
          StringEquals,
          "ForAllValues:StringEquals": {
            "aws:TagKeys": [
              "wardensec:install",
              "product",
              "wardensec:release",
              ...Object.keys(cloudFormationTags("wardensec-ecs", "ProxyDiscovery")),
            ],
          },
        },
      });
      const createStatements = policy.Statement.filter((entry) =>
        entry.Action?.includes("servicediscovery:CreateService"),
      );
      expect(createStatements).toHaveLength(2);
      expect(createStatements).toEqual(
        expect.arrayContaining([
          statement("CreateCloudMapService", `${cloudMap}:service/srv-*`, requestCondition),
          statement("CreateCloudMapServiceInOwnNamespace", `${cloudMap}:namespace/ns-*`, {
            ...requestCondition,
            "aws:ResourceTag/wardensec:install": INSTALL,
          }),
        ]),
      );
      const canCreate = (parent: Context, serviceTags: Record<string, string>) =>
        roleAllows(
          "servicediscovery:CreateService",
          namespace,
          { ...requestTags(serviceTags), ...parent },
          policy,
          ecsBoundary,
        ) && roleAllows("servicediscovery:CreateService", service, requestTags(serviceTags), policy, ecsBoundary);
      const owned = resourceTags({ [INSTALL_TAG]: INSTALL });
      expect(canCreate(owned, tags)).toBe(true);
      expect(canCreate({}, tags)).toBe(false);
      expect(canCreate(resourceTags({ [INSTALL_TAG]: OTHER_INSTALL }), tags)).toBe(false);
      for (const [key, value] of Object.entries({
        "aws:cloudformation:logical-id": "OtherService",
        "aws:cloudformation:stack-name": "wardensec-hub",
        [INSTALL_TAG]: OTHER_INSTALL,
        product: "other",
        unexpected: "value",
      })) {
        expect(canCreate(owned, { ...tags, [key]: value }), key).toBe(false);
      }
      expect(
        roleAllows(
          "servicediscovery:CreateService",
          namespace.replace("us-east-1", "us-east-2"),
          {
            ...requestTags(tags),
            ...owned,
          },
          policy,
          ecsBoundary,
        ),
      ).toBe(false);
      for (const action of ["servicediscovery:UpdateService", "servicediscovery:DeleteService"]) {
        expect(roleAllows(action, service, owned, policy, ecsBoundary)).toBe(true);
        expect(roleAllows(action, service, {}, policy, ecsBoundary)).toBe(false);
      }
    });

    it("gives neither deploy role EventBridge or Logs resource-policy management", () => {
      for (const [, docs, ceiling] of hostings) {
        const identity = docOf(docs);
        for (const action of [
          "events:PutPermission",
          "events:RemovePermission",
          "logs:PutResourcePolicy",
          "logs:DeleteResourcePolicy",
        ])
          expect(roleAllows(action, "*", { "aws:RequestedRegion": "us-east-1" }, identity, ceiling), action).toBe(
            false,
          );
        expect(
          roleAllows("iam:UpdateAssumeRolePolicy", `${iam}:role/Wardensec-Trail-Forward`, {}, identity, ceiling),
        ).toBe(false);
      }
    });

    it("gives neither deploy role task revision retirement authority", () => {
      for (const [, docs, ceiling] of hostings) {
        for (const action of ["ecs:DeregisterTaskDefinition", "ecs:DeleteTaskDefinitions"])
          for (const resource of [
            "*",
            `arn:aws:ecs:us-east-1:${ACCOUNT}:task-definition/wardensec-scanner:12`,
            `arn:aws:ecs:us-east-1:${ACCOUNT}:task-definition/payments:2`,
          ])
            expect(roleAllows(action, resource, resourceTags({ [INSTALL_TAG]: INSTALL }), docOf(docs), ceiling)).toBe(
              false,
            );
      }
    });

    it("reserves DNS query log delivery mutations for the administrator", () => {
      for (const [, docs, ceiling] of hostings) {
        for (const action of ["logs:CreateLogDelivery", "logs:UpdateLogDelivery", "logs:DeleteLogDelivery"]) {
          expect(roleAllows(action, "*", { "aws:RequestedRegion": "us-east-1" }, docOf(docs), ceiling), action).toBe(
            false,
          );
        }
      }
      const admin = parseTemplate(
        readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-boundaries.yaml"), "utf8"),
      );
      const resources = admin.Resources as Record<string, CfnObject>;
      for (const id of ["DnsQueryLogGroup", "DnsQueryLoggingConfig", "DnsQueryLoggingAssociation"]) {
        expect(resources[id]?.Condition, id).toBe("IsEcs");
      }
      expect(resources.DnsQueryLoggingAssociation?.Properties).toEqual({
        ResolverQueryLogConfigId: { Ref: "DnsQueryLoggingConfig" },
        ResourceId: { Ref: "OwnVpcId" },
      });
    });

    it("grants no ability to create, update or delete saved queries on either hosting", () => {
      for (const [, docs, ceiling] of hostings) {
        for (const action of ["logs:PutQueryDefinition", "logs:DeleteQueryDefinition"])
          expect(roleAllows(action, "*", { "aws:RequestedRegion": "us-east-1" }, docOf(docs), ceiling)).toBe(false);
      }
    });

    it("pins hosted-zone creation to Cloud Map forwarding and Route 53's global Region", () => {
      const docs = sizedTemplateDocs({ ...INSTALL_VALUES, REGION: "us-east-2" });
      // The fuse is a timed Deny over the same template, not part of the grants this case reads.
      const policy = docOf(
        docs.filter(
          (doc) =>
            doc.template === "base-deploy-ecs" &&
            doc.logicalId !== "DeployFusePolicy" &&
            doc.logicalId !== "EcsPreviewBoundary",
        ),
      );
      const via = { "aws:CalledVia": ["servicediscovery.amazonaws.com"] };
      expect(policy.Statement.filter((statement) => statement.Action?.includes("route53:CreateHostedZone"))).toEqual([
        {
          Sid: "PrivateNamespaceZone",
          Effect: "Allow",
          Resource: "*",
          Action: ["route53:CreateHostedZone"],
          Condition: {
            "ForAnyValue:StringEquals": { "aws:CalledVia": "servicediscovery.amazonaws.com" },
            StringEquals: { "aws:RequestedRegion": "us-east-1" },
          },
        },
      ]);
      const ceiling = renderEcsBoundary("us-east-2");
      const zone = (context: Context) => roleAllows("route53:CreateHostedZone", "*", context, policy, ceiling);
      expect(zone(via)).toBe(true);
      expect(zone({})).toBe(false);
      expect(zone({ "aws:CalledVia": ["cloudformation.amazonaws.com"] })).toBe(false);
      expect(zone({ ...via, "aws:RequestedRegion": "us-east-2" })).toBe(false);
    });

    it("limits Cloud Map metadata updates to the managing tool and protects namespace ownership", () => {
      const policy = docOf(ecsGrants);
      const namespace = `arn:aws:servicediscovery:us-east-1:${ACCOUNT}:namespace/ns-id`;
      const owned = resourceTags({ [INSTALL_TAG]: INSTALL });
      const metadata = requestTags({ "managed-by": "cloudformation" });
      const allow = (action: string, context: Context) => roleAllows(action, namespace, context, policy, ecsBoundary);
      expect(allow("servicediscovery:TagResource", metadata)).toBe(true);
      expect(allow("servicediscovery:TagResource", {})).toBe(false);
      expect(allow("servicediscovery:TagResource", { "aws:RequestTag/managed-by": "cloudformation" })).toBe(false);
      expect(allow("servicediscovery:TagResource", requestTags({ "managed-by": "other" }))).toBe(false);
      expect(
        allow("servicediscovery:TagResource", requestTags({ "managed-by": "cloudformation", product: "other" })),
      ).toBe(false);
      expect(allow("servicediscovery:TagResource", { ...owned, ...metadata, "aws:RequestedRegion": "us-west-2" })).toBe(
        false,
      );
      expect(allow("servicediscovery:UntagResource", { "aws:TagKeys": ["managed-by"] })).toBe(true);
      expect(allow("servicediscovery:UpdatePrivateDnsNamespace", owned)).toBe(true);
      expect(allow("servicediscovery:DeleteNamespace", owned)).toBe(true);
      expect(allow("servicediscovery:DeleteNamespace", {})).toBe(false);
    });

    it("reads only the install's member code through FunctionCode on both hostings", () => {
      for (const [hosting, docs, ceiling] of hostings) {
        const policy = docOf(docs);
        const code = policy.Statement.find((s) => s.Sid === "FunctionCode");
        const bucket = `arn:aws:s3:::wardensec-templates-${ACCOUNT}-us-east-1-${INSTALL}`;
        expect(code?.Resource, hosting).toContain(`${bucket}/member-code/*`);
        expect(code?.Action).toEqual(["s3:GetObject", "s3:GetObjectVersion"]);
        const object = `${bucket}/member-code/${"a".repeat(64)}`;
        for (const action of ["s3:GetObject", "s3:GetObjectVersion"]) {
          expect(roleAllows(action, object, {}, policy, ceiling), hosting).toBe(true);
          expect(roleAllows(action, object.replace(INSTALL, OTHER_INSTALL), {}, policy, ceiling)).toBe(false);
          expect(roleAllows(action, object.replace("member-code/", "member-code-other/"), {}, policy, ceiling)).toBe(
            false,
          );
        }
        expect(roleAllows("s3:PutObject", object, {}, policy, ceiling)).toBe(false);
      }
    });

    it("deploys and removes the separate ECS Defend VPC without spending Watch's VPC grants", () => {
      const defend = docOf(ecsGrants.filter((d) => d.logicalId === "DeployPolicyDefend1"));
      const watch = docOf(ecsGrants.filter((d) => !d.logicalId.startsWith("DeployPolicyDefend")));
      const vpc = arnOf("ec2", "vpc").replace(/0$/, "f");
      const allow = (action: string, resource: string, context: Context, policy = defend) =>
        roleAllows(`ec2:${action}`, resource, context, policy, ecsBoundary);
      expect.soft(allow("CreateVpc", vpc, requestTags({ [INSTALL_TAG]: INSTALL })), "CreateVpc").toBe(true);
      expect(allow("CreateVpc", vpc, requestTags({ [INSTALL_TAG]: OTHER_INSTALL }))).toBe(false);
      expect(allow("CreateVpc", vpc, {})).toBe(false);
      const targets = {
        "route-table": [
          "AssociateRouteTable",
          "DisassociateRouteTable",
          "CreateRoute",
          "DeleteRoute",
          "ReplaceRoute",
          "DeleteRouteTable",
        ],
        "security-group": [
          "AuthorizeSecurityGroupIngress",
          "AuthorizeSecurityGroupEgress",
          "RevokeSecurityGroupIngress",
          "RevokeSecurityGroupEgress",
          "DeleteSecurityGroup",
        ],
        subnet: ["DeleteSubnet", "ModifySubnetAttribute"],
        vpc: ["ModifyVpcAttribute", "DeleteVpc"],
      };
      for (const [type, actions] of Object.entries(targets)) {
        const resource = type === "vpc" ? vpc : arnOf("ec2", type);
        const tags = (install: string, stack: string) => ({
          ...resourceTags({ [INSTALL_TAG]: install, "aws:cloudformation:stack-name": stack }),
          "ec2:Vpc": vpc,
        });
        for (const action of actions) {
          const own = tags(INSTALL, "wardensec-defend");
          expect.soft(allow(action, resource, own), action).toBe(true);
          expect(allow(action, resource, own, watch), action).toBe(false);
          expect(allow(action, resource, tags(OTHER_INSTALL, "wardensec-defend")), action).toBe(false);
          expect(allow(action, resource, tags(INSTALL, "wardensec-hub")), action).toBe(false);
        }
      }
    });

    it("refuses route changes in a foreign VPC even when the route table carries this install's tag", () => {
      const policy = docOf(ecsGrants);
      const table = arnOf("ec2", "route-table");
      const tagged = resourceTags({ [INSTALL_TAG]: INSTALL });
      const vpc = arnOf("ec2", "vpc");
      expect(roleAllows("ec2:CreateRoute", table, { ...tagged, "ec2:Vpc": vpc }, policy, ecsBoundary)).toBe(true);
      expect(
        roleAllows("ec2:CreateRoute", table, { ...tagged, "ec2:Vpc": vpc.replace(/0$/, "f") }, policy, ecsBoundary),
      ).toBe(false);
    });

    it("writes no Fargate network resource outside the install's tag and Region", () => {
      const policy = docOf(ecsGrants);
      const own = resourceTags({ [INSTALL_TAG]: INSTALL });
      for (const [action, type] of [
        ["ec2:AuthorizeSecurityGroupIngress", "security-group"],
        ["ec2:RevokeSecurityGroupEgress", "security-group"],
        ["ec2:CreateRoute", "route-table"],
        ["ec2:ReplaceRoute", "route-table"],
        ["ec2:DeleteRoute", "route-table"],
        ["ec2:CreateSubnet", "vpc"],
        ["ec2:DeleteSubnet", "subnet"],
        ["ec2:DeleteVpc", "vpc"],
      ] as const) {
        const arn = (region: string) => `arn:aws:ec2:${region}:${ACCOUNT}:${type}/foreign1234`;
        expect(roleAllows(action, arn("us-east-1"), {}, policy, ecsBoundary), `${action} untagged`).toBe(false);
        expect(
          roleAllows(action, arn("us-east-1"), resourceTags({ [INSTALL_TAG]: OTHER_INSTALL }), policy, ecsBoundary),
          `${action} other install`,
        ).toBe(false);
        expect(
          roleAllows(action, arn("eu-west-1"), { ...own, "aws:RequestedRegion": "eu-west-1" }, policy, ecsBoundary),
          `${action} other Region`,
        ).toBe(false);
      }
    });

    it("writes no untagged or foreign-named resource of the account", () => {
      for (const [hosting, docs, ceiling] of hostings) {
        const policy = docOf(docs);
        for (const [action, arn] of [
          ["route53:DeleteHostedZone", "arn:aws:route53:::hostedzone/ZFOREIGN"],
          ["s3:DeleteBucketPolicy", "arn:aws:s3:::payments-records"],
          ["lambda:UpdateFunctionCode", `arn:aws:lambda:us-east-1:${ACCOUNT}:function:payments`],
          ["ecr:DeleteRepository", `arn:aws:ecr:us-east-1:${ACCOUNT}:repository/payments`],
          ["cloudwatch:DeleteAlarms", `arn:aws:cloudwatch:us-east-1:${ACCOUNT}:alarm:payments-errors`],
          ["kms:ScheduleKeyDeletion", `arn:aws:kms:us-east-1:${ACCOUNT}:key/1234abcd-0000-0000-0000-000000000000`],
          ["kms:PutKeyPolicy", `arn:aws:kms:us-east-1:${ACCOUNT}:key/1234abcd-0000-0000-0000-000000000000`],
          ["logs:DeleteLogGroup", `arn:aws:logs:us-east-1:${ACCOUNT}:log-group:payments:*`],
          ["sns:DeleteTopic", `arn:aws:sns:us-east-1:${ACCOUNT}:payments`],
          ["iam:DeleteRole", `${iam}:role/payments-admin`],
          ["iam:CreatePolicyVersion", `${iam}:policy/payments-admin`],
          ["iam:CreatePolicyVersion", `${iam}:policy/Wardensec-Boundary-Node`],
          ["iam:CreatePolicyVersion", `${iam}:policy/Wardensec-Boundary-Forwarder`],
        ] as const)
          expect(roleAllows(action, arn, {}, policy, ceiling), `${hosting} ${action} ${arn}`).toBe(false);
      }
    });
  });

  it("denies EC2 writes in another Region even with matching install tags", () => {
    const tags = resourceTags({ [INSTALL_TAG]: INSTALL, "aws:cloudformation:stack-name": "wardensec-defend" });
    for (const [action, type] of [
      ["ec2:DeleteVpc", "vpc"],
      ["ec2:DeleteRoute", "route-table"],
      ["ec2:DeleteSecurityGroup", "security-group"],
    ] as const) {
      expect(roleAllows(action, `arn:aws:ec2:us-east-1:${ACCOUNT}:${type}/owned`, tags)).toBe(true);
      expect(roleAllows(action, `arn:aws:ec2:us-west-2:${ACCOUNT}:${type}/owned`, tags)).toBe(false);
    }
  });

  it("keeps IAM writes on Warden's own names and object reads on the code buckets", () => {
    const other = `arn:aws:iam::${ACCOUNT}:role/Administrator`;
    expect(roleAllows("iam:PutRolePolicy", other)).toBe(false);
    expect(roleAllows("iam:AttachRolePolicy", other)).toBe(false);
    expect(roleAllows("iam:CreatePolicyVersion", `arn:aws:iam::${ACCOUNT}:policy/AdministratorAccess`)).toBe(false);
    expect(roleAllows("iam:PassRole", other)).toBe(false);
    expect(roleAllows("s3:GetObject", `arn:aws:s3:::wardensec-state-${ACCOUNT}-${INSTALL}/runs/x`)).toBe(false);
    expect(roleAllows("s3:PutBucketPolicy", `arn:aws:s3:::someone-elses-bucket`)).toBe(false);
    expect(
      roleAllows("secretsmanager:GetSecretValue", `arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:db-AbCdEf`),
    ).toBe(false);
  });

  // Anyone who may operate a wardensec-* stack acts through the deploy role (its trust is CloudFormation's), so the role
  // itself must not mint a role that is not Warden's own shape: no fresh unbounded name, no foreign managed policy,
  // no inline grant on a role without a boundary, and never its own allow-everything boundary on another role.
  it("refuses the role shapes a stack operator could ask of it to become an administrator", () => {
    const iam = `arn:aws:iam::${ACCOUNT}`;
    const ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess";
    const bound = (b: string) => ({ "iam:PermissionsBoundary": `${iam}:policy/${b}` });
    const attach = (p: string) => ({ ...bound("Wardensec-Boundary-Gate"), "iam:PolicyARN": p });
    // A fresh lower-case role, bounded or not.
    for (const name of ["wardensec-x", "wardensec-admin", "wardensec-node2"]) {
      expect(roleAllows("iam:CreateRole", `${iam}:role/${name}`), name).toBe(false);
      expect(roleAllows("iam:CreateRole", `${iam}:role/${name}`, bound("Wardensec-Boundary-Gate")), name).toBe(false);
      expect(roleAllows("iam:PutRolePolicy", `${iam}:role/${name}`), name).toBe(false);
    }
    // A Wardensec- role under the deploy role's own boundary, created or re-bounded.
    for (const action of ["iam:CreateRole", "iam:PutRolePermissionsBoundary"]) {
      expect(roleAllows(action, `${iam}:role/Wardensec-x`, bound("Wardensec-Boundary-Deploy")), action).toBe(false);
      expect(roleAllows(action, `${iam}:role/Wardensec-Gate`, bound("Wardensec-Boundary-Deploy")), action).toBe(false);
      expect(roleAllows(action, `${iam}:role/Wardensec-x`), `${action} unbounded`).toBe(false);
      expect(roleAllows(action, `${iam}:role/Wardensec-x`, bound("Wardensec-Boundary-Gate")), action).toBe(true);
    }
    // A foreign managed policy on any role it writes; on the role without a boundary, only that role's own three.
    for (const role of ["Wardensec-Gate", "Wardensec-Deploy", "wardensec-node", "wardensec-signer"]) {
      expect(roleAllows("iam:AttachRolePolicy", `${iam}:role/${role}`, attach(ADMIN_POLICY)), role).toBe(false);
      expect(roleAllows("iam:AttachRolePolicy", `${iam}:role/${role}`, attach(`${iam}:policy/Admin`)), role).toBe(
        false,
      );
      expect(roleAllows("iam:AttachRolePolicy", `${iam}:role/${role}`), `${role} no key`).toBe(false);
    }
    for (const role of ["wardensec-node", "wardensec-signer", "wardensec-secrets-reader"]) {
      const wardenPolicy = attach(`${iam}:policy/Wardensec-Anything`);
      expect(roleAllows("iam:AttachRolePolicy", `${iam}:role/${role}`, wardenPolicy), role).toBe(false);
    }
    expect(roleAllows("iam:PutRolePolicy", `${iam}:role/wardensec-node`)).toBe(false);
    expect(
      roleAllows("iam:AttachRolePolicy", `${iam}:role/wardensec-node`, {
        ...bound("Wardensec-Boundary-Node"),
        "iam:PolicyARN": "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
      }),
    ).toBe(true);
    expect(
      roleAllows(
        "iam:AttachRolePolicy",
        `${iam}:role/Wardensec-Gate`,
        attach(`${iam}:policy/wardensec/Wardensec-Defend-x`),
      ),
    ).toBe(false);
    expect(
      roleAllows(
        "iam:AttachRolePolicy",
        `${iam}:role/Wardensec-Gate`,
        attach(`${iam}:policy/wardensec/Wardensec-Defend-Actions-1`),
      ),
    ).toBe(true);
    // Key material only through Secrets Manager, for its secrets.
    const key = `arn:aws:kms:us-east-1:${ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
    for (const action of ["kms:Decrypt", "kms:GenerateDataKey"]) {
      expect(roleAllows(action, key), action).toBe(false);
      expect(roleAllows(action, key, { "kms:ViaService": "s3.us-east-1.amazonaws.com" }), action).toBe(false);
      expect(roleAllows(action, key, { "kms:ViaService": "secretsmanager.us-east-1.amazonaws.com" }), action).toBe(
        true,
      );
    }
    // Writes of the pinned services only on Warden's own names.
    const foreign: [string, string][] = [
      ["lambda:UpdateFunctionCode", `arn:aws:lambda:us-east-1:${ACCOUNT}:function:payments`],
      ["lambda:AddPermission", `arn:aws:lambda:us-east-1:${ACCOUNT}:function:payments`],
      ["logs:DeleteLogGroup", `arn:aws:logs:us-east-1:${ACCOUNT}:log-group:/app/payments:*`],
      ["events:PutTargets", `arn:aws:events:us-east-1:${ACCOUNT}:rule/payments-nightly`],
      ["sns:SetTopicAttributes", `arn:aws:sns:us-east-1:${ACCOUNT}:payments-alerts`],
      ["sqs:SetQueueAttributes", `arn:aws:sqs:us-east-1:${ACCOUNT}:payments`],
      ["scheduler:UpdateSchedule", `arn:aws:scheduler:us-east-1:${ACCOUNT}:schedule/default/payments`],
    ];
    for (const [action, arn] of foreign) {
      expect(roleAllows(action, arn), action).toBe(false);
      const own = arn
        .replace("/app/payments", "/wardensec/x")
        .replace("default/payments", "wardensec-gate/x")
        .replace(/payments[-a-z]*/, "wardensec-x");
      expect(roleAllows(action, own), `${action} ${own}`).toBe(true);
    }
    // Policies only at Warden's own names and paths.
    expect(roleAllows("iam:CreatePolicy", `${iam}:policy/wardensec/Wardensec-Defend-DenyAll`)).toBe(true);
    for (const p of ["policy/wardensec/Other", "policy/other/Wardensec-x", "policy/wardensec-x", "policy/Admin"])
      expect(roleAllows("iam:CreatePolicy", `${iam}:${p}`), p).toBe(false);
  });

  // A write whose every resource type has a Warden name is never on "*"; the service reference knows every needed
  // action of a pinned service, so none falls to "*" by being unknown.
  it('puts no write of a nameable resource type on "*"', () => {
    const reference = loadServiceReference();
    const needed = neededActions(templates, handlers);
    for (const a of needed) {
      const svc = a.slice(0, a.indexOf(":"));
      if (SERVICE_PINS[svc] !== undefined)
        expect(reference[svc]?.actions[a.slice(a.indexOf(":") + 1)], `${a} in ${SERVICE_REFERENCE_FILE}`).toBeDefined();
    }
    const open = identity.Statement.filter((st) => st.Resource === "*" && st.Condition === undefined).flatMap((st) =>
      typeof st.Action === "string" ? [st.Action] : [...(st.Action ?? [])],
    );
    const pinnable = needed.filter((a) => pinOf(a, reference) !== null);
    expect(pinnable.length).toBeGreaterThan(30);
    for (const a of pinnable) expect(open, a).not.toContain(a);
    // The pins stay what the reference names: a function by its name; a call that also names a config by id stays open.
    expect(pinOf("lambda:UpdateFunctionCode", reference)).toEqual([
      `arn:\${AWS::Partition}:lambda:*:\${AWS::AccountId}:function:wardensec-*`,
    ]);
    expect(pinOf("lambda:PutFunctionCodeSigningConfig", reference)).toBeNull();
    expect(pinOf("logs:PutMetricFilter", reference)).toBeNull();
  });

  // A05's node group under the deploy role: the role A05 creates, or the borrowed one A02 wrote into the base, and no
  // other (src/setup/resolve.ts refuses a typed node role the base does not name).
  it("lets A05 pass the created node role, or the borrowed one only while the base names it", () => {
    const BORROWED = "arn:aws:iam::000000000000:role/reference-cluster-with-a-long-name-0123456789-node-role";
    const context = { "iam:PassedToService": "eks.amazonaws.com" };
    expect(roleAllows("iam:PassRole", `arn:aws:iam::${ACCOUNT}:role/wardensec-node`, context)).toBe(true);
    expect(roleAllows("iam:PassRole", BORROWED, context)).toBe(true);
    expect(roleAllows("iam:PassRole", BORROWED, { "iam:PassedToService": "lambda.amazonaws.com" })).toBe(false);
    expect(roleAllows("iam:PassRole", `arn:aws:iam::${ACCOUNT}:role/eks-other-node-role`)).toBe(false);
    // With no node role in the base, the statement is gone: the borrowed role is refused, the created one passes.
    const unnamed: Policy = {
      Version: "2012-10-17",
      Statement: identity.Statement.filter((st) => st.Sid !== "PassNodeRole"),
    };
    const asked = (resource: string) =>
      evaluate(NOBODY, unnamed, { principal: ROLE, action: "iam:PassRole", resource, context }, ACCOUNT).verdict;
    expect(asked(BORROWED)).not.toBe("allow");
    expect(asked(`arn:aws:iam::${ACCOUNT}:role/wardensec-node`)).toBe("allow");
  });

  it("passes exactly the roles the templates hand a service, the base's node role only while it names one", () => {
    const pass = identity.Statement.filter(
      (s) => s.Action === "iam:PassRole" || (Array.isArray(s.Action) && s.Action.includes("iam:PassRole")),
    );
    const passed = pass.flatMap((s) => (typeof s.Resource === "string" ? [s.Resource] : [...(s.Resource ?? [])]));
    expect(passed.every((r) => !r.includes("*"))).toBe(true);
    // BASE_MAP renders HasNodeRole true, so the base's NodeRoleArn is among them.
    expect(passed).toContain("arn:aws:iam::000000000000:role/reference-cluster-with-a-long-name-0123456789-node-role");
    const t = baseTemplates.get("wardensec-base-deploy.yaml") as CfnObject;
    const text = JSON.stringify(t.Resources);
    expect(text).toContain('"Fn::If":["HasNodeRole"');
  });

  // The removed ECS bootstrap function has no deploy grant to create or pass its role.
  it("passes the removed ECS bootstrap role to no service", () => {
    const role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-EcsBootstrap`;
    for (const service of ["lambda.amazonaws.com", "ecs-tasks.amazonaws.com"])
      expect(roleAllows("iam:PassRole", role, { "iam:PassedToService": service }), service).toBe(false);
    expect(roleAllows("iam:PassRole", role)).toBe(false);
  });

  // Every call of every resource, asked on its real ARNs: a few thousand evaluations of the whole policy.
  it.each([
    ["eks", "all"],
    ["ecs", "all"],
    ["eks", "watch"],
    ["ecs", "watch"],
    ["eks", "gate-tagged member-defend"],
    ["ecs", "gate-tagged member-defend"],
  ] as const)(
    "simulates %s %s create, update and delete handler requests",
    (hosting, slice) => {
      const member = slice === "gate-tagged member-defend";
      const hosted = loadDeployTemplates(ROOT, hosting, member ? "all" : slice);
      const ceiling = hosting === "ecs" ? ecsBoundary : boundary;
      const policy: Policy = {
        Version: "2012-10-17",
        Statement: (hosting === "ecs" ? ecsGrants : grants)
          .filter((d) => slice !== "watch" || !d.logicalId.startsWith("DeployPolicyDefend"))
          .flatMap((d) => (d.doc as Policy).Statement),
      };
      const failures: string[] = [];
      const resources = deployResources(hosted).filter((r) => !member || r.file === "wardensec-member-defend.yaml");
      if (member) expect(resources.map((r) => r.logicalId)).toContain("FenceWriterCodeSigningConfig");
      for (const r of resources) {
        if (r.type === "AWS::CloudFormation::WaitConditionHandle") continue;
        // The Lambda registry handlers list the Lambda API, not its dependent artifact read by the caller.
        if (r.file === "wardensec-edge.yaml" && r.logicalId === "SignerFunction") {
          const p = r.resource.Properties as CfnObject;
          const bucket = value((p.Code as CfnObject).S3Bucket, r.file);
          const key = value((p.Code as CfnObject).S3Key, r.file);
          for (const action of ["s3:GetObject", "s3:GetObjectVersion"])
            if (
              bucket === null ||
              key === null ||
              !roleAllows(action, `arn:aws:s3:::${bucket}/${key}`, {}, policy, ceiling)
            )
              failures.push(`SignerFunction ${action}: missing signed-code read`);
        }
        for (const phase of ["create", "update", "delete"] as const) {
          const actions = typeActions(r.type, handlers, hosted, [phase]);
          let asked = 0;
          for (const a of actions) {
            for (const c of handlerRequests(a, r, phase, hosting)) {
              asked++;
              const context = member ? memberStackContext(r, c.action, c.context) : c.context;
              if (!roleAllows(c.action, c.resource, context, policy, ceiling))
                failures.push(`${c.what} ${phase} ${c.action} ${c.resource} ${JSON.stringify(context)}`);
            }
          }
          if (member && actions.length && !asked) failures.push(`${r.logicalId} ${phase}: no handler request tested`);
        }
        for (const path of PASSED_ROLE_PROPERTIES[r.type] ?? []) {
          for (const v of valuesAt(r.resource, path)) {
            const id = isObj(v) && Array.isArray(v["Fn::GetAtt"]) ? String(v["Fn::GetAtt"][0]) : null;
            const arn =
              id !== null
                ? `arn:aws:iam::${ACCOUNT}:role/${value(resourceProps(r.file, id).RoleName, r.file)}`
                : isObj(v) && v.Ref === "NodeRoleArn"
                  ? "arn:aws:iam::000000000000:role/reference-cluster-with-a-long-name-0123456789-node-role"
                  : value(v, r.file);
            if (
              arn === null ||
              !roleAllows(
                "iam:PassRole",
                arn,
                { "iam:PassedToService": PASSED_TO_SERVICE[r.type] ?? "" },
                policy,
                ceiling,
              )
            )
              failures.push(`${r.file} ${r.logicalId} PassRole ${arn}`);
          }
        }
      }
      expect(failures).toEqual([]);
    },
    120_000,
  );

  it("limits ECS Defend network creation to its enclave VPC and keeps each resource service separate", () => {
    const parts = ecsGrants.filter((d) => d.logicalId.startsWith("DeployPolicyDefend"));
    const policy: Policy = { Version: "2012-10-17", Statement: parts.flatMap((d) => (d.doc as Policy).Statement) };
    const vpc = `arn:aws:ec2:us-east-1:${ACCOUNT}:vpc/vpc-0123456789abcdef1`;
    const install = { "aws:ResourceTag/wardensec:install": INSTALL };
    for (const action of ["ec2:CreateSubnet", "ec2:CreateSecurityGroup", "ec2:CreateRouteTable"]) {
      expect(roleAllows(action, vpc, install, policy, ecsBoundary), action).toBe(false);
      expect(
        roleAllows(action, vpc, { ...install, "aws:ResourceTag/wardensec:defend-net": "true" }, policy, ecsBoundary),
        action,
      ).toBe(true);
    }
    for (const row of policy.Statement)
      for (const arn of asList(row.Resource).filter((r) => r.startsWith("arn:")))
        expect(asList(row.Action).every((action) => arn.startsWith(`arn:aws:${action.split(":")[0]}:`))).toBe(true);
  });

  // Verify the finished deploy policy against every action the registry schemas list on the real ARNs and keys.
  // The generator's lists came from the registry schemas, and this test checks every resource of every stack the deploy
  // role applies, leaving out only what data/iam/deploy-exclusions.json names with its reason.
  it("allows every action the schemas list for create, update and delete of every resource the stacks declare, bar the exclusions", () => {
    const exclusions = loadExclusions();
    const excluded = (type: string, raw: string): boolean =>
      (exclusions[type] ?? []).some((e) => e.actions.includes(raw) && withholdHolds(e, type, templates));
    const failures: string[] = [];
    const unmodelled: string[] = [];
    let asked = 0;
    for (const r of deployResources(templates)) {
      if (r.type === "AWS::CloudFormation::WaitConditionHandle") continue;
      const h = handlers[r.type];
      expect(h, r.type).toBeDefined();
      for (const phase of ["create", "update", "delete"] as const) {
        for (const raw of (h as Handlers)[phase] ?? []) {
          // Names the registry lists that IAM does not have are asked as the IAM name that authorises the same call;
          // iam:PassRole has its own test (the roles the templates hand a service).
          const a = raw in NOT_IAM_ACTIONS ? NOT_IAM_ACTIONS[raw] : raw;
          if (a === null || a === undefined || NEVER_FROM_HANDLERS.includes(a) || excluded(r.type, raw)) continue;
          const calls = handlerRequests(a, r, phase, r.file === "wardensec-ecs.yaml" ? "ecs" : undefined);
          // A pinned call with no request modelled would pass without anything asking it: that is how a handler's
          // cross-service resource went unasked.
          if (pinnedCall(a) && calls.length === 0 && !skipsRequest(a, r))
            unmodelled.push(`${r.file} ${r.logicalId} ${a}`);
          for (const c of calls) {
            asked++;
            if (
              !roleAllows(
                c.action,
                c.resource,
                c.context,
                identity,
                r.file === "wardensec-ecs.yaml" ? ecsBoundary : boundary,
              )
            )
              failures.push(`${c.what} ${phase} ${a} ${c.resource} ${JSON.stringify(c.context)}`);
          }
        }
      }
    }
    expect({ failures, unmodelled }).toEqual({ failures: [], unmodelled: [] });
    expect(asked).toBeGreaterThan(2000);
  }, 240_000);

  it("keeps every exclusion to a stated one-line reason, a real handler action of the type, and a template that still never needs it", () => {
    const stale: string[] = [];
    for (const [type, list] of Object.entries(loadExclusions())) {
      const all = new Set(Object.values(handlers[type] ?? {}).flat());
      expect(list.length, type).toBeGreaterThan(0);
      for (const e of list) {
        if (!/^[^\n]{12,300}$/.test(e.reason)) stale.push(`${type}: ${e.actions.join(" ")} has no one-line reason`);
        if (!withholdHolds(e, type, templates)) stale.push(`${type}: ${e.actions.join(" ")} is needed by a template`);
        for (const a of e.actions) if (!all.has(a)) stale.push(`${type}: ${a} is not a handler action`);
      }
    }
    expect(stale).toEqual([]);
  });

  // Lambda checks the network of a VPC-attached function with the caller's own permissions, on create and on every
  // update: https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html#configuration-vpc-permissions
  it("lets the creator of every VPC-attached function make Lambda's caller-side network check", () => {
    const CHECK = [
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSubnets",
      "ec2:DescribeVpcs",
      "ec2:GetSecurityGroupsForVpc",
    ];
    const attached = deployResources(templates).filter(
      (r) => r.type === "AWS::Lambda::Function" && valuesAt(r.resource, "VpcConfig").length > 0,
    );
    expect(attached.map((r) => `${r.file} ${r.logicalId}`).sort()).toEqual(
      expect.arrayContaining([
        "wardensec-gate.yaml HandsFunction",
        "wardensec-gate.yaml RetireKubeFunction",
        "wardensec-hub.yaml ChecksFunction",
      ]),
    );
    for (const which of ["create", "update"] as const) {
      const actions = typeActions("AWS::Lambda::Function", handlers, templates, [which]);
      for (const a of CHECK) expect(actions, `${which} ${a}`).toContain(a);
    }
    const vpc = `arn:aws:ec2:us-east-1:${ACCOUNT}:vpc/vpc-0123456789abcdef0`;
    for (const a of CHECK) {
      expect(roleAllows(a, "*"), a).toBe(true);
      expect(roleAllows(a, vpc), a).toBe(true);
    }
  });

  // A role a template names from a parameter is created by the deploy role, so the parameter admits only names its
  // role scope covers; every template that carries the spoke role's name holds it to the same pattern.
  it("holds every role name a template takes as a parameter inside the deploy role's role scope", () => {
    const patterns = new Set<string>();
    let seen = 0;
    for (const r of deployResources(templates).filter((x) => x.type === "AWS::IAM::Role")) {
      const name = (r.resource.Properties as CfnObject).RoleName;
      if (!isObj(name) || typeof name.Ref !== "string") continue;
      seen++;
      const t = templates.get(r.file) as CfnObject;
      const param = (t.Parameters as Record<string, CfnObject>)[name.Ref] as CfnObject;
      const re = new RegExp(String(param.AllowedPattern));
      const lane = /^ModelLane(Lead|Triage|Hunt|Refuter)Role$/.exec(name.Ref)?.[1]?.toLowerCase();
      if (lane === undefined) patterns.add(String(param.AllowedPattern));
      expect(re.test(String(param.Default)), `${r.file} ${name.Ref} default`).toBe(true);
      for (const outside of ["SecurityAuditRole", "wardensec-spoke", "WardensecSpoke", "Wardensec-", "x".repeat(64)])
        expect(re.test(outside), `${r.file} ${name.Ref} ${outside}`).toBe(false);
      if (lane === undefined) {
        expect(re.test(`Wardensec-${"a".repeat(14)}`)).toBe(true);
        expect(re.test(`Wardensec-${"a".repeat(15)}`)).toBe(false);
      } else {
        expect(re.source).toBe(`^Wardensec-Model-${lane}-[a-f0-9]{39}$`);
        expect(re.test(`Wardensec-Model-${lane}-${"a".repeat(39)}`)).toBe(true);
        expect(re.test(`Wardensec-Model-other-${"a".repeat(39)}`)).toBe(false);
      }
      expect(
        roleAllows(
          "iam:CreateRole",
          `arn:aws:iam::${ACCOUNT}:role/${String(param.Default)}`,
          contextFor("iam:CreateRole"),
        ),
      ).toBe(true);
    }
    expect(seen).toBeGreaterThan(0);
    let carried = 0;
    for (const f of readdirSync(resolve(ROOT, "infra/cloudformation")).filter((n) => n.endsWith(".yaml"))) {
      const text = readFileSync(resolve(ROOT, "infra/cloudformation", f), "utf8");
      for (const m of text.matchAll(/SpokeRoleName:\n(?:\s+[A-Za-z]+:.*\n)*?\s+AllowedPattern: (.*)\n/g)) {
        patterns.add(JSON.parse(m[1] as string) as string);
        carried++;
      }
    }
    expect(carried).toBeGreaterThanOrEqual(6);
    expect([...patterns]).toEqual(["^Wardensec-[\\w+=,.@-]{1,14}$"]);
  });

  it("passes the private-upstream pull role when a pull-through rule names one", () => {
    const gate = structuredClone(templates.get("wardensec-gate.yaml") as CfnObject);
    const res = gate.Resources as Record<string, CfnObject>;
    res.UpstreamPullRole = { Type: "AWS::IAM::Role", Properties: { RoleName: "Wardensec-Upstream-Pull" } };
    const pullRole: CfnObject = { "Fn::GetAtt": ["UpstreamPullRole", "Arn"] };
    const cacheProperties: CfnObject = { CustomRoleArn: pullRole };
    res.TestCacheRule = { Type: "AWS::ECR::PullThroughCacheRule", Properties: cacheProperties };
    const withPull = new Map(templates);
    withPull.set("wardensec-gate.yaml", gate);
    expect(
      withholdHolds(
        WITHHELD["AWS::ECR::PullThroughCacheRule"]?.[0] as never,
        "AWS::ECR::PullThroughCacheRule",
        withPull,
      ),
    ).toBe(true);
    expect(passedRoles(withPull)).toContainEqual({
      sub: `arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/Wardensec-Upstream-Pull`,
    });
    // A passed role the generator cannot name stops the build rather than widening the grant.
    cacheProperties.CustomRoleArn = { Ref: "SomeParameter" };
    expect(() => passedRoles(withPull)).toThrow(DeployPolicyError);
  });
});

// The pins on the services that name resources by generated ids, asked as AWS would answer: what CloudFormation's
// handlers send passes, and the shapes a Deploy session could aim at someone else's resources are refused, except the
// residual the generator names, which is asserted as stated.
describe("the generated-id pins", () => {
  const ARN = (svc: string, rest: string): string => `arn:aws:${svc}:us-east-1:${ACCOUNT}:${rest}`;
  const tags = (install: string | null): Record<string, string> =>
    install === null ? { product: "wardensec" } : { product: "wardensec", [INSTALL_TAG]: install };
  const bypassable = new Set(pins.bypassable.map((b) => b.type));

  it("asks every type whose create or update handler names a pinned call, on its real ARNs", () => {
    const missing: string[] = [];
    let asked = 0;
    for (const r of deployResources(templates)) {
      const calls = typeActions(r.type, handlers, templates, ["create", "update"]).filter(pinnedCall);
      if (calls.length === 0) continue;
      const checks = calls.flatMap((a) => handlerChecks(a, r, "create"));
      if (checks.length === 0) missing.push(`${r.file} ${r.logicalId} ${r.type}`);
      asked += checks.length;
    }
    expect(missing).toEqual([]);
    expect(asked).toBeGreaterThan(300);
    // A type that writes records outside the record forms has no sequence: the certificate's are its validation CNAMEs.
    const cert = deployResources(templates).find(
      (r) => r.type === "AWS::CertificateManager::Certificate",
    ) as DeployResource;
    expect(
      handlerChecks("route53:ChangeResourceRecordSets", cert, "create").map(
        (c) => c.context["route53:ChangeResourceRecordSetsNormalizedRecordNames"],
      ),
    ).toEqual([
      [`_3639ac514e785e898d2646601fa950d5.console.${ZONE}`],
      [`_3639ac514e785e898d2646601fa951d5.sign.${ZONE}`],
    ]);
  });

  // A call one service makes into another for a resource it names (an association's target, a launch template) is
  // checked by the other service, and nothing says that check carries the tag. The pool carried the install tag and
  // cognito-idp:AssociateWebACL was still refused under aws:ResourceTag. A tag condition on such a call is therefore a
  // claim to prove, and the only one proven is the node group's launch (AWS's own EKS page, see HANDLER_CALLS).
  it("rests no tag condition on a call that only other services' types make, except the node group's launch", () => {
    const service = (type: string): string => serviceOfType(type) ?? (type.split("::")[1] as string).toLowerCase();
    const types = [...new Set(deployResources(templates).map((r) => r.type))];
    const across = new Map<string, string[]>();
    for (const g of pins.grants) {
      if (
        !JSON.stringify(g.condition ?? {}).includes("aws:ResourceTag") &&
        !JSON.stringify(g.condition ?? {}).includes("aws:RequestTag")
      )
        continue;
      const callers = types.filter((t) =>
        Object.values(handlers[t] ?? {})
          .flat()
          .some((a) => a.toLowerCase() === g.action.toLowerCase()),
      );
      if (!callers.some((t) => service(t) === serviceOf(g.action))) across.set(g.action, callers);
    }
    expect([...across]).toEqual([["ec2:RunInstances", ["AWS::EKS::Nodegroup"]]]);
  });

  it("allows each create with this install's tag and its create-time tag permission, and refuses another install id or none", () => {
    const cases: [string, string, string, string, Context][] = [
      [
        "wafv2:CreateIPSet",
        ARN("wafv2", "regional/ipset/wardensec-block-v4/0123"),
        "wafv2:TagResource",
        ARN("wafv2", "regional/ipset/wardensec-block-v4/0123"),
        {},
      ],
      [
        "eks:CreateNodegroup",
        ARN("eks", "cluster/reference-cluster"),
        "eks:TagResource",
        ARN("eks", "nodegroup/reference-cluster/wardensec/0123"),
        {},
      ],
      [
        "eks:CreateAddon",
        ARN("eks", "cluster/reference-cluster"),
        "eks:TagResource",
        ARN("eks", "addon/reference-cluster/eks-pod-identity-agent/0123"),
        {},
      ],
      [
        "eks:CreateAccessEntry",
        ARN("eks", "cluster/reference-cluster"),
        "eks:TagResource",
        ARN("eks", `access-entry/reference-cluster/role/${ACCOUNT}/Wardensec-Gate-Kube/0123`),
        {
          "eks:principalArn": `arn:aws:iam::${ACCOUNT}:role/Wardensec-Gate-Kube`,
          "eks:kubernetesGroups": ["wardensec-gate"],
        },
      ],
      ["ec2:CreateVpc", ARN("ec2", "vpc/vpc-0123"), "ec2:CreateTags", ARN("ec2", "vpc/vpc-0123"), {}],
      [
        "ec2:CreateSecurityGroup",
        ARN("ec2", "security-group/sg-0123"),
        "ec2:CreateTags",
        ARN("ec2", "security-group/sg-0123"),
        {},
      ],
      [
        "elasticloadbalancing:CreateLoadBalancer",
        ARN("elasticloadbalancing", "loadbalancer/app/wardensec-abcdefgh-e1/0123"),
        "elasticloadbalancing:AddTags",
        ARN("elasticloadbalancing", "loadbalancer/app/wardensec-abcdefgh-e1/0123"),
        {},
      ],
      [
        "elasticloadbalancing:CreateTargetGroup",
        ARN("elasticloadbalancing", "targetgroup/wardensec-edge-con/0123"),
        "elasticloadbalancing:AddTags",
        ARN("elasticloadbalancing", "targetgroup/wardensec-edge-con/0123"),
        {},
      ],
    ];
    for (const [create, at, tag, tagged, extra] of cases) {
      const svc = serviceOf(create);
      const key = CREATE_ACTION[svc];
      // CloudFormation sends its reserved stack tags with an EKS create; EKS evaluates them in aws:TagKeys only.
      const stack =
        svc !== "eks"
          ? {}
          : tagged.includes(":access-entry/")
            ? cloudFormationTags("wardensec-gate", "HandsAccessEntry")
            : cloudFormationTags("wardensec-cluster", "NodeGroup");
      const tagCtx = (install: string | null): Context => ({
        ...liveRequestTags({ ...tags(install), ...stack }),
        ...(key === undefined ? {} : { [key]: create.split(":")[1] as string }),
      });
      expect(roleAllows(create, at, { ...requestTags(tags(INSTALL)), ...extra }), create).toBe(true);
      expect(roleAllows(tag, tagged, tagCtx(INSTALL)), `${create} ${tag}`).toBe(true);
      for (const other of [OTHER_INSTALL, null]) {
        expect(roleAllows(create, at, { ...requestTags(tags(other)), ...extra }), `${create} ${other}`).toBe(false);
        // The create-time tag grant is not the tag write on an install-tagged resource: another id is refused there too.
        expect(roleAllows(tag, tagged, tagCtx(other)), `${create} ${tag} ${other}`).toBe(false);
      }
    }
    // With no stack tag to hold it, the tag write reaches another workload's node group or add-on, the stated
    // residual; a Pod Identity association stays out of reach.
    for (const tagged of ["nodegroup/payments/ng/0123", "addon/payments/vpc-cni/0123"])
      expect(roleAllows("eks:TagResource", ARN("eks", tagged), requestTags(tags(INSTALL))), tagged).toBe(true);
    expect(
      roleAllows("eks:TagResource", ARN("eks", "podidentityassociation/payments/a-0123"), requestTags(tags(INSTALL))),
    ).toBe(false);
    // No template creates a cluster, so the role holds no CreateCluster at all.
    expect(roleAllows("eks:CreateCluster", ARN("eks", "cluster/x"), requestTags(tags(INSTALL)))).toBe(false);
    // An EC2 or ELB tag write with no create call named is a tag on something that exists: refused on an untagged one.
    expect(roleAllows("ec2:CreateTags", ARN("ec2", "vpc/vpc-0c0ffee"), requestTags(tags(INSTALL)))).toBe(false);
    expect(
      roleAllows(
        "elasticloadbalancing:AddTags",
        ARN("elasticloadbalancing", "loadbalancer/app/wardensec-x/1"),
        requestTags(tags(INSTALL)),
      ),
    ).toBe(false);
  });

  it("allows a release re-tag that keeps the install id, and refuses one that changes or removes it", () => {
    const failures: string[] = [];
    for (const r of deployResources(templates)) {
      const id = ID_TYPES[r.type];
      if (id?.resource === undefined || !tagged(r.type, schemas)) continue;
      const svc = serviceOfType(r.type);
      const call = tagCallOf(svc);
      if (call === undefined || svc === "route53") continue;
      const arn = ownArn(r);
      const now = { ...tagsOf(r), "wardensec:release": "1111" };
      const next = (install: string | undefined): Record<string, string> => {
        const t: Record<string, string> = { ...tagsOf(r), "wardensec:release": "2222" };
        if (install === undefined) delete t[INSTALL_TAG];
        else t[INSTALL_TAG] = install;
        return t;
      };
      const say = (what: string) => `${r.file} ${r.logicalId} ${what}`;
      if (!roleAllows(call.tag, arn, { ...resourceTags(now), ...requestTags(next(INSTALL)) }))
        failures.push(say("re-tag refused"));
      if (roleAllows(call.tag, arn, { ...resourceTags(now), ...requestTags(next(OTHER_INSTALL)) }))
        failures.push(say("install id changed"));
      if (call.untag !== null) {
        if (roleAllows(call.untag, arn, { ...resourceTags(now), "aws:TagKeys": [INSTALL_TAG] }))
          failures.push(say("install tag removed"));
        if (!roleAllows(call.untag, arn, { ...resourceTags(now), "aws:TagKeys": ["product"] }))
          failures.push(say("other tag kept"));
      }
    }
    expect(failures).toEqual([]);
  });

  it("refuses every pinned change on an untagged resource of the account, outside the stated residual", () => {
    const failures: string[] = [];
    let refused = 0;
    for (const r of deployResources(templates)) {
      for (const phase of ["update", "delete"] as const) {
        for (const a of typeActions(r.type, handlers, templates, [phase]).filter(pinnedCall)) {
          const svc = serviceOf(a);
          const call = tagCallOf(svc);
          if (call?.tag === a || call?.untag === a) continue;
          for (const c of handlerChecks(a, r, phase)) {
            if (!Object.keys(c.context).some((k) => k.startsWith("aws:ResourceTag/"))) continue;
            const foreign = c.resource
              .replace(/wardensec-[a-z0-9-]+/g, "payments")
              .replace(/0123456789abcdef0/g, CUSTOMER);
            const stripped = Object.fromEntries(
              Object.entries(c.context).filter(([k]) => !k.startsWith("aws:ResourceTag/")),
            );
            if (roleAllows(a, foreign, stripped)) {
              // Only a type the residual names stays open to any resource of it.
              const type = Object.keys(reference[svc]?.actions[a.split(":")[1] as string]?.resources ?? {});
              const stated = pins.residual.some((x) => x.service === svc && type.includes(x.subject));
              if (!stated) failures.push(`${c.what} ${a} ${foreign}`);
            } else refused++;
          }
        }
      }
    }
    expect(failures).toEqual([]);
    expect(refused).toBeGreaterThan(100);
  });

  it("refuses the install tag written onto someone else's resource, except on the types it names as bypassable", () => {
    const failures: string[] = [];
    for (const type of idTypesUsed(templates)) {
      const id = ID_TYPES[type];
      if (id?.resource === undefined || !tagged(type, schemas)) continue;
      const svc = serviceOfType(type);
      const call = tagCallOf(svc);
      if (call === undefined || svc === "route53") continue;
      const r = deployResources(templates).find((x) => x.type === type) as DeployResource;
      const foreign = ownArn(r)
        .replace(/wardensec-[a-z0-9-]+/g, "payments")
        .replace(/0123456789abcdef0/g, CUSTOMER);
      const theirs = { team: "payments" };
      const write = roleAllows(call.tag, foreign, {
        ...resourceTags(theirs),
        ...requestTags({ [INSTALL_TAG]: INSTALL }),
      });
      // A change the type's handlers make that the install tag alone pins, on that resource once it carries the tag.
      const tagOnly = (a: string): boolean =>
        pins.grants.some(
          (g) =>
            g.action === a &&
            JSON.stringify(g.condition) ===
              JSON.stringify({ StringEquals: { [`aws:ResourceTag/${INSTALL_TAG}`]: ["${InstallId}"] } }),
        );
      const changes = [...(schemas[type]?.update ?? []), ...(handlers[type]?.delete ?? [])].filter(
        (a) => pinnedCall(a) && a !== call.tag && a !== call.untag && serviceOf(a) === svc,
      );
      // EKS changes are asked under whatever pins them.
      const change = changes.find(tagOnly) ?? (svc === "eks" ? changes[0] : undefined);
      if (change === undefined) failures.push(`${type}: no change pinned by the install tag alone to ask`);
      const after =
        change === undefined ? null : roleAllows(change, foreign, resourceTags({ ...theirs, [INSTALL_TAG]: INSTALL }));
      if (bypassable.has(type)) {
        // The stated residual: the tag write is allowed, and the pinned change then passes. Closing it must change the table.
        if (!write) failures.push(`${type}: stated bypassable, but the tag write is refused`);
        if (after === false) failures.push(`${type}: stated bypassable, but ${change} is refused after it`);
      } else if (write) failures.push(`${type}: the install tag can be written onto another resource of the type`);
    }
    expect(failures).toEqual([]);
    // The EKS three: their create-time tag write lost the stack tag EKS drops from aws:RequestTag.
    expect([...bypassable].sort()).toEqual(["AWS::EKS::AccessEntry", "AWS::EKS::Addon", "AWS::EKS::Nodegroup"]);
  });

  it("holds access entries to Warden's roles and groups and access policies to the templates' own", () => {
    const cluster = ARN("eks", "cluster/reference-cluster");
    const entry = (principal: string, groups: string[], type = "STANDARD"): Context => ({
      ...requestTags(tags(INSTALL)),
      "eks:principalArn": principal,
      "eks:kubernetesGroups": groups,
      "eks:accessEntryType": type,
    });
    const own = (n: string) => `arn:aws:iam::${ACCOUNT}:role/${n}`;
    expect(roleAllows("eks:CreateAccessEntry", cluster, entry(own("Wardensec-Gate-Kube"), ["wardensec-gate"]))).toBe(
      true,
    );
    expect(roleAllows("eks:CreateAccessEntry", cluster, entry(own("Administrator"), ["wardensec-gate"]))).toBe(false);
    expect(roleAllows("eks:CreateAccessEntry", cluster, entry(own("Wardensec-Installer"), ["wardensec-gate"]))).toBe(
      false,
    );
    expect(roleAllows("eks:CreateAccessEntry", cluster, entry(own("Administrator"), ["cluster-admins"]))).toBe(false);
    // The stated residual: a break-glass entry names a role the keeper chooses, so any role may take that group.
    expect(roleAllows("eks:CreateAccessEntry", cluster, entry(own("Administrator"), ["wardensec-breakglass"]))).toBe(
      true,
    );
    expect(pins.residual.some((x) => x.subject === "access entries for a role a parameter names")).toBe(true);
    // The base's borrowed node role, as its node entry only.
    const node = "arn:aws:iam::000000000000:role/reference-cluster-with-a-long-name-0123456789-node-role";
    expect(
      roleAllows("eks:CreateAccessEntry", cluster, { "eks:principalArn": node, "eks:accessEntryType": "EC2_LINUX" }),
    ).toBe(true);
    expect(
      roleAllows("eks:CreateAccessEntry", cluster, { "eks:principalArn": node, "eks:accessEntryType": "STANDARD" }),
    ).toBe(false);
    const hands = ARN("eks", `access-entry/reference-cluster/role/${ACCOUNT}/Wardensec-Gate-Kube/0123`);
    const admin = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy";
    const pinned = { ...resourceTags(tags(INSTALL)) };
    expect(roleAllows("eks:AssociateAccessPolicy", hands, { ...pinned, "eks:policyArn": admin })).toBe(false);
    expect(
      roleAllows("eks:AssociateAccessPolicy", hands, {
        ...pinned,
        "eks:policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy",
      }),
    ).toBe(false);
    const theirs = ARN("eks", `access-entry/reference-cluster/role/${ACCOUNT}/Administrator/0123`);
    expect(roleAllows("eks:AssociateAccessPolicy", theirs, { ...pinned, "eks:policyArn": admin })).toBe(false);
  });

  it("holds record writes to the console's and signing page's names and types, in two forms", () => {
    const zone = arnOf("route53", "hostedzone", { Id: "Z0123456789ABCDEFGHIJ" });
    const rec = (types: string[], names: string[]): Context => ({
      "route53:ChangeResourceRecordSetsRecordTypes": types,
      "route53:ChangeResourceRecordSetsNormalizedRecordNames": names,
    });
    const allow = (types: string[], names: string[]) =>
      roleAllows("route53:ChangeResourceRecordSets", zone, rec(types, names));
    expect(allow(["CAA"], [`console.${ZONE}`])).toBe(true);
    expect(allow(["A"], [`sign.${ZONE}`])).toBe(true);
    expect(allow(["CNAME"], [`_abc.console.${ZONE}`])).toBe(true);
    expect(allow(["CNAME"], [`_abc.sign.${ZONE}`])).toBe(true);
    for (const [types, names] of [
      [["A"], [ZONE]],
      [["NS"], [`console.${ZONE}`]],
      [["MX"], [`console.${ZONE}`]],
      [["TXT"], [`sign.${ZONE}`]],
      [["CNAME"], [`www.${ZONE}`]],
      [["CNAME"], [`console.${ZONE}`]],
      [["A"], [`www.${ZONE}`]],
      [["CAA"], [`_abc.console.${ZONE}`]],
      [["A", "MX"], [`console.${ZONE}`]],
    ] as const)
      expect(allow([...types], [...names]), `${types} ${names}`).toBe(false);
    // A request that carries no record keys is not admitted by an empty set.
    expect(roleAllows("route53:ChangeResourceRecordSets", zone, {})).toBe(false);
    expect(Object.values(HOSTNAME_FORMS).sort()).toEqual(["console.*", "sign.*"]);
  });

  it("holds the front door's firewall and load balancer to wardensec- names, and its logs to its own group", () => {
    const t = resourceTags(tags(INSTALL));
    expect(roleAllows("wafv2:DeleteWebACL", ARN("wafv2", "regional/webacl/wardensec-edge/0123"), t)).toBe(false);
    expect(roleAllows("wafv2:DeleteWebACL", ARN("wafv2", "regional/webacl/payments/0123"), t)).toBe(false);
    expect(
      roleAllows(
        "elasticloadbalancing:DeleteLoadBalancer",
        ARN("elasticloadbalancing", "loadbalancer/app/wardensec-abcdefgh-e1/0123"),
        t,
      ),
    ).toBe(true);
    expect(
      roleAllows(
        "elasticloadbalancing:DeleteLoadBalancer",
        ARN("elasticloadbalancing", "loadbalancer/app/payments/0123"),
        t,
      ),
    ).toBe(false);
    expect(roleAllows("kms:CreateAlias", ARN("kms", "alias/payments"))).toBe(false);
    const acl = ARN("wafv2", "regional/webacl/wardensec-edge/0123");
    const logs = (group: string) => ({ ...t, "wafv2:LogDestinationResource": ARN("logs", `log-group:${group}`) });
    expect(roleAllows("wafv2:PutLoggingConfiguration", acl, logs("aws-waf-logs-wardensec-edge"))).toBe(false);
    expect(roleAllows("wafv2:PutLoggingConfiguration", acl, logs("aws-waf-logs-payments"))).toBe(false);
  });

  it("leaves firewall lifecycle, the pool association and every detach with the administrator", () => {
    const acl = ARN("wafv2", `regional/webacl/wardensec-edge/${INSTALL_VALUES.UUID}`);
    const pool = ARN("cognito-idp", `userpool/us-east-1_${INSTALL_VALUES.POOL_SUFFIX}`);
    const alb = (name: string) => ARN("elasticloadbalancing", `loadbalancer/app/${name}/0123456789abcdef`);
    const own = alb(`wardensec-${INSTALL}-e2`);
    for (const action of [
      "cognito-idp:AssociateWebACL",
      "cognito-idp:DisassociateWebACL",
      "cognito-idp:CreateUserPool",
      "wafv2:CreateWebACL",
      "wafv2:UpdateWebACL",
      "wafv2:DisassociateWebACL",
      "elasticloadbalancing:DeleteWebACLAssociation",
      "elasticloadbalancing:SetWebAcl",
    ]) {
      for (const r of [pool, acl, own, "*"])
        for (const context of [{}, resourceTags(tags(INSTALL)), requestTags(tags(INSTALL))])
          expect(roleAllows(action, r, context), action).toBe(false);
    }
    expect(roleAllows("wafv2:AssociateWebACL", acl)).toBe(true);
    expect(
      roleAllows(
        "wafv2:AssociateWebACL",
        acl.replace(String(INSTALL_VALUES.UUID), "aaaaaaaa-0000-4000-a000-000000000000"),
      ),
    ).toBe(false);
    expect(roleAllows("elasticloadbalancing:CreateWebACLAssociation", own)).toBe(true);
    for (const name of ["wardensec-edge", `wardensec-${OTHER_INSTALL}-e2`, `wardensec-${INSTALL}-other-e2`])
      expect(roleAllows("elasticloadbalancing:CreateWebACLAssociation", alb(name))).toBe(false);
  });

  it("covers every resource type the reference lists for the ACL calls, for whatever a web ACL's rules reference", {
    timeout: 120_000,
  }, () => {
    const { templates: synthetic, rg, rx } = edgeWithEveryReference();
    const made = deployPins(ROOT, synthetic);
    const policy: Policy = JSON.parse(
      JSON.stringify({ Version: "2012-10-17", Statement: made.statements })
        .replaceAll("${AWS::Partition}", "aws")
        .replaceAll("${AWS::AccountId}", ACCOUNT)
        .replaceAll("${InstallId}", INSTALL),
    ) as Policy;
    const allowed = (action: string, resource: string, context: Context): boolean =>
      evaluate(NOBODY, policy, { principal: ROLE, action, resource, context }, ACCOUNT).verdict === "allow";
    const t = tags(INSTALL);
    const set = ARN("wafv2", "regional/ipset/wardensec-edge-block/0123");
    const sample: Record<string, string> = {
      webacl: ARN("wafv2", "regional/webacl/wardensec-edge/0123"),
      ipset: set,
      managedruleset: ARN("wafv2", "regional/managedruleset/AWSManagedRulesKnownBadInputsRuleSet/0123"),
      rulegroup: rg,
      regexpatternset: rx,
    };
    // What the service authorization reference lists for these two calls is exactly the five shapes.
    for (const action of ["CreateWebACL", "UpdateWebACL"]) {
      const listed = Object.keys(reference.wafv2?.actions[action]?.resources ?? {}).sort();
      expect(listed, action).toEqual(["ipset", "managedruleset", "regexpatternset", "rulegroup", "webacl"]);
      for (const type of listed) {
        const arn = sample[type] as string;
        // The ACL carries its tags; whatever it references is checked as itself: the install's own set by its tag,
        // AWS's managed rule groups and the account's own groups and patterns with none.
        const context = type === "webacl" ? (action === "CreateWebACL" ? requestTags(t) : resourceTags(t)) : {};
        const own = type === "ipset" ? resourceTags(t) : context;
        expect(allowed(`wafv2:${action}`, arn, own), `${action} ${type}`).toBe(true);
      }
    }
    // An IP set that is not this install's own is still refused, and so is a web ACL outside the wardensec- names.
    expect(
      allowed("wafv2:CreateWebACL", ARN("wafv2", "regional/ipset/payments/0123"), resourceTags(tags("zzzzzzzz"))),
    ).toBe(false);
    expect(allowed("wafv2:CreateWebACL", ARN("wafv2", "regional/webacl/payments/0123"), requestTags(t))).toBe(false);
  });

  it("sees every reference statement a template's web ACL holds, at any depth", { timeout: 120_000 }, () => {
    const refs = Object.keys(ID_TYPES["AWS::WAFv2::WebACL"]?.refs ?? {});
    const KINDS = [
      "ManagedRuleGroupStatement",
      "RuleGroupReferenceStatement",
      "IPSetReferenceStatement",
      "RegexPatternSetReferenceStatement",
    ];
    const held = (v: CfnValue): number => {
      if (Array.isArray(v)) return v.reduce<number>((n, x) => n + held(x), 0);
      if (!isObj(v)) return 0;
      return Object.entries(v).reduce((n, [k, x]) => n + (KINDS.includes(k) ? 1 : 0) + held(x), 0);
    };
    const synthetic = edgeWithEveryReference().templates;
    for (const set of [synthetic]) {
      const acls = deployResources(set).filter((r) => r.type === "AWS::WAFv2::WebACL");
      expect(acls.length).toBeGreaterThan(0);
      for (const acl of acls) {
        const seen = refs.reduce((n, path) => n + valuesAt(acl.resource, path).length, 0);
        expect(seen, `${acl.file} ${acl.logicalId}`).toBe(held(acl.resource.Properties as CfnValue));
      }
    }
    // The synthetic one holds all four kinds, one nested three deep.
    expect(held((synthetic.get("wardensec-edge.yaml") as CfnObject).Resources as CfnValue)).toBeGreaterThanOrEqual(6);
    // A reference deeper than the paths reach stops the generator instead of going ungranted.
    const deep = structuredClone(synthetic.get("wardensec-edge.yaml") as CfnObject);
    const acl = ((deep.Resources as CfnObject).WebAcl as CfnObject).Properties as CfnObject;
    let at: CfnObject = {
      RuleGroupReferenceStatement: { Arn: "arn:aws:wafv2:us-east-1:000000000000:regional/rulegroup/x/1" },
    };
    for (let i = 0; i < 4; i++) at = { NotStatement: { Statement: at } };
    (acl.Rules as CfnValue[]).push({ Name: "Deep", Priority: 20, Action: { Block: {} }, Statement: at });
    expect(() => deployPins(ROOT, new Map(synthetic).set("wardensec-edge.yaml", deep))).toThrow(/nested past/);
  });

  it("names every type a create of which carries no request-tag pin, and why", () => {
    const named = pins.residual.filter((r) => r.kind === "create without a request-tag pin").map((r) => r.subject);
    const derived = idTypesUsed(templates).filter(
      (t) => ID_TYPES[t]?.create !== undefined && !tagsOnCreate(t, schemas),
    );
    expect(named.sort()).toEqual(derived.sort());
    expect(named.sort()).toEqual([]);
    expect(Object.keys(NAMED)).toContain("alias");
  });
});

// A certificate, a Cloud Map namespace or a Cloud Map service that stood in the account before a deploy window opened.
// Each request is asked of the hosting's identity documents alone, of its boundary alone, and of both as IAM evaluates
// the role. "Owned" carries this install's tag, "untagged" another team's tags and no install tag, "foreign" another
// install's tag.
describe("certificates and Cloud Map resources that were already there", () => {
  const OWNERSHIP = `aws:ResourceTag/${INSTALL_TAG}`;
  const readGlobs = new Set(["Describe*", "Get*", "List*"]);
  const CREATES = new Set([
    "acm:RequestCertificate",
    "servicediscovery:CreatePrivateDnsNamespace",
    "servicediscovery:CreateService",
  ]);
  const TAG_WRITES = new Set(["acm:AddTagsToCertificate", "servicediscovery:TagResource"]);
  const TAG_REMOVALS = new Set(["acm:RemoveTagsFromCertificate", "servicediscovery:UntagResource"]);
  type Granted = Policy["Statement"][number];
  const arn = (svc: string, rest: string): string => `arn:aws:${svc}:us-east-1:${ACCOUNT}:${rest}`;
  const certificate = arn("acm", "certificate/0c0ffee0-c0ff-ee0c-0ffe-e0c0ffee0c0f");
  const namespace = arn("servicediscovery", `namespace/ns-${CUSTOMER}`);
  const discovery = arn("servicediscovery", `service/srv-${CUSTOMER}`);
  const resourcesByService: Readonly<Record<string, readonly string[]>> = {
    acm: [certificate],
    servicediscovery: [namespace, discovery],
  };
  const owned = resourceTags({ [INSTALL_TAG]: INSTALL, product: "wardensec" });
  const untagged = resourceTags({ team: "payments" });
  const foreign = resourceTags({ [INSTALL_TAG]: OTHER_INSTALL, product: "wardensec" });
  const installTag = requestTags({ [INSTALL_TAG]: INSTALL });
  const alone = (policy: Policy, action: string, resource: string, context: Context): boolean =>
    evaluate(
      NOBODY,
      policy,
      { principal: ROLE, action, resource, context: { "aws:RequestedRegion": "us-east-1", ...context } },
      ACCOUNT,
    ).verdict === "allow";
  const declared = deployResources(templates).filter((r) =>
    /^AWS::(?:CertificateManager|ServiceDiscovery)::/.test(r.type),
  );
  const declaredTags = (r: DeployResource): Record<string, string> =>
    Object.fromEntries(
      valuesAt(r.resource, "Tags[]").flatMap((tag) => {
        if (!isObj(tag) || typeof tag.Key !== "string") return [];
        const held = value(tag.Value as CfnValue, r.file);
        return held === null ? [] : [[tag.Key, held]];
      }),
    );
  function resourceOf(type: string): DeployResource {
    const resource = declared.find((r) => r.type === type);
    if (!resource) throw new Error(`Missing deployed resource ${type}`);
    return resource;
  }
  const proxyTags = {
    ...cloudFormationTags("wardensec-ecs", "ProxyDiscovery"),
    [INSTALL_TAG]: INSTALL,
    product: "wardensec",
  };

  /** Every write on the two services that one hosting's documents grant, each with the statements granting it. */
  function writes(policy: Policy): Map<string, Granted[]> {
    const out = new Map<string, Granted[]>();
    for (const statement of policy.Statement) {
      if (statement.Effect !== "Allow") continue;
      for (const action of asList(statement.Action)) {
        const service = serviceOf(action);
        if (resourcesByService[service] === undefined) continue;
        if (readVerb(action) !== null || readGlobs.has(action.slice(service.length + 1))) continue;
        out.set(action, [...(out.get(action) ?? []), statement]);
      }
    }
    return out;
  }
  const changes = (policy: Policy): string[] =>
    [...writes(policy).keys()].filter((a) => !CREATES.has(a) && !TAG_WRITES.has(a) && !TAG_REMOVALS.has(a)).sort();

  it("gives every certificate and Cloud Map resource a template declares this install's tag", () => {
    expect(declared.map((r) => r.type).sort()).toEqual([
      "AWS::CertificateManager::Certificate",
      "AWS::ServiceDiscovery::PrivateDnsNamespace",
      "AWS::ServiceDiscovery::Service",
    ]);
    for (const r of declared) {
      const tag = valuesAt(r.resource, "Tags[]").find((t) => isObj(t) && t.Key === INSTALL_TAG);
      expect(isObj(tag) ? tag.Value : undefined, `${r.file} ${r.logicalId}`).toEqual({ Ref: "InstallId" });
    }
  });

  it("requires the resource install tag and an account-scoped ARN on every update and delete grant", () => {
    for (const [hosting, docs] of hostings) {
      const policy = docOf(docs);
      for (const statement of policy.Statement) {
        if (statement.Effect !== "Allow") continue;
        // A grant that names what it excludes, or a service by pattern, would pass this walk unread.
        expect(statement.NotAction, `${hosting} ${statement.Sid}`).toBeUndefined();
        for (const action of asList(statement.Action)) expect(action, hosting).toMatch(/^[a-z0-9-]+:/);
      }
      const found = changes(policy);
      expect(found.length, hosting).toBeGreaterThan(0);
      for (const action of found) {
        for (const statement of writes(policy).get(action) ?? []) {
          const say = `${hosting} ${action}`;
          expect(asList(statement.Condition?.StringEquals?.[OWNERSHIP]), say).toEqual([INSTALL]);
          expect(statement.NotResource, say).toBeUndefined();
          const resources = asList(statement.Resource);
          expect(resources.length, say).toBeGreaterThan(0);
          for (const resource of resources)
            expect(resource, say).toMatch(new RegExp(`^arn:aws:${serviceOf(action)}:[a-z0-9*-]+:${ACCOUNT}:`));
        }
      }
      for (const action of writes(policy).keys()) expect(action, hosting).not.toMatch(/[*?]/);
    }
  });

  it("allows direct updates and deletions only on resources with this install's tag", () => {
    let asked = 0;
    for (const [hosting, docs, ceiling] of hostings) {
      const policy = docOf(docs);
      for (const action of changes(policy)) {
        for (const resource of resourcesByService[serviceOf(action)] ?? []) {
          const say = `${hosting} ${action} ${resource}`;
          expect(alone(policy, action, resource, owned), say).toBe(true);
          expect(alone(ceiling, action, resource, owned), say).toBe(true);
          expect(roleAllows(action, resource, owned, policy, ceiling), say).toBe(true);
          for (const [whose, held] of [
            ["untagged", untagged],
            ["foreign", foreign],
            ["no tags", {}],
          ] as const) {
            expect(alone(policy, action, resource, held), `${say} ${whose}`).toBe(false);
            expect(roleAllows(action, resource, held, policy, ceiling), `${say} ${whose}`).toBe(false);
          }
          // Another account's resource is out of reach whatever tag it carries.
          expect(alone(policy, action, resource.replace(ACCOUNT, "999999999999"), owned), say).toBe(false);
          asked++;
        }
      }
    }
    // Two certificate changes on each hosting, and six Cloud Map changes on a namespace and a service under ECS.
    expect(asked).toBe(16);
    // No Cloud Map write of any kind is granted where no template declares a Cloud Map resource.
    expect([...writes(docOf(grants)).keys()].filter((a) => serviceOf(a) === "servicediscovery")).toEqual([]);
  });

  it("requires this install's tag when CloudFormation creates or first tags these resources", () => {
    const certTags = declaredTags(resourceOf("AWS::CertificateManager::Certificate"));
    expect(certTags[INSTALL_TAG]).toBe(INSTALL);
    // The certificate is requested with no tags and tagged in the next call (CREATE_TAG_TIMING), so that call finds a
    // certificate carrying none. Its aws:TagKeys lists CloudFormation's keys; aws:RequestTag carries the template's.
    expect(CREATE_TAG_TIMING["acm:RequestCertificate"]?.when).toBe("after");
    const first = (tags: Record<string, string>): Context => ({
      ...requestTags(tags),
      "aws:TagKeys": [...Object.keys(tags), ...Object.keys(cloudFormationTags("wardensec-edge", "Certificate"))],
    });
    const { [INSTALL_TAG]: _install, ...unowned } = certTags;
    for (const [hosting, docs, ceiling] of hostings) {
      const policy = docOf(docs);
      const tag = (context: Context) => roleAllows("acm:AddTagsToCertificate", certificate, context, policy, ceiling);
      expect(tag(first(certTags)), hosting).toBe(true);
      for (const tags of [unowned, { ...certTags, [INSTALL_TAG]: OTHER_INSTALL }]) {
        expect(alone(policy, "acm:AddTagsToCertificate", certificate, first(tags)), hosting).toBe(false);
        expect(tag(first(tags)), hosting).toBe(false);
      }
      expect(tag(first({ ...certTags, team: "payments" })), hosting).toBe(false);
      expect(tag({ ...first(certTags), "aws:RequestedRegion": "us-west-2" }), hosting).toBe(false);
    }
    // Cloud Map takes its tags in the create call itself, so a create is held by the tags it asks for.
    for (const create of ["servicediscovery:CreatePrivateDnsNamespace", "servicediscovery:CreateService"])
      expect(CREATE_TAG_TIMING[create]?.when, create).toBe("in-create");
    const policy = docOf(ecsGrants);
    const space = resourceOf("AWS::ServiceDiscovery::PrivateDnsNamespace");
    const spaceTags: Record<string, string> = {
      product: "wardensec",
      ...declaredTags(space),
      ...cloudFormationTags("wardensec-ecs", space.logicalId),
    };
    expect(spaceTags[INSTALL_TAG]).toBe(INSTALL);
    const { [INSTALL_TAG]: _space, ...unownedSpace } = spaceTags;
    const makeSpace = (tags: Record<string, string>) =>
      roleAllows("servicediscovery:CreatePrivateDnsNamespace", "*", requestTags(tags), policy, ecsBoundary);
    expect(makeSpace(spaceTags)).toBe(true);
    for (const tags of [unownedSpace, { ...spaceTags, [INSTALL_TAG]: OTHER_INSTALL }]) {
      expect(alone(policy, "servicediscovery:CreatePrivateDnsNamespace", "*", requestTags(tags))).toBe(false);
      expect(makeSpace(tags)).toBe(false);
    }
    const service = resourceOf("AWS::ServiceDiscovery::Service");
    const serviceTags: Record<string, string> = {
      product: "wardensec",
      ...declaredTags(service),
      ...cloudFormationTags("wardensec-ecs", service.logicalId),
    };
    expect(serviceTags).toEqual(proxyTags);
    const { [INSTALL_TAG]: _service, ...unownedService } = serviceTags;
    // A service is created in a namespace that exists: the request's tags and the namespace's own tag both bind it.
    const makeService = (parent: Context, tags: Record<string, string>) =>
      roleAllows(
        "servicediscovery:CreateService",
        namespace,
        { ...parent, ...requestTags(tags) },
        policy,
        ecsBoundary,
      ) && roleAllows("servicediscovery:CreateService", discovery, requestTags(tags), policy, ecsBoundary);
    expect(makeService(owned, serviceTags)).toBe(true);
    for (const tags of [unownedService, { ...serviceTags, [INSTALL_TAG]: OTHER_INSTALL }]) {
      const request = requestTags(tags);
      expect(alone(policy, "servicediscovery:CreateService", namespace, { ...owned, ...request }), "namespace").toBe(
        false,
      );
      expect(alone(policy, "servicediscovery:CreateService", discovery, request), "service").toBe(false);
    }
    expect(makeService(untagged, serviceTags)).toBe(false);
    expect(makeService(foreign, serviceTags)).toBe(false);
    expect(makeService({}, serviceTags)).toBe(false);
  });

  it("protects the ownership tag against replacement and removal", () => {
    for (const [hosting, docs, ceiling] of hostings) {
      const policy = docOf(docs);
      const cases = [
        ["acm:AddTagsToCertificate", "acm:RemoveTagsFromCertificate", certificate],
        ["servicediscovery:TagResource", "servicediscovery:UntagResource", namespace],
        ["servicediscovery:TagResource", "servicediscovery:UntagResource", discovery],
      ] as const;
      for (const [tag, untag, resource] of cases) {
        const say = `${hosting} ${resource}`;
        const granted = writes(policy).has(tag);
        expect(granted, say).toBe(hosting === "ecs" || tag.startsWith("acm:"));
        const both = (action: string, context: Context) => roleAllows(action, resource, context, policy, ceiling);
        expect(both(tag, { ...owned, ...installTag }), say).toBe(granted);
        expect(both(untag, { ...owned, "aws:TagKeys": ["product"] }), say).toBe(granted);
        // Another install's id is refused by the identity documents and by the boundary, each alone.
        for (const request of [
          requestTags({ [INSTALL_TAG]: OTHER_INSTALL }),
          requestTags({ [INSTALL_TAG]: OTHER_INSTALL, "managed-by": "cloudformation" }),
        ]) {
          const replacement = { ...owned, ...request };
          expect(alone(policy, tag, resource, replacement), say).toBe(false);
          expect(alone(ceiling, tag, resource, replacement), say).toBe(false);
        }
        // So is the install tag's removal, alone or among other keys.
        for (const keys of [[INSTALL_TAG], [INSTALL_TAG, "product"]]) {
          const removal = { ...owned, "aws:TagKeys": keys };
          expect(alone(policy, untag, resource, removal), say).toBe(false);
          expect(alone(ceiling, untag, resource, removal), say).toBe(false);
        }
        expect(both(tag, { ...owned, ...requestTags({ [INSTALL_TAG]: INSTALL, team: "payments" }) }), say).toBe(false);
        expect(both(tag, { ...owned, ...installTag, "aws:RequestedRegion": "us-west-2" }), say).toBe(false);
        expect(both(untag, { ...owned, "aws:TagKeys": ["product"], "aws:RequestedRegion": "us-west-2" }), say).toBe(
          false,
        );
      }
      const cert = (action: string, context: Context) => roleAllows(action, certificate, context, policy, ceiling);
      // A certificate another install tagged takes none of this install's tags, and keeps its own.
      expect(cert("acm:AddTagsToCertificate", { ...foreign, ...installTag }), hosting).toBe(false);
      expect(cert("acm:RemoveTagsFromCertificate", { ...foreign, "aws:TagKeys": ["product"] }), hosting).toBe(false);
      expect(cert("acm:RemoveTagsFromCertificate", { ...untagged, "aws:TagKeys": ["team"] }), hosting).toBe(false);
      expect(cert("acm:AddTagsToCertificate", { ...owned, ...requestTags({ product: "wardensec" }) }), hosting).toBe(
        false,
      );
    }
  });
});
