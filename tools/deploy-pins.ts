import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { consoleHostnameFor, signingHostnameFor } from "../src/model/hostnames.js";
import type { CfnObject, CfnValue } from "./cfn.js";
import type {
  DeployHosting,
  DeployResource,
  DeploySlice,
  GeneratedCondition,
  GeneratedStatement,
  ReferenceAction,
  ServiceReference,
} from "./deploy-policy.js";
import { DeployPolicyError, deployResources, referenceAction, valuesAt } from "./deploy-policy.js";

// Wardensec-Deploy's writes on the services that name resources by generated ids. A write there is pinned by the tag
// every such resource of the templates carries (wardensec:install = the install id), by a wardensec- name where the
// ARN carries one, or by the condition keys whose values the templates give; what none of these can pin stays on the
// resource type's pattern, and RESIDUAL says which and why. Every pin is read from AWS's service reference (which
// resource types an action names, and which condition keys each carries) and from the CloudFormation resource provider
// schemas (whether a type takes its tags on create, and which calls its create and update handlers make).

export const RESOURCE_SCHEMAS_FILE = "data/cfn/resource-schemas.json";

export const ID_SERVICES = ["ec2", "kms", "eks", "cognito-idp", "route53", "elasticloadbalancing", "wafv2"] as const;
export type IdService = (typeof ID_SERVICES)[number];

export const INSTALL_TAG = "wardensec:install";
export const REQUEST_TAG = `aws:RequestTag/${INSTALL_TAG}`;
export const RESOURCE_TAG = `aws:ResourceTag/${INSTALL_TAG}`;
const INSTALL = "${InstallId}";
const RT_KEY = "aws:ResourceTag/${TagKey}";
const RQ_KEY = "aws:RequestTag/${TagKey}";

/** Each service's page in the Service Authorization Reference: what its keys and resource types are. */
export const SERVICE_URLS: Readonly<Record<IdService, string>> = {
  ec2: "https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html",
  kms: "https://docs.aws.amazon.com/service-authorization/latest/reference/list_awskeymanagementservice.html",
  eks: "https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelastickubernetesservice.html",
  "cognito-idp": "https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncognitouserpools.html",
  route53: "https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonroute53.html",
  elasticloadbalancing:
    "https://docs.aws.amazon.com/service-authorization/latest/reference/list_awselasticloadbalancingv2.html",
  wafv2: "https://docs.aws.amazon.com/service-authorization/latest/reference/list_awswafv2.html",
};

// ---- the resource provider schemas ----

export interface ResourceSchema {
  readonly typeName: string;
  readonly tagging: {
    readonly taggable?: boolean;
    readonly tagOnCreate?: boolean;
    readonly tagUpdatable?: boolean;
    readonly tagProperty?: string;
  } | null;
  readonly create: readonly string[];
  readonly update: readonly string[];
}

export function loadResourceSchemas(root: string): Readonly<Record<string, ResourceSchema>> {
  const doc = JSON.parse(readFileSync(resolve(root, RESOURCE_SCHEMAS_FILE), "utf8")) as {
    types: Record<string, ResourceSchema>;
  };
  return doc.types;
}

// ---- the types the deploy templates create in these services ----

/** The call that creates a type, the field of that call's request that carries tags (null: none), and its reference. */
export interface CreateCall {
  readonly action: string;
  readonly tags: string | null;
  readonly url: string;
}

/** A property naming another resource: the reference's resource type it names, read in the action's own service. */
export interface Ref {
  readonly type: string;
  /** The named resource is AWS's own (a managed rule group): its ARN carries AWS's account, not this one. */
  readonly aws?: true;
}

export interface IdType {
  /** The reference's resource type for the resource itself; absent where the type changes another resource. */
  readonly resource?: string;
  readonly create?: CreateCall;
  /** Properties that name another resource. `@target` names whatever resource the property refers to. */
  readonly refs?: Readonly<Record<string, Ref | "@target">>;
  /** The tag list's property path, where the schema declares none. */
  readonly tagPath?: string;
  /**
   * An association between two resources, checked by the service that owns the association and by each target's own
   * service on its behalf, naming every resource with no tag in the request: live, Run 24, the user pool held the
   * install tag and cognito-idp:AssociateWebACL was refused under aws:ResourceTag. The reference lists no tag key for
   * these calls either. Every resource such a type's calls name is pinned by its ARN (a wardensec- name where the ARN
   * carries one) and by nothing a tag could say.
   */
  readonly implicit?: true;
  /** What the footprint calls resources of the type. */
  readonly noun: string;
}

const ec2Api = (op: string): CreateCall => ({
  action: `ec2:${op}`,
  tags: "TagSpecifications",
  url: `https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_${op}.html`,
});
const eksApi = (op: string): CreateCall => ({
  action: `eks:${op}`,
  tags: "tags",
  url: `https://docs.aws.amazon.com/eks/latest/APIReference/API_${op}.html`,
});
const elbApi = (op: string): CreateCall => ({
  action: `elasticloadbalancing:${op}`,
  tags: "Tags",
  url: `https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_${op}.html`,
});
const wafApi = (op: string): CreateCall => ({
  action: `wafv2:${op}`,
  tags: "Tags",
  url: `https://docs.aws.amazon.com/waf/latest/APIReference/API_${op}.html`,
});
const r = (type: string): Ref => ({ type });
const VPC = { VpcId: r("vpc") };
const CLUSTER = { ClusterName: r("cluster") };
const POOL = { UserPoolId: r("userpool") };

/**
 * The statements a web ACL rule nests inside one another (a rate rule's scope-down, And, Or, Not), as property paths
 * from a rule's Statement; the reference statements below sit at the end of each of them, to this depth. The test
 * counts every reference statement of every template's ACLs, so one nested deeper is caught, not silently ungranted.
 */
const WAF_NESTING = [
  "RateBasedStatement.ScopeDownStatement",
  "ManagedRuleGroupStatement.ScopeDownStatement",
  "AndStatement.Statements[]",
  "OrStatement.Statements[]",
  "NotStatement.Statement",
] as const;
const WAF_DEPTH = 2;

/**
 * What WAFv2 authorises when a web ACL is created or changed besides the ACL: every managed rule group (AWS's, no tag
 * and no account), rule group, IP set and regex pattern set a rule names (CreateWebACL and UpdateWebACL list exactly
 * these five resource types in the service authorization reference).
 */
function webAclRefs(): Readonly<Record<string, Ref>> {
  const refs: Record<string, Ref> = {};
  let level = ["Rules[].Statement"];
  for (let depth = 0; depth <= WAF_DEPTH; depth++) {
    for (const at of level) {
      refs[`${at}.ManagedRuleGroupStatement`] = { type: "managedruleset", aws: true };
      refs[`${at}.RuleGroupReferenceStatement.Arn`] = r("rulegroup");
      refs[`${at}.IPSetReferenceStatement.Arn`] = r("ipset");
      refs[`${at}.RegexPatternSetReferenceStatement.Arn`] = r("regexpatternset");
    }
    level = level.flatMap((at) => WAF_NESTING.map((n) => `${at}.${n}`));
  }
  return refs;
}

const WAF_REFERENCE_KINDS = [
  "ManagedRuleGroupStatement",
  "RuleGroupReferenceStatement",
  "IPSetReferenceStatement",
  "RegexPatternSetReferenceStatement",
];

/** How many reference statements a value holds at any depth, and how many of them the property paths above reach. */
function wafReferences(v: CfnValue): number {
  if (Array.isArray(v)) return v.reduce<number>((n, x) => n + wafReferences(x), 0);
  if (v === null || typeof v !== "object") return 0;
  return Object.entries(v).reduce((n, [k, x]) => n + (WAF_REFERENCE_KINDS.includes(k) ? 1 : 0) + wafReferences(x), 0);
}

/** A web ACL with a reference statement nested past WAF_DEPTH would go ungranted and fail live: stop the generator. */
export function checkWebAclReferences(res: DeployResource): void {
  const reached = Object.keys(webAclRefs()).reduce((n, path) => n + valuesAt(res.resource, path).length, 0);
  const held = wafReferences((res.resource.Properties ?? {}) as CfnValue);
  if (reached !== held)
    throw new DeployPolicyError(
      `${res.file} ${res.logicalId}: ${held - reached} web ACL reference statement(s) nested past what the generator reads (tools/deploy-pins.ts WAF_DEPTH)`,
    );
}

/**
 * Services that check what a resource names with no request tag: only the resource being made carries its tags, and
 * what it references is evaluated as itself (live, Run 23: the CreateWebACL was refused on regional/managedruleset/<name>/<id>
 * by a statement that wanted aws:RequestTag, which WAFv2 does not send for a managed rule group).
 */
const REFERENCES_WITHOUT_REQUEST_TAG: readonly IdService[] = ["wafv2"];

/**
 * Calls AWS authorises on "*" although the reference lists resource types for them, each with the page that says so.
 * WAFv2's DisassociateWebACL names no web ACL in its request; AWS's page for the call gives wafv2:DisassociateWebACL
 * on Resource "*" beside the target's own call (cognito-idp:DisassociateWebACL on the user pool, which stays pinned),
 * and a statement that named the user pool was refused live (live, sandbox teardown 11-03: "no identity-based policy
 * allows wafv2:DisassociateWebACL" on WebAclPoolAssociation, though Deploy-4 named it on userpool/*). The call carries
 * no condition key, so nothing narrows it; it can only take a web ACL off a resource, and the stacks' deletes need it.
 */
export const STAR_CALLS: Readonly<Record<string, { readonly reason: string }>> = {
  "wafv2:DisassociateWebACL": {
    reason:
      "AWS authorises the call on * (the request names no web ACL; the target's own cognito-idp or elasticloadbalancing call is the pinned one) and the call carries no condition key: https://docs.aws.amazon.com/waf/latest/developerguide/security_iam_service-with-iam.html",
  },
};

/** Every type of these services the deploy templates declare; tools/deploy-pins.test.ts fails on one missing. */
export const ID_TYPES: Readonly<Record<string, IdType>> = {
  "AWS::EC2::VPC": { resource: "vpc", create: ec2Api("CreateVpc"), noun: "VPCs" },
  "AWS::EC2::Subnet": { resource: "subnet", create: ec2Api("CreateSubnet"), refs: VPC, noun: "subnets" },
  "AWS::EC2::RouteTable": {
    resource: "route-table",
    create: ec2Api("CreateRouteTable"),
    refs: VPC,
    noun: "route tables",
  },
  "AWS::EC2::Route": { refs: { RouteTableId: r("route-table") }, noun: "routes" },
  "AWS::EC2::SubnetRouteTableAssociation": {
    refs: { SubnetId: r("subnet"), RouteTableId: r("route-table") },
    noun: "route table associations",
  },
  "AWS::EC2::SecurityGroup": {
    resource: "security-group",
    create: ec2Api("CreateSecurityGroup"),
    refs: VPC,
    noun: "security groups",
  },
  "AWS::EC2::SecurityGroupIngress": { refs: { GroupId: r("security-group") }, noun: "security group rules" },
  // The ECS stack's console and workers groups reach only the endpoints and the proxy, one rule each.
  "AWS::EC2::SecurityGroupEgress": { refs: { GroupId: r("security-group") }, noun: "security group rules" },
  "AWS::EC2::InternetGateway": {
    resource: "internet-gateway",
    create: ec2Api("CreateInternetGateway"),
    noun: "internet gateways",
  },
  "AWS::EC2::VPCGatewayAttachment": {
    refs: { ...VPC, InternetGatewayId: r("internet-gateway") },
    noun: "gateway attachments",
  },
  "AWS::EC2::NatGateway": {
    resource: "natgateway",
    create: ec2Api("CreateNatGateway"),
    refs: { SubnetId: r("subnet"), AllocationId: r("elastic-ip") },
    noun: "NAT gateways",
  },
  "AWS::EC2::EIP": { resource: "elastic-ip", create: ec2Api("AllocateAddress"), noun: "Elastic IP addresses" },
  "AWS::EC2::VPCEndpoint": {
    resource: "vpc-endpoint",
    create: ec2Api("CreateVpcEndpoint"),
    refs: {
      ...VPC,
      "SubnetIds[]": r("subnet"),
      "RouteTableIds[]": r("route-table"),
      "SecurityGroupIds[]": r("security-group"),
    },
    noun: "VPC endpoints",
  },
  "AWS::EC2::VPCPeeringConnection": {
    resource: "vpc-peering-connection",
    create: ec2Api("CreateVpcPeeringConnection"),
    refs: { ...VPC, PeerVpcId: r("vpc") },
    noun: "peering connections",
  },
  // The schema declares no tag property; the launch template carries its tag in TagSpecifications.
  "AWS::EC2::LaunchTemplate": {
    resource: "launch-template",
    create: ec2Api("CreateLaunchTemplate"),
    tagPath: "TagSpecifications",
    noun: "EC2 launch templates",
  },
  "AWS::KMS::Key": {
    resource: "key",
    create: {
      action: "kms:CreateKey",
      tags: "Tags",
      url: "https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateKey.html",
    },
    noun: "KMS keys",
  },
  "AWS::KMS::Alias": {
    resource: "alias",
    create: {
      action: "kms:CreateAlias",
      tags: null,
      url: "https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateAlias.html",
    },
    refs: { TargetKeyId: r("key") },
    noun: "KMS aliases",
  },
  "AWS::EKS::AccessEntry": {
    resource: "access-entry",
    create: eksApi("CreateAccessEntry"),
    refs: CLUSTER,
    noun: "EKS access entries",
  },
  "AWS::EKS::Addon": { resource: "addon", create: eksApi("CreateAddon"), refs: CLUSTER, noun: "EKS add-ons" },
  "AWS::EKS::Nodegroup": {
    resource: "nodegroup",
    create: eksApi("CreateNodegroup"),
    refs: { ...CLUSTER, "Subnets[]": r("subnet"), "LaunchTemplate.Id": r("launch-template") },
    noun: "EKS node groups",
  },
  "AWS::EKS::PodIdentityAssociation": {
    resource: "podidentityassociation",
    create: eksApi("CreatePodIdentityAssociation"),
    refs: CLUSTER,
    noun: "EKS pod identity associations",
  },
  "AWS::Cognito::UserPool": {
    resource: "userpool",
    create: {
      action: "cognito-idp:CreateUserPool",
      tags: "UserPoolTags",
      url: "https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_CreateUserPool.html",
    },
    noun: "Cognito user pools",
  },
  "AWS::Cognito::UserPoolClient": { refs: POOL, noun: "user pool clients" },
  "AWS::Cognito::UserPoolDomain": { refs: POOL, noun: "user pool domains" },
  "AWS::Cognito::UserPoolUser": { refs: POOL, noun: "user pool users" },
  "AWS::Cognito::ManagedLoginBranding": { refs: POOL, noun: "managed login branding" },
  "AWS::Route53::HostedZone": {
    resource: "hostedzone",
    create: {
      action: "route53:CreateHostedZone",
      tags: null,
      url: "https://docs.aws.amazon.com/Route53/latest/APIReference/API_CreateHostedZone.html",
    },
    noun: "Route 53 hosted zones",
  },
  "AWS::Route53::RecordSet": { refs: { HostedZoneId: r("hostedzone") }, noun: "DNS records" },
  "AWS::ElasticLoadBalancingV2::LoadBalancer": {
    resource: "loadbalancer/app/",
    create: elbApi("CreateLoadBalancer"),
    noun: "load balancers",
  },
  "AWS::ElasticLoadBalancingV2::TargetGroup": {
    resource: "targetgroup",
    create: elbApi("CreateTargetGroup"),
    noun: "target groups",
  },
  "AWS::ElasticLoadBalancingV2::Listener": {
    resource: "listener/app",
    create: elbApi("CreateListener"),
    refs: { LoadBalancerArn: r("loadbalancer/app/") },
    noun: "listeners",
  },
  "AWS::ElasticLoadBalancingV2::ListenerRule": {
    resource: "listener-rule/app",
    create: elbApi("CreateRule"),
    refs: { ListenerArn: r("listener/app") },
    noun: "listener rules",
  },
  "AWS::WAFv2::WebACL": {
    resource: "webacl",
    create: wafApi("CreateWebACL"),
    refs: webAclRefs(),
    noun: "web ACLs",
  },
  "AWS::WAFv2::IPSet": { resource: "ipset", create: wafApi("CreateIPSet"), noun: "IP sets" },
  "AWS::WAFv2::WebACLAssociation": {
    refs: { WebACLArn: r("webacl"), ResourceArn: "@target" },
    implicit: true,
    noun: "associations",
  },
  "AWS::WAFv2::LoggingConfiguration": { refs: { ResourceArn: r("webacl") }, noun: "logging configurations" },
};

/**
 * Calls a handler makes on resources of another type than its own: EKS checks the node group creator's own ec2:RunInstances
 * (https://docs.aws.amazon.com/eks/latest/userguide/launch-templates.html: "The IAM entity calling the CreateNodegroup or
 * UpdateNodegroupVersion APIs must have permissions for ec2:RunInstances and ec2:CreateTags, and the tags must be added
 * to the launch template"), so the instance, its volumes and interfaces are new, tagged from the launch template, and
 * the image and the cluster's security group are EKS's choice.
 */
export const HANDLER_CALLS: Readonly<
  Record<string, Readonly<Record<string, { readonly new: readonly string[]; readonly estate: readonly string[] }>>>
> = {
  "AWS::EKS::Nodegroup": {
    "ec2:RunInstances": {
      new: ["instance", "volume", "network-interface", "spot-instances-request"],
      estate: ["image", "security-group"],
    },
  },
};

/** The reference resource types whose ARN carries a name the templates choose, and the ARN variable that holds it. */
export const NAMED: Readonly<Record<string, string>> = {
  "loadbalancer/app/": "LoadBalancerName",
  "listener/app": "LoadBalancerName",
  "listener-rule/app": "LoadBalancerName",
  targetgroup: "TargetGroupName",
  webacl: "Name",
  ipset: "Name",
  alias: "Alias",
};

/** Where each named type's name is set in a template; tools/deploy-pins.test.ts holds every one to wardensec-. */
export const NAME_PROPERTIES: Readonly<Record<string, { readonly property: string; readonly prefix: string }>> = {
  "AWS::ElasticLoadBalancingV2::LoadBalancer": { property: "Name", prefix: "wardensec-" },
  "AWS::ElasticLoadBalancingV2::TargetGroup": { property: "Name", prefix: "wardensec-" },
  "AWS::WAFv2::WebACL": { property: "Name", prefix: "wardensec-" },
  "AWS::WAFv2::IPSet": { property: "Name", prefix: "wardensec-" },
  "AWS::KMS::Alias": { property: "AliasName", prefix: "alias/wardensec-" },
};

/** Each service's tag write and untag write. Route 53's tag write is its one call for both. */
export const TAG_CALLS: Readonly<Record<IdService, { readonly tag: string; readonly untag: string | null }>> = {
  ec2: { tag: "ec2:CreateTags", untag: "ec2:DeleteTags" },
  kms: { tag: "kms:TagResource", untag: "kms:UntagResource" },
  eks: { tag: "eks:TagResource", untag: "eks:UntagResource" },
  "cognito-idp": { tag: "cognito-idp:TagResource", untag: "cognito-idp:UntagResource" },
  route53: { tag: "route53:ChangeTagsForResource", untag: null },
  elasticloadbalancing: { tag: "elasticloadbalancing:AddTags", untag: "elasticloadbalancing:RemoveTags" },
  wafv2: { tag: "wafv2:TagResource", untag: "wafv2:UntagResource" },
};

/** The services whose tag-on-create permission names the create call (ec2:CreateAction, elasticloadbalancing:CreateAction). */
const CREATE_ACTION_KEY: Readonly<Partial<Record<IdService, string>>> = {
  ec2: "ec2:CreateAction",
  elasticloadbalancing: "elasticloadbalancing:CreateAction",
};

/**
 * The record names setup gives each hostname parameter (src/model/hostnames.ts; the config refuses any other pair), as
 * Route 53's normalized names (lower case, no trailing dot:
 * https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-conditions-route53.html).
 */
export const HOSTNAME_FORMS: Readonly<Record<string, string>> = {
  ConsoleHostname: consoleHostnameFor("*"),
  SigningHostname: signingHostnameFor("*"),
};

const CHANGE_RECORDS = "route53:ChangeResourceRecordSets";

// ---- classes ----

export const serviceOf = (action: string): string => action.slice(0, action.indexOf(":"));
const nameOf = (action: string): string => action.slice(action.indexOf(":") + 1);
const isObj = (v: CfnValue | undefined): v is CfnObject => v !== null && typeof v === "object" && !Array.isArray(v);

/** Whether a type carries the install tag in its own tag list. */
export function tagged(type: string, schemas: Readonly<Record<string, ResourceSchema>>): boolean {
  return ID_TYPES[type]?.tagPath !== undefined || schemas[type]?.tagging?.taggable === true;
}

/**
 * A type tags on create when its schema says tagOnCreate and its create call's request carries tags; a tag permission in
 * the create handler is how AWS authorises tags on create, never a sign of tagging after it
 * (https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateKey.html,
 * https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/supported-iam-actions-tagging.html).
 */
export function tagsOnCreate(type: string, schemas: Readonly<Record<string, ResourceSchema>>): boolean {
  return (
    tagged(type, schemas) &&
    // LaunchTemplateProperties.TagSpecifications is passed through to CreateLaunchTemplate for the
    // launch-template resource itself. It does not use the registry's generic Tags property.
    (schemas[type]?.tagging?.tagOnCreate === true || type === "AWS::EC2::LaunchTemplate") &&
    (ID_TYPES[type]?.create?.tags ?? null) !== null
  );
}

/** The tag list's path in a resource's properties: the schema's tagProperty, or the type's own. */
export function tagPath(type: string, schemas: Readonly<Record<string, ResourceSchema>>): string | null {
  const own = ID_TYPES[type]?.tagPath;
  if (own !== undefined) return own;
  const p = schemas[type]?.tagging?.tagProperty;
  return p === undefined ? null : p.replace(/^\/properties\//, "");
}

// ---- ARNs ----

function formats(svc: string, type: string, reference: Readonly<Record<string, ServiceReference>>): readonly string[] {
  const f = reference[svc]?.resourceTypes[type]?.arns;
  if (f === undefined || f.length === 0) throw new DeployPolicyError(`${svc}:${type}: no ARN format in the reference`);
  return f;
}

/**
 * A reference ARN format as a CloudFormation pattern: this partition and account, any region and generated id, and the
 * named variable as a wardensec- name (with the generated ids after it dropped, since a pattern's * spans them).
 */
export function arnPattern(format: string, named?: string, anyAccount = false): string {
  let s = format.replace("${Partition}", "${AWS::Partition}").replace("${Region}", "*");
  s = s.replace("${Account}", anyAccount ? "*" : "${AWS::AccountId}");
  if (named !== undefined) {
    const at = s.indexOf(`\${${named}}`);
    if (at < 0) throw new DeployPolicyError(`${format}: no \${${named}}`);
    s = `${s.slice(0, at)}wardensec-*`;
  }
  return s.replace(/\$\{[A-Za-z]+\}/g, "*");
}

function typePatterns(
  svc: string,
  type: string,
  reference: Readonly<Record<string, ServiceReference>>,
  opts: { readonly named?: boolean; readonly aws?: boolean } = {},
): string[] {
  const named = opts.named === true ? NAMED[type] : undefined;
  return formats(svc, type, reference).map((f) => arnPattern(f, named, opts.aws === true));
}

// ---- what each handler call involves ----

export type Involvement = "new" | "own" | "estate";

/** One resource a handler call names, as the call's own service's reference type, and where the template says so. */
export interface Involved {
  readonly type: string;
  readonly as: Involvement;
  readonly aws?: true;
  /** Named by a property of the resource (a reference), not the resource itself. */
  readonly ref?: true;
  /** A resource of an association type (IdType.implicit): named by a check that carries no tag. */
  readonly implicit?: true;
  readonly where: string;
}

function resourcesOf(templates: ReadonlyMap<string, CfnObject>, file: string): Record<string, CfnObject> {
  const t = templates.get(file) as CfnObject;
  return (isObj(t.Resources) ? t.Resources : {}) as Record<string, CfnObject>;
}

/** The template resource a value refers to (Ref or GetAtt), or null for a parameter, a literal or anything else. */
export function referredResource(v: CfnValue, resources: Record<string, CfnObject>): string | null {
  if (!isObj(v)) return null;
  const id = typeof v.Ref === "string" ? v.Ref : Array.isArray(v["Fn::GetAtt"]) ? String(v["Fn::GetAtt"][0]) : null;
  return id !== null && resources[id] !== undefined ? id : null;
}

/** The resources one handler call of one template resource names, each new, the install's own, or the estate's. */
export function involved(
  action: string,
  res: DeployResource,
  templates: ReadonlyMap<string, CfnObject>,
  reference: Readonly<Record<string, ServiceReference>>,
  hosting?: DeployHosting,
): Involved[] {
  const ref = referenceAction(reference, action);
  if (ref === undefined) return [];
  const names = Object.keys(ref.resources);
  const id = ID_TYPES[res.type];
  const where = `${res.file} ${res.logicalId}`;
  const out: Involved[] = [];
  if (id?.resource !== undefined && names.includes(id.resource))
    out.push({ type: id.resource, as: id.create?.action === action ? "new" : "own", where });
  const resources = resourcesOf(templates, res.file);
  for (const [path, target] of Object.entries(id?.refs ?? {})) {
    for (const v of valuesAt(res.resource, path)) {
      const other = referredResource(v, resources);
      const type =
        target === "@target"
          ? other === null
            ? null
            : (ID_TYPES[(resources[other] as CfnObject).Type as string]?.resource ?? null)
          : target.type;
      if (type === null) throw new DeployPolicyError(`${where}.${path}: names a resource this generator cannot type`);
      if (!names.includes(type)) continue;
      const aws = target !== "@target" && target.aws === true;
      // Fargate's edge and hub receive the VPC and its attachments from the install's own network stack.
      const ownNetworkRef =
        hosting === "ecs" &&
        (res.file === "wardensec-edge.yaml" || res.file === "wardensec-hub.yaml") &&
        isObj(v) &&
        ((v.Ref === "VpcId" && type === "vpc") ||
          (v.Ref === "RouteTableIds" && type === "route-table") ||
          (v.Ref === "ClusterSecurityGroupId" && type === "security-group") ||
          (res.file === "wardensec-hub.yaml" &&
            res.logicalId === "SignedModelEndpoint" &&
            v.Ref === "EcsEndpointSecurityGroupId" &&
            type === "security-group"));
      out.push({
        type,
        as: other !== null || ownNetworkRef ? "own" : "estate",
        ...(aws ? { aws: true as const } : {}),
        ref: true as const,
        ...(id?.implicit === true ? { implicit: true as const } : {}),
        where: `${where}.${path}`,
      });
    }
  }
  const call = HANDLER_CALLS[res.type]?.[action];
  for (const t of call?.new ?? []) if (names.includes(t)) out.push({ type: t, as: "new", where });
  for (const t of call?.estate ?? []) if (names.includes(t)) out.push({ type: t, as: "estate", where });
  return out;
}

// ---- grants ----

/** One action on one resource pattern under one condition: the unit statements are packed from. */
export interface Grant {
  readonly action: string;
  /** The reference type the pattern is for, `<service>:<type>`; "*" for an action that names none. */
  readonly type: string;
  readonly pattern: string;
  readonly condition?: GeneratedCondition;
  /** Kept only while the base names a node role. */
  readonly when?: "HasNodeRole" | "HasPublicZone";
}

const eq = (key: string, values: readonly string[]): GeneratedCondition => ({ StringEquals: { [key]: values } });
const join = (...cs: (GeneratedCondition | undefined)[]): GeneratedCondition | undefined => {
  const out: Record<string, Record<string, readonly string[]>> = {};
  for (const c of cs)
    for (const [op, keys] of Object.entries(c ?? {}))
      for (const [k, v] of Object.entries(keys)) out[op] = { ...out[op], [k]: v };
  return Object.keys(out).length === 0 ? undefined : out;
};

const keysOf = (ref: ReferenceAction, type: string): readonly string[] => [
  ...ref.conditions,
  ...(ref.resources[type] ?? []),
];
const typeHasTagKey = (svc: string, type: string, reference: Readonly<Record<string, ServiceReference>>): boolean =>
  (reference[svc]?.resourceTypes[type]?.conditions ?? []).includes(RT_KEY);

/**
 * The conditions the template itself gives one create or change call, by the service's own keys; "none" when the
 * resource never makes the call (an access entry with no access policy associates none).
 */
function templateConditions(
  action: string,
  res: DeployResource,
  templates: ReadonlyMap<string, CfnObject>,
): GeneratedCondition | undefined | "none" {
  const resources = resourcesOf(templates, res.file);
  const where = `${res.file} ${res.logicalId}`;
  if (action === "eks:CreateAccessEntry") {
    const principal = valuesAt(res.resource, "PrincipalArn");
    const groups = valuesAt(res.resource, "KubernetesGroups[]");
    if (groups.some((g) => typeof g !== "string"))
      throw new DeployPolicyError(`${where}: groups this generator cannot name`);
    const roles = principal.map((p) => roleArnOf(p, resources, templates.get(res.file) as CfnObject));
    // A principal a parameter names (a break-glass role) cannot be pinned by the base; its entry is held to its groups.
    const fixed = roles.every((x) => x !== null);
    return join(fixed ? { ArnEquals: { "eks:principalArn": roles as string[] } } : undefined, {
      "ForAllValues:StringEquals": { "eks:kubernetesGroups": groups as string[] },
      ...(!fixed ? { Null: { "eks:kubernetesGroups": ["false"] } } : {}),
    });
  }
  if (action === "eks:AssociateAccessPolicy" || action === "eks:DisassociateAccessPolicy") {
    const policies = valuesAt(res.resource, "AccessPolicies[].PolicyArn");
    if (policies.length === 0) return "none";
    const subs = policies.map((p) => (isObj(p) && typeof p["Fn::Sub"] === "string" ? p["Fn::Sub"] : null));
    if (subs.some((s) => s === null))
      throw new DeployPolicyError(`${where}: an access policy this generator cannot name`);
    return { ArnEquals: { "eks:policyArn": subs as string[] } };
  }
  if (action === "wafv2:PutLoggingConfiguration") {
    const dest = valuesAt(res.resource, "LogDestinationConfigs[]").map((d) =>
      isObj(d) && typeof d["Fn::Sub"] === "string" ? d["Fn::Sub"] : null,
    );
    if (dest.some((d) => d === null || !/:log-group:aws-waf-logs-wardensec-[^:*]+$/.test(d)))
      throw new DeployPolicyError(`${where}: a log destination outside aws-waf-logs-wardensec-`);
    // The base names no region of the front door's own, so the log group is matched in any region of the account.
    return {
      ArnLike: { "wafv2:LogDestinationResource": (dest as string[]).map((d) => d.replace("${AWS::Region}", "*")) },
    };
  }
  return undefined;
}

/** A role ARN as CloudFormation would write it, when the template fixes it; null when a parameter names it. */
function roleArnOf(v: CfnValue, resources: Record<string, CfnObject>, template: CfnObject): string | null {
  if (
    isObj(v) &&
    typeof v["Fn::Sub"] === "string" &&
    /^arn:\$\{AWS::Partition\}:iam::\$\{AWS::AccountId\}:role\/Wardensec-/.test(v["Fn::Sub"])
  )
    return v["Fn::Sub"];
  const id = referredResource(v, resources);
  if (id !== null && (resources[id] as CfnObject).Type === "AWS::IAM::Role") {
    const name = ((resources[id] as CfnObject).Properties as CfnObject).RoleName;
    if (typeof name === "string") return `arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/${name}`;
  }
  const params = (isObj(template.Parameters) ? template.Parameters : {}) as Record<string, CfnObject>;
  const fromParam =
    JSON.stringify(v).match(/"\$\{([A-Za-z]+)\}/)?.[1] ?? (isObj(v) && typeof v.Ref === "string" ? v.Ref : null);
  if (fromParam !== null && params[fromParam] !== undefined) return null;
  throw new DeployPolicyError(`a principal this generator cannot name: ${JSON.stringify(v)}`);
}

/** The access-entry pattern for the Warden role an entry names, or null for a principal a parameter names. */
function entryPattern(
  res: DeployResource,
  templates: ReadonlyMap<string, CfnObject>,
  reference: Readonly<Record<string, ServiceReference>>,
): string | null {
  const resources = resourcesOf(templates, res.file);
  const arns = valuesAt(res.resource, "PrincipalArn").map((p) =>
    roleArnOf(p, resources, templates.get(res.file) as CfnObject),
  );
  const one = arns[0];
  if (arns.length !== 1 || one === null || one === undefined) return null;
  const name = one.slice(one.lastIndexOf("/") + 1);
  const f = formats("eks", "access-entry", reference)[0] as string;
  return f
    .replace("${Partition}", "${AWS::Partition}")
    .replace("${Region}", "*")
    .replace("${Account}", "${AWS::AccountId}")
    .replace("${IamIdentityType}", "role")
    .replace("${IamIdentityAccountID}", "${AWS::AccountId}")
    .replace("${IamIdentityName}", name)
    .replace(/\$\{[A-Za-z]+\}/g, "*");
}

/** The record names and types one resource writes, from the template; an unknown name stops the generator. */
export function recordForms(res: DeployResource): { readonly type: string; readonly name: string }[] {
  const form = (v: CfnValue, where: string): string => {
    const f = isObj(v) && typeof v.Ref === "string" ? HOSTNAME_FORMS[v.Ref] : undefined;
    if (f === undefined) throw new DeployPolicyError(`${where}: a record name this generator has no form for`);
    return f;
  };
  const where = `${res.file} ${res.logicalId}`;
  if (res.type === "AWS::Route53::RecordSet") {
    const type = valuesAt(res.resource, "Type")[0];
    if (typeof type !== "string") throw new DeployPolicyError(`${where}: a record type this generator cannot name`);
    return valuesAt(res.resource, "Name").map((n) => ({ type, name: form(n, where) }));
  }
  if (res.type === "AWS::CertificateManager::Certificate") {
    // ACM's DNS validation record: a CNAME on an underscore-led label above each validated name
    // (https://docs.aws.amazon.com/acm/latest/userguide/dns-validation.html), written in the zone the option names.
    const opts = valuesAt(res.resource, "DomainValidationOptions[]").filter(
      (o) => isObj(o) && o.HostedZoneId !== undefined,
    );
    return opts.map((o) => ({ type: "CNAME", name: `_*.${form((o as CfnObject).DomainName as CfnValue, where)}` }));
  }
  if (res.type === "AWS::ServiceDiscovery::PrivateDnsNamespace") {
    if (valuesAt(res.resource, "Properties.DnsProperties.SOA").length !== 0)
      throw new DeployPolicyError(`${where}: an SOA change requires authorization for the namespace's private zone`);
    return [];
  }
  throw new DeployPolicyError(`${where}: ${res.type} writes records and has no record form`);
}

/** The deploy-template types whose create or update handler writes Route 53 records. */
export function recordWriters(
  templates: ReadonlyMap<string, CfnObject>,
  schemas: Readonly<Record<string, ResourceSchema>>,
): string[] {
  const types = new Set(deployResources(templates).map((x) => x.type));
  return [...types]
    .filter((t) => [...(schemas[t]?.create ?? []), ...(schemas[t]?.update ?? [])].includes(CHANGE_RECORDS))
    .sort();
}

/**
 * What a certificate request may ask for. CloudFormation requests the certificate with no tags and tags it in a
 * second call, so the request is held by ACM's own keys: every name one of the console's forms, DNS validation, never
 * exportable (https://docs.aws.amazon.com/acm/latest/userguide/acm-conditions.html). Null when no template has one.
 */
export function certificateRequest(templates: ReadonlyMap<string, CfnObject>): GeneratedCondition | null {
  const certs = deployResources(templates).filter((r) => r.type === "AWS::CertificateManager::Certificate");
  if (certs.length === 0) return null;
  const names = new Set<string>();
  for (const c of certs) {
    const where = `${c.file} ${c.logicalId}`;
    for (const v of [...valuesAt(c.resource, "DomainName"), ...valuesAt(c.resource, "SubjectAlternativeNames[]")]) {
      const f = isObj(v) && typeof v.Ref === "string" ? HOSTNAME_FORMS[v.Ref] : undefined;
      if (f === undefined) throw new DeployPolicyError(`${where}: a certificate name this generator has no form for`);
      names.add(f);
    }
    if (valuesAt(c.resource, "ValidationMethod")[0] !== "DNS")
      throw new DeployPolicyError(`${where}: a certificate request is granted for DNS validation only`);
  }
  return {
    StringEquals: { "acm:ValidationMethod": ["DNS"] },
    "ForAllValues:StringLike": { "acm:DomainNames": [...names].sort() },
    Null: { "acm:DomainNames": ["false"], "acm:CertificateAuthority": ["true"] },
    StringEqualsIfExists: { "acm:Export": ["DISABLED"] },
  };
}

/** The two record statements: each record type with the names it is written on, grouped by the same name set. */
function recordGrants(
  templates: ReadonlyMap<string, CfnObject>,
  schemas: Readonly<Record<string, ResourceSchema>>,
  reference: Readonly<Record<string, ServiceReference>>,
): Grant[] {
  const writers = recordWriters(templates, schemas);
  const byType = new Map<string, Set<string>>();
  for (const res of deployResources(templates).filter((x) => writers.includes(x.type)))
    for (const f of recordForms(res)) byType.set(f.type, new Set([...(byType.get(f.type) ?? []), f.name]));
  const byNames = new Map<string, string[]>();
  for (const [type, names] of byType) {
    const k = [...names].sort().join(" ");
    byNames.set(k, [...(byNames.get(k) ?? []), type]);
  }
  const zone = typePatterns("route53", "hostedzone", reference)[0] as string;
  return [...byNames].map(([names, types]) => ({
    action: CHANGE_RECORDS,
    type: "route53:hostedzone",
    pattern: zone.replace(/\*$/, "${ApprovedPublicZoneId}"),
    when: "HasPublicZone" as const,
    condition: {
      "ForAllValues:StringLike": {
        "route53:ChangeResourceRecordSetsRecordTypes": [...types].sort(),
        "route53:ChangeResourceRecordSetsNormalizedRecordNames": names.split(" "),
      },
      Null: {
        "route53:ChangeResourceRecordSetsRecordTypes": ["false"],
        "route53:ChangeResourceRecordSetsNormalizedRecordNames": ["false"],
      },
    },
  }));
}

// ---- the generator ----

/** A type whose install-tag pins bound the verbs, not the resources: any resource of it can be tagged into scope. */
export interface Bypassable {
  readonly type: string;
  readonly noun: string;
  readonly reason: string;
}

/** What stays wider than the install's own resources, per service, with its reason and AWS's page for the service. */
export interface Residual {
  readonly service: IdService;
  readonly kind: "any resource of the type" | "on *" | "create without a request-tag pin" | "tag pin bypassable";
  readonly subject: string;
  readonly reason: string;
  readonly url: string;
}

export interface IdPins {
  readonly grants: readonly Grant[];
  readonly statements: readonly GeneratedStatement[];
  /** Every action given a grant here; the rest of these services' writes stay on "*". */
  readonly pinned: ReadonlySet<string>;
  readonly bypassable: readonly Bypassable[];
  readonly residual: readonly Residual[];
}

export interface IdInputs {
  readonly hosting?: DeployHosting;
  readonly slice: DeploySlice;
  readonly templates: ReadonlyMap<string, CfnObject>;
  readonly reference: Readonly<Record<string, ServiceReference>>;
  readonly schemas: Readonly<Record<string, ResourceSchema>>;
  /** The writes of these services the templates need that no earlier scope already pins. */
  readonly actions: readonly string[];
  /** Every call one resource type's handlers make, less what is withheld. */
  readonly callsOf: (type: string) => readonly string[];
}

const isIdService = (s: string): s is IdService => (ID_SERVICES as readonly string[]).includes(s);
const tagCall = (a: string): boolean => Object.values(TAG_CALLS).some((c) => c.tag === a || c.untag === a);
const requestTag = (): GeneratedCondition => eq(REQUEST_TAG, [INSTALL]);
const resourceTag = (): GeneratedCondition => eq(RESOURCE_TAG, [INSTALL]);

/** Wardensec-Deploy's grants on the generated-id services, generated from the templates, reference and schemas. */
export function idPins(input: IdInputs): IdPins {
  const { templates, reference, schemas } = input;
  const all = deployResources(templates);
  const unknown = [...new Set(all.map((x) => x.type))].filter((t) => schemas[t] === undefined);
  if (unknown.length > 0)
    throw new DeployPolicyError(`${unknown.join(", ")}: not in ${RESOURCE_SCHEMAS_FILE}; vendor its schema first`);
  for (const res of all) if (res.type === "AWS::WAFv2::WebACL") checkWebAclReferences(res);
  const grants: Grant[] = [];
  const residual: Residual[] = [];
  const add = (service: string, kind: Residual["kind"], subject: string, reason: string): void => {
    if (!isIdService(service)) return;
    if (residual.some((x) => x.service === service && x.kind === kind && x.subject === subject)) return;
    residual.push({ service, kind, subject, reason, url: SERVICE_URLS[service] });
  };
  const wanted = input.actions.filter((a) => isIdService(serviceOf(a)));
  for (const a of wanted) {
    const svc = serviceOf(a);
    if (a === CHANGE_RECORDS) {
      grants.push(...recordGrants(templates, schemas, reference));
      add(
        svc,
        "any resource of the type",
        "hostedzone",
        "record writes name a hosted zone, which carries no condition key; they are held to the console's and signing page's own record names and types in any zone of the account",
      );
      continue;
    }
    if (tagCall(a)) continue;
    const star = STAR_CALLS[a];
    if (star !== undefined) {
      add(svc, "on *", a, star.reason);
      continue;
    }
    const ref = referenceAction(reference, a);
    if (ref === undefined) {
      add(svc, "on *", a, "the service reference does not list the action, so no resource or key can pin it");
      continue;
    }
    const users = all.filter((x) => input.callsOf(x.type).includes(a));
    if (Object.keys(ref.resources).length === 0) {
      const maker = users.find((x) => ID_TYPES[x.type]?.create?.action === a);
      if (maker !== undefined && tagsOnCreate(maker.type, schemas) && ref.conditions.includes(RQ_KEY)) {
        grants.push({ action: a, type: "*", pattern: "*", condition: requestTag() });
      } else add(svc, "on *", a, "the action names no resource type and the request carries no key a pin can read");
      continue;
    }
    for (const res of users) {
      const makes = ID_TYPES[res.type]?.create?.action === a;
      const onCreate = tagsOnCreate(res.type, schemas);
      const extra = templateConditions(a, res, templates);
      if (extra === "none") continue;
      if (a === "eks:CreateAccessEntry" && extra?.ArnEquals?.["eks:principalArn"] === undefined)
        add(
          svc,
          "any resource of the type",
          "access entries for a role a parameter names",
          `a break-glass entry (${res.file} ${res.logicalId}) names a role the keeper chooses, which the base cannot name; it is held to its own Kubernetes groups and the install tag`,
        );
      for (const inv of involved(a, res, templates, reference, input.hosting)) {
        const type = `${svc}:${inv.type}`;
        const reqKey = keysOf(ref, inv.type).includes(RQ_KEY);
        const referenced = inv.ref === true && (REFERENCES_WITHOUT_REQUEST_TAG as readonly string[]).includes(svc);
        const req = makes && onCreate && reqKey && !referenced ? requestTag() : undefined;
        const named = NAMED[inv.type] !== undefined;
        if (inv.implicit === true) {
          // Held to the type's ARN (a wardensec- name where the ARN carries one) and to nothing a tag could say.
          for (const pattern of typePatterns(svc, inv.type, reference, { named }))
            grants.push({ action: a, type, pattern, condition: extra });
          if (!named)
            add(
              svc,
              "any resource of the type",
              inv.type,
              `${svc} names it for an association with no tag in the request, and its ARN carries no Warden name (${inv.where})`,
            );
          continue;
        }
        if (inv.as === "estate") {
          for (const pattern of typePatterns(svc, inv.type, reference, { aws: inv.aws === true }))
            grants.push({ action: a, type, pattern, condition: join(req, extra) });
          add(
            svc,
            "any resource of the type",
            inv.type,
            inv.aws === true
              ? `AWS's own managed rule groups, which carry no tag and no Warden name (${inv.where})`
              : `the template names the account's own ${inv.type} (${inv.where}), which carries no Warden tag`,
          );
          continue;
        }
        if (inv.as === "new") {
          const fromLaunchTemplate = HANDLER_CALLS[res.type]?.[a]?.new.includes(inv.type) === true;
          const pin = (makes && onCreate) || fromLaunchTemplate ? (reqKey ? requestTag() : undefined) : undefined;
          for (const pattern of typePatterns(svc, inv.type, reference, { named }))
            grants.push({ action: a, type, pattern, condition: join(pin, extra) });
          continue;
        }
        const keyed = typeHasTagKey(svc, inv.type, reference);
        if (!keyed && !named) {
          for (const pattern of typePatterns(svc, inv.type, reference))
            grants.push({ action: a, type, pattern, condition: join(req, extra) });
          add(
            svc,
            "any resource of the type",
            inv.type,
            `the reference gives ${inv.type} no tag key for this service and its ARN carries no Warden name`,
          );
          continue;
        }
        const restate = !makes && reqKey && keyed ? { StringEqualsIfExists: { [REQUEST_TAG]: [INSTALL] } } : undefined;
        const condition = join(keyed ? resourceTag() : undefined, req, restate, extra);
        const entry = inv.type === "access-entry" && extra?.ArnEquals?.["eks:policyArn"] !== undefined;
        const patterns = entry
          ? [
              entryPattern(res, templates, reference) ??
                fail(`${res.file} ${res.logicalId}: an access policy on a principal a parameter names`),
            ]
          : typePatterns(svc, inv.type, reference, { named });
        for (const pattern of patterns) grants.push({ action: a, type, pattern, condition });
      }
    }
  }
  const tagging = tagGrants(input, add);
  grants.push(...tagging.grants, ...nodeRoleGrants(input, wanted));
  for (const t of createsWithoutPin(templates, schemas))
    add(t.service, "create without a request-tag pin", t.type, t.reason);
  for (const b of tagging.bypassable) add(serviceOfType(b.type), "tag pin bypassable", b.type, b.reason);
  // Defend's cluster stack can add or remove its ingress rule in the cluster's Region.
  const remoteCalls = new Set(
    all.filter((r) => r.file === "wardensec-defend-cluster.yaml").flatMap((r) => input.callsOf(r.type)),
  );
  const alb = all.find((r) => r.type === "AWS::ElasticLoadBalancingV2::LoadBalancer");
  const albName = alb && valuesAt(alb.resource, "Name")[0];
  const generationName = "wardensec-${InstallId}-e${EdgeGeneration}";
  const nameScope =
    isObj(albName) && albName["Fn::Sub"] === generationName
      ? "wardensec-${InstallId}-e*"
      : typeof albName === "string" && /^wardensec-[a-z0-9-]+$/.test(albName)
        ? albName
        : null;
  if (alb && (!nameScope || all.some((r) => r.type === alb.type && r !== alb)))
    throw new DeployPolicyError("The edge must declare one named application load balancer");
  if (
    input.hosting === "eks" &&
    input.actions.includes("ec2:DeleteTags") &&
    all.some((r) => r.type === "AWS::EKS::Nodegroup")
  ) {
    // The node group's create handler can remove non-ownership tags from resources launched with its template.
    for (const type of HANDLER_CALLS["AWS::EKS::Nodegroup"]?.["ec2:RunInstances"]?.new ?? []) {
      for (const pattern of typePatterns("ec2", type, reference))
        grants.push({
          action: "ec2:DeleteTags",
          type: `ec2:${type}`,
          pattern,
          condition: { ...resourceTag(), "ForAllValues:StringNotEquals": { "aws:TagKeys": [INSTALL_TAG] } },
        });
    }
  }
  // Only Watch uses the ECS network passed to the base. Defend creates a separate VPC on both hostings.
  const ecsWatch = input.hosting === "ecs" && input.slice !== "defend";
  const stackNetwork = input.hosting === "eks" || (input.hosting === "ecs" && input.slice === "defend");
  const sharedNetworkTypes = new Set(["vpc", "subnet", "route-table", "security-group"]);
  const touchesShared = (g: Grant) =>
    g.action.startsWith("ec2:") &&
    Object.keys(referenceAction(reference, g.action)?.resources ?? {}).some((t) => sharedNetworkTypes.has(t));
  const owningStacks = [
    ...new Set(
      all
        .filter((r) => sharedNetworkTypes.has(ID_TYPES[r.type]?.resource ?? ""))
        .map((r) => r.file.replace(/\.yaml$/, "")),
    ),
  ].sort();
  // EKS objects Warden's stacks make. EKS drops aws:-prefixed keys from aws:RequestTag (see deploy-tag-timing.ts), so
  // the create-time tag write is held to the install request tag and to an object no other install has tagged; the
  // tagGrants residual states it. Every later write is held to the install tag the object then carries, and the tag
  // and untag writes name the three types, so none reaches a Pod Identity association.
  const eksTagWrite = (grant: Grant): boolean =>
    input.hosting === "eks" &&
    (grant.action === "eks:TagResource" || grant.action === "eks:UntagResource") &&
    EKS_STACK_TYPES.has(grant.type.slice(4));
  const scoped = grants.map((grant) => {
    if (eksTagWrite(grant)) {
      const pattern = grant.pattern.replace(/:(access-entry|addon|nodegroup)\/[*/]+$/, ":$1/*");
      const created = grant.action === "eks:TagResource" && grant.condition?.StringEquals?.[RESOURCE_TAG] === undefined;
      // No aws:RequestTag/aws:cloudformation:* key: EKS omits it during evaluation.
      const untouched = { StringEqualsIfExists: { [RESOURCE_TAG]: [INSTALL] } };
      return { ...grant, pattern, condition: created ? join(grant.condition, untouched) : grant.condition };
    }
    if (
      nameScope &&
      /:elasticloadbalancing:.*:(?:loadbalancer|listener|listener-rule)\/app\/wardensec-\*$/.test(grant.pattern)
    )
      return {
        ...grant,
        pattern: grant.pattern
          .replace(":elasticloadbalancing:*:", ":elasticloadbalancing:${AWS::Region}:")
          .replace("wardensec-*", `${nameScope}/*`),
      };

    if (
      stackNetwork &&
      sharedNetworkTypes.has(grant.type.slice(4)) &&
      touchesShared(grant) &&
      grant.condition?.StringEquals?.[RESOURCE_TAG]
    ) {
      if (
        input.hosting === "ecs" &&
        grant.type === "ec2:vpc" &&
        ["ec2:CreateRouteTable", "ec2:CreateSecurityGroup", "ec2:CreateSubnet"].includes(grant.action)
      )
        return { ...grant, condition: join(grant.condition, eq("aws:ResourceTag/wardensec:defend-net", ["true"])) };
      // Customers cannot set the AWS-reserved stack-name tag. Borrowed objects have separate exact ARN grants.
      return {
        ...widened(grant),
        condition: join(grant.condition, {
          StringEquals: { "aws:ResourceTag/aws:cloudformation:stack-name": owningStacks },
        }),
      };
    }
    if (!ecsWatch || !grant.action.startsWith("ec2:")) return grant;
    const type = grant.type.slice("ec2:".length);
    const action = referenceAction(reference, grant.action);
    const vpc = "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:vpc/${OwnVpcId}";
    if (type === "vpc") return { ...grant, pattern: vpc };
    if (action === undefined || !keysOf(action, type).includes("ec2:Vpc")) return grant;
    return { ...grant, condition: join(grant.condition, { ArnEquals: { "ec2:Vpc": [vpc] } }) };
  });
  const kept = withoutSubsumed(
    scoped.map((grant) =>
      (input.hosting === "ecs" && grant.type === "ec2:vpc") ||
      (stackNetwork &&
        touchesShared(grant) &&
        grant.condition?.StringEquals?.[RESOURCE_TAG] &&
        !sharedNetworkTypes.has(grant.type.slice(4))) ||
      eksTagWrite(grant)
        ? grant
        : widened(grant),
    ),
  ).map((grant) =>
    grant.action.startsWith("ec2:") && (input.hosting === "ecs" || !remoteCalls.has(grant.action))
      ? { ...grant, pattern: grant.pattern.replace(":ec2:*:", ":ec2:${AWS::Region}:") }
      : grant,
  );
  return {
    grants: kept,
    statements: statementsOf(kept, reference),
    pinned: new Set(kept.map((g) => g.action)),
    bypassable: tagging.bypassable,
    residual: residual.sort((x, y) => (x.service + x.kind + x.subject < y.service + y.kind + y.subject ? -1 : 1)),
  };
}

function fail(message: string): never {
  throw new DeployPolicyError(message);
}

const SERVICE_OF_PREFIX: Readonly<Record<string, IdService>> = {
  EC2: "ec2",
  KMS: "kms",
  EKS: "eks",
  Cognito: "cognito-idp",
  Route53: "route53",
  ElasticLoadBalancingV2: "elasticloadbalancing",
  WAFv2: "wafv2",
};

/** The service a CloudFormation type of these services belongs to. */
export function serviceOfType(type: string): IdService {
  const s = SERVICE_OF_PREFIX[type.split("::")[1] ?? ""];
  if (s === undefined) throw new DeployPolicyError(`${type}: not a type of the generated-id services`);
  return s;
}

export function idTypesUsed(templates: ReadonlyMap<string, CfnObject>): string[] {
  return [...new Set(deployResources(templates).map((x) => x.type))]
    .filter((t) => SERVICE_OF_PREFIX[t.split("::")[1] ?? ""] !== undefined)
    .sort();
}

function createsWithoutPin(
  templates: ReadonlyMap<string, CfnObject>,
  schemas: Readonly<Record<string, ResourceSchema>>,
): { service: IdService; type: string; reason: string }[] {
  const out: { service: IdService; type: string; reason: string }[] = [];
  for (const type of idTypesUsed(templates)) {
    const c = ID_TYPES[type]?.create;
    if (c === undefined || tagsOnCreate(type, schemas)) continue;
    const reason = !tagged(type, schemas)
      ? NAMED[ID_TYPES[type]?.resource ?? ""] !== undefined
        ? "it carries no tags; the create is held to its wardensec- name"
        : "it carries no tags and its ARN no Warden name"
      : c.tags === null
        ? `its create call takes no tags (${c.url}); it is tagged after create`
        : "its schema declares no tag on create; it is tagged after create";
    out.push({ service: serviceOfType(type), type, reason });
  }
  return out;
}

/** The EKS object types Warden's own stacks make, whose tag writes name only these three types. */
const EKS_STACK_TYPES: ReadonlySet<string> = new Set(["access-entry", "addon", "nodegroup"]);

/** The tag writes: the release re-tag, the untag, the create-time tag and the first tag after a create. */
function tagGrants(
  input: IdInputs,
  add: (service: string, kind: Residual["kind"], subject: string, reason: string) => void,
): { grants: Grant[]; bypassable: Bypassable[] } {
  const { templates, reference, schemas } = input;
  const grants: Grant[] = [];
  const bypassable: Bypassable[] = [];
  const types = idTypesUsed(templates).filter((t) => tagged(t, schemas) && ID_TYPES[t]?.resource !== undefined);
  for (const svc of ID_SERVICES) {
    const calls = TAG_CALLS[svc];
    const mine = types.filter((t) => serviceOfType(t) === svc);
    if (!input.actions.includes(calls.tag) || mine.length === 0) continue;
    const resourceOf = (t: string): string => ID_TYPES[t]?.resource as string;
    const keyed = mine.every((t) => typeHasTagKey(svc, resourceOf(t), reference));
    if (!keyed) {
      for (const t of mine)
        for (const pattern of typePatterns(svc, resourceOf(t), reference))
          grants.push({ action: calls.tag, type: `${svc}:${resourceOf(t)}`, pattern });
      add(
        svc,
        "any resource of the type",
        `${calls.tag} on ${mine.map(resourceOf).join(", ")}`,
        "the service supports no tag condition keys",
      );
      continue;
    }
    const patterns = (t: string): string[] =>
      typePatterns(svc, resourceOf(t), reference, { named: NAMED[resourceOf(t)] !== undefined });
    for (const t of mine) {
      for (const pattern of patterns(t)) {
        const type = `${svc}:${resourceOf(t)}`;
        grants.push({
          action: calls.tag,
          type,
          pattern,
          condition: { ...resourceTag(), StringEqualsIfExists: { [REQUEST_TAG]: [INSTALL] } },
        });
        if (calls.untag !== null && input.actions.includes(calls.untag))
          grants.push({
            action: calls.untag,
            type,
            pattern,
            condition: { ...resourceTag(), "ForAllValues:StringNotEquals": { "aws:TagKeys": [INSTALL_TAG] } },
          });
      }
    }
    const createKey = CREATE_ACTION_KEY[svc];
    const onCreate = mine.filter((t) => tagsOnCreate(t, schemas));
    if (createKey !== undefined) {
      const made: { type: string; create: string }[] = onCreate.map((t) => ({
        type: resourceOf(t),
        create: nameOf(ID_TYPES[t]?.create?.action as string),
      }));
      for (const [owner, byAction] of Object.entries(HANDLER_CALLS))
        for (const [action, call] of Object.entries(byAction))
          if (serviceOf(action) === svc && input.actions.includes(action) && idTypesUsed(templates).includes(owner))
            for (const t of call.new) made.push({ type: t, create: nameOf(action) });
      const creates = [...new Set(made.map((m) => m.create))].sort();
      for (const m of made)
        for (const pattern of typePatterns(svc, m.type, reference, { named: NAMED[m.type] !== undefined }))
          grants.push({
            action: calls.tag,
            type: `${svc}:${m.type}`,
            pattern,
            condition: { StringEquals: { [createKey]: creates, [REQUEST_TAG]: [INSTALL] } },
          });
    }
    for (const t of mine) {
      const createTime = onCreate.includes(t);
      if (createTime && createKey !== undefined) continue;
      const named = NAMED[resourceOf(t)] !== undefined;
      for (const pattern of patterns(t))
        grants.push({ action: calls.tag, type: `${svc}:${resourceOf(t)}`, pattern, condition: requestTag() });
      // EKS objects too: their reserved stack tag cannot hold the write, since EKS drops it from aws:RequestTag.
      if (!named)
        bypassable.push({
          type: t,
          noun: ID_TYPES[t]?.noun as string,
          reason: createTime
            ? "the create-time tag grant also admits tagging an existing resource of the type: its ARN carries no Warden name to narrow it"
            : "it tags after create and its ARN carries no Warden name, so its first tag write is allowed on any resource of the type",
        });
    }
  }
  return { grants, bypassable: bypassable.sort((x, y) => (x.type < y.type ? -1 : 1)) };
}

/** The base's borrowed node role, whose node access entry the cluster takes: only while the base names one. */
function nodeRoleGrants(input: IdInputs, wanted: readonly string[]): Grant[] {
  if (!wanted.includes("eks:CreateAccessEntry")) return [];
  return typePatterns("eks", "cluster", input.reference).map((pattern) => ({
    action: "eks:CreateAccessEntry",
    type: "eks:cluster",
    pattern,
    condition: {
      ArnEquals: { "eks:principalArn": [NODE_ROLE] },
      StringEquals: { "eks:accessEntryType": ["EC2_LINUX"] },
    },
    when: "HasNodeRole" as const,
  }));
}

/** Stands for the base's NodeRoleArn parameter in a condition; the renderer writes it as `!Ref NodeRoleArn`. */
export const NODE_ROLE = "<Ref NodeRoleArn>";

const condKey = (c: GeneratedCondition | undefined): string => JSON.stringify(c ?? {});

/** Whether a condition holds the call to a resource that already carries this install's tag, or to a create. */
const ownOnly = (c: GeneratedCondition | undefined): boolean =>
  c?.StringEquals?.[RESOURCE_TAG] !== undefined ||
  Object.keys(c?.StringEquals ?? {}).some((k) => k.endsWith(":CreateAction"));

/**
 * A grant held to resources carrying this install's tag (or to a create, by its create call) on every resource type of
 * its service in this account: the condition, not the type, is what pins it, and no resource outside the install can
 * meet it. A wardensec- name in the pattern is kept.
 */
function widened(g: Grant): Grant {
  if (!ownOnly(g.condition) || /ardensec-/.test(g.pattern) || g.pattern === "*") return g;
  const svc = /^arn:\$\{AWS::Partition\}:([a-z0-9-]+):/.exec(g.pattern)?.[1];
  if (svc === undefined) return g;
  return { ...g, pattern: `arn:\${AWS::Partition}:${svc}:*:\${AWS::AccountId}:*` };
}

/** A grant another grant of the same action already covers: a pattern at least as wide, under no more conditions. */
function withoutSubsumed(grants: readonly Grant[]): Grant[] {
  const unique = new Map<string, Grant>();
  for (const g of grants) unique.set(`${g.action} ${g.pattern} ${condKey(g.condition)} ${g.when ?? ""}`, g);
  const list = [...unique.values()];
  const entries = (c: GeneratedCondition | undefined): string[] =>
    Object.entries(c ?? {}).flatMap(([op, keys]) =>
      Object.entries(keys).map(([k, v]) => `${op} ${k} ${JSON.stringify(v)}`),
    );
  return list.filter(
    (g) =>
      !list.some(
        (w) =>
          w !== g &&
          w.action === g.action &&
          (w.when === undefined || w.when === g.when) &&
          (w.pattern === "*" || globCovers(w.pattern, g.pattern)) &&
          entries(w.condition).every((e) => entries(g.condition).includes(e)),
      ),
  );
}

/** Whether every ARN the narrow pattern matches also matches the wide one (the narrow pattern's * read as literal). */
function globCovers(wide: string, narrow: string): boolean {
  const body = [...wide].map((c) => (c === "*" ? ".*" : c.replace(/[.+^${}()|[\]\\?]/g, "\\$&"))).join("");
  return new RegExp(`^${body}$`).test(narrow);
}

const CLASSES: readonly [string, (c: GeneratedCondition | undefined) => boolean][] = [
  ["IdRecords", (c) => c?.Null !== undefined],
  ["IdAccessPolicies", (c) => c?.ArnEquals?.["eks:policyArn"] !== undefined],
  [
    "IdAccessEntries",
    (c) =>
      c?.["ForAllValues:StringEquals"]?.["eks:kubernetesGroups"] !== undefined ||
      c?.ArnEquals?.["eks:principalArn"] !== undefined,
  ],
  ["IdWafLogs", (c) => c?.ArnLike?.["wafv2:LogDestinationResource"] !== undefined],
  ["IdTagOnCreate", (c) => Object.keys(c?.StringEquals ?? {}).some((k) => k.endsWith(":CreateAction"))],
  // The EKS create-time tag write, held to an object no other install tagged, not to the stack tag.
  [
    "IdEksCreated",
    (c) => c?.StringEqualsIfExists?.[RESOURCE_TAG] !== undefined && c?.StringEquals?.[REQUEST_TAG] !== undefined,
  ],
  ["IdUntag", (c) => c?.["ForAllValues:StringNotEquals"] !== undefined],
  [
    "IdRetag",
    (c) =>
      c?.StringEqualsIfExists !== undefined &&
      c?.StringEquals?.[RESOURCE_TAG] !== undefined &&
      Object.keys(c).length === 2,
  ],
  ["IdTagged", (c) => c?.StringEquals?.[RESOURCE_TAG] !== undefined],
  ["IdCreated", (c) => c?.StringEquals?.[REQUEST_TAG] !== undefined],
  ["IdUnpinned", () => true],
];

/**
 * The service and resource type an ARN pattern names: its service, and the first path segment that is not a wildcard
 * ("*" when the pattern covers every type of the service).
 */
export function typeKey(pattern: string): string {
  const parts = pattern
    .replace("${AWS::Partition}", "p")
    .replace("${AWS::Region}", "r")
    .replace("${AWS::AccountId}", "a")
    .split(":");
  const svc = parts[2] ?? "*";
  const path = parts.slice(5).join(":");
  const seg = path.split(/[/:]/).find((x) => x !== "*" && x !== "") ?? "*";
  return `${svc} ${seg.endsWith("*") ? "*" : seg}`;
}

/** The type keys of every resource type an action names, from the reference's ARN formats. */
function actionKeys(action: string, reference: Readonly<Record<string, ServiceReference>>): string[] {
  const svc = serviceOf(action);
  const ref = referenceAction(reference, action);
  return Object.keys(ref?.resources ?? {}).flatMap((t) =>
    (reference[svc]?.resourceTypes[t]?.arns ?? []).map((f) => typeKey(arnPattern(f))),
  );
}

/**
 * The grants packed into statements. Grants under one condition share a statement only when the merge gives no action a
 * pattern it was not granted under that condition on a resource type the action names.
 */
function statementsOf(
  grants: readonly Grant[],
  reference: Readonly<Record<string, ServiceReference>>,
): GeneratedStatement[] {
  interface Group {
    actions: Set<string>;
    patterns: Set<string>;
    condition?: GeneratedCondition;
    when?: "HasNodeRole" | "HasPublicZone";
  }
  const intended = new Map<string, Set<string>>();
  for (const g of grants) {
    const k = `${g.action} ${condKey(g.condition)} ${g.when ?? ""}`;
    intended.set(k, new Set([...(intended.get(k) ?? []), g.pattern]));
  }
  const keys = new Map<string, string[]>();
  const reaches = (a: string, p: string): boolean => {
    if (p === "*") return true;
    if (!keys.has(a)) keys.set(a, actionKeys(a, reference));
    const [svc, seg] = typeKey(p).split(" ");
    return (keys.get(a) ?? []).some((k) => {
      const [s2, t2] = k.split(" ");
      return s2 === svc && (seg === "*" || t2 === "*" || seg === t2);
    });
  };
  const groups: Group[] = [];
  for (const [k, patterns] of intended) {
    const [action, ,] = k.split(" ");
    const g = grants.find((x) => `${x.action} ${condKey(x.condition)} ${x.when ?? ""}` === k) as Grant;
    groups.push({
      actions: new Set([action as string]),
      patterns: new Set(patterns),
      condition: g.condition,
      when: g.when,
    });
  }
  const safe = (x: Group, y: Group): boolean => {
    if (condKey(x.condition) !== condKey(y.condition) || x.when !== y.when) return false;
    const actions = [...x.actions, ...y.actions];
    const patterns = [...x.patterns, ...y.patterns];
    // A resource tag limits ownership. Merging local and cross-Region EC2 grants can still widen the Region.
    const mixedRegions =
      patterns.some((p) => p.includes(":ec2:*:")) && patterns.some((p) => p.includes(":ec2:${AWS::Region}:"));
    if (ownOnly(x.condition) && !mixedRegions) return true;
    const open = (a: string, p: string): boolean =>
      [...(intended.get(`${a} ${condKey(undefined)} `) ?? [])].some((w) => w === "*" || globCovers(w, p));
    const ok = (a: string, p: string): boolean =>
      intended.get(`${a} ${condKey(x.condition)} ${x.when ?? ""}`)?.has(p) === true || !reaches(a, p) || open(a, p);
    return actions.every((a) => patterns.every((p) => ok(a, p)));
  };
  let merged = true;
  while (merged) {
    merged = false;
    outer: for (let i = 0; i < groups.length; i++)
      for (let j = i + 1; j < groups.length; j++) {
        const x = groups[i] as Group;
        const y = groups[j] as Group;
        if (!safe(x, y)) continue;
        for (const a of y.actions) x.actions.add(a);
        for (const p of y.patterns) x.patterns.add(p);
        groups.splice(j, 1);
        merged = true;
        break outer;
      }
  }
  const byte = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  const named = groups.map((g) => ({
    g,
    cls: (CLASSES.find(([, test]) => test(g.condition)) as [string, unknown])[0],
  }));
  named.sort(
    (x, y) => byte(x.cls, y.cls) || byte([...x.g.actions].sort()[0] as string, [...y.g.actions].sort()[0] as string),
  );
  const count = new Map<string, number>();
  return named.map(({ g, cls }) => {
    const n = (count.get(cls) ?? 0) + 1;
    count.set(cls, n);
    const patterns = [...g.patterns].sort(byte);
    return {
      Sid: `${cls}${n}`,
      Effect: "Allow" as const,
      Action: [...g.actions].sort(byte),
      Resource: patterns.includes("*") ? ("*" as const) : patterns,
      ...(g.condition === undefined ? {} : { Condition: g.condition }),
      ...(g.when === undefined ? {} : { condition: g.when }),
    };
  });
}
