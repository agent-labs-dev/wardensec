import { DEPLOYMENT_BUCKET_SUB } from "../../install/contract.js";
import { CanonError, canonicalJson, type Json, parseTemplateStrict } from "../../release/canon.js";
import type { GateCode } from "../api.js";

// Template shape. A verified template must not be able to produce an unverified effect, so the gate refuses
// (GATE_TEMPLATE_SHAPE) any template that has a `Transform` section, a nested stack (`AWS::CloudFormation::Stack`), a
// module (`*::MODULE`), a macro (`AWS::CloudFormation::Macro`), a custom resource
// (`AWS::CloudFormation::CustomResource`, `Custom::*`), any type outside the `AWS::` namespace, or an
// `AWS::Lambda::Function` with `Layers`; and a template whose Original and Processed stages differ (cfn-plan.ts). The gate
// closes the list: any resource type outside `GATE_RESOURCE_TYPES` (the exact set the release's own templates use, held
// equal by tools/template-shape.test.ts), any `{{resolve:` dynamic reference anywhere in the template, and any
// parameter of an `AWS::SSM::Parameter::*` type whose default (or planned value) is not a public path under
// `/aws/service/`. Both take values from mutable stores at execute time, invisible to the gate's hash.
//
// Every function on the Defend and signing path (SIGNED_FUNCTIONS) must run under a code
// signing config, a config the template itself defines must be `Enforce`, and its code must be a parameter whose
// pattern admits only the signed-code prefix: a template that would run the unsigned release zip is refused before
// anything is applied.
//
// The template is parsed by the strict subset (`parseTemplateStrict`); one it cannot parse is refused. A detail names
// a logical id only when it is in CloudFormation's own grammar, and never echoes a value.

export interface ShapeRefusal {
  readonly code: Extract<GateCode, "GATE_TEMPLATE_SHAPE">;
  readonly detail: string;
}

/** CloudFormation's logical-id grammar: the only template text a detail may name. */
export const LOGICAL_ID = /^[A-Za-z0-9]{1,255}$/;

const FORBIDDEN_TYPES: ReadonlyMap<string, string> = new Map([
  ["AWS::CloudFormation::Stack", "a nested stack"],
  ["AWS::CloudFormation::Macro", "a macro"],
  ["AWS::CloudFormation::CustomResource", "a custom resource"],
]);

/**
 * Every resource type the release's own templates use, and nothing else (3.9.3 step 3). Closed: a type outside it is
 * refused, so custom resources, hooks, type activations, macros, modules and nested stacks can never pass. A release
 * that needs a new type ships a gate whose list includes it, and a gate change always needs effective adoption.
 * tools/template-shape.test.ts holds it equal to the released templates' types.
 */
export const GATE_RESOURCE_TYPES: readonly string[] = Object.freeze([
  "AWS::AccessAnalyzer::Analyzer",
  "AWS::CertificateManager::Certificate",
  "AWS::CloudFormation::WaitConditionHandle",
  "AWS::CloudWatch::Alarm",
  "AWS::CloudWatch::Dashboard",
  "AWS::Cognito::ManagedLoginBranding",
  "AWS::Cognito::UserPool",
  "AWS::Cognito::UserPoolClient",
  "AWS::Cognito::UserPoolDomain",
  "AWS::Cognito::UserPoolUser",
  "AWS::EC2::EIP",
  "AWS::EC2::InternetGateway",
  "AWS::EC2::LaunchTemplate",
  "AWS::EC2::NatGateway",
  "AWS::EC2::Route",
  "AWS::EC2::RouteTable",
  "AWS::EC2::SecurityGroup",
  "AWS::EC2::SecurityGroupEgress",
  "AWS::EC2::SecurityGroupIngress",
  "AWS::EC2::Subnet",
  "AWS::EC2::SubnetRouteTableAssociation",
  "AWS::EC2::VPC",
  "AWS::EC2::VPCEndpoint",
  "AWS::EC2::VPCGatewayAttachment",
  "AWS::EC2::VPCPeeringConnection",
  "AWS::ECR::Repository",
  "AWS::ECS::Cluster",
  "AWS::ECS::Service",
  "AWS::ECS::TaskDefinition",
  "AWS::EKS::AccessEntry",
  "AWS::EKS::Addon",
  "AWS::EKS::Nodegroup",
  "AWS::EKS::PodIdentityAssociation",
  "AWS::ElasticLoadBalancingV2::Listener",
  "AWS::ElasticLoadBalancingV2::ListenerRule",
  "AWS::ElasticLoadBalancingV2::LoadBalancer",
  "AWS::ElasticLoadBalancingV2::TargetGroup",
  "AWS::Events::EventBus",
  "AWS::Events::Rule",
  "AWS::IAM::ManagedPolicy",
  "AWS::IAM::OIDCProvider",
  "AWS::IAM::Role",
  "AWS::KMS::Alias",
  "AWS::KMS::Key",
  "AWS::Lambda::Alias",
  "AWS::Lambda::CodeSigningConfig",
  "AWS::Lambda::EventInvokeConfig",
  "AWS::Lambda::Function",
  "AWS::Lambda::Permission",
  "AWS::Lambda::Version",
  "AWS::Logs::LogGroup",
  "AWS::Logs::MetricFilter",
  "AWS::Logs::QueryDefinition",
  "AWS::Route53::HostedZone",
  "AWS::Route53::RecordSet",
  "AWS::Route53Resolver::ResolverQueryLoggingConfig",
  "AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation",
  "AWS::S3::Bucket",
  "AWS::S3::BucketPolicy",
  "AWS::SNS::Subscription",
  "AWS::SNS::Topic",
  "AWS::SNS::TopicPolicy",
  "AWS::SQS::Queue",
  "AWS::SQS::QueuePolicy",
  "AWS::Scheduler::Schedule",
  "AWS::Scheduler::ScheduleGroup",
  "AWS::SecretsManager::ResourcePolicy",
  "AWS::SecretsManager::Secret",
  "AWS::ServiceDiscovery::PrivateDnsNamespace",
  "AWS::ServiceDiscovery::Service",
  "AWS::Signer::SigningProfile",
  "AWS::WAFv2::IPSet",
  "AWS::WAFv2::LoggingConfiguration",
  "AWS::WAFv2::WebACL",
  "AWS::WAFv2::WebACLAssociation",
]);
const ALLOWED: ReadonlySet<string> = new Set(GATE_RESOURCE_TYPES);

// Kept separate from the EKS and shared stack allowlist.
const ECS_NETWORK_RESOURCE_TYPES: ReadonlySet<string> = new Set([
  "AWS::EC2::SecurityGroup",
  "AWS::EC2::SecurityGroupEgress",
  "AWS::EC2::SecurityGroupIngress",
  "AWS::EC2::VPCEndpoint",
  "AWS::Route53Resolver::FirewallDomainList",
  "AWS::Route53Resolver::FirewallRuleGroup",
  "AWS::Route53Resolver::FirewallRuleGroupAssociation",
  "AWS::ServiceDiscovery::PrivateDnsNamespace",
  "AWS::ServiceDiscovery::Service",
]);
/** A type in CloudFormation's own grammar: the only type text a detail may name. */
const TYPE_NAME = /^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$/;
/** A dynamic reference, or the service half of one an intrinsic assembles from pieces. */
const DYNAMIC_REFERENCE = /\{\{\s*resolve\s*:|resolve:(ssm|ssm-secure|secretsmanager)\b/;
const SSM_TYPE = "AWS::SSM::Parameter::";
const PUBLIC_SSM = "/aws/service/";

type JsonObject = { readonly [k: string]: Json };
const isObject = (v: Json | undefined): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v);
const refusal = (detail: string): ShapeRefusal => ({ code: "GATE_TEMPLATE_SHAPE", detail });
const named = (id: string) => (LOGICAL_ID.test(id) ? id : "a resource outside the logical-id grammar");

/** The template's resources by logical id and type, or null when it has no Resources map of typed entries. */
export function templateResources(template: Json): ReadonlyMap<string, string> | null {
  if (!isObject(template) || !isObject(template.Resources)) return null;
  const out = new Map<string, string>();
  for (const [id, r] of Object.entries(template.Resources)) {
    if (!isObject(r) || typeof r.Type !== "string") return null;
    out.set(id, r.Type);
  }
  return out;
}

/** Why one resource's type is refused, or null. */
function typeRefusal(type: string, resource: JsonObject, allowed: ReadonlySet<string>): string | null {
  const forbidden = FORBIDDEN_TYPES.get(type);
  if (forbidden !== undefined) return forbidden;
  if (type.endsWith("::MODULE")) return "a module";
  if (type.startsWith("Custom::")) return "a custom resource";
  if (!type.startsWith("AWS::")) return "a type outside AWS::";
  if (
    type === "AWS::Lambda::Function" &&
    isObject(resource.Properties) &&
    Object.hasOwn(resource.Properties, "Layers")
  ) {
    return "a Lambda function with layers";
  }
  if (!allowed.has(type))
    return `${TYPE_NAME.test(type) ? type : "a type"}, a type outside the install service's allowlist`;
  return null;
}

// The only explicit route this stack may declare is the tunnel's IPv4 default. Judge both sides of
// the subnet bindings so an association, output or gateway attachment cannot put private tasks on it.
const ref = (id: string): Json => ({ Ref: id });
const networkTags = [
  { Key: "wardensec:install", Value: ref("InstallId") },
  { Key: "wardensec.ai/generation", Value: ref("Generation") },
];
const ownedVpc = { VpcId: ref("Vpc"), Tags: networkTags };

function ecsSubnet(cidr: string, zone: string): JsonObject {
  return {
    Type: "AWS::EC2::Subnet",
    Properties: { ...ownedVpc, CidrBlock: cidr, AvailabilityZoneId: ref(zone), MapPublicIpOnLaunch: false },
  };
}

function ecsAssociation(subnet: string, table: string): JsonObject {
  return {
    Type: "AWS::EC2::SubnetRouteTableAssociation",
    Properties: { SubnetId: ref(subnet), RouteTableId: ref(table) },
  };
}

const ecsRouting: Record<string, JsonObject> = {
  Vpc: {
    Type: "AWS::EC2::VPC",
    Properties: { CidrBlock: "10.96.0.0/20", EnableDnsSupport: true, EnableDnsHostnames: true, Tags: networkTags },
  },
  PrivateA: ecsSubnet("10.96.0.0/24", "ZoneA"),
  PrivateB: ecsSubnet("10.96.1.0/24", "ZoneB"),
  PrivateRoutes: { Type: "AWS::EC2::RouteTable", Properties: ownedVpc },
  PrivateAAssociation: ecsAssociation("PrivateA", "PrivateRoutes"),
  PrivateBAssociation: ecsAssociation("PrivateB", "PrivateRoutes"),
  EdgeInternetGateway: { Type: "AWS::EC2::InternetGateway", Properties: { Tags: networkTags } },
  EdgeInternetGatewayAttachment: {
    Type: "AWS::EC2::VPCGatewayAttachment",
    Properties: { VpcId: ref("Vpc"), InternetGatewayId: ref("EdgeInternetGateway") },
  },
  AlbKeyProxyA: ecsSubnet("10.96.2.128/26", "ZoneA"),
  AlbKeyProxyB: ecsSubnet("10.96.2.192/26", "ZoneB"),
  AlbKeyProxyRoutes: { Type: "AWS::EC2::RouteTable", Properties: ownedVpc },
  AlbKeyProxyDefaultRoute: {
    Type: "AWS::EC2::Route",
    DependsOn: "EdgeInternetGatewayAttachment",
    Properties: {
      RouteTableId: ref("AlbKeyProxyRoutes"),
      DestinationCidrBlock: "0.0.0.0/0",
      GatewayId: ref("EdgeInternetGateway"),
    },
  },
  AlbKeyProxyAAssociation: ecsAssociation("AlbKeyProxyA", "AlbKeyProxyRoutes"),
  AlbKeyProxyBAssociation: ecsAssociation("AlbKeyProxyB", "AlbKeyProxyRoutes"),
};
const ecsRoutingTypes = new Set(Object.values(ecsRouting).map((r) => r.Type));

function ecsRoutingRefusals(template: JsonObject, resources: ReadonlyMap<string, string>): ShapeRefusal[] {
  const actual = template.Resources as JsonObject;
  const out: ShapeRefusal[] = [];
  for (const [id, expected] of Object.entries(ecsRouting)) {
    if (canonicalJson(actual[id] ?? null) !== canonicalJson(expected))
      out.push(refusal(`${id} differs from the ECS network routing contract`));
  }
  for (const [id, type] of resources) {
    if (ecsRoutingTypes.has(type) && !Object.hasOwn(ecsRouting, id))
      out.push(refusal(`${named(id)} is outside the ECS network routing contract`));
  }
  const outputs = isObject(template.Outputs) ? template.Outputs : {};
  const routingOutputs = {
    VpcId: "Vpc",
    PrivateSubnetA: "PrivateA",
    PrivateSubnetB: "PrivateB",
    PrivateRouteTableId: "PrivateRoutes",
    InternetGatewayId: "EdgeInternetGateway",
    AlbKeyProxySubnetA: "AlbKeyProxyA",
    AlbKeyProxySubnetB: "AlbKeyProxyB",
    AlbKeyProxyRouteTableId: "AlbKeyProxyRoutes",
  };
  for (const [id, target] of Object.entries(routingOutputs)) {
    const output = outputs[id];
    if (
      !isObject(output) ||
      Object.hasOwn(output, "Condition") ||
      canonicalJson(output.Value ?? null) !== canonicalJson(ref(target))
    )
      out.push(refusal(`${id} differs from the ECS network routing outputs`));
  }
  return out;
}

export type TemplateScope = "install" | "ecsNetwork";

/** The functions that run only code the install's own signing profile signed (wardensec-hub.yaml CodeSigningProfile). */
export const SIGNED_FUNCTIONS: readonly string[] = Object.freeze([
  "wardensec-defend",
  "wardensec-defend-intake",
  "wardensec-defend-plan",
  "wardensec-defend-orders",
  "wardensec-signer",
  "wardensec-fence-writer",
]);

/**
 * The logical ids those functions carry in the defend, edge and member-defend templates. A function is on the signed
 * path when its literal name OR its logical id is listed, so dropping the FunctionName (CloudFormation would generate
 * one, and aliases and URLs still `!Ref` the function) cannot take it off the path.
 */
export const SIGNED_LOGICAL_IDS: readonly string[] = Object.freeze([
  "VerifierFunction",
  "IntakeFunction",
  "PlanFunction",
  "OrdersFunction",
  "SignerFunction",
  "FenceWriterFunction",
]);

/** The parameter that carries the hub's code signing config into the defend and edge stacks. */
const HUB_CSC_PARAM = "CodeSigningConfigArn";

/** The one prefix signed code is read from (src/setup/code-signing.ts signedPrefix). */
const SIGNED_KEY_PATTERN = "^signed/";

function refName(v: Json | undefined): string | null {
  if (!isObject(v)) return null;
  if (typeof v.Ref === "string") return v.Ref;
  const g = v["Fn::GetAtt"];
  if (Array.isArray(g) && typeof g[0] === "string") return g[0];
  if (typeof g === "string") return g.split(".")[0] ?? null;
  return null;
}

/** Gate deploys the hub branch. Member executors pin the other branch to their administrator's exact export. */
function fenceSigningConfig(template: JsonObject, id: string, config: Json | undefined): Json | undefined {
  if (id !== "FenceWriterFunction" || !isObject(config)) return config;
  const branches = config["Fn::If"];
  const conditions = isObject(template.Conditions) ? template.Conditions : {};
  const isHub = conditions.HubAccount;
  if (
    Object.keys(config).length === 1 &&
    Array.isArray(branches) &&
    branches.length === 3 &&
    branches[0] === "HubAccount" &&
    JSON.stringify(isHub) === JSON.stringify({ "Fn::Equals": [{ Ref: "HubAccountId" }, { Ref: "AWS::AccountId" }] }) &&
    JSON.stringify(branches[1]) ===
      JSON.stringify({ "Fn::GetAtt": ["FenceWriterCodeSigningConfig", "CodeSigningConfigArn"] }) &&
    JSON.stringify(branches[2]) ===
      JSON.stringify({
        "Fn::ImportValue": { "Fn::Sub": `wardensec-member-fence-admin-signing-config-arn-\${InstallId}` },
      })
  )
    return branches[1];
  return config;
}

// Only network preparation may omit the archive. The activation rule and the function condition
// must select the same stage, including when CloudFormation evaluates the template again.
function stagedVerifier(template: JsonObject, id: string, resource: JsonObject, props: JsonObject, code: JsonObject) {
  const names: Record<string, string> = {
    VerifierFunction: "wardensec-defend",
    IntakeFunction: "wardensec-defend-intake",
    PlanFunction: "wardensec-defend-plan",
    OrdersFunction: "wardensec-defend-orders",
  };
  if (!Object.hasOwn(names, id) || props.FunctionName !== names[id] || resource.Condition !== "DefendActive")
    return false;
  const params = isObject(template.Parameters) ? template.Parameters : {};
  const conditions = isObject(template.Conditions) ? template.Conditions : {};
  const activation = isObject(template.Rules) ? template.Rules.ProtectedCodeOnActivation : undefined;
  if (!isObject(activation) || !Array.isArray(activation.Assertions)) return false;
  const active = { "Fn::Equals": [ref("DeploymentStage"), "active"] };
  const patterns = {
    VerifierCodeSha256: "^(|[A-Za-z0-9+/]{43}=)$",
    VerifierSignedKey: "^(|code/[0-9a-f]{64})$",
    VerifierSignedVersion: "^(|[A-Za-z0-9._+/=@~-]{1,1024})$",
  };
  const required = {
    "Fn::And": Object.keys(patterns).map((name) => ({ "Fn::Not": [{ "Fn::Equals": [ref(name), ""] }] })),
  };
  const stage = params.DeploymentStage;
  return (
    isObject(stage) &&
    stage.Type === "String" &&
    canonicalJson(stage.AllowedValues ?? null) === canonicalJson(["prepare", "active"]) &&
    canonicalJson(conditions.DefendActive ?? null) === canonicalJson(active) &&
    canonicalJson(activation.RuleCondition ?? null) === canonicalJson(active) &&
    activation.Assertions.some((a) => isObject(a) && canonicalJson(a.Assert ?? null) === canonicalJson(required)) &&
    Object.entries(patterns).every(([key, pattern]) => {
      const p = params[key];
      return isObject(p) && p.Type === "String" && p.Default === "" && p.AllowedPattern === pattern;
    }) &&
    canonicalJson(props.CodeSigningConfigArn ?? null) === canonicalJson(ref(HUB_CSC_PARAM)) &&
    canonicalJson(code) ===
      canonicalJson({
        S3Bucket: { "Fn::Sub": DEPLOYMENT_BUCKET_SUB },
        S3Key: ref("VerifierSignedKey"),
        S3ObjectVersion: ref("VerifierSignedVersion"),
      })
  );
}

/** Why a signed-path function's code or signing is refused, one finding per line. */
function signedCodeRefusals(template: JsonObject): ShapeRefusal[] {
  const resources = template.Resources as JsonObject;
  const params = isObject(template.Parameters) ? template.Parameters : {};
  const out: ShapeRefusal[] = [];
  const judgedConfigs = new Set<string>();
  for (const [id, r] of Object.entries(resources)) {
    const res = r as JsonObject;
    if (res.Type !== "AWS::Lambda::Function") continue;
    const props = isObject(res.Properties) ? res.Properties : {};
    const who = named(id);
    // Every function is named in the template's own bytes: a generated name is one no list here can judge.
    if (typeof props.FunctionName !== "string") {
      out.push(refusal(`${who} is a Lambda function without a literal name`));
    }
    const listed =
      SIGNED_LOGICAL_IDS.includes(id) ||
      (typeof props.FunctionName === "string" && SIGNED_FUNCTIONS.includes(props.FunctionName));
    if (!listed) continue;
    const cscRef = refName(fenceSigningConfig(template, id, props.CodeSigningConfigArn));
    if (cscRef !== null) judgedConfigs.add(cscRef);
    if (!Object.hasOwn(props, "CodeSigningConfigArn")) {
      out.push(refusal(`${who} runs Defend-path code without a code signing config`));
    } else {
      const csc = cscRef;
      const own = csc === null ? undefined : resources[csc];
      if (isObject(own) && own.Type === "AWS::Lambda::CodeSigningConfig") {
        const policies = isObject(own.Properties) ? own.Properties.CodeSigningPolicies : undefined;
        if (!isObject(policies) || policies.UntrustedArtifactOnDeployment !== "Enforce")
          out.push(refusal(`${who} is under a code signing config that does not enforce`));
      } else if (csc === null || !Object.hasOwn(params, csc)) {
        out.push(refusal(`${who} names a code signing config the template does not define or take`));
      } else if (csc !== HUB_CSC_PARAM || (isObject(params[csc]) && Object.hasOwn(params[csc], "Default"))) {
        // Taken, it is the one parameter the install resolves from the hub's CodeSigningConfigArn output alone
        // (src/install/values.ts), with no default to fall back on.
        out.push(refusal(`${who} takes its code signing config other than as the hub's, through ${HUB_CSC_PARAM}`));
      }
    }
    const code = isObject(props.Code) ? props.Code : {};
    const key = refName(code.S3Key);
    const param = key === null ? undefined : params[key];
    const version = refName(code.S3ObjectVersion);
    const versionParam = version === null ? undefined : params[version];
    const bucket = isObject(code.S3Bucket) ? code.S3Bucket["Fn::Sub"] : undefined;
    const pinnedVersion =
      isObject(code.S3ObjectVersion) &&
      typeof code.S3ObjectVersion.Ref === "string" &&
      isObject(versionParam) &&
      !Object.hasOwn(versionParam, "Default");
    const memberArchive =
      id === "FenceWriterFunction" &&
      props.FunctionName === "wardensec-fence-writer" &&
      key === "FenceWriterSignedKey" &&
      version === "FenceWriterSignedVersion" &&
      bucket === `wardensec-templates-\${HubAccountId}-\${HubRegion}-\${InstallId}`;
    const signed =
      isObject(code.S3Key) &&
      typeof code.S3Key.Ref === "string" &&
      isObject(param) &&
      typeof param.AllowedPattern === "string" &&
      (param.AllowedPattern.startsWith(SIGNED_KEY_PATTERN) ||
        (pinnedVersion &&
          ((param.AllowedPattern === "^code/[0-9a-f]{64}$" && bucket === DEPLOYMENT_BUCKET_SUB) ||
            (param.AllowedPattern === "^member-code/[0-9a-f]{64}$" && memberArchive)))) &&
      !Object.hasOwn(param, "Default");
    if (!signed && !stagedVerifier(template, id, res, props, code))
      out.push(refusal(`${who} runs code outside the signed-code prefix, such as the unsigned release zip`));
  }
  // Every code signing config a template defines enforces, whoever uses it: the hub's is the one the defend and edge
  // stacks take through their CodeSigningConfigArn parameter (src/install/values.ts resolves it from the hub's output
  // and nothing else), so a config that only warns is refused where it is made.
  for (const [id, r] of Object.entries(resources)) {
    const res = r as JsonObject;
    if (res.Type !== "AWS::Lambda::CodeSigningConfig" || judgedConfigs.has(id)) continue;
    const policies = isObject(res.Properties) ? res.Properties.CodeSigningPolicies : undefined;
    if (!isObject(policies) || policies.UntrustedArtifactOnDeployment !== "Enforce") {
      out.push(refusal(`${named(id)} is a code signing config that does not enforce`));
    }
  }
  return out;
}

/** Every shape refusal of a parsed template, one per finding. */
export function shapeOf(template: Json, scope: TemplateScope = "install"): ShapeRefusal[] {
  if (!isObject(template)) return [refusal("the template is not a map")];
  const out: ShapeRefusal[] = [];
  if (Object.hasOwn(template, "Transform")) out.push(refusal("the template has a Transform section"));
  const resources = templateResources(template);
  if (resources === null) return [...out, refusal("the template has no map of typed resources")];
  const allowed = scope === "ecsNetwork" ? ECS_NETWORK_RESOURCE_TYPES : ALLOWED;
  for (const [id, type] of resources) {
    // Routing types have a smaller allowlist of exact logical IDs and bindings.
    if (scope === "ecsNetwork" && ecsRoutingTypes.has(type)) continue;
    const why = typeRefusal(type, (template.Resources as JsonObject)[id] as JsonObject, allowed);
    if (why !== null) out.push(refusal(`${named(id)} is ${why}`));
  }
  if (scope === "ecsNetwork") out.push(...ecsRoutingRefusals(template, resources));
  const params = template.Parameters;
  if (params !== undefined && !isObject(params)) out.push(refusal("the template's Parameters is not a map"));
  for (const [id, p] of Object.entries(isObject(params) ? params : {})) {
    if (!isObject(p) || typeof p.Type !== "string" || !p.Type.startsWith(SSM_TYPE)) continue;
    if (typeof p.Default !== "string" || !p.Default.startsWith(PUBLIC_SSM)) {
      out.push(refusal(`${named(id)} is an SSM-typed parameter outside ${PUBLIC_SSM}`));
    }
  }
  if (hasDynamicReference(template)) out.push(refusal("the template has a {{resolve: dynamic reference"));
  out.push(...signedCodeRefusals(template));
  return out;
}

/** Any key or string anywhere in the template that is, or assembles, a dynamic reference. */
function hasDynamicReference(v: Json): boolean {
  if (typeof v === "string") return DYNAMIC_REFERENCE.test(v);
  if (Array.isArray(v)) return v.some(hasDynamicReference);
  if (!isObject(v)) return false;
  if ((Object.hasOwn(v, "Fn::Join") || Object.hasOwn(v, "Fn::Sub")) && assemblesReference(v)) return true;
  return Object.entries(v).some(([k, x]) => DYNAMIC_REFERENCE.test(k) || hasDynamicReference(x));
}

// ---- what Fn::Join and Fn::Sub assemble ---------------------------------------------------------------------------

/** Stands for a piece the gate cannot read (a Ref, an attribute, an import): any text at all. */
const ANY = "\u0000";
const MAX_ASSEMBLED = 65_536;
const MAX_NESTING = 32;
/** `{{` followed by a piece the gate cannot read, or by a prefix of `resolve` and then one. */
const OPEN_THEN_ANY = new RegExp(`\\{\\{\\s*(?:r(?:e(?:s(?:o(?:l(?:ve?)?)?)?)?)?)?\\s*${ANY}`);
/** A piece the gate cannot read next to a literal brace: the piece may carry the other half of `{{`. */
const BRACE_NEXT_TO_ANY = new RegExp(`\\{\\s*${ANY}|${ANY}\\s*\\{`);

/**
 * The text an intrinsic assembles, with ANY for each piece the gate cannot read. Fn::Join keeps its delimiter,
 * Fn::Split of literal text is split, and Fn::Sub substitutes its map's values; anything else is ANY.
 */
function assembled(v: Json, depth = 0): string {
  if (typeof v === "string") return v;
  if (depth > MAX_NESTING || !isObject(v) || Object.keys(v).length !== 1) return ANY;
  if (Object.hasOwn(v, "Fn::Join")) {
    const a = v["Fn::Join"];
    if (!Array.isArray(a) || a.length !== 2) return ANY;
    const delim = assembled(a[0] as Json, depth + 1);
    const pieces = assembledList(a[1] as Json, depth + 1);
    if (pieces === null) return ANY;
    return cap(pieces.join(delim));
  }
  if (Object.hasOwn(v, "Fn::Sub")) {
    const a = v["Fn::Sub"];
    const [text, vars] = Array.isArray(a) ? [a[0], a[1]] : [a, undefined];
    if (typeof text !== "string") return ANY;
    const map = isObject(vars as Json) ? (vars as JsonObject) : {};
    // `${!x}` is the literal `${x}`; `${Name}` is the map's value when the map gives one, else a piece unread.
    return cap(
      text.replace(/\$\{(!?)([^}]*)\}/g, (_m, bang: string, name: string) => {
        if (bang === "!") return `\${${name}}`;
        return Object.hasOwn(map, name) ? assembled(map[name] as Json, depth + 1) : ANY;
      }),
    );
  }
  return ANY;
}

/** The pieces of a list intrinsics assemble from, or null when the list cannot be read. */
function assembledList(v: Json, depth: number): string[] | null {
  if (Array.isArray(v)) return v.map((x) => assembled(x as Json, depth));
  if (depth > MAX_NESTING || !isObject(v) || !Object.hasOwn(v, "Fn::Split")) return null;
  const a = v["Fn::Split"];
  if (!Array.isArray(a) || a.length !== 2 || typeof a[0] !== "string" || a[0] === "") return null;
  return assembled(a[1] as Json, depth + 1).split(a[0]);
}

function cap(s: string): string {
  return s.length > MAX_ASSEMBLED ? s.slice(0, MAX_ASSEMBLED) : s;
}

/** Whether the text an intrinsic assembles is, or can become once its unread pieces are filled, a reference. */
function assemblesReference(v: JsonObject): boolean {
  const s = assembled(v);
  const literal = s.split(ANY);
  return (
    literal.some((x) => DYNAMIC_REFERENCE.test(x)) ||
    DYNAMIC_REFERENCE.test(s) ||
    OPEN_THEN_ANY.test(s) ||
    BRACE_NEXT_TO_ANY.test(s)
  );
}

/**
 * The planned values of SSM-typed parameters: each must be a public path under `/aws/service/`, since a value passed
 * at plan time overrides the template's default.
 */
export function ssmValueRefusals(
  template: Json,
  values: readonly { readonly name: string; readonly value: string }[],
): ShapeRefusal[] {
  if (!isObject(template) || !isObject(template.Parameters)) return [];
  const params = template.Parameters;
  const out: ShapeRefusal[] = [];
  for (const { name, value } of values) {
    const p = params[name];
    if (!isObject(p) || typeof p.Type !== "string" || !p.Type.startsWith(SSM_TYPE)) continue;
    if (!value.startsWith(PUBLIC_SSM)) {
      out.push(refusal(`${named(name)} is an SSM-typed parameter given a value outside ${PUBLIC_SSM}`));
    }
  }
  return out;
}

/** Every shape refusal of a template's bytes. A template the strict subset cannot parse is refused. */
export function templateShape(bytes: Uint8Array, scope?: TemplateScope): ShapeRefusal[] {
  let parsed: Json;
  try {
    parsed = parseTemplateStrict(bytes);
  } catch (e) {
    if (e instanceof CanonError) return [refusal("the template is outside the strict subset")];
    throw e;
  }
  return shapeOf(parsed, scope);
}
