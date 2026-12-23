import { INSTALL_ID_LENGTH, INSTALL_ID_PATTERN } from "../src/model/install-id.js";
import { AWS_STRING_CONSTRAINTS, concreteMap } from "./aws-constraints.js";
import { CfnError, type CfnObject, type CfnValue, evaluateConditions, type NormaliseMap, normalise } from "./cfn.js";
import { loadTemplate, ROOT, TEMPLATES, type Template } from "./policy-docs.js";

// Every name the install's templates hand AWS, rendered for one install.

// Where AWS requires the name to be unique.
export type NameScope = "global" | "account" | "account-region" | "vpc";

export interface NamedType {
  property: string;
  scope: NameScope;
  // Whether a name of this type outlives its resource by AWS's own rule, whatever the template says.
  survives: boolean;
  // AWS's maximum, where AWS_STRING_CONSTRAINTS does not already publish one for this property.
  limit?: number;
}

// The property that carries each type's own name. A type absent from here has no name of its own: CloudFormation names
// it from the stack, and two stacks never collide on one.
export const NAMED_TYPES: Readonly<Record<string, NamedType>> = {
  "AWS::S3::Bucket": { property: "BucketName", scope: "global", survives: false },
  "AWS::IAM::Role": { property: "RoleName", scope: "account", survives: false },
  "AWS::IAM::ManagedPolicy": { property: "ManagedPolicyName", scope: "account", survives: false },
  "AWS::IAM::User": { property: "UserName", scope: "account", survives: false },
  "AWS::KMS::Alias": { property: "AliasName", scope: "account-region", survives: false },
  "AWS::Logs::LogGroup": { property: "LogGroupName", scope: "account-region", survives: false },
  // Unique within its log group, which for the trail filters is a group this stack does not own.
  "AWS::Logs::MetricFilter": { property: "FilterName", scope: "account-region", survives: false },
  // PutMetricAlarm is an upsert: a second stack does not fail here, it silently takes the first one's alarm and deletes
  // it on the way out.
  "AWS::CloudWatch::Alarm": { property: "AlarmName", scope: "account-region", survives: false, limit: 255 },
  "AWS::SNS::Topic": { property: "TopicName", scope: "account-region", survives: false },
  // Dashboards are per account, not per region: one name across every region.
  "AWS::CloudWatch::Dashboard": { property: "DashboardName", scope: "account", survives: false, limit: 255 },
  "AWS::SecretsManager::Secret": { property: "Name", scope: "account-region", survives: true },
  "AWS::Events::Rule": { property: "Name", scope: "account-region", survives: false },
  // the Defend trail queue. SQS keeps a deleted queue's name for 60 seconds, not past its stack.
  "AWS::SQS::Queue": { property: "QueueName", scope: "account-region", survives: false, limit: 80 },
  "AWS::AccessAnalyzer::Analyzer": { property: "AnalyzerName", scope: "account-region", survives: false },
  "AWS::Lambda::Function": { property: "FunctionName", scope: "account-region", survives: false },
  "AWS::ECR::Repository": { property: "RepositoryName", scope: "account-region", survives: false },
  "AWS::Cognito::UserPool": { property: "UserPoolName", scope: "account-region", survives: false },
  "AWS::Cognito::UserPoolDomain": { property: "Domain", scope: "global", survives: false },
  "AWS::Cognito::UserPoolClient": { property: "ClientName", scope: "account-region", survives: false },
  "AWS::ElasticLoadBalancingV2::LoadBalancer": { property: "Name", scope: "account-region", survives: false },
  "AWS::ElasticLoadBalancingV2::TargetGroup": { property: "Name", scope: "account-region", survives: false },
  "AWS::Route53Resolver::ResolverQueryLoggingConfig": {
    property: "Name",
    scope: "account-region",
    survives: false,
    limit: 64,
  },
  "AWS::EC2::SecurityGroup": { property: "GroupName", scope: "vpc", survives: false },
};

// The deletion policies under which CloudFormation leaves the resource, and so its name, behind.
const KEEPING_POLICIES = new Set(["Retain", "RetainExceptOnCreate", "Snapshot"]);

// Containers CloudFormation refuses to delete while they hold anything, unless the template has it empty them first.
const HELD_WHILE_FULL: Readonly<Record<string, (properties: CfnObject) => boolean>> = {
  "AWS::S3::Bucket": () => true,
  "AWS::ECR::Repository": (properties) => properties.EmptyOnDelete !== true,
};

// Whether a resource's name outlives the stack that made it: its type keeps the name through a deletion window, the
// template retains it on delete or on replacement, or the template asks for its deletion explicitly on a container it
// never empties itself.
export function survivesDeletion(type: string, resource: CfnObject): boolean {
  if (NAMED_TYPES[type]?.survives === true) return true;
  if (
    [resource.DeletionPolicy, resource.UpdateReplacePolicy].some(
      (p) => typeof p === "string" && KEEPING_POLICIES.has(p),
    )
  )
    return true;
  const held = HELD_WHILE_FULL[type];
  const properties = (resource.Properties ?? {}) as CfnObject;
  return resource.DeletionPolicy === "Delete" && held !== undefined && held(properties);
}

// The install's id, drawn once and never redrawn (src/model/install-id.ts).
export { INSTALL_ID_LENGTH, INSTALL_ID_PATTERN };

export interface EstateIdentity {
  installId: string;
  account: string;
  region: string;
  // The stack id a name may cut a suffix out of (the edge's Cognito domain does).
  stackId: string;
  // The CloudFormation parameters this launch will supply, over each template's own Default.
  parameters?: Readonly<Record<string, string>>;
}

export interface EstateName {
  template: string;
  logicalId: string;
  type: string;
  property: string;
  scope: NameScope;
  name: string;
  limit: number;
  // Whether the name outlives the stack (survivesDeletion), which is exactly when it must carry InstallId.
  survives: boolean;
  // The template condition the resource itself sits behind, when it has one.
  condition?: string;
  // Whether that condition holds for this launch's parameters, so whether this launch will create the resource at all.
  // A name with no condition is always created and is always enabled.
  enabled: boolean;
}

export const DEFAULT_STACK_ID =
  "arn:aws:cloudformation:eu-central-1:000000000000:stack/wardensec-hub/3f9a1c2e-1111-4222-8333-444455556666";

// The templates tools/policy-docs.ts does not size: they carry no policy the size gate has a placeholder map for, but
// they name resources, so the name rules cover them too.
export const NAME_ONLY_TEMPLATES: readonly Template[] = [
  {
    name: "cluster",
    file: "infra/cloudformation/wardensec-cluster.yaml",
    map: { refs: {}, getAtts: {}, conditions: {} },
  },
  {
    name: "ecs",
    file: "infra/cloudformation/wardensec-ecs.yaml",
    map: { refs: {}, getAtts: {}, conditions: {} },
  },
  {
    name: "flowlogs",
    file: "infra/cloudformation/wardensec-flowlogs.yaml",
    map: { refs: {}, getAtts: {}, conditions: {} },
  }, // Defend's per-cluster stack, an access entry and one ingress rule; neither carries a name of its own.
  {
    name: "defend-cluster",
    file: "infra/cloudformation/wardensec-defend-cluster.yaml",
    map: { refs: {}, getAtts: {}, conditions: {} },
  },
];

// Templates kept only as a migration's source.
export const MIGRATION_SOURCE_TEMPLATES: readonly (Template & { becomes: string })[] = [
  {
    name: "spoke",
    file: "infra/cloudformation/wardensec-spoke.yaml",
    map: { refs: {}, getAtts: {}, conditions: {} },
    becomes: "member",
  },
];

// Every template in infra/cloudformation, which tools/no-environment.test.ts holds to the directory listing.
export const ESTATE_TEMPLATES: readonly Template[] = [...TEMPLATES, ...NAME_ONLY_TEMPLATES];

export function limitOf(type: string, property: string): number {
  const published = AWS_STRING_CONSTRAINTS[type]?.[property]?.max;
  if (published !== undefined) return published;
  const own = NAMED_TYPES[type]?.limit;
  if (own === undefined) throw new CfnError(`no published length for ${type}.${property}`);
  return own;
}

// The conditions as this launch would evaluate them: each parameter's own Default, InstallId, and anything the caller
// says it will pass.
function launchConditions(template: CfnObject, id: EstateIdentity): Record<string, boolean> {
  const refs: Record<string, string | readonly string[]> = {};
  const parameters = template.Parameters;
  if (parameters !== null && typeof parameters === "object" && !Array.isArray(parameters)) {
    for (const [name, raw] of Object.entries(parameters as CfnObject)) {
      const spec = raw === null || typeof raw !== "object" || Array.isArray(raw) ? {} : raw;
      const fallback = spec.Default;
      // A CommaDelimitedList parameter is a list to Fn::Join even when its Default is written as one string, and
      // CreateEndpoints is exactly that shape: !Equals [!Join ["", !Ref ReuseEndpointIds], ""].
      if (String(spec.Type ?? "String").startsWith("List<") || spec.Type === "CommaDelimitedList") {
        refs[name] = Array.isArray(fallback) ? fallback.map(String) : String(fallback ?? "").split(",");
        continue;
      }
      refs[name] = typeof fallback === "string" ? fallback : Array.isArray(fallback) ? fallback.map(String) : "";
    }
  }
  Object.assign(refs, { InstallId: id.installId }, id.parameters ?? {});
  try {
    return evaluateConditions(template, {
      pseudo: {
        "AWS::Partition": "aws",
        "AWS::AccountId": id.account,
        "AWS::Region": id.region,
        "AWS::StackId": id.stackId,
      },
      refs,
      getAtts: {},
    });
  } catch {
    return {};
  }
}

// The parameters other than InstallId that a name carries.
const NAME_PARAMETERS = ["AuthorityGeneration", "SpokeRoleName"] as const;

function nameParameterDefaults(template: CfnObject): Record<string, string> {
  const out: Record<string, string> = {};
  const parameters = template.Parameters;
  if (parameters === null || typeof parameters !== "object" || Array.isArray(parameters)) return out;
  for (const name of NAME_PARAMETERS) {
    const spec = (parameters as CfnObject)[name];
    if (spec === null || typeof spec !== "object" || Array.isArray(spec)) continue;
    if (typeof spec.Default === "string") out[name] = spec.Default;
  }
  return out;
}

function identityMap(t: Template, template: CfnObject, id: EstateIdentity): NormaliseMap {
  const base = concreteMap(t, template);
  return {
    ...base,
    pseudo: {
      ...base.pseudo,
      "AWS::Partition": "aws",
      "AWS::AccountId": id.account,
      "AWS::Region": id.region,
      "AWS::StackId": id.stackId,
      ...t.map.pseudo,
    },
    refs: { ...base.refs, ...nameParameterDefaults(template), ...(id.parameters ?? {}), InstallId: id.installId },
    conditions: { ...base.conditions, ...launchConditions(template, id) },
  };
}

function renderedName(value: CfnValue, map: NormaliseMap, where: string): string {
  const out = normalise(value, map);
  if (typeof out !== "string") throw new CfnError(`${where}: does not render to a string`);
  return out;
}

// The names one template would create for one install, in template order.
export function templateNames(t: Template, id: EstateIdentity, root = ROOT): EstateName[] {
  const template = loadTemplate(t, root);
  const map = identityMap(t, template, id);
  const conditions = launchConditions(template, id);
  const out: EstateName[] = [];
  const resources = template.Resources;
  if (resources === null || typeof resources !== "object" || Array.isArray(resources)) return out;
  for (const [logicalId, raw] of Object.entries(resources)) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) continue;
    const resource = raw as CfnObject;
    const type = String(resource.Type);
    const named = NAMED_TYPES[type];
    if (named === undefined) continue;
    const properties = resource.Properties;
    if (properties === null || typeof properties !== "object" || Array.isArray(properties)) continue;
    const value = (properties as CfnObject)[named.property];
    // A type in the table whose name this template leaves out: CloudFormation generates one, and it cannot collide.
    if (value === undefined) continue;
    const condition = resource.Condition;
    out.push({
      template: t.name,
      logicalId,
      type,
      property: named.property,
      scope: named.scope,
      name: renderedName(value, map, `${t.name}.${logicalId}.${named.property}`),
      limit: limitOf(type, named.property),
      survives: survivesDeletion(type, resource),
      ...(typeof condition === "string" ? { condition } : {}),
      // Unreadable conditions are absent from the map, and a resource whose condition cannot be evaluated is counted as
      // created: over-reporting a name is an operator reading one extra line, under-reporting it is the AlreadyExists
      // this whole file exists to prevent.
      enabled: typeof condition === "string" ? conditions[condition] !== false : true,
    });
  }
  return out;
}

export function estateNames(
  id: EstateIdentity,
  templates: readonly Template[] = ESTATE_TEMPLATES,
  root = ROOT,
): EstateName[] {
  return templates.flatMap((t) => templateNames(t, id, root));
}

// ---- what the templates themselves say a name's parts may be -------------------------------------------------------

// The longest string an AllowedPattern admits, for the shapes these templates use: anchors, alternation, a character
// class or a literal, each with an optional {n} or {m,n}.
export function maxPatternLength(pattern: string): number {
  let best = 0;
  for (const alternative of pattern.split("|")) {
    const body = alternative.replace(/^\^/, "").replace(/\$$/, "");
    let i = 0;
    let total = 0;
    while (i < body.length) {
      if (body[i] === "[") {
        const close = body.indexOf("]", i + 1);
        if (close === -1) throw new CfnError(`unclosed class in ${pattern}`);
        i = close + 1;
      } else if (body[i] === "\\") {
        i += 2;
      } else {
        i += 1;
      }
      const rest = body.slice(i);
      const repeat = /^\{(\d+)(?:,(\d+))?\}/.exec(rest);
      if (repeat !== null) {
        total += Number(repeat[2] ?? repeat[1]);
        i += repeat[0].length;
        continue;
      }
      if (/^[?]/.test(rest)) {
        total += 1;
        i += 1;
        continue;
      }
      if (/^[*+{]/.test(rest)) throw new CfnError(`unbounded or unreadable repeat in ${pattern}`);
      total += 1;
    }
    best = Math.max(best, total);
  }
  return best;
}

// The AllowedPattern a template gives one of its parameters, or undefined when it does not declare the parameter.
export function parameterPattern(template: CfnObject, name: string): string | undefined {
  const parameters = template.Parameters;
  if (parameters === null || typeof parameters !== "object" || Array.isArray(parameters)) return undefined;
  const spec = (parameters as CfnObject)[name];
  if (spec === null || spec === undefined || typeof spec !== "object" || Array.isArray(spec)) return undefined;
  const pattern = (spec as CfnObject).AllowedPattern;
  if (typeof pattern !== "string") throw new CfnError(`${name} has no AllowedPattern to measure`);
  return pattern;
}
