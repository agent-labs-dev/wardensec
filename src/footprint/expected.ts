import type { FootprintSize } from "../install/footprint-size.js";
import { memberAuditRegion } from "../install/regional-audit.js";
import { isDefendClusterStack } from "../install/removal-target.js";
// The expected rows of the install inventory: what the adopted release says exists, before anything live is read. A
// row's name is a logical id, a chart object's name or a Defend kind: never a string read from the estate.

import { ECS_SMALL_PRICE_FACTS, LISTING_PRICE_FACTS } from "./configured-prices.generated.js";
import { type PriceFacts, priceOf, withNodeCount } from "./prices.js";
import type { AwsPlace, Origin, Part, Place, UninstallFate } from "./record.js";
import { KEEPER_DECIDES } from "./survivors.js";
import { k8sWhyId, TEMPLATE_NAMES, type TemplateName, templateWhyId, type WhyId } from "./why.js";

export {
  type AwsPlace,
  type ClusterPlace,
  isAwsPlace,
  type Origin,
  type Part,
  type Place,
  type UninstallFate,
} from "./record.js";

export interface ExpectedRow {
  readonly place: Place;
  readonly kind: string;
  /** Warden's own name for the row: a logical id, a chart object's name, or a Defend kind. */
  readonly name: string;
  readonly part: Part;
  readonly origin: Origin;
  readonly why: WhyId | null;
  readonly usd_month: number | null;
  readonly usd_basis: string;
  readonly priceFacts?: PriceFacts;
  readonly uninstall: UninstallFate;
  /** The live object this row is matched by: a stack's logical id, a Kubernetes object, or a Defend object's id. */
  readonly match: ExpectedMatch;
}

export type ExpectedMatch =
  | { readonly by: "stack"; readonly stack: string; readonly logical_id: string }
  | { readonly by: "k8s"; readonly api_version: string; readonly kind: string; readonly name: string }
  | { readonly by: "defend"; readonly id: string };

// step 6: the state and ledger buckets under Object Lock until their retention ends, and the key that decrypts them,
// stay.
export const RETAINED_LEDGER: ReadonlySet<string> = new Set([
  "hub/StateBucket",
  "hub/StateBucketPolicy",
  "hub/AuthorityBucket",
  "hub/AuthorityBucketPolicy",
  "base/LedgerKey",
  "base/LedgerKeyAlias",
]);

function templateFate(template: string, logicalId: string): UninstallFate {
  if (template === "base" && logicalId === "FenceDenyPolicy") return "removed_when_unused";
  const key = `${template}/${logicalId}`;
  if (RETAINED_LEDGER.has(key)) return "retained_ledger";
  if (KEEPER_DECIDES.has(key)) return "keeper_task";
  return "removed";
}

type JsonObject = { readonly [k: string]: unknown };
const isObject = (v: unknown): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v);

// CloudFormation's own grammar for a logical id: what a template may name, and nothing a name could smuggle.
export const LOGICAL_ID = /^[A-Za-z0-9]{1,255}$/;

export interface TemplateInput {
  readonly template: TemplateName;
  /** The stack the template is launched as (STACK_NAMES, or a StackSet instance's stack). */
  readonly stack: string;
  readonly place: AwsPlace;
  readonly body: unknown;
  /** Counts a price needs that the template cannot say (zones, nodes, rules, principals), by logical id. */
  readonly facts?: Readonly<Record<string, PriceFacts>>;
  /**
   * The parameter values the stack was launched with, as CloudFormation takes them (a list is comma-separated). A count
   * the template reads from a parameter (an endpoint's subnets, a node group's size) is priced from these, else from the
   * parameter's default; with neither, the row stays unpriced and says so.
   */
  readonly parameters?: Readonly<Record<string, string>>;
  readonly conditions?: Readonly<Record<string, boolean>>;
  readonly includePriceFacts?: boolean;
}

function priced(kind: string, facts: PriceFacts, region?: string): { usd_month: number | null; usd_basis: string } {
  return priceOf(kind, facts, region) ?? { usd_month: null, usd_basis: "no list price is known for this kind" };
}

/** A parameter's value as launched, else its template default, as CloudFormation's comma-separated text. */
function parameterText(
  name: string,
  body: JsonObject,
  given: Readonly<Record<string, string>> | undefined,
): string | null {
  const v = given?.[name];
  if (typeof v === "string") return v;
  const decl = isObject(body.Parameters) ? body.Parameters[name] : undefined;
  if (!isObject(decl)) return null;
  const d = decl.Default;
  return typeof d === "string" || typeof d === "number" ? String(d) : null;
}

/** How many subnets (one per zone) a SubnetIds value names: a literal list, or a list parameter. */
function subnetCount(
  v: unknown,
  body: JsonObject,
  given: Readonly<Record<string, string>> | undefined,
): number | undefined {
  if (Array.isArray(v)) return v.length > 0 ? v.length : undefined;
  if (isObject(v) && typeof v.Ref === "string") {
    const text = parameterText(v.Ref, body, given);
    if (text === null) return undefined;
    const n = text.split(",").filter((x) => x.trim() !== "").length;
    return n > 0 ? n : undefined;
  }
  return undefined;
}

function countOf(
  v: unknown,
  body: JsonObject,
  given: Readonly<Record<string, string>> | undefined,
): number | undefined {
  if (typeof v === "number" && Number.isInteger(v) && v >= 0) return v;
  if (isObject(v) && typeof v.Ref === "string") {
    const text = parameterText(v.Ref, body, given);
    const n = text === null ? Number.NaN : Number(text);
    return Number.isInteger(n) && n >= 0 ? n : undefined;
  }
  return undefined;
}

function referencedProperties(ref: unknown, body: JsonObject): JsonObject {
  if (!isObject(ref) || !isObject(body.Resources)) return {};
  const att = ref["Fn::GetAtt"];
  const id = typeof ref.Ref === "string" ? ref.Ref : Array.isArray(att) ? att[0] : undefined;
  const resource = typeof id === "string" ? body.Resources[id] : undefined;
  return isObject(resource) && isObject(resource.Properties) ? resource.Properties : {};
}

/**
 * The counts a price reads from the template itself: an endpoint's type, and the zones its subnets span; a node
 * group's size; a web ACL's rules, when the template lists them. An explicit node count overrides reference sizing. An unresolved count leaves the row unpriced.
 */
export function templateFacts(
  resource: JsonObject,
  given: PriceFacts | undefined,
  body: JsonObject = {},
  parameters?: Readonly<Record<string, string>>,
  conditions?: Readonly<Record<string, boolean>>,
): PriceFacts {
  const props = isObject(resource.Properties) ? resource.Properties : {};
  const out: PriceFacts = { ...given };
  if (resource.Type === "AWS::EC2::VPCEndpoint" && out.endpointType === undefined) {
    const t = props.VpcEndpointType ?? "Gateway";
    if (t === "Interface" || t === "Gateway") out.endpointType = t;
  }
  if (resource.Type === "AWS::EC2::VPCEndpoint" && out.endpointType === "Interface" && out.zones === undefined) {
    const zones = subnetCount(props.SubnetIds, body, parameters);
    if (zones !== undefined) out.zones = zones;
  }
  if (resource.Type === "AWS::ElasticLoadBalancingV2::LoadBalancer" && props.Scheme === "internet-facing") {
    if (props.IpAddressType === "ipv4" || props.IpAddressType === "dualstack")
      out.publicIpv4 ??= subnetCount(props.Subnets, body, parameters);
  }
  if (resource.Type === "AWS::EKS::Nodegroup") {
    const text = (value: unknown) =>
      typeof value === "string"
        ? value
        : Array.isArray(value) && value.every((item) => typeof item === "string")
          ? value.join(",")
          : isObject(value) && typeof value.Ref === "string"
            ? parameterText(value.Ref, body, parameters)
            : null;
    const types = text(props.InstanceTypes);
    const capacity = text(props.CapacityType);
    if (types !== null) out.nodeInstanceTypes ??= types;
    if (capacity !== null) out.nodeCapacityType ??= capacity;
    const scaling = isObject(props.ScalingConfig) ? props.ScalingConfig : {};
    const nodes = countOf(scaling.DesiredSize, body, parameters);
    if (
      isObject(scaling.DesiredSize) &&
      typeof scaling.DesiredSize.Ref === "string" &&
      parameters?.[scaling.DesiredSize.Ref] !== undefined
    )
      out.nodes = nodes;
    else if (nodes !== undefined) out.nodes ??= nodes;
    const launch = isObject(props.LaunchTemplate) ? props.LaunchTemplate.Id : undefined;
    const data = referencedProperties(launch, body).LaunchTemplateData;
    if (isObject(data) && Array.isArray(data.BlockDeviceMappings)) {
      const volumes = data.BlockDeviceMappings.map((m: unknown) =>
        isObject(m) && isObject(m.Ebs) && m.Ebs.VolumeType === "gp3"
          ? countOf(m.Ebs.VolumeSize, body, parameters)
          : undefined,
      );
      if (volumes.every((v): v is number => v !== undefined)) out.diskGib = volumes.reduce((a, b) => a + b, 0);
    }
  }
  const ecsTarget = isObject(props.Target) && isObject(props.Target.EcsParameters) ? props.Target.EcsParameters : {};
  const fargateSchedule = resource.Type === "AWS::Scheduler::Schedule" && ecsTarget.LaunchType === "FARGATE";
  if (resource.Type === "AWS::ECS::Service" || fargateSchedule) {
    const task = referencedProperties(fargateSchedule ? ecsTarget.TaskDefinitionArn : props.TaskDefinition, body);
    const resolveIf = (v: unknown): unknown => {
      const choice = isObject(v) ? v["Fn::If"] : undefined;
      const on = Array.isArray(choice) && typeof choice[0] === "string" ? conditions?.[choice[0]] : undefined;
      return Array.isArray(choice) && on !== undefined ? choice[on ? 1 : 2] : v;
    };
    const tasks = countOf(
      resolveIf(fargateSchedule ? (ecsTarget.TaskCount ?? 1) : props.DesiredCount),
      body,
      parameters,
    );
    const rawCpu = resolveIf(task.Cpu);
    const rawMemory = resolveIf(task.Memory);
    const cpu = countOf(typeof rawCpu === "string" ? Number(rawCpu) : rawCpu, body, parameters);
    const memory = countOf(typeof rawMemory === "string" ? Number(rawMemory) : rawMemory, body, parameters);
    if (tasks !== undefined && cpu !== undefined && cpu > 0 && memory !== undefined && memory > 0)
      out.fargate = { tasks, vcpu: cpu / 1024, gib: memory / 1024 };
    if (fargateSchedule && typeof props.ScheduleExpression === "string") out.schedule = props.ScheduleExpression;
  }
  if (resource.Type === "AWS::WAFv2::WebACL" && out.webAclRules === undefined && Array.isArray(props.Rules)) {
    out.webAclRules = props.Rules.length;
  }
  if (resource.Type === "AWS::AccessAnalyzer::Analyzer" && out.analyzerType === undefined) {
    if (typeof props.Type === "string") out.analyzerType = props.Type;
  }
  return out;
}

/** One row per logical id of a rendered template. Throws when the template has no Resources map of typed entries. */
export function expectedFromTemplate(input: TemplateInput): ExpectedRow[] {
  const body = input.body;
  if (!isObject(body) || !isObject(body.Resources)) throw new TypeError("a template with no Resources map");
  const rows: ExpectedRow[] = [];
  for (const [logicalId, r] of Object.entries(body.Resources)) {
    if (!isObject(r) || typeof r.Type !== "string" || !LOGICAL_ID.test(logicalId)) {
      throw new TypeError("a template resource outside the logical-id grammar or with no type");
    }
    if (typeof r.Condition === "string") {
      const active = input.conditions?.[r.Condition];
      if (active === false) continue;
      if (
        active === undefined &&
        r.Condition === "HasExport" &&
        !parameterText("SbomSourceAccount", body, input.parameters)
      )
        continue;
      if (
        active === undefined &&
        r.Condition === "IncludesDefend" &&
        parameterText("DefendProduct", body, input.parameters) !== "defend"
      )
        continue;
    }
    const facts = templateFacts(r, input.facts?.[logicalId], body, input.parameters, input.conditions);
    rows.push({
      place: { account: input.place.account, region: input.place.region },
      kind: r.Type,
      name: logicalId,
      part: input.template,
      origin: `stack:${input.stack}`,
      why: templateWhyId(input.template, logicalId),
      ...priced(r.Type, facts),
      ...(input.includePriceFacts === true ? { priceFacts: facts } : {}),
      uninstall: templateFate(input.template, logicalId),
      match: { by: "stack", stack: input.stack, logical_id: logicalId },
    });
  }
  return rows;
}

// A CloudFormation resource type: what a stack lists, kept only to be priced and shown.
const CFN_TYPE = /^(?:AWS::[A-Za-z0-9]{1,64}::[A-Za-z0-9]{1,64}|Custom::[A-Za-z0-9_@-]{1,60})$/;

export interface ListingInput {
  readonly template: TemplateName;
  readonly stack: string;
  readonly place: AwsPlace;
  readonly resources: readonly { readonly logical_id: string; readonly type: string }[];
  /** The runtime stack's observed size. Null means its settings could not be read. */
  readonly ecsFootprint?: FootprintSize | null;
  /** DesiredSize is the cluster stack's NodeCount. Null means the deployed group was unread. */
  readonly nodeCount?: number | string | null;
}

/** One row per resource a Warden stack lists whose logical id the catalogue declares for its template. */
export function expectedFromListing(input: ListingInput): ExpectedRow[] {
  const rows: ExpectedRow[] = [];
  for (const r of input.resources) {
    if (!LOGICAL_ID.test(r.logical_id) || !CFN_TYPE.test(r.type)) continue;
    const why = templateWhyId(input.template, r.logical_id);
    if (why === null) continue;
    let facts = LISTING_PRICE_FACTS[`${input.template}/${r.logical_id}`] ?? {};
    if (input.template === "cluster" && r.type === "AWS::EKS::Nodegroup" && input.nodeCount !== undefined)
      facts = withNodeCount(facts, input.nodeCount);
    if (input.template === "ecs" && r.type === "AWS::ECS::Service") {
      if (input.ecsFootprint === "small") facts = ECS_SMALL_PRICE_FACTS[r.logical_id] ?? {};
      if (input.ecsFootprint === null) facts = {};
    }
    rows.push({
      place: { account: input.place.account, region: input.place.region },
      kind: r.type,
      name: r.logical_id,
      part: input.template,
      origin: `stack:${input.stack}`,
      why,
      ...priced(r.type, facts, input.place.region),
      uninstall: templateFate(input.template, r.logical_id),
      match: { by: "stack", stack: input.stack, logical_id: r.logical_id },
    });
  }
  return rows;
}

const STACKSET_INSTANCE =
  /^StackSet-(wardensec-member(?:-defend)?)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The StackSet a stack's physical name says it is an instance of; null for a stack launched under its own name. */
export const stackSetOf = (name: string): string | null => STACKSET_INSTANCE.exec(name)?.[1] ?? null;

/** The template a stack is launched from, by the one name it is launched under; null for any stack that is not ours. */
export function templateOfStack(name: string): TemplateName | null {
  if (memberAuditRegion(name) !== null) return "member";
  if (isDefendClusterStack(name)) return "defend-cluster";
  const base = stackSetOf(name) ?? name;
  if (!base.startsWith("wardensec-")) return null;
  const template = base.slice("wardensec-".length);
  return (TEMPLATE_NAMES as readonly string[]).includes(template) ? (template as TemplateName) : null;
}

// The kinds the chart may render that live outside any namespace.
const CLUSTER_SCOPED: ReadonlySet<string> = new Set([
  "Namespace",
  "ClusterRole",
  "ClusterRoleBinding",
  "CustomResourceDefinition",
  "PriorityClass",
  "StorageClass",
  "ValidatingAdmissionPolicy",
  "ValidatingAdmissionPolicyBinding",
  "ValidatingWebhookConfiguration",
  "MutatingWebhookConfiguration",
  "ClusterSecretStore",
]);

export const isClusterScoped = (kind: string): boolean => CLUSTER_SCOPED.has(kind);

/** `k8s:<apiVersion>/<Kind>`, the kind string prices and rows use for a Kubernetes object. */
export const k8sKind = (apiVersion: string, kind: string): string => `k8s:${apiVersion}/${kind}`;

export interface ChartInput {
  readonly cluster: string;
  readonly namespace: string;
  readonly objects: readonly Record<string, unknown>[];
}

/** One row per object the chart renders. Throws on an object with no apiVersion, kind or name. */
export function expectedFromChart(input: ChartInput): ExpectedRow[] {
  return input.objects.map((o) => {
    const meta = isObject(o.metadata) ? o.metadata : {};
    const { apiVersion, kind } = o;
    const name = meta.name;
    if (typeof apiVersion !== "string" || typeof kind !== "string" || typeof name !== "string") {
      throw new TypeError("a chart object with no apiVersion, kind or name");
    }
    const ns = isClusterScoped(kind) ? null : typeof meta.namespace === "string" ? meta.namespace : input.namespace;
    const k = k8sKind(apiVersion, kind);
    return {
      place: { cluster: input.cluster, namespace: ns },
      kind: k,
      name,
      part: "chart",
      origin: "chart",
      why: k8sWhyId(kind, name),
      ...priced(k, {}),
      uninstall: "removed",
      match: { by: "k8s", api_version: apiVersion, kind, name },
    } satisfies ExpectedRow;
  });
}

// Defend's isolation groups get no row here: no template declares them and nothing reads them back, so the removal
// names them with the commands that find and delete them (uninstall-words.ts defendLeftovers).
