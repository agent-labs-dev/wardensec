import {
  EGRESS_CONFIG_KEY,
  formatEgressConfig,
  type HostClass,
  isEgressHostName,
  parseEgressConfig,
} from "../egress/config.js";
import { readEksReaderProofs } from "../model/eks-reader-fields.js";
import { ecsDirectHosts } from "../runtime/ecs-workload-render.js";
import { checkEdgeValues, edgeFieldRefusal, readEdgeValues } from "./edge-values.js";
import {
  authorityGenerationOf,
  hubWatchOrganization,
  INSTALL_ID_SHAPE,
  LEDGER_LOG_GROUP_SHAPE,
  ledgerLogGroupOf,
  STATE_BUCKET_SHAPE,
} from "./hub-names.js";
import { eksEndpointUrl } from "./kube/endpoint.js";
import { clusterOfArn } from "./kube/token.js";
import { derived, fixed, out, outOr, Resolver, type ValueEnv, type ValueSource } from "./param-sources.js";
import { type Schema, s as z } from "./schema-lite.js";

// The gate's documents (builder decisions): the chart's three ConfigMaps' contents, from the same sources every other
// chart value has.

const HOME_REGION_SHAPE = /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/;
const GLOBAL_REGION = "us-east-1";
const S3_CONTROL_HOST = /^[0-9]{12}\.s3-control\.[a-z]{2}(-[a-z]+)+-[0-9]\.amazonaws\.com$/;
const ACCOUNT_ID = /^[0-9]{12}$/;
const isAccountList = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((a) => typeof a === "string" && ACCOUNT_ID.test(a));

const str = (re: RegExp) => z.string().regex(re);
// The External Secrets controller the release's prerequisite command installs (model/config.ts holds the same default).
export const EXTERNAL_SECRETS_DEFAULT = "system:serviceaccount:external-secrets:external-secrets";
const bool = z.boolean();
const HostName = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const Generation: Schema<number> = {
  safeParse: (v) =>
    typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 99 ? { success: true, data: v } : { success: false },
};

const RetentionDays: Schema<number> = {
  safeParse: (v) =>
    typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 36500
      ? { success: true, data: v }
      : { success: false },
};
const retentionDaysOf = (raw: string): number | undefined => (/^[1-9][0-9]{0,4}$/.test(raw) ? Number(raw) : undefined);

/** The edge stack's ValuesForRender line, held to this account and region (values.ts edgeValues). */
const edgeField =
  (pick: (v: NonNullable<ReturnType<typeof readEdgeValues>>) => unknown) => (raw: string, ctx: ValueEnv["context"]) => {
    const v = readEdgeValues(raw, ctx.hosting);
    if (v === null || v.region !== ctx.region || v.account !== ctx.accountId) return undefined;
    return pick(v);
  };
const edge = (pick: (v: NonNullable<ReturnType<typeof readEdgeValues>>) => unknown, schema: Schema) =>
  out("edge", "ValuesForRender", schema, edgeField(pick));

// The chart's one namespace (model/config.ts CHART_NAMESPACE, which a test holds equal): the gate zip may not import the
// schema module.
const CHART_NAMESPACE = "wardensec";
const IMAGE_DEFAULT = "The image's own default: no install fact chooses it.";
const SENSOR_OFF =
  "The scanner binds the signed sensor to the installed hub bucket and its Region after verifying the ledger.";

/**
 * One source per config.yaml wiring key, by its dotted path (WIRING_KEYS, src/model/config.ts). The order is the
 * written order.
 */
export const CONFIG_WIRING_SOURCES: Readonly<Record<string, ValueSource>> = {
  // The run finds its authority bucket and names its state by the install's id (run/authority.ts authorityBucket).
  instance_id: out("base", "InstallId", str(INSTALL_ID_SHAPE)),
  namespace: fixed(
    CHART_NAMESPACE,
    "The chart deploys every workload into this one namespace; the boot assertion compares the pod's with it.",
  ),
  "aws.enabled": fixed(true, "The install scans its AWS environment; only a satellite turns AWS off."),
  partition: fixed("aws", "The only partition this release supports."),
  "identity.mode": fixed("pod-identity", "The chart binds the workloads' roles by Pod Identity associations."),
  accounts: derived(["estate:gate.accountId"], ([id]) => [{ id }], z.array(z.record(str(/^id$/), str(ACCOUNT_ID)))),
  "org.mode": fixed("none", "Single-account installs watch only the hub. Organization reads establish membership."),
  spoke_role_name: fixed("Wardensec-Spoke-ReadOnly", "The member stacks' fixed role name."),
  regions: fixed("all", "Every enabled region, narrowed by the signed scope."),
  used_regions: fixed("auto", "The scanner reads which regions hold resources."),
  "cloudtrail.source": fixed("auto", "The scanner reads the trails the account has."),
  "cloudtrail.log_group_arn": fixed("auto", "The scanner reads the trail's log group."),
  "cloudtrail.lookup_seconds_per_scope": fixed(undefined, IMAGE_DEFAULT),
  "cloudtrail.trail_bucket_region": fixed(undefined, "The trail bucket is read in the home region."),
  "cloudtrail.trail_stream.max_gb_scanned_per_hour": fixed(undefined, IMAGE_DEFAULT),
  "flowlogs.regions": fixed(undefined, SENSOR_OFF),
  "flowlogs.buckets": fixed(undefined, SENSOR_OFF),
  "flowlogs.window_hours": fixed(undefined, SENSOR_OFF),
  "flowlogs.max_gb_scanned_per_run": fixed(undefined, SENSOR_OFF),
  "flowlogs.workgroup": fixed(undefined, SENSOR_OFF),
  "flowlogs.database": fixed(undefined, SENSOR_OFF),
  "flowlogs.table": fixed(undefined, SENSOR_OFF),
  "kubernetes.enabled": fixed(true, "The install watches its own cluster."),
  "kubernetes.remote_eks_arns": fixed(
    undefined,
    "Added only for clusters with verified administrator reader receipts.",
  ),
  "kubernetes.remote_eks_receipts": fixed(undefined, "Added only from the reader receipts bound to this installation."),
  "kubernetes.security_relevant_crd_groups": fixed(undefined, IMAGE_DEFAULT),
  "kubernetes.clusters": fixed(
    undefined,
    "Every discovered cluster but the home one is observed from AWS, and says so.",
  ),
  "kubernetes.eks_audit.enabled": fixed(undefined, IMAGE_DEFAULT),
  "kubernetes.eks_audit.window_hours": fixed(undefined, IMAGE_DEFAULT),
  "kubernetes.eks_audit.max_gb_scanned_per_run": fixed(undefined, IMAGE_DEFAULT),
  "kubernetes.eks_audit.max_gb_scanned_per_hour": fixed(undefined, IMAGE_DEFAULT),
  "kubernetes.eks_audit.streams": fixed(undefined, IMAGE_DEFAULT),
  "scan.profile": fixed(undefined, "The daily profile; the log profile's ConfigMap names its own."),
  // The chart pins the pods to the cluster stack's node group (values.ts nodes.group), so this cannot disagree.
  "workload.dedicated_node": derived(
    ["output:cluster.NodeGroupName"],
    ([g]) => typeof g === "string" && g !== "",
    bool,
  ),
  "network.vpc_endpoints": fixed("auto", "The scanner reads the VPC's endpoints."),
  // The egress list's own S3 Control hosts (s3ControlHosts).
  "network.proxied_home_hosts": derived(
    ["estate:gate.region", "estate:authority.watchAccounts"],
    ([region, accounts]) =>
      typeof region === "string" && HOME_REGION_SHAPE.test(region) && isAccountList(accounts)
        ? s3ControlHosts(region, accounts)
        : undefined,
    z.array(str(S3_CONTROL_HOST)).min(1),
  ),
  // The regions the egress list names (egressHosts), so the scanner reads no region whose hosts the proxy refuses.
  "network.egress_regions": derived(
    ["estate:gate.region", "output:hub.ProxiedRegions"],
    ([region, proxied]) => {
      const regions = commaList(proxied, HOME_REGION_SHAPE);
      if (typeof region !== "string" || !HOME_REGION_SHAPE.test(region) || regions === undefined) return undefined;
      return [...new Set([region, ...regions])].sort(byteOrder);
    },
    z.array(str(HOME_REGION_SHAPE)),
  ),
  "state.bucket": out("hub", "StateBucketName", str(STATE_BUCKET_SHAPE)),
  // The hub's StateRetentionDays: the scope step holds the bucket's lock to the operator's own choice. An older hub
  // without this output stops the render by name, never a silent 400.
  "state.retention_days": out("hub", "StateRetentionDays", RetentionDays, retentionDaysOf),
  "ledger.log_group": out("hub", "LedgerLogGroupArn", str(LEDGER_LOG_GROUP_SHAPE), ledgerLogGroupOf),
  "authority.generation": out("hub", "AuthorityBucketName", Generation, authorityGenerationOf),
  "notify.destinations": fixed(undefined, "No push destination at install; the console is where findings are read."),
  "sink.url": fixed(undefined, IMAGE_DEFAULT),
  "digest.companion_profiles": fixed(
    ["log"],
    "The log profile is on the due list (the chart's log.suspended is false).",
  ),
  "digest.analyst_role_name": fixed(undefined, IMAGE_DEFAULT),
  "llm.max_call_usd": fixed(undefined, IMAGE_DEFAULT),
  "llm.max_calls_per_run": fixed(undefined, IMAGE_DEFAULT),
  "llm.chat.max_calls_per_day": fixed(undefined, IMAGE_DEFAULT),
  "llm.chat.spend_cap_day_usd": fixed(undefined, IMAGE_DEFAULT),
  "llm.chat.max_calls_per_actor_day": fixed(undefined, IMAGE_DEFAULT),
  // Who may change the wardensec namespace: the gate's hands (HandsAccessEntry's user), and under GitOps delivery the
  // controller's ServiceAccount the keeper signed.
  "admission.managers": derived(
    ["keeper:gitopsServiceAccount"],
    ([sa]) => (typeof sa === "string" && sa !== "" ? ["wardensec-gate", sa] : ["wardensec-gate"]),
    z
      .array(str(/^[A-Za-z0-9:@._/-]{1,253}$/))
      .min(1)
      .max(2),
  ),
  // The External Secrets controller whose writes to the chart's own Secrets and their ExternalSecrets are the install's
  // work (V-029): the one an approver signed, else the one the release's prerequisite command installs. Never a guess:
  // a signed value the gate cannot read refuses the render.
  "admission.controllers.external_secrets": derived(
    ["keeper:esoServiceAccount"],
    ([sa]) => (typeof sa === "string" && sa !== "" ? sa : EXTERNAL_SECRETS_DEFAULT),
    str(new RegExp(`^system:serviceaccount:(?!${CHART_NAMESPACE}:)[a-z0-9-]+:[a-z0-9.-]+$`)),
  ),
  "admission.manager_groups": fixed(
    ["wardensec-gate", "wardensec-breakglass"],
    "The admission policy's two writing groups (charts/wardensec/templates/admission-guard.yaml).",
  ),
  "secret.source": fixed("eso-namespaced", "The chart's namespaced SecretStore."),
  "console.enabled": edge(() => true, bool),
  "console.hostname": edge((v) => v.console_hostname, str(HostName)),
  "console.signing_hostname": edge((v) => v.signing_hostname, str(HostName)),
  "console.session_hours": fixed(undefined, IMAGE_DEFAULT),
  "console.provider": fixed(
    "alb-cognito",
    "The console endpoint stack's load balancer and user pool front the console.",
  ),
  "console.edge.alb_arn": edge((v) => v.alb_arn, z.string()),
  "console.edge.user_pool_id": edge((v) => v.user_pool_id, z.string()),
  "console.edge.client_id": edge((v) => v.client_id, z.string()),
  "console.edge.cognito_domain": edge((v) => v.cognito_domain, z.string()),
  "console.edge.zone": edge((v) => v.zone, str(HostName)),
  "console.edge.zone_name_servers": edge((v) => [...v.zone_name_servers], z.array(str(HostName)).min(1).max(8)),
  "console.edge.edge_subnet_cidrs": edge((v) => [...v.edge_subnet_cidrs], z.array(z.string()).min(2).max(2)),
  "console.edge.setup_secret_name": edge((v) => v.setup_secret_name, z.string()),
  "console.edge.tg_console_arn": edge((v) => v.tg_console_arn, z.string()),
  "console.edge.tg_signer_arn": edge((v) => v.tg_signer_arn, z.string()),
};

/**
 * The log profile's own keys over the same wiring: its profile, no companion of its own, and no console (the log run
 * serves none). Release content: these never depend on the estate.
 */
export const LOG_PROFILE_SOURCES: Readonly<Record<string, ValueSource>> = {
  "scan.profile": fixed("log", "The hourly log profile's ConfigMap."),
  "digest.companion_profiles": fixed(undefined, "A run never hands its own profile's findings to itself."),
  "console.enabled": fixed(false, "The log run serves no console."),
};

// ---- the egress proxy's allow list ----

/** Scanner endpoint services and the ECS console’s regional schedule reader. */
export const EGRESS_ENDPOINT_SERVICES: readonly string[] = Object.freeze([
  "access-analyzer",
  "cloudtrail",
  "monitoring",
  "logs",
  "ec2",
  "eks",
  "events",
  "guardduty",
  "kms",
  "rds",
  "scheduler",
  "secretsmanager",
  "sns",
  "sts",
]);
/** The hosts the scanner reaches through the proxy in every region it reads (clients.ts SCANNER_PROXIED_HOSTS). */
export const EGRESS_SCANNER_HOSTS: readonly string[] = Object.freeze([
  "inspector2",
  "api.ecr",
  "ecs",
  "ssm",
  "lambda",
  "elasticache",
  "memory-db",
  "es",
  "kafka",
  "mq",
  "elasticbeanstalk",
  "sso",
  "rolesanywhere",
  "config",
  "sqs",
  "backup",
  "codebuild",
  "cognito-idp",
  "cloudhsmv2",
  "elasticloadbalancing",
  "apigateway",
  "cloudformation",
  "tagging",
  "acm",
]);
/** The global services' hosts (clients.ts GLOBAL_SERVICES), reached through the proxy from every region. */
export const EGRESS_GLOBAL_HOSTS: readonly string[] = Object.freeze([
  "iam.amazonaws.com",
  "cloudfront.amazonaws.com",
  `organizations.${GLOBAL_REGION}.amazonaws.com`,
  `account.${GLOBAL_REGION}.amazonaws.com`,
  `ce.${GLOBAL_REGION}.amazonaws.com`,
]);

/** The global hosts an interface endpoint answers (private DNS). */
export const endpointServedGlobalHosts = (region: string, services: readonly string[]): string[] =>
  EGRESS_GLOBAL_HOSTS.filter(
    (h) => services.includes(h.split(".")[0] ?? "") && (h.startsWith("iam.") || region === GLOBAL_REGION),
  ).sort();

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** S3 Control's exact host at home for each account (aws/clients.ts proxiedHomeHost), never a suffix. */
export function s3ControlHosts(region: string, accounts: readonly string[]): string[] {
  if (!isAccountList(accounts)) throw new Error("s3 control host: not an account id");
  return [...new Set(accounts)].sort(byteOrder).map((a) => `${a}.s3-control.${region}.amazonaws.com`);
}
const commaList = (v: unknown, re: RegExp): string[] | undefined => {
  if (typeof v !== "string") return undefined;
  if (v === "") return [];
  const xs = v.split(",");
  return xs.every((x) => re.test(x)) ? xs : undefined;
};

/**
 * The hosts the egress proxy allows: the global services, except those an interface endpoint serves (NO_PROXY carries
 * them); in every proxied region (the hub's ProxiedRegions, the home
 * region always in) the endpoint services, except at home where an interface endpoint serves them (NO_PROXY); the
 * scanner-proxied services everywhere; workload hosts and the hub's separate webhook list. The proxy
 * enforces exact host names for all its clients. Also allow the console's one outside host, the load balancer's signing-key
 * host at home; and S3 Control's host at home for each named account. On ECS, `direct` names the hosts the tasks reach
 * without the proxy through their own VPC's endpoints (runtime/ecs-workload-render.ts ECS_DIRECT_SERVICES), which the
 * tasks' NO_PROXY carries: none of them is allowed here.
 */
export function egressHosts(i: {
  readonly region: string;
  readonly proxiedRegions: readonly string[];
  readonly flowLogsEnabled?: boolean;
  readonly endpointServices: readonly string[];
  readonly workloadHosts: readonly string[];
  readonly hosting?: "eks" | "ecs";
  readonly webhookHosts?: readonly string[];
  readonly console: boolean;
  readonly s3ControlAccounts: readonly string[];
  readonly direct?: readonly string[];
}): string[] {
  const regions = [...new Set([i.region, ...i.proxiedRegions])];
  const served = new Set(i.endpointServices);
  const hosts = new Set(EGRESS_GLOBAL_HOSTS);
  for (const service of ["bedrock", "oam", "securityhub"]) hosts.add(`${service}.${i.region}.amazonaws.com`);
  for (const h of endpointServedGlobalHosts(i.region, i.endpointServices)) hosts.delete(h);
  for (const r of regions) {
    // Only the scanner learns the bucket location at run time. Its log partitions can be in other regions.
    if (i.flowLogsEnabled) hosts.add(`athena.${r}.amazonaws.com`);
    for (const svc of EGRESS_ENDPOINT_SERVICES) {
      if (
        svc === "scheduler" &&
        (!i.console || r !== i.region || i.hosting === "eks" || (i.hosting !== "ecs" && (i.direct?.length ?? 0) === 0))
      )
        continue;
      if (r !== i.region || !served.has(svc)) hosts.add(`${svc}.${r}.amazonaws.com`);
    }
    for (const h of EGRESS_SCANNER_HOSTS) hosts.add(`${h}.${r}.amazonaws.com`);
  }
  for (const h of i.workloadHosts) hosts.add(h);
  for (const h of i.webhookHosts ?? []) {
    if (!isEgressHostName(h)) throw new Error("egress config: invalid webhook host");
    hosts.add(h);
  }
  if (i.console) hosts.add(`public-keys.auth.elb.${i.region}.amazonaws.com`);
  for (const h of s3ControlHosts(i.region, i.s3ControlAccounts)) hosts.add(h);
  for (const h of i.direct ?? []) hosts.delete(h);
  return [...hosts].sort(byteOrder);
}

/** The class each allowlisted host is counted under (src/egress/config.ts HOST_CLASS), from where the host came. */
export function egressHostClass(host: string, workloadHosts: readonly string[]): HostClass {
  if (workloadHosts.includes(host)) return "model_router";
  if (EGRESS_GLOBAL_HOSTS.includes(host)) return "global_api";
  if (host.startsWith("sts.")) return "sts";
  if (host.startsWith("s3.") || host.startsWith("s3-control.") || S3_CONTROL_HOST.test(host)) return "s3";
  if (host.startsWith("logs.")) return "logs";
  return "regional_api";
}

/** The proxy's allowlist document for those hosts (src/egress/config.ts): each host exactly, on 443, with its class. */
export function egressConfigText(i: Parameters<typeof egressHosts>[0]): string {
  // Webhook endpoints are external APIs with no regional service identity, even when named logs.* or sts.*.
  const hooks = new Set(i.webhookHosts);
  return formatEgressConfig(
    egressHosts(i).map((host) => ({
      host,
      class: hooks.has(host) ? "global_api" : egressHostClass(host, i.workloadHosts),
    })),
  );
}

const EGRESS_SOURCE: ValueSource = derived(
  [
    "estate:gate.region",
    "output:hub.ProxiedRegions",
    "output:hub.WorkloadEgressHosts",
    "values:webhookHosts",
    "values:flowLogsEnabled",
    "estate:network.endpointServices",
    "output:edge.ValuesForRender",
    "estate:authority.watchAccounts",
  ],
  ([region, proxied, workload, webhook, flowLogs, services, edgeLine, accounts], ctx) => {
    const regions = commaList(proxied, HOME_REGION_SHAPE);
    const outside = commaList(workload, HostName);
    const webhookHosts = commaList(webhook, HostName);
    if (webhookHosts === undefined || webhookHosts.length > 32) return undefined;
    if (outside?.some((host) => !isEgressHostName(host))) return undefined;
    if (typeof region !== "string" || !HOME_REGION_SHAPE.test(region) || regions === undefined || outside === undefined)
      return undefined;
    if (!Array.isArray(services) || !services.every((x) => typeof x === "string" && /^[a-z][a-z0-9-]{0,62}$/.test(x)))
      return undefined;
    const e = typeof edgeLine === "string" ? readEdgeValues(edgeLine, ctx.hosting) : null;
    const console = e !== null && e.region === ctx.region && e.account === ctx.accountId;
    if (!console) return undefined;
    // A host the proxy's grammar refuses (an address literal, an over-long name) refuses the document, never a throw.
    try {
      const text = egressConfigText({
        region,
        proxiedRegions: regions,
        flowLogsEnabled: flowLogs === "on",
        endpointServices: services,
        workloadHosts: [],
        hosting: ctx.hosting ?? "eks",
        webhookHosts,
        console,
        s3ControlAccounts: accounts as readonly string[],
        ...(ctx.hosting === "ecs" ? { direct: ecsDirectHosts(region) } : {}),
      });
      return { [EGRESS_CONFIG_KEY]: text };
    } catch {
      return undefined;
    }
  },
  z.record(str(/^egress\.json$/), str(/^[\n -~]*$/)),
);

// The deployed gate omits hosting on EKS. A hub without the output grants no webhook access.
export function resolveEgress(env: ValueEnv) {
  const webhookHosts = outOr("hub", "WebhookHosts", z.string(), "");
  const flowLogsEnabled = outOr("hub", "FlowLogsEnabled", z.enum(["on", "off"]), "off");
  return new Resolver(env, { egress: EGRESS_SOURCE, webhookHosts, flowLogsEnabled }).value("egress");
}

// ---- resolution ----

export type DocsResolved =
  | { readonly ok: true; readonly docs: Required<Pick<ValueEnv["docs"], "config" | "logConfig" | "egressConfig">> }
  | { readonly ok: false; readonly reasons: readonly string[] };

/** One config.yaml tree from a table: every key from its source, `undefined` left out; or every reason it cannot. */
function treeOf(
  env: ValueEnv,
  table: Readonly<Record<string, ValueSource>>,
  reasons: Set<string>,
): Record<string, unknown> {
  const r = new Resolver(env, table);
  const tree: Record<string, unknown> = {};
  for (const path of Object.keys(table)) {
    const got = r.value(path);
    if (!got.ok) {
      if (got.reason !== null) reasons.add(got.reason.replace(/^refused: /, "refused: config.yaml "));
      continue;
    }
    if (got.value === undefined) continue;
    const keys = path.split(".");
    let at = tree;
    for (const k of keys.slice(0, -1)) {
      at[k] ??= {};
      at = at[k] as Record<string, unknown>;
    }
    at[keys[keys.length - 1] as string] = got.value;
  }
  return tree;
}

const asText = (tree: unknown): string => `${JSON.stringify(tree, null, 2)}\n`;

function eksScannerWiring(env: ValueEnv): Readonly<Record<string, ValueSource>> {
  if (!hubWatchOrganization(env.params ?? [])) return CONFIG_WIRING_SOURCES;
  return {
    ...CONFIG_WIRING_SOURCES,
    accounts: fixed("auto", "The hub was set up to watch its organization, narrowed by the signed scope."),
    "org.mode": fixed("auto", "The scanner reads which organization accounts are visible to the hub."),
  };
}

/**
 * The three ConfigMaps' contents for this env: config.yaml, the log profile's config.yaml and the egress proxy's
 * allowlist, egress.json. Either all three, or every reason one cannot be built (`not read: <what>`, `refused: <path>`).
 */
export function gateDocs(env: ValueEnv): DocsResolved {
  if (env.context.hosting === "ecs") return { ok: false, reasons: ["refused: Kubernetes config for ECS hosting"] };
  const reasons = new Set<string>();
  const edge = checkEdgeValues(env.outputs.edge?.ValuesForRender ?? "", "eks", env.outputs.base?.InstallId);
  if (typeof edge === "string") reasons.add(edge);
  const wiring = eksScannerWiring(env);
  const config = treeOf(env, wiring, reasons);
  const log = treeOf(env, { ...wiring, ...LOG_PROFILE_SOURCES }, reasons);
  // These persisted Kubernetes documents retain their EKS identity and secret layout.
  for (const doc of [config, log]) {
    if (!isObj(doc.identity) || doc.identity.mode !== "pod-identity") reasons.add("refused: config.yaml identity.mode");
    if (!isObj(doc.secret) || doc.secret.source !== "eso-namespaced") reasons.add("refused: config.yaml secret.source");
  }
  const egress = resolveEgress(env);
  if (!egress.ok && egress.reason !== null)
    reasons.add(egress.reason.replace(/^refused: egress$/, `refused: ${EGRESS_CONFIG_KEY}`));
  if (reasons.size > 0 || !egress.ok) return { ok: false, reasons: [...reasons].sort(byteOrder) };
  return {
    ok: true,
    docs: {
      config: { "config.yaml": asText(config) },
      logConfig: { "config.yaml": asText(log) },
      egressConfig: egress.value as Record<string, string>,
    },
  };
}

/**
 * What an ECS install's documents hold in place of the chart's Kubernetes facts: no cluster to watch from inside, and no
 * node group to pin to. Everything else comes from CONFIG_WIRING_SOURCES as on EKS.
 */
export const ECS_DOC_OVERRIDES: Readonly<Record<string, ValueSource>> = {
  "kubernetes.enabled": fixed(false, "On ECS Warden runs in no cluster; EKS clusters are read through AWS only."),
  "kubernetes.clusters": fixed([], "No cluster is enrolled on ECS."),
  "kubernetes.eks_audit.enabled": fixed(false, "EKS audit needs a watched cluster, which ECS has not."),
  "workload.dedicated_node": fixed(false, "Fargate runs each task on its own; there is no node group."),
};

/**
 * The three documents of an ECS install (the gate writes each to the release bucket for the tasks to fetch by version):
 * config.yaml, the log profile's config.yaml and the egress allowlist, from the same sources as the chart's ConfigMaps
 * with ECS_DOC_OVERRIDES. Either all three, or every reason one cannot be built.
 */
export function gateRuntimeDocs(env: ValueEnv): DocsResolved {
  if (env.context.hosting !== "ecs") return { ok: false, reasons: ["refused: ECS documents for EKS hosting"] };
  const edge = checkEdgeValues(env.outputs.edge?.ValuesForRender ?? "", "ecs", env.outputs.base?.InstallId);
  if (typeof edge === "string") return { ok: false, reasons: [edge] };
  if (edge.region !== env.context.region || edge.account !== env.context.accountId)
    return { ok: false, reasons: ["wardensec-edge ValuesForRender: expected this account and Region"] };
  if (edge.edge_subnet_cidrs.join(",") !== env.outputs.runtime?.EdgeSubnetCidrs)
    return { ok: false, reasons: [edgeFieldRefusal("edge_subnet_cidrs")] };
  const reasons = new Set<string>();
  const config = treeOf(env, { ...CONFIG_WIRING_SOURCES, ...ECS_DOC_OVERRIDES }, reasons);
  const log = treeOf(env, { ...CONFIG_WIRING_SOURCES, ...ECS_DOC_OVERRIDES, ...LOG_PROFILE_SOURCES }, reasons);
  const egress = resolveEgress(env);
  if (!egress.ok && egress.reason !== null)
    reasons.add(egress.reason.replace(/^refused: egress$/, `refused: ${EGRESS_CONFIG_KEY}`));
  if (reasons.size > 0 || !egress.ok) return { ok: false, reasons: [...reasons].sort(byteOrder) };
  let egressConfig = egress.value as Record<string, string>;
  const readers = env.approvedEksReaders ?? [];
  if (readers.length > 0) {
    try {
      const proofs = readEksReaderProofs(readers);
      const parsed = parseEgressConfig(egressConfig[EGRESS_CONFIG_KEY] ?? "");
      if (!parsed.ok) throw new Error();
      const hosts = new Map(parsed.config.hosts);
      for (const reader of proofs) {
        if (clusterOfArn(reader.arn).account !== env.context.accountId) throw new Error();
        const host = eksEndpointUrl(reader.arn, reader.endpoint).hostname;
        if (!hosts.has(host)) hosts.set(host, "regional_api");
      }
      egressConfig = {
        [EGRESS_CONFIG_KEY]: formatEgressConfig([...hosts].map(([host, cls]) => ({ host, class: cls }))),
      };
      const kubernetes = config.kubernetes;
      if (!isObj(kubernetes)) throw new Error();
      kubernetes.remote_eks_arns = [...new Set(readers.map((reader) => reader.arn))].sort(byteOrder);
      kubernetes.remote_eks_receipts = proofs;
    } catch {
      return { ok: false, reasons: ["refused: signed EKS reader endpoint"] };
    }
  }
  return {
    ok: true,
    docs: {
      config: { "config.yaml": asText(config) },
      logConfig: { "config.yaml": asText(log) },
      egressConfig,
    },
  };
}

export const ECS_SCANNER_BOOT_PREFIX = "ecs-scanner-boot/v1/";
export const ECS_SCANNER_AUTHORITY = { layout: "elected-v1", reader: 1, generation: 1 } as const;

export function ecsScannerAuthorityBucket(account: string, installId: string): string {
  return `wardensec-authority-${account}-${installId}-g01-e1`;
}

const ECS_BOOT_WIRING = [
  "instance_id",
  "aws.enabled",
  "partition",
  "accounts",
  "org.mode",
  "spoke_role_name",
  "regions",
  "used_regions",
  "cloudtrail.source",
  "cloudtrail.log_group_arn",
  "network.vpc_endpoints",
  "network.proxied_home_hosts",
  "network.egress_regions",
  "state.bucket",
  "state.retention_days",
  "ledger.log_group",
  "digest.companion_profiles",
] as const;

/**
 * ECS boot data for an install with no watched-cluster enrollment. The format identifies task credentials and
 * Secrets Manager access. The wiring carries neither Kubernetes admission identities nor mount settings.
 */
export function ecsScannerBootDocs(
  sources: Pick<ValueEnv, "context" | "outputs" | "estate">,
):
  | { readonly ok: true; readonly full: string; readonly log: string }
  | { readonly ok: false; readonly reasons: readonly string[] } {
  if (sources.context.hosting !== "ecs") return { ok: false, reasons: ["refused: ECS scanner hosting"] };
  const installId = sources.outputs.base?.InstallId;
  if (
    installId === undefined ||
    !INSTALL_ID_SHAPE.test(installId) ||
    !ACCOUNT_ID.test(sources.context.accountId) ||
    sources.outputs.hub?.AuthorityBucketName !== ecsScannerAuthorityBucket(sources.context.accountId, installId)
  )
    return { ok: false, reasons: ["refused: ECS scanner authority endpoint"] };
  const table: Record<string, ValueSource> = {
    "authority.generation": fixed(ECS_SCANNER_AUTHORITY.generation, "The elected authority endpoint is generation 1."),
    "authority.layout": fixed(ECS_SCANNER_AUTHORITY.layout, "The ECS boot reader uses the elected endpoint."),
    "authority.reader": fixed(ECS_SCANNER_AUTHORITY.reader, "The elected endpoint requires its signed reader floor."),
    "kubernetes.enabled": fixed(false, "Kubernetes sensors require separate watched-cluster enrollment."),
    "kubernetes.clusters": fixed([], "This scanner has no enrolled clusters."),
    "kubernetes.eks_audit.enabled": fixed(false, "EKS audit collection requires a watched-cluster enrollment."),
    "workload.dedicated_node": fixed(false, "The scanner has no Kubernetes node group."),
  };
  for (const key of ECS_BOOT_WIRING) {
    const source = CONFIG_WIRING_SOURCES[key];
    if (source === undefined) return { ok: false, reasons: [`not read: ECS scanner ${key}`] };
    table[key] = source;
  }
  const reasons = new Set<string>();
  const env: ValueEnv = { ...sources, keeper: {}, docs: {}, release: {} };
  const full = treeOf(env, table, reasons);
  const log = treeOf(
    env,
    {
      ...table,
      "scan.profile": fixed("log", "The hourly scanner profile."),
      "digest.companion_profiles": fixed(undefined, "A run never hands its profile's findings to itself."),
    },
    reasons,
  );
  if (reasons.size > 0) return { ok: false, reasons: [...reasons] };
  const document = (profile: "full" | "log", wiring: Record<string, unknown>) =>
    asText({ format: "wardensec-ecs-scanner-v1", profile, wiring });
  return { ok: true, full: document("full", full), log: document("log", log) };
}

// ---- the admission shapes ----

type O = Record<string, unknown>;
const isObj = (v: unknown): v is O => typeof v === "object" && v !== null && !Array.isArray(v);
const SA = /^[a-z0-9-]{1,63}$/;

/** The pod template of a workload object, or null for any other kind. */
function podSpecOf(o: O): O | null {
  const spec = isObj(o.spec) ? o.spec : null;
  if (spec === null) return null;
  const tpl =
    o.kind === "CronJob"
      ? isObj(spec.jobTemplate) && isObj(spec.jobTemplate.spec)
        ? spec.jobTemplate.spec.template
        : null
      : o.kind === "Deployment" || o.kind === "Job" || o.kind === "DaemonSet" || o.kind === "StatefulSet"
        ? spec.template
        : null;
  return isObj(tpl) && isObj(tpl.spec) ? tpl.spec : null;
}

const probeKind = (p: unknown): string | null =>
  !isObj(p) ? null : isObj(p.httpGet) ? "httpGet" : isObj(p.tcpSocket) ? "tcpSocket" : isObj(p.exec) ? "exec" : "other";

const volumeType = (v: O): string =>
  Object.keys(v)
    .filter((k) => k !== "name")
    .sort(byteOrder)
    .join("+");

/** One container's shape: everything the guard pins except the image, which the images policy pins. */
function containerShape(c: O): O {
  const env = Array.isArray(c.env) ? c.env.filter(isObj).map((e) => String(e.name)) : [];
  const mounts = Array.isArray(c.volumeMounts)
    ? c.volumeMounts
        .filter(isObj)
        .map((m) => ({ name: m.name ?? null, path: m.mountPath ?? null, ro: m.readOnly === true }))
    : [];
  const sc = isObj(c.securityContext) ? c.securityContext : {};
  return {
    name: c.name ?? null,
    command: c.command ?? null,
    args: c.args ?? null,
    env: [...new Set(env)].sort(byteOrder),
    mounts,
    probes: {
      liveness: probeKind(c.livenessProbe),
      readiness: probeKind(c.readinessProbe),
      startup: probeKind(c.startupProbe),
    },
    read_only_root: sc.readOnlyRootFilesystem === true,
  };
}

/** Canonical JSON (keys sorted), ASCII only. */
function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (isObj(v))
    return `{${Object.keys(v)
      .sort(byteOrder)
      .map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`)
      .join(",")}}`;
  return JSON.stringify(v ?? null).replace(
    /[^\x20-\x7e]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

/**
 * `admission.shapes`: per ServiceAccount, the whole shape of every pod template the render runs under it (containers
 * and init containers, the volumes' types), as canonical JSON of the distinct shapes in order.
 */
export function admissionShapes(objects: readonly unknown[]): Record<string, string> {
  const bySa = new Map<string, Set<string>>();
  for (const o of objects) {
    if (!isObj(o)) continue;
    const pod = podSpecOf(o);
    if (pod === null) continue;
    const sa =
      typeof pod.serviceAccountName === "string" && SA.test(pod.serviceAccountName)
        ? pod.serviceAccountName
        : "default";
    const shape = {
      containers: (Array.isArray(pod.containers) ? pod.containers : []).filter(isObj).map(containerShape),
      init_containers: (Array.isArray(pod.initContainers) ? pod.initContainers : []).filter(isObj).map(containerShape),
      volumes: (Array.isArray(pod.volumes) ? pod.volumes : [])
        .filter(isObj)
        .map((v) => ({ name: v.name ?? null, type: volumeType(v) })),
    };
    const set = bySa.get(sa) ?? new Set<string>();
    set.add(canonical(shape));
    bySa.set(sa, set);
  }
  const out: Record<string, string> = {};
  for (const sa of [...bySa.keys()].sort(byteOrder))
    out[sa] = `[${[...(bySa.get(sa) ?? [])].sort(byteOrder).join(",")}]`;
  return out;
}
