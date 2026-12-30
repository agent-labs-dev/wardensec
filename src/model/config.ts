import { createPublicKey, type KeyObject } from "node:crypto";
import { z } from "zod";
import { preferredProblems, servingProblems } from "./bedrock-serving.js";
import type { ClassAcceptance } from "./decision.js";
import { edgeArnParts, edgeCidrProblem, parseIpv4Cidr, prefixMask } from "./edge-shapes.js";
import { EksReaderProofs } from "./eks-reader-proof.js";
import type { ConfigIssue } from "./errors.js";
import { AssetClass } from "./evidence.js";
import { RuleId } from "./finding.js";
import { HOSTNAME_PATTERN, hostnameIssues } from "./hostnames.js";
import { OPERATOR_LIMITS } from "./limits.js";
import { GEO_PROFILE_PREFIXES, isProfile, MODEL_MAKERS, makerOf } from "./makers.js";
import { ClusterObservation } from "./manifest.js";
import {
  AccountId,
  addIssue,
  ClusterName,
  Email,
  GLOBAL_REGION,
  InstanceId,
  IsoDate,
  IsoDateTime,
  KeyedHash,
  NonNegInt,
  Pack,
  PosInt,
  Region,
  Token,
} from "./primitives.js";
import { RunProfile } from "./profile.js";
import type { Suppression } from "./suppression.js";

// The bucket outlives an uninstall (Object Lock), so its name carries the install id and a reinstall never collides.
export const STATE_BUCKET_PATTERN = /^wardensec-state-([0-9]{12})-([a-z2-7]{8})$/;

export function hubAccountOf(bucket: string): string | null {
  return STATE_BUCKET_PATTERN.exec(bucket)?.[1] ?? null;
}

// config.yaml is wiring only: nothing here widens, narrows, demotes or silences detection.

export const PRIMARY_INSTANCE_ID = "wardensec";
// The namespace the chart deploys every workload into (charts/wardensec/templates/*): one install per estate, in this
// fixed namespace. It is not the install id (instance_id): the boot assertion compares the pod's downward-API
// namespace with this.
export const CHART_NAMESPACE = "wardensec";
const Namespace = z
  .string()
  .regex(/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/, "a Kubernetes namespace name (DNS-1123 label)");
// Image floors: LookupEvents seconds per scope and per reserved slice.
export const LOOKUP_SECONDS_FLOOR = 120;
// The image default: a quiet account's day in its busiest region. LookupEvents serves two calls a second; one page for
// each of about 190 names is some 95 s, the write sample of a day of a few thousand writes (an AWS Config recorder and
// a cluster's own churn alone write that) another 60 to 90 s, and the install's own sessions some 30 pages more. The
// floor fits none of that whole; a flooded account still stops at this budget and says so.
export const LOOKUP_SECONDS_DEFAULT = 300;
export const RESERVED_SLICE_FLOOR_SECONDS = 20;
// Trail stream Logs Insights GiB per hour read: default and ceiling.
export const TRAIL_STREAM_GB_PER_HOUR = 4;
export const SCANNER_SECRET_FILES = ["external_id", "fingerprint_hmac_key", "fingerprint_hmac_key_prev"] as const;

// The spoke role is created by Warden's stacks, whose deploy role and guard cover only Wardensec- role names, and
// whose SpokeRoleName accepts at most 14 characters after the prefix.
const SpokeRoleName = z
  .string()
  .regex(
    /^Wardensec-[\w+=,.@-]{1,14}$/,
    "expected an IAM role name that starts with Wardensec- and has at most 14 more characters",
  );
const ArnPattern = z
  .string()
  .regex(/^arn:[a-z-]+:[a-z0-9-]*:[a-z0-9-]*:[0-9*]*:[^\s]{1,1024}$/, "expected an ARN or ARN pattern");
// allowlists.deployer_principals: an exact principal.
const DeployerPrincipal = ArnPattern.check((ctx) => {
  const name = ctx.value.slice(ctx.value.lastIndexOf(":") + 1);
  if (/[*?]/.test(name)) addIssue(ctx, [], "deployer_principals: the principal name must be exact, no * or ?");
});
const ResourceRef = z.string().regex(/^[A-Za-z0-9:/_.*+=@-]{1,2048}$/, "expected an identifier or ARN");
// assets.signing_apis: an execute-api ARN, account and API id literal, region possibly *.
const ExecuteApiArn = z
  .string()
  .regex(
    /^arn:aws(?:-[a-z]+)*:execute-api:(?:\*|[a-z]{2}(?:-[a-z]+)+-[0-9]):[0-9]{12}:[a-z0-9]{10}(?:\/\S{1,1024})?$/,
    "expected arn:aws:execute-api:<region>:<account>:<api-id>[/<stage>/<method>/<path>]",
  );
const BucketName = z.string().regex(/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/, "expected an S3 bucket name");
// assets.embers: the signed registry of decoys. A random 32-byte salt and, per ember, its kind, `h = sha256(salt ‖ kind
// ‖ NUL ‖ id)` and the kind's fixed label; never an identifier.
export const EMBER_KINDS = ["access_key", "role", "parameter", "secret", "kms_key"] as const;
export type EmberKind = (typeof EMBER_KINDS)[number];
export const EMBER_TYPE_LABELS: Readonly<Record<EmberKind, string>> = Object.freeze({
  access_key: "IAM access key",
  role: "IAM role",
  parameter: "SSM parameter",
  secret: "Secrets Manager secret",
  kms_key: "KMS key",
});
export const MAX_EMBERS = 64;
const Sha256Hex = z.string().regex(/^[0-9a-f]{64}$/, "expected 64 lower-case hex digits");
export const EmberRegistry = z
  .strictObject({
    salt: Sha256Hex,
    embers: z
      .array(
        z.strictObject({ kind: z.enum(EMBER_KINDS), h: Sha256Hex, type_label: z.string() }).check((ctx) => {
          if (ctx.value.type_label !== EMBER_TYPE_LABELS[ctx.value.kind])
            addIssue(ctx, ["type_label"], "type_label is the kind's fixed label");
        }),
      )
      .min(1)
      .max(MAX_EMBERS),
    count: z.int().min(1).max(MAX_EMBERS),
  })
  .check((ctx) => {
    const { embers, count } = ctx.value;
    if (count !== embers.length) addIssue(ctx, ["count"], "count is the number of decoys");
    if (new Set(embers.map((e) => e.h)).size !== embers.length) addIssue(ctx, ["embers"], "each decoy once");
  });
export type EmberRegistry = z.infer<typeof EmberRegistry>;
// No `flowlogs:` source parses to this.
const FLOWLOGS_OFF = {
  regions: [] as string[],
  buckets: [] as string[],
  window_hours: 25,
  max_gb_scanned_per_run: 10,
  workgroup: "wardensec",
  database: "wardensec",
  table: "vpc_flow_logs",
};
const LogGroupName = z.string().regex(/^\/?[A-Za-z0-9_./#-]{1,512}$/, "expected a log group name");
const LogGroupArn = z
  .string()
  .regex(/^arn:aws:logs:[a-z0-9-]+:[0-9]{12}:log-group:[A-Za-z0-9_./#-]+(:\*)?$/, "expected a log-group ARN");
const VpceId = z.string().regex(/^vpce-[0-9a-f]{8,17}$/, "expected a VPC endpoint id");
// One account's exact S3 Control host (aws/clients.ts proxiedHomeHost), the same entry the egress list carries.
const ProxiedHomeHost = z
  .string()
  .regex(
    /^[0-9]{12}\.s3-control\.[a-z]{2}(?:-[a-z]+)+-\d\.amazonaws\.com$/,
    "expected <account>.s3-control.<region>.amazonaws.com",
  );
const CrdGroup = z
  .string()
  .regex(/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/, "expected an API group");
const SecretFileRef = z.string().regex(/^[a-z0-9_]{1,64}$/, "expected a secret file name");
const K8sIdentity = z.string().regex(/^[A-Za-z0-9:@._/-]{1,253}$/, "expected a Kubernetes identity");

/** A Kubernetes service account's identity; any other admission manager is a person or a group's member. */
export const SERVICE_ACCOUNT_IDENTITY = /^system:serviceaccount:[a-z0-9-]+:[a-z0-9.-]+$/;

/** The External Secrets controller the release's own prerequisite command installs (install/kube/prerequisites.ts). */
export const EXTERNAL_SECRETS_CONTROLLER = "system:serviceaccount:external-secrets:external-secrets";
export const Weekday = z.enum(["mon", "tue", "wed", "thu", "fri", "sat", "sun"]);
export type Weekday = z.infer<typeof Weekday>;
// The weekly board's day, or never: a `log` profile run has no week and posts no board.
export const BoardWeekday = z.enum([...Weekday.options, "never"]);
export type BoardWeekday = z.infer<typeof BoardWeekday>;
const TagMatch = z.string().regex(/^[^=\s]{1,128}=[^\s]{0,256}$/, "expected key=value");
const RegistryHost = z.string().regex(/^[a-z0-9.-]+(:[0-9]+)?$/, "expected a registry host");
const CognitoPoolId = z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]_[A-Za-z0-9]{5,}$/, "expected a user pool id");
// Refused: Slack is an incoming-webhook channel signed into witness.channels.
export const RETIRED_SLACK_SENTENCE =
  "the slack block and the slack push destination are retired and nothing reads them: delete them from config.yaml, then add Slack as an incoming-webhook channel signed in the console (Settings › Alerts › Slack)";

// Read before the schema, whose unrecognised-key issue would not say where Slack went.
export function retiredConfigIssues(raw: Readonly<Record<string, unknown>>): { path: string; message: string }[] {
  const issues: { path: string; message: string }[] = [];
  if (Object.hasOwn(raw, "slack")) issues.push({ path: "slack", message: RETIRED_SLACK_SENTENCE });
  const notify = raw.notify;
  if (typeof notify !== "object" || notify === null || Array.isArray(notify)) return issues;
  const destinations = (notify as Record<string, unknown>).destinations;
  if (Array.isArray(destinations) && destinations.includes("slack"))
    issues.push({ path: "notify.destinations", message: RETIRED_SLACK_SENTENCE });
  return issues;
}

// Both are refused; they stay so the refusals can name them.
export const NotifyDestination = z.enum(["slack", "email"]);
export type NotifyDestination = z.infer<typeof NotifyDestination>;
const BYTE_UNITS: Readonly<Record<string, number>> = { B: 1, KiB: 1024, MiB: 1024 ** 2, GiB: 1024 ** 3 };

export const ByteSize = z
  .union([z.number().int().min(1), z.string().regex(/^[0-9]+(B|KiB|MiB|GiB)$/, "expected <n>B|KiB|MiB|GiB")])
  .transform((v) => {
    if (typeof v === "number") return v;
    const m = /^([0-9]+)(B|KiB|MiB|GiB)$/.exec(v);
    return Number(m?.[1] ?? 0) * (BYTE_UNITS[m?.[2] ?? "B"] ?? 1);
  });

export const AccountEntry = z.strictObject({
  id: AccountId,
  alias: z
    .string()
    .regex(/^[a-z0-9-]{1,32}$/, "expected ^[a-z0-9-]{1,32}$")
    .optional(),
  // Per-account ExternalId file in the scanner secrets dir.
  external_id_ref: SecretFileRef.optional(),
});
export type AccountEntry = z.infer<typeof AccountEntry>;

/** What the loader says to a cluster entry in `collector` mode. */
export const COLLECTOR_REFUSED =
  "Collector mode is not part of Warden; set this cluster to aws mode, which is counted and read.";

// Overlays eks:ListClusters, never replaces it: deleting an entry reverts the cluster to `aws` mode, and no setting
// hides a discovered cluster, so silence cannot read as health.
export const ClusterEntry = z.strictObject({
  account: AccountId,
  region: Region,
  name: ClusterName,
  mode: z.enum(ClusterObservation.options, {
    error: (iss) => (iss.input === "collector" ? COLLECTOR_REFUSED : undefined),
  }),
  // Required when mode is `excluded`. A Token, never free text, so nothing reaches a model payload as prose.
  reason: Token.optional(),
});
export type ClusterEntry = z.infer<typeof ClusterEntry>;

export const ConsoleProvider = z.enum(["alb-cognito"]);
export type ConsoleProvider = z.infer<typeof ConsoleProvider>;

export const ConsoleHostname = z.string().regex(HOSTNAME_PATTERN, "expected a lower-case DNS hostname");

// Named by src/install/contract.ts edgeNames().
export const EdgeAlbArn = z
  .string()
  .regex(
    /^arn:aws:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:loadbalancer\/app\/wardensec-[a-z0-9-]+\/[0-9a-f]{16}$/,
    "expected the Warden load balancer's ARN (loadbalancer/app/wardensec-.../<16 hex>)",
  );
export const EdgeTargetGroupArn = z
  .string()
  .regex(
    /^arn:aws:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:targetgroup\/wardensec-[a-z0-9-]{1,22}\/[0-9a-f]{16}$/,
    "expected a Warden target group ARN (targetgroup/wardensec-.../<16 hex>)",
  );
export const EdgeUserPoolId = z.string().regex(/^[a-z0-9-]+_[A-Za-z0-9]+$/, "expected a Cognito user pool id");
export const EdgeClientId = z.string().regex(/^[a-z0-9]{1,128}$/, "expected a Cognito app client id");
export const EdgeCognitoDomain = z
  .string()
  .regex(
    /^wardensec-edge-[a-z2-7]{8}\.auth\.[a-z0-9-]+\.amazoncognito\.com$/,
    "expected the sign-in domain wardensec-edge-<install id>.auth.<region>.amazoncognito.com",
  );
// The secret outlives the edge stack, so its name carries the hub's install id.
export const BootstrapSecretName = z
  .string()
  .regex(/^wardensec\/[a-z2-7]{8}\/bootstrap-operator$/, "expected wardensec/<install id>/bootstrap-operator");
export const LbControllerServiceAccount = z
  .string()
  .regex(
    /^system:serviceaccount:[a-z0-9](?:[-a-z0-9]*[a-z0-9])?:[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$/,
    "expected system:serviceaccount:<namespace>:<name>",
  );

export { edgeArnParts, edgeCidrProblem };

export const EdgeSubnetCidr = z.string().check((ctx) => {
  const problem = edgeCidrProblem(ctx.value);
  if (problem !== null) addIssue(ctx, [], problem);
});
export const EdgeSubnetCidrs = z
  .array(EdgeSubnetCidr)
  .length(2, "expected exactly two console endpoint subnet CIDRs")
  .check((ctx) => {
    const [a, b] = ctx.value.map(parseIpv4Cidr);
    if (a === null || a === undefined || b === null || b === undefined) return;
    const mask = prefixMask(Math.min(a.prefix, b.prefix));
    if ((a.base & mask) >>> 0 === (b.base & mask) >>> 0)
      addIssue(ctx, [], "the two console endpoint subnet CIDRs overlap");
  });

// console.edge: the edge stack's ValuesForRender, written by the Connect tool.
export const ConsoleEdgeConfig = z.strictObject({
  alb_arn: EdgeAlbArn.nullish(),
  user_pool_id: EdgeUserPoolId.nullish(),
  client_id: EdgeClientId.nullish(),
  cognito_domain: EdgeCognitoDomain.nullish(),
  zone: ConsoleHostname.nullish(),
  zone_name_servers: z.array(ConsoleHostname).length(4, "expected the zone's 4 name servers").nullish(),
  edge_subnet_cidrs: EdgeSubnetCidrs.nullish(),
  setup_secret_name: BootstrapSecretName.nullish(),
  tg_console_arn: EdgeTargetGroupArn.nullish(),
  tg_signer_arn: EdgeTargetGroupArn.nullish(),
});
export type ConsoleEdgeConfig = z.infer<typeof ConsoleEdgeConfig>;
export const EDGE_CONFIG_KEYS = Object.keys(ConsoleEdgeConfig.shape) as readonly (keyof ConsoleEdgeConfig)[];

export const ConsoleConfig = z.strictObject({
  enabled: z.boolean().default(false),
  // `hostname` is also the WebAuthn relying party every decision signature is bound to, so the scanner reads it.
  hostname: ConsoleHostname.nullish(),
  // The signer's origin, served by the signer pod and never by the console: the WebAuthn relying party every
  // decision signature is bound to.
  signing_hostname: ConsoleHostname.nullish(),
  session_hours: z.number().int().min(1).max(24).default(8),
  provider: ConsoleProvider.nullish(),
  edge: ConsoleEdgeConfig.prefault({}),
});
export type ConsoleConfig = z.infer<typeof ConsoleConfig>;

const present = <T>(v: T | null | undefined): v is T => v !== undefined && v !== null;

// Named or implied by the block; null when none.
export function consoleProvider(c: Partial<ConsoleConfig> | null | undefined): ConsoleProvider | null {
  const edge = c?.edge;
  if (!edge) return null;
  if (present(c.provider)) return c.provider;
  return EDGE_CONFIG_KEYS.some((key) => present(edge[key])) ? "alb-cognito" : null;
}

export function consoleOrigin(c: Pick<ConsoleConfig, "enabled" | "hostname">): string | undefined {
  return c.enabled && present(c.hostname) ? `https://${c.hostname}` : undefined;
}

export function edgeComplete(c: Pick<ConsoleConfig, "edge">): boolean {
  return EDGE_CONFIG_KEYS.every((key) => present(c.edge[key]));
}

export interface ConsoleConfigIssue {
  path: (string | number)[];
  message: string;
}

export function consoleConfigIssues(c: ConsoleConfig, stateBucket: string): ConsoleConfigIssue[] {
  const issues: ConsoleConfigIssue[] = [];
  const say = (path: (string | number)[], message: string): void => {
    issues.push({ path: ["console", ...path], message });
  };
  if (!c.enabled) return issues;
  const provider = consoleProvider(c);
  if (provider === null) {
    say(["provider"], "console.enabled needs a provider: console.edge from the console endpoint stack (alb-cognito)");
    return issues;
  }
  for (const key of ["hostname", "signing_hostname"] as const) {
    if (!present(c[key])) say([key], `console.enabled needs console.${key}`);
  }
  const missing = EDGE_CONFIG_KEYS.filter((key) => !present(c.edge[key]));
  for (const key of missing) say(["edge", key], `console.enabled with alb-cognito needs console.edge.${key}`);
  const hostname = c.hostname;
  const signing = c.signing_hostname;
  const {
    alb_arn: albArn,
    user_pool_id: userPoolId,
    cognito_domain: cognitoDomain,
    zone,
    tg_console_arn: tgConsole,
    tg_signer_arn: tgSigner,
  } = c.edge;
  if (
    missing.length > 0 ||
    !present(hostname) ||
    !present(signing) ||
    !present(albArn) ||
    !present(userPoolId) ||
    !present(cognitoDomain) ||
    !present(zone) ||
    !present(tgConsole) ||
    !present(tgSigner)
  ) {
    return issues;
  }
  try {
    for (const issue of hostnameIssues(hostname, signing, zone)) {
      say(["hostname"], issue);
    }
  } catch (e) {
    say(
      ["hostname"],
      `the console addresses could not be checked against the pinned Public Suffix List: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  const arns = { alb_arn: albArn, tg_console_arn: tgConsole, tg_signer_arn: tgSigner };
  const regions: [string, string | undefined][] = [
    ...Object.entries(arns).map(([field, arn]): [string, string | undefined] => [field, edgeArnParts(arn)?.region]),
    ["user_pool_id", userPoolId.slice(0, userPoolId.indexOf("_"))],
    ["cognito_domain", /\.auth\.([a-z0-9-]+)\.amazoncognito\.com$/.exec(cognitoDomain)?.[1]],
  ];
  if (new Set(regions.map(([, region]) => region)).size > 1) {
    say(
      ["edge"],
      `every console.edge ARN, the user pool and the Cognito domain must be in one region: ${regions.map(([field, region]) => `${field} ${String(region)}`).join(", ")}`,
    );
  }
  const bucketAccount = STATE_BUCKET_PATTERN.exec(stateBucket)?.[1];
  for (const [field, arn] of Object.entries(arns)) {
    const account = edgeArnParts(arn)?.account;
    if (account !== bucketAccount) {
      say(
        ["edge", field],
        `console.edge.${field} names account ${String(account)}, but state.bucket is in account ${String(bucketAccount)}: the edge lives in the hub account`,
      );
    }
  }
  return issues;
}

export const IdentityMode = z.enum(["pod-identity", "irsa"]);
export const OrgMode = z.enum(["auto", "none", "member", "delegated", "management"]);
export const CloudTrailSource = z.enum(["auto", "cwlogs", "lookup"]);
export type CloudTrailSource = z.infer<typeof CloudTrailSource>;
export const SecretSource = z.enum(["eso-namespaced", "eso-cluster", "k8s-secret"]);

// Each an exit-65 failure: a half-written entry is refused at boot, not read as a cluster nobody watches.
type RegisterConfig = {
  kubernetes: { clusters: readonly ClusterEntry[] };
};

export function checkClusterRegister(ctx: z.core.ParsePayload<unknown>, c: RegisterConfig): void {
  const entries = c.kubernetes.clusters;
  const at = (i: number, ...rest: PropertyKey[]): PropertyKey[] => ["kubernetes", "clusters", i, ...rest];
  const residents = entries.flatMap((e, i) => (e.mode === "resident" ? [i] : []));
  // One home, forever: the scanner, the sink, the egress proxy and the console live in exactly one cluster.
  for (const i of residents.slice(1)) {
    addIssue(ctx, at(i, "mode"), "at most one cluster may be mode: resident");
  }
  const byFull = new Set<string>();
  const byAccountName = new Set<string>();
  for (const [i, e] of entries.entries()) {
    const full = `${e.account}/${e.region}/${e.name}`;
    if (byFull.has(full)) addIssue(ctx, at(i, "name"), `${full} is registered twice`);
    byFull.add(full);
    // Receipts key scope as <account>/<region|cluster>: two same-named clusters in one account would share a key and
    // one would vanish from the count.
    const pair = `${e.account}/${e.name}`;
    if (byAccountName.has(pair)) {
      addIssue(ctx, at(i, "name"), `${e.name} is registered twice in account ${e.account}: receipt scopes collide`);
    }
    byAccountName.add(pair);
    if (e.mode === "excluded" && e.reason === undefined) {
      addIssue(ctx, at(i, "reason"), "mode: excluded requires a reason token: an exclusion is declared, never tacit");
    }
    if (e.mode !== "excluded" && e.reason !== undefined) {
      addIssue(ctx, at(i, "reason"), "reason belongs to mode: excluded only");
    }
  }
}

export const ScanConfig = z.strictObject({
  // `full` (daily) or `log` (hourly: log-shaped collectors and findings only, with its own state prefix, gate and
  // dead-man).
  profile: RunProfile.default("full"),
});
export type ScanConfig = z.infer<typeof ScanConfig>;

// The only partitions accepted: the policy-size gate measures every shipped document in each, and templates creating
// managed policies refuse any other.
export const ACCEPTED_PARTITIONS = ["aws"] as const;
const Partition = z.literal(ACCEPTED_PARTITIONS, { message: "only partition aws is supported in phases 1-2" });

// Every default below is the documented default.
export const WardenConfig = z
  .strictObject({
    instance_id: InstanceId.default(PRIMARY_INSTANCE_ID),
    namespace: Namespace.default(CHART_NAMESPACE),
    aws: z.strictObject({ enabled: z.boolean().default(true) }).prefault({}),
    partition: Partition.default("aws"),
    identity: z.strictObject({ mode: IdentityMode.default("pod-identity") }).prefault({}),
    accounts: z.union([z.literal("auto"), z.array(AccountEntry).min(1)]).default("auto"),
    org: z.strictObject({ mode: OrgMode.default("auto") }).prefault({}),
    spoke_role_name: SpokeRoleName.default("Wardensec-Spoke-ReadOnly"),
    regions: z.union([z.literal("all"), z.array(Region).min(1)]).default("all"),
    used_regions: z.union([z.literal("auto"), z.array(Region).min(1)]).default("auto"),
    cloudtrail: z
      .strictObject({
        source: CloudTrailSource.default("auto"),
        log_group_arn: z.union([z.literal("auto"), LogGroupArn]).default("auto"),
        // Refused under the image floor: the LookupEvents deadline is split into reserved slices, and a lowered budget
        // blinds.
        lookup_seconds_per_scope: z
          .number()
          .int()
          .min(LOOKUP_SECONDS_FLOOR, {
            message: `lookup_seconds_per_scope has an image floor of ${LOOKUP_SECONDS_FLOOR}`,
          })
          .max(900)
          .default(LOOKUP_SECONDS_DEFAULT),
        // <TRAIL_BUCKET_REGION>: regional S3 hosts the s3 slice may dial beyond the home endpoint.
        trail_bucket_region: z
          .union([Region.transform((r) => [r]), z.array(Region)])
          .optional()
          .transform((v) => v ?? []),
        // Logs Insights bytes one hour of the trail stream may scan under `source: cwlogs` (or `auto` onto CloudWatch
        // Logs).
        trail_stream: z
          .strictObject({
            max_gb_scanned_per_hour: z
              .number()
              .min(0.1)
              .max(TRAIL_STREAM_GB_PER_HOUR, {
                message: `max_gb_scanned_per_hour is capped at the image default ${TRAIL_STREAM_GB_PER_HOUR}`,
              })
              .default(TRAIL_STREAM_GB_PER_HOUR),
          })
          .prefault({}),
      })
      .prefault({}),
    // The buckets VPC flow logs land in, read through Athena in each bucket's region, aggregates only.
    flowlogs: z
      .strictObject({
        regions: z
          .array(Region)
          .nullish()
          .transform((v) => v ?? []),
        buckets: z
          .array(BucketName)
          .nullish()
          .transform((v) => v ?? []),
        // The query window: the last day and the hour before it, so a run that slips an hour loses nothing.
        window_hours: z.number().int().min(1).max(48).default(25),
        // Athena bytes per run across sources ($5 per TB), what the receipt grades against; the workgroup cutoff
        // (wardensec-flowlogs.yaml) is the hard stop.
        max_gb_scanned_per_run: z.number().min(0.1).max(100).default(10),
        workgroup: z
          .string()
          .regex(/^[A-Za-z0-9._-]{1,128}$/)
          .default("wardensec"),
        database: z
          .string()
          .regex(/^[a-z0-9_]{1,255}$/)
          .default("wardensec"),
        table: z
          .string()
          .regex(/^[a-z0-9_]{1,255}$/)
          .default("vpc_flow_logs"),
      })
      .nullish()
      .transform((v) => v ?? FLOWLOGS_OFF),
    kubernetes: z
      .strictObject({
        enabled: z.boolean().default(true),
        security_relevant_crd_groups: z.array(CrdGroup).default([]),
        // Absent (the shipped shape): every discovered cluster but the home one is observed in `aws` mode and says so.
        clusters: z.array(ClusterEntry).default([]),
        remote_eks_receipts: EksReaderProofs.optional(),
        remote_eks_arns: z
          .array(
            z
              .string()
              .regex(/^arn:(aws|aws-us-gov|aws-cn):eks:[a-z0-9-]+:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/),
          )
          .max(20)
          .optional(),
        // Depth 1: eks-audit's AWS-side Logs Insights read of each cluster's control-plane streams, in its region.
        eks_audit: z
          .strictObject({
            enabled: z.boolean().default(true),
            window_hours: z.number().int().min(1).max(168).default(24),
            // Shared equally across planned clusters, enforced up front by narrowing each window to what its share buys
            // at a one-hour probe's rate (PARTIAL(HighVolumeSkipped)).
            max_gb_scanned_per_run: z.number().min(0.1).max(512).default(32),
            // The hourly run's budget, shared the same way.
            max_gb_scanned_per_hour: z.number().min(0.1).max(64).default(2),
            streams: z
              .array(z.enum(["audit", "authenticator"]))
              .min(1)
              .default(["audit", "authenticator"]),
          })
          .prefault({}),
      })
      .prefault({}),
    scan: ScanConfig.prefault({}),
    workload: z.strictObject({ dedicated_node: z.boolean().default(false) }).prefault({}),
    network: z
      .strictObject({
        vpc_endpoints: z.union([z.literal("auto"), z.array(VpceId).min(1)]).default("auto"),
        // Home-region hosts with no VPC endpoint service that ride the egress proxy, one per account.
        proxied_home_hosts: z
          .array(ProxiedHomeHost)
          .nullish()
          .transform((v) => v ?? []),
        // The regions the egress proxy admits (home and the hub's ProxiedRegions). The scanner reads only these and
        // says every other enabled region is a coverage gap. Absent: not limited.
        egress_regions: z.array(Region).min(1).max(64).optional(),
      })
      .prefault({}),
    state: z.strictObject({
      // wardensec-hub.yaml's BucketName: account and install id, so a reinstall sits beside the old Object-Locked
      // bucket (tools/estate-names.test.ts).
      bucket: z.string().regex(STATE_BUCKET_PATTERN, "expected wardensec-state-<12 digits>-<install id>"),
      retention_days: z.number().int().min(1).default(400),
    }),
    ledger: z.strictObject({ log_group: LogGroupName.default("/wardensec/ledger") }).prefault({}),
    // The hub template's authority bucket generation, two digits.
    authority: z.strictObject({ generation: z.number().int().min(1).max(99).default(1) }).prefault({}),
    // Where a run's summary is pushed beyond the console, which is always present, so "no destination configured" is
    // never a state.
    notify: z
      .strictObject({
        destinations: z.array(NotifyDestination).default([]),
      })
      .prefault({}),
    sink: z
      .strictObject({ url: z.url({ protocol: /^https?$/ }).default("http://wardensec-sink.wardensec-sink.svc:8080") })
      .prefault({}),
    digest: z
      .strictObject({
        // Profiles another run of this instance carries.
        companion_profiles: z.array(RunProfile).default([]),
        // The hub stack's analyst role, named by the switch-role link.
        analyst_role_name: z
          .string()
          .regex(/^[A-Za-z0-9+=,.@_-]{1,64}$/, "expected an IAM role name")
          .default("wardensec-analyst"),
      })
      .prefault({}),
    llm: z
      .strictObject({
        // The most one completion may cost, estimated up front from payload size and the tier's output ceiling at list
        // price (llm/tiers.ts): the run cap only knows what is spent.
        max_call_usd: z.number().positive().default(0.6),
        max_calls_per_run: z.number().int().min(1).max(6).default(3),
        // Per-finding chat caps beside the run's, enforced by the sink.
        chat: z
          .strictObject({
            max_calls_per_day: z.number().int().min(0).max(500).default(40),
            spend_cap_day_usd: z.number().min(0).default(2.0),
            max_calls_per_actor_day: z.number().int().min(0).max(100).default(10),
          })
          .prefault({}),
      })
      .prefault({}),
    admission: z
      .strictObject({
        managers: z.array(K8sIdentity).default([]),
        // wardensec-breakglass is always present; its use is a V-025 finding.
        manager_groups: z
          .array(K8sIdentity)
          .default(["wardensec-breakglass"])
          .transform((g) => (g.includes("wardensec-breakglass") ? g : [...g, "wardensec-breakglass"])),
        // The controllers whose writes to the chart's own objects are the install's work (V-029), by the identity the
        // install signed; the default is the one the release's prerequisite command installs.
        controllers: z
          .strictObject({
            external_secrets: z.string().regex(SERVICE_ACCOUNT_IDENTITY).default(EXTERNAL_SECRETS_CONTROLLER),
          })
          .prefault({}),
      })
      .prefault({}),
    secret: z.strictObject({ source: SecretSource.default("eso-namespaced") }).prefault({}),
    // Off until its edge exists.
    console: ConsoleConfig.prefault({}),
  })
  .check((ctx) => {
    const c = ctx.value;
    if (c.digest.companion_profiles.includes(c.scan.profile)) {
      addIssue(ctx, ["digest", "companion_profiles"], "a run cannot hand its own profile's findings to itself");
    }
    if (!c.aws.enabled && c.instance_id === PRIMARY_INSTANCE_ID) {
      addIssue(ctx, ["aws", "enabled"], "aws.enabled=false is for satellites only; rejected on the primary instance");
    }
    if (!c.aws.enabled && !c.kubernetes.enabled) {
      addIssue(ctx, ["kubernetes", "enabled"], "nothing to scan: aws and kubernetes are both disabled");
    }
    checkClusterRegister(ctx, c);
    if (c.accounts === "auto" && (c.org.mode === "none" || c.org.mode === "member")) {
      addIssue(ctx, ["accounts"], "accounts: auto needs org.mode delegated or management; list the accounts");
    }
    if (Array.isArray(c.regions) && !c.regions.includes(GLOBAL_REGION)) {
      addIssue(ctx, ["regions"], `regions must include ${GLOBAL_REGION}`);
    }
    if (Array.isArray(c.used_regions) && !c.used_regions.includes(GLOBAL_REGION)) {
      addIssue(ctx, ["used_regions"], `used_regions must include ${GLOBAL_REGION}`);
    }
    if (c.flowlogs.regions.length !== c.flowlogs.buckets.length)
      addIssue(ctx, ["flowlogs", "buckets"], "flowlogs: regions and buckets pair by index and must be the same length");
    const flowRegions = new Set<string>();
    for (const r of c.flowlogs.regions) {
      if (flowRegions.has(r)) addIssue(ctx, ["flowlogs", "regions"], `flowlogs.regions lists ${r} twice`);
      flowRegions.add(r);
    }
    const bucketRegions = c.cloudtrail.trail_bucket_region;
    for (const [i, r] of bucketRegions.entries()) {
      if (bucketRegions.indexOf(r) !== i) {
        addIssue(ctx, ["cloudtrail", "trail_bucket_region"], `trail_bucket_region lists ${r} twice`);
      }
    }
    if (c.admission.managers.length === 0) {
      addIssue(ctx, ["admission", "managers"], "ADMISSION_MANAGERS_UNSET: admission.managers is empty");
    }
    // An account in the install's own namespace is Warden's, never the controller that writes its Secrets.
    if (c.admission.controllers.external_secrets.startsWith(`system:serviceaccount:${c.namespace}:`)) {
      addIssue(
        ctx,
        ["admission", "controllers", "external_secrets"],
        "admission.controllers.external_secrets is an account of the install's own namespace",
      );
    }
    // A destination named but not configured is a run nobody hears of while the console says it posted: refused at
    // boot.
    const seen = new Set<string>();
    for (const d of c.notify.destinations) {
      if (seen.has(d)) addIssue(ctx, ["notify", "destinations"], `notify.destinations lists ${d} twice`);
      seen.add(d);
      if (d === "slack") addIssue(ctx, ["notify", "destinations"], RETIRED_SLACK_SENTENCE);
      if (d === "email") {
        addIssue(
          ctx,
          ["notify", "destinations"],
          "email is not a push destination this build can deliver: the destination is wired on the notify boundary, but no deployed principal may publish to the pager topic and the scanner's role is read-only. Subscribe an endpoint to the hub's pager topic instead (the install guide on the website, what your AWS account needs)",
        );
      }
    }
    for (const issue of consoleConfigIssues(c.console, c.state.bucket)) addIssue(ctx, issue.path, issue.message);
  });
export type WardenConfig = z.infer<typeof WardenConfig>;

export const WIRING_KEYS: readonly string[] = Object.freeze([
  // Identity of the install and where it reads.
  "instance_id",
  "namespace",
  "aws.enabled",
  "partition",
  "identity.mode",
  "accounts",
  "org.mode",
  "spoke_role_name",
  "regions",
  "used_regions",
  "cloudtrail.source",
  "cloudtrail.log_group_arn",
  "cloudtrail.lookup_seconds_per_scope",
  "cloudtrail.trail_bucket_region",
  "cloudtrail.trail_stream.max_gb_scanned_per_hour",
  "flowlogs.regions",
  "flowlogs.buckets",
  "flowlogs.window_hours",
  "flowlogs.max_gb_scanned_per_run",
  "flowlogs.workgroup",
  "flowlogs.database",
  "flowlogs.table",
  "kubernetes.enabled",
  "kubernetes.remote_eks_arns",
  "kubernetes.remote_eks_receipts",
  "kubernetes.security_relevant_crd_groups",
  "kubernetes.clusters",
  "kubernetes.eks_audit.enabled",
  "kubernetes.eks_audit.window_hours",
  "kubernetes.eks_audit.max_gb_scanned_per_run",
  "kubernetes.eks_audit.max_gb_scanned_per_hour",
  "kubernetes.eks_audit.streams",
  // The run profile this ConfigMap drives (one ConfigMap per profile).
  "scan.profile",
  "workload.dedicated_node",
  "network.vpc_endpoints",
  "network.proxied_home_hosts",
  "network.egress_regions",
  "state.bucket",
  "state.retention_days",
  "ledger.log_group",
  "authority.generation",
  // Where a digest goes and the names it links to.
  "notify.destinations",
  "sink.url",
  "digest.companion_profiles",
  "digest.analyst_role_name",
  // The model's release ceilings, enforced by the sink.
  "llm.max_call_usd",
  "llm.max_calls_per_run",
  "llm.chat.max_calls_per_day",
  "llm.chat.spend_cap_day_usd",
  "llm.chat.max_calls_per_actor_day",
  "admission.managers",
  "admission.manager_groups",
  "admission.controllers.external_secrets",
  "secret.source",
  // The console's edge, from the edge stack's outputs.
  "console.enabled",
  "console.hostname",
  "console.signing_hostname",
  "console.session_hours",
  "console.provider",
  "console.edge.alb_arn",
  "console.edge.user_pool_id",
  "console.edge.client_id",
  "console.edge.cognito_domain",
  "console.edge.zone",
  "console.edge.zone_name_servers",
  "console.edge.edge_subnet_cidrs",
  "console.edge.setup_secret_name",
  "console.edge.tg_console_arn",
  "console.edge.tg_signer_arn",
]);

export const AssetClassRule = z
  .strictObject({
    match: z.strictObject({ arn_pattern: ArnPattern.optional(), tag: TagMatch.optional() }),
    class: AssetClass.exclude(["none"]),
  })
  .check((ctx) => {
    if (ctx.value.match.arn_pattern === undefined && ctx.value.match.tag === undefined) {
      addIssue(ctx, ["match"], "an asset class rule matches by arn_pattern or tag");
    }
  });
export type AssetClassRule = z.infer<typeof AssetClassRule>;

export const CognitoPool = z.strictObject({
  // Defaults to the BASELINE observation, frozen.
  self_signup: z.boolean().optional(),
  auth_flows: z.array(z.string().regex(/^ALLOW_[A-Z_]+$/, "expected an ExplicitAuthFlows value")).default([]),
  tier_min: z.enum(["LITE", "ESSENTIALS", "PLUS"]).optional(),
});
export type CognitoPool = z.infer<typeof CognitoPool>;

// The V-016 revocation set; auto-derived revocations always apply on top.
export const RevocationKind = z.enum([
  "access_key",
  "user",
  "role",
  "access_entry",
  "login_profile",
  "kms_key",
  "session",
]);
export const Revocation = z.strictObject({
  kind: RevocationKind,
  id: ResourceRef,
  revoked_at: IsoDateTime,
});
export type Revocation = z.infer<typeof Revocation>;
// A revocations[] entry keyed as the normaliser keys its identity, so V-016 joins it to later events.
export const RevocationKeyed = z.strictObject({
  h: KeyedHash,
  kind: RevocationKind,
  revoked_at: IsoDateTime,
});
export type RevocationKeyed = z.infer<typeof RevocationKeyed>;

export const DetectorPack = z.enum(["core", "crypto"]);
export const MinSeverity = z.enum(["medium", "high", "critical"]);
export type MinSeverity = z.infer<typeof MinSeverity>;
export const ConfigMapValues = z.enum(["scan-values", "names-only", "off"]);
// GuardDuty add-ons are priced per resource; `ignore` keeps an estate's choice to drop them out of the digest. The
// detector and EKS audit-log delivery are never optional.
export const GuardDutyOptionalProtections = z.enum(["report", "ignore"]);

// What the product exposes and what leaves for another sink: every key defaults to off; the kernel's rows are never
// looser.
const uniqueList = <T extends z.ZodType>(item: T, max: number) =>
  z
    .array(item)
    .max(max)
    .refine((v) => new Set(v).size === v.length, "no item twice");
export const ObsFamily = z.enum(["detail", "estate", "defend"]);
export const ObsSloId = z.enum(["completeness", "cadence", "freshness", "coverage", "duration", "witness", "delivery"]);
export const ExportTarget = z.strictObject({
  id: z.string().regex(/^x-(?:0[1-9]|1[0-6])$/),
  sink: z.enum(["files", "securityhub", "eventbridge"]),
  formats: uniqueList(z.enum(["ocsf", "asff", "csv", "jsonl"]), 4).min(1),
  content: uniqueList(z.enum(["findings", "transitions", "runs", "health", "defend"]), 5).min(1),
  min_severity: z.enum(["info", "low", "medium", "high", "critical"]),
  text_mode: z.enum(["ids_only", "escaped"]),
});
export type ExportTarget = z.infer<typeof ExportTarget>;
const ObservePolicy = z.strictObject({
  endpoint: z
    .strictObject({ families: uniqueList(ObsFamily, 3).default([]), health_json: z.boolean().default(false) })
    .prefault({}),
  labels: z
    .strictObject({
      scope: z.enum(["none", "account", "account_region"]).default("none"),
      rules: z.boolean().default(false),
      orders: z.boolean().default(false),
    })
    .prefault({}),
  emf: z.enum(["off", "summary", "detailed"]).default("off"),
  otlp: z
    .strictObject({
      signals: uniqueList(z.enum(["metrics", "traces", "logs"]), 3).default([]),
      endpoint_sha256: z
        .string()
        .regex(/^[0-9a-f]{64}$/)
        .nullable()
        .default(null),
    })
    .refine((v) => v.signals.length === 0 || v.endpoint_sha256 !== null, "signals flow only to a named collector")
    .prefault({}),
  log_level: z.enum(["info", "debug"]).default("info"),
  // Permille; an absent SLO keeps the release's target.
  slo: z.partialRecord(ObsSloId, z.number().int().min(1).max(999)).default({}),
  unit_prices: z
    .array(
      z.strictObject({
        unit: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
        usd_micros: z.number().int().min(0).max(1_000_000_000_000),
        dated: z.iso.date(),
      }),
    )
    .max(32)
    .refine((v) => new Set(v.map((p) => p.unit)).size === v.length, "one price per unit")
    .default([]),
});
export const ExportPolicy = z.strictObject({
  targets: z
    .array(ExportTarget)
    .max(16)
    .refine((v) => new Set(v.map((t) => t.id)).size === v.length, "one target per id")
    .default([]),
});

// Each is a policy row whose checks are never looser than these; the defaults are the kernel's
// (src/authority/kernel/data/defaults.json).
function scopeOf<T extends z.ZodType<string>>(
  field: string,
  item: T,
  max: number,
  modes: readonly [string, ...string[]],
) {
  return z.strictObject({ mode: z.enum(modes), [field]: z.array(item).max(max) }).check((ctx) => {
    const v = ctx.value as Record<string, unknown>;
    const n = (v[field] as unknown[]).length;
    if (v.mode === "all" && n > 0) addIssue(ctx, [field], "all names nothing");
    if (v.mode === "only" && n === 0) addIssue(ctx, [field], "only needs at least one");
  });
}
const EksClusterArn = z
  .string()
  .max(256)
  .regex(/^arn:aws(?:-[a-z]+)*:eks:[a-z]{2}(?:-[a-z]+)+-[0-9]:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/);
const ApiGroup = z
  .string()
  .max(253)
  .regex(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/);
const ScopePolicy = z
  .strictObject({
    accounts: scopeOf("accounts", AccountId, 1000, ["all", "only", "except"]).default({ mode: "all", accounts: [] }),
    regions: scopeOf("regions", Region, 64, ["all", "only"]).default({ mode: "all", regions: [] }),
    clusters: scopeOf("clusters", EksClusterArn, 200, ["all", "only", "except"]).default({
      mode: "all",
      clusters: [],
    }),
  })
  .prefault({});
const SensorsPolicy = z
  .strictObject({
    flowlogs: z
      .strictObject({
        on: z.boolean(),
        regions: z.array(Region).max(64),
        max_gb_per_run: z.number().int().min(1).max(500),
      })
      .default({ on: false, regions: [], max_gb_per_run: 20 }),
    eks_audit_gb_per_run: z.number().int().min(1).max(200).default(32),
  })
  .prefault({});
const ScanPolicy = z
  .strictObject({
    interval_seconds: z.number().int().min(3600).max(86_400).default(86_400),
    anchor_utc: z
      .string()
      .regex(/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/)
      .default("06:00"),
    manual_min_gap_seconds: z.number().int().min(600).max(86_400).default(1800),
    manual_max_per_day: z.number().int().min(1).max(24).default(6),
    paused: z.strictObject({ until: IsoDateTime }).nullable().default(null),
  })
  .prefault({});
const BudgetPolicy = z
  .strictObject({
    api_calls_per_account: z.number().int().min(5000).max(200_000).default(25_000),
    region_concurrency: z.number().int().min(1).max(16).default(4),
    // MiB.
    bytes_per_collector: z.number().int().min(16).max(1024).default(200),
    insights_gb_per_run: z.number().int().min(1).max(200).default(20),
  })
  .prefault({});
const AGENT_ROLES = ["lead", "triage", "hunt", "refuter"] as const;
const AgentsPolicy = z
  .strictObject({
    // Role to model id, or `off`; the kernel holds each to the release's allow list for its role.
    models: z.partialRecord(z.enum(AGENT_ROLES), z.string().max(128).regex(/^\S+$/)).default({}),
    allow_global_profile: z.boolean().default(false),
    // US cents a day.
    budget: z
      .strictObject({
        day_usd: z.number().int().min(0).max(50_000).default(1500),
        attack_reserve_usd: z.number().int().min(0).max(50_000).default(3000),
        chat_day_usd: z.number().int().min(0).max(50_000).default(300),
      })
      .prefault({}),
    max_cases: z.number().int().min(1).max(12).default(6),
    max_gb_scanned_day: z.number().int().min(1).max(50).default(5),
    proposals: z
      .array(z.enum(["suppress", "harden", "lead"]))
      .max(3)
      .default(["suppress", "harden", "lead"]),
  })
  .prefault({});

/** Kernel row intel.advisories.fetch. */
export const ADVISORIES_FETCH_MODES = ["live", "hourly", "daily", "on_request"] as const;
export const AdvisoriesFetchMode = z.enum(ADVISORIES_FETCH_MODES);
export type AdvisoriesFetchMode = z.infer<typeof AdvisoriesFetchMode>;

export const PolicyFile = z
  .strictObject({
    rules: z
      .strictObject({
        packs: z.array(Pack).min(1).default(["core"]),
        // Shadow mode: a rule new to this install counts for this many days before it may post.
        shadow_days: z.number().int().min(1).max(90).default(7),
        // Share of reviewed rows that must have stood for a shadow rule to post or a posting rule to keep posting,
        // measured after this many reviews.
        precision_bar: z.number().min(0).max(1).default(0.95),
        min_reviews: z.number().int().min(1).max(100).default(3),
        // Pins a rule's status either way, an operator's decision over the ledger's; never a meta rule.
        status: z.record(RuleId, z.enum(["live", "shadow"])).default({}),
        // Customer rules: the signed WDC1 body with its entry severity and preview hash.
        custom: z
          .record(
            z.string().regex(/^CR-[0-9]{3}$/),
            z.strictObject({
              version: z.number().int().min(1).max(1_000_000),
              status: z.enum(["shadow", "live"]),
              severity: z.enum(["info", "low", "medium", "high"]),
              body_sha256: z.string().regex(/^[0-9a-f]{64}$/),
              body: z.string().min(1).max(8192),
              preview_sha256: z.string().regex(/^[0-9a-f]{64}$/),
            }),
          )
          .default({}),
        // The adopted vendor rule pack, by serial and hash, or none.
        vendor_pack: z
          .strictObject({
            serial: z.number().int().min(1).max(1_000_000_000),
            sha256: z.string().regex(/^[0-9a-f]{64}$/),
          })
          .nullable()
          .default(null),
      })
      .prefault({}),
    digest: z
      .strictObject({
        min_severity: MinSeverity.default("high"),
        timezone: z
          .string()
          .max(64)
          .regex(/^(?:UTC|[A-Z][A-Za-z_]+(?:\/[A-Z][A-Za-z0-9_+-]+){1,2})$/)
          .default("Etc/UTC"),
        board_weekday: z.enum(["mon", "tue", "wed", "thu", "fri", "sat", "sun"]).default("mon"),
        max_items: z.number().int().min(1).max(20).default(5),
        critical_reminder_days: z.number().int().min(1).max(30).default(7),
        high_reminder_days: z.number().int().min(1).max(90).default(30),
        quiet_posts: z.boolean().default(false),
        dashboard: z.boolean().default(true),
      })
      .prefault({}),
    // Whether a vulnerability notice names the advisory; off keeps ids behind the console link.
    notify: z.strictObject({ vuln_ids: z.boolean().default(false) }).prefault({}),
    llm: z.strictObject({ enabled: z.boolean().default(true) }).prefault({}),
    // how old an AMI in use, or a running image with fixable high matches, may be before V-048 says so.
    vulns: z
      .strictObject({
        ami_max_age_days: z.number().int().min(30).max(3650).default(180),
        image_max_age_days: z.number().int().min(30).max(3650).default(180),
      })
      .prefault({}),
    // `live` is every 15 minutes.
    intel: z
      .strictObject({
        advisories: z
          .strictObject({
            fetch: AdvisoriesFetchMode.default("live"),
            // The optional SBOM export, and the Inspector administrator account when not the hub ("" is the hub).
            sbom_export: z.boolean().default(false),
            sbom_admin_account: z
              .string()
              .regex(/^([0-9]{12})?$/)
              .default(""),
          })
          .prefault({}),
      })
      .prefault({}),
    kubernetes: z
      .strictObject({
        configmap_values: ConfigMapValues.default("scan-values"),
        crd_groups: z.array(ApiGroup).max(64).default([]),
      })
      .prefault({}),
    guardduty: z
      .strictObject({
        optional_protections: GuardDutyOptionalProtections.default("report"),
        empty_region_exceptions: z
          .array(
            z
              .string()
              .regex(/^\d{12}:[a-z]{2}(-[a-z]+)+-[0-9]$/)
              .max(48),
          )
          .max(64)
          .default([]),
      })
      .prefault({}),
    // Standing rules for anyone fixing a finding, quoted atop every agent fix brief (render/agent-prompt.ts); never
    // sent to the chat channel.
    agent: z
      .strictObject({
        standing_rules: z
          .array(
            z
              .string()
              .min(1)
              .max(300)
              .regex(/^[^<>`\r\n]+$/, "one plain sentence: no markup, no backticks, no line breaks"),
          )
          .max(20)
          .default([]),
      })
      .prefault({}),
    detectors: z.strictObject({ packs: z.array(DetectorPack).min(1).default(["core"]) }).prefault({}),
    assets: z
      .strictObject({
        classes: z.array(AssetClassRule).default([]),
        sensitive_buckets: z.array(BucketName).default([]),
        public_by_design: z.array(ResourceRef).default([]),
        // APIs that sign or send transactions: execute-api:Invoke on one ranks as funds. Raises, never lowers.
        signing_apis: z.array(ExecuteApiArn).default([]),
        // The decoys: watched by salted hash, never by name. Nothing registered until a keeper signs a set.
        embers: EmberRegistry.nullable().default(null),
      })
      .prefault({}),
    network: z.strictObject({ org_egress_cidrs: z.array(z.union([z.cidrv4(), z.cidrv6()])).default([]) }).prefault({}),
    cognito: z.strictObject({ pools: z.record(CognitoPoolId, CognitoPool).default({}) }).prefault({}),
    revocations: z.array(Revocation).default([]),
    dns: z.strictObject({ providers: z.array(z.string()).max(0, "dns.providers is phase 3").default([]) }).prefault({}),
    observe: ObservePolicy.prefault({}),
    export: ExportPolicy.prefault({}),
    scope: ScopePolicy,
    sensors: SensorsPolicy,
    scan: ScanPolicy,
    budget: BudgetPolicy,
    agents: AgentsPolicy,
  })
  .check((ctx) => {
    if (!ctx.value.rules.packs.includes("core")) addIssue(ctx, ["rules", "packs"], "core is always enabled");
    if (!ctx.value.detectors.packs.includes("core")) addIssue(ctx, ["detectors", "packs"], "core is always enabled");
  });
export type PolicyFile = z.infer<typeof PolicyFile>;

export const KnownExternalAccount = z.strictObject({
  id: AccountId,
  // Reviewer-facing; never rendered.
  reason: z.string().min(1).max(200),
  expires: z.union([IsoDate, IsoDateTime]),
});
export type KnownExternalAccount = z.infer<typeof KnownExternalAccount>;

export const WeakImdsAsg = z.strictObject({
  asg_or_lt_tag: TagMatch,
  max_count: NonNegInt,
});
export type WeakImdsAsg = z.infer<typeof WeakImdsAsg>;

export const CdnProvider = z.enum(["cloudflare", "cloudfront", "fastly", "none"]);

// allowlists.dormant_by_design (V-041): a role or user kept idle on purpose, and how long the owner's word stands.
export const DORMANT_BY_DESIGN_MAX_DAYS = 90;
// A review date is the reviewer's calendar day; UTC+14 is furthest ahead, so a day counts once it has begun anywhere.
export const REVIEW_DAY_AHEAD_MS = 14 * 3600 * 1000;
const DAY_MS = 24 * 3600 * 1000;

export const DormantByDesignKind = z.enum(["break_glass", "org_access", "bootstrap", "warden"]);
export type DormantByDesignKind = z.infer<typeof DormantByDesignKind>;

// One identity, named exactly: no wildcard anywhere, the account included, because a pattern would lower a severity for
// identities nobody reviewed, including one an attacker creates to match.
const IAM_PATH = String.raw`(?:[\x21-\x7E]{1,510}\/)?`;
const IAM_NAME = "[A-Za-z0-9+=,.@_-]{1,64}";
const DORMANT_ARN_RE = new RegExp(String.raw`^arn:aws:iam::[0-9]{12}:(?:role|user)\/${IAM_PATH}${IAM_NAME}$`);
// Refused in each list's own words, so the loader's message names the entry to fix.
const identityArn = (list: string) =>
  z.string().check((ctx) => {
    if (/[*?]/.test(ctx.value)) addIssue(ctx, [], `${list}: the ARN must be exact, no * or ?`);
    else if (!DORMANT_ARN_RE.test(ctx.value)) addIssue(ctx, [], `${list}: expected an IAM role or user ARN`);
  });
const DormantByDesignArn = identityArn("dormant_by_design");

// `expires` is at most DORMANT_BY_DESIGN_MAX_DAYS after `reviewed`: then the owner reviews again or the entry lapses
// and the finding returns to full severity.
function reviewWindow(
  ctx: z.core.ParsePayload<unknown>,
  reviewed: string,
  expires: string,
  list = "dormant_by_design",
): void {
  const span = Date.parse(expires) - Date.parse(reviewed);
  if (span <= 0) addIssue(ctx, ["expires"], `${list}: expires must follow reviewed`);
  else if (span > DORMANT_BY_DESIGN_MAX_DAYS * DAY_MS)
    addIssue(ctx, ["expires"], `${list}: expires at most ${DORMANT_BY_DESIGN_MAX_DAYS} days after reviewed`);
}

export const DormantByDesignEntry = z
  .strictObject({
    arn: DormantByDesignArn,
    kind: DormantByDesignKind,
    owner: Token,
    // Reviewer-facing; never rendered.
    reason: z.string().min(1).max(200),
    reviewed: IsoDate,
    expires: IsoDate,
  })
  .check((ctx) => reviewWindow(ctx, ctx.value.reviewed, ctx.value.expires));
export type DormantByDesignEntry = z.infer<typeof DormantByDesignEntry>;

// As a rule reads it (PolicyView.dormant_by_design_h): the ARN keyed like the evidence, lapsed entries kept so a
// finding can say so.
export const DormantByDesignKeyed = z
  .strictObject({
    h: KeyedHash,
    kind: DormantByDesignKind,
    reviewed: IsoDate,
    expires: IsoDate,
  })
  .check((ctx) => reviewWindow(ctx, ctx.value.reviewed, ctx.value.expires));
export type DormantByDesignKeyed = z.infer<typeof DormantByDesignKeyed>;

// allowlists.cluster_admins (V-012): a named human whose standing cluster admin (an access entry with
// AmazonEKSClusterAdminPolicy or system:masters, or an aws-auth mapping to system:masters) is known and reviewed.
export const ClusterAdminEntry = z
  .strictObject({
    arn: identityArn("cluster_admins"),
    owner: Token,
    // Reviewer-facing; never rendered.
    reason: z.string().min(1).max(200),
    reviewed: IsoDate,
    expires: IsoDate,
  })
  .check((ctx) => reviewWindow(ctx, ctx.value.reviewed, ctx.value.expires, "cluster_admins"));
export type ClusterAdminEntry = z.infer<typeof ClusterAdminEntry>;

export const ClusterAdminKeyed = z
  .strictObject({
    h: KeyedHash,
    reviewed: IsoDate,
    expires: IsoDate,
  })
  .check((ctx) => reviewWindow(ctx, ctx.value.reviewed, ctx.value.expires, "cluster_admins"));
export type ClusterAdminKeyed = z.infer<typeof ClusterAdminKeyed>;

// allowlists.intentionally_public_buckets as a rule joins it (V-015): keyed(bucket name), the bucket record's stable id.
export const IntentionallyPublicKeyed = z.strictObject({ h: KeyedHash });
export type IntentionallyPublicKeyed = z.infer<typeof IntentionallyPublicKeyed>;

// One entry per ARN: two in a reviewed file or one overlay would leave the loader to pick which review stands.
function onceEach(
  ctx: z.core.ParsePayload<unknown>,
  path: PropertyKey[],
  entries: readonly { arn: string }[],
  list = "dormant_by_design",
) {
  const seen = new Set<string>();
  for (const [i, e] of entries.entries()) {
    if (seen.has(e.arn)) addIssue(ctx, [...path, i, "arn"], `${list} lists one identity twice`);
    seen.add(e.arn);
  }
}

// allowlists.*. Allowlists lower, never exempt.
export const Allowlists = z.strictObject({
  deployer_principals: z.array(DeployerPrincipal).default([]),
  known_external_accounts: z.array(KnownExternalAccount).default([]),
  intentionally_public_buckets: z.array(BucketName).default([]),
  weak_imds_asgs: z.array(WeakImdsAsg).default([]),
  // Empty = the org's ECR accounts, derived at run time.
  image_registries: z.array(RegistryHost).default([]),
  // Once merged, a git entry and a console overlay renewing it may name one identity twice; one file may not.
  dormant_by_design: z.array(DormantByDesignEntry).default([]),
  cluster_admins: z.array(ClusterAdminEntry).default([]),
  cdn_provider: CdnProvider.default("none"),
});
export type Allowlists = z.infer<typeof Allowlists>;

export const AllowlistsFile = z.strictObject({ allowlists: Allowlists.prefault({}) }).check((ctx) => {
  onceEach(ctx, ["allowlists", "dormant_by_design"], ctx.value.allowlists.dormant_by_design);
  onceEach(ctx, ["allowlists", "cluster_admins"], ctx.value.allowlists.cluster_admins, "cluster_admins");
});
export type AllowlistsFile = z.infer<typeof AllowlistsFile>;

// Allowlist keys a console decision may append to; an overlay never removes an entry or touches cdn_provider, policy.*,
// llm.* or state.*.
export const PolicyOverlay = z
  .strictObject({
    deployer_principals: z.array(DeployerPrincipal).min(1).max(50).optional(),
    known_external_accounts: z.array(KnownExternalAccount).min(1).max(50).optional(),
    intentionally_public_buckets: z.array(BucketName).min(1).max(50).optional(),
    weak_imds_asgs: z.array(WeakImdsAsg).min(1).max(50).optional(),
    image_registries: z.array(RegistryHost).min(1).max(50).optional(),
    dormant_by_design: z.array(DormantByDesignEntry).min(1).max(50).optional(),
    cluster_admins: z.array(ClusterAdminEntry).min(1).max(50).optional(),
  })
  .check((ctx) => {
    if (Object.keys(ctx.value).length === 0) addIssue(ctx, [], "an overlay adds to at least one allowlist");
    onceEach(ctx, ["dormant_by_design"], ctx.value.dormant_by_design ?? []);
    onceEach(ctx, ["cluster_admins"], ctx.value.cluster_admins ?? [], "cluster_admins");
  });
export type PolicyOverlay = z.infer<typeof PolicyOverlay>;

// The operators file: who may open the console and whose passkeys may sign a decision.
export const WebAuthnAlgId = z.union([z.literal(-7), z.literal(-8), z.literal(-257)]);
export const OperatorCredential = z.strictObject({
  id: z.string().regex(/^[A-Za-z0-9_-]{16,1024}$/, "expected a base64url credential id"),
  alg: WebAuthnAlgId,
  public_key: z
    .string()
    .min(60)
    .max(1400)
    .regex(/^[A-Za-z0-9+/]+={0,2}$/, "expected base64 SubjectPublicKeyInfo"),
  label: z
    .string()
    .regex(/^[^\p{Cc}\p{Cf}<>]{1,40}$/u, "one short line")
    .optional(),
  added: z.union([IsoDate, IsoDateTime]),
});
export type OperatorCredential = z.infer<typeof OperatorCredential>;
// The longest lists a pull request may write (StrictOperatorsFile); the loader reads a longer one whole and names it,
// and the signer refuses a link offering more than `passkeys`.
export { OPERATOR_LIMITS };
export const Operator = z.strictObject({
  email: Email,
  credentials: z.array(OperatorCredential).max(OPERATOR_LIMITS.passkeys).default([]),
});
export type Operator = z.infer<typeof Operator>;

// Null for anything but P-256 ECDSA (-7), Ed25519 (-8) or RSA >= 2048 bits (-257), checked against the registered
// algorithm: a weaker key never verifies, so it counts toward no quorum.
const MIN_RSA_BITS = 2048;
export function publicKeyFor(credential: Pick<OperatorCredential, "alg" | "public_key">): KeyObject | null {
  let key: KeyObject;
  try {
    key = createPublicKey({ key: Buffer.from(credential.public_key, "base64"), format: "der", type: "spki" });
  } catch {
    return null;
  }
  const details = key.asymmetricKeyDetails;
  if (credential.alg === -7) return key.asymmetricKeyType === "ec" && details?.namedCurve === "prime256v1" ? key : null;
  if (credential.alg === -8) return key.asymmetricKeyType === "ed25519" ? key : null;
  return key.asymmetricKeyType === "rsa" && (details?.modulusLength ?? 0) >= MIN_RSA_BITS ? key : null;
}

// `approvals`: how many distinct operators must sign a decision of each kind before the scanner applies it.
export const APPROVAL_KINDS = ["critical_suppress", "accept_class", "overlay"] as const;
export type ApprovalKind = (typeof APPROVAL_KINDS)[number];
export const MAX_APPROVALS = 4;
const Quorum = z
  .number("expected a whole number of operators from 1 to 4")
  .int("expected a whole number of operators from 1 to 4")
  .min(1, "a quorum is at least 1, the operator who decides")
  .max(MAX_APPROVALS, `a quorum is at most ${MAX_APPROVALS} operators`);
export const ApprovalQuorum = z.strictObject({
  critical_suppress: Quorum.default(1),
  accept_class: Quorum.default(1),
  overlay: Quorum.default(1),
});
export type ApprovalQuorum = z.infer<typeof ApprovalQuorum>;
export const SOLO_APPROVALS: Readonly<ApprovalQuorum> = { critical_suppress: 1, accept_class: 1, overlay: 1 };

// Only a quorum the schema accepts: one outside 1 to 4 already has its own issue.
function inQuorumRange(q: number): boolean {
  return Number.isInteger(q) && q >= 1 && q <= MAX_APPROVALS;
}

// Parsed SPKI, so two encodings of one key compare equal; the raw text when it does not parse.
function spkiOf(publicKey: string): string {
  try {
    return createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" })
      .export({ type: "spki", format: "der" })
      .toString("base64");
  } catch {
    return publicKey;
  }
}

// What wardensec-policy-check holds a pull request to: structure, OPERATOR_LIMITS, each person and passkey once, and
// no overlay quorum below critical_suppress.
export const StrictOperatorsFile = z
  .strictObject({
    viewers: z.array(Email).max(OPERATOR_LIMITS.viewers).default([]),
    operators: z.array(Operator).max(OPERATOR_LIMITS.operators).default([]),
    // Who may administer Warden itself: a subset of `operators`, because every admin act is proved by a passkey and
    // only an operator holds one.
    admins: z.array(Email).max(OPERATOR_LIMITS.operators).default([]),
    approvals: ApprovalQuorum.prefault({}),
  })
  .check((ctx) => {
    // An overlay lowers a finding one step, to where suppressing it takes a single signature, so an overlay quorum
    // below critical_suppress would let that many operators silence a CRITICAL in two decisions.
    const { critical_suppress: critical, overlay } = ctx.value.approvals;
    if (inQuorumRange(critical) && inQuorumRange(overlay) && overlay < critical) {
      addIssue(
        ctx,
        ["approvals", "overlay"],
        `approvals.overlay is ${overlay} but approvals.critical_suppress is ${critical}, so ${overlay} ${overlay === 1 ? "operator" : "operators"} could silence a CRITICAL finding by lowering it one step with an overlay and suppressing it below CRITICAL: raise approvals.overlay to ${critical}, or lower approvals.critical_suppress to ${overlay}`,
      );
    }
    const people = new Set<string>();
    const keys = new Set<string>();
    for (const e of [...ctx.value.viewers, ...ctx.value.operators.map((o) => o.email)]) {
      if (people.has(e)) addIssue(ctx, [], `${e} is listed twice`);
      people.add(e);
    }
    // An admin who is not an operator could reach an admin route and sign nothing, since every admin act needs a
    // passkey this file lists.
    const operatorEmails = new Set(ctx.value.operators.map((o) => o.email));
    const admins = new Set<string>();
    for (const [i, e] of ctx.value.admins.entries()) {
      if (admins.has(e)) addIssue(ctx, ["admins", i], `${e} is listed twice`);
      admins.add(e);
      if (!operatorEmails.has(e)) {
        addIssue(ctx, ["admins", i], `${e} is an admin but not an operator: every admin act is signed by a passkey`);
      }
    }
    // One authenticator is one person: the same public key under two e-mails would let one device count as two
    // operators.
    const publicKeys = new Map<string, string>();
    for (const o of ctx.value.operators) {
      for (const k of o.credentials) {
        if (keys.has(k.id)) addIssue(ctx, [], `credential ${k.id.slice(0, 12)}… is listed twice`);
        keys.add(k.id);
        const spki = spkiOf(k.public_key);
        const owner = publicKeys.get(spki);
        if (owner !== undefined && owner !== o.email)
          addIssue(ctx, [], `one public key is listed under ${owner} and ${o.email}`);
        if (owner !== undefined && owner === o.email)
          addIssue(ctx, [], `one public key is listed twice under ${o.email}`);
        publicKeys.set(spki, o.email);
      }
    }
  });
type StrictOperators = z.infer<typeof StrictOperatorsFile>;

// As the scanner and console load it: StrictOperatorsFile without its limits. A strictly valid file reads as parsed; a
// merged one never asks fewer signatures or drops a passkey.
export type OperatorsFile = StrictOperators;
export const OperatorsFile = z
  .strictObject({
    viewers: z.array(Email).default([]),
    operators: z
      .array(z.strictObject({ email: Email, credentials: z.array(OperatorCredential).default([]) }))
      .default([]),
    admins: z.array(Email).default([]),
    approvals: ApprovalQuorum.prefault({}),
  })
  .transform((file, ctx): OperatorsFile => {
    const { value, refusals } = readOperators(file);
    for (const message of refusals) ctx.addIssue({ code: "custom", message, input: file, path: [] });
    return refusals.length === 0 ? value : z.NEVER;
  });

function readOperators(file: StrictOperators): { value: OperatorsFile; refusals: string[] } {
  const refusals: string[] = [];

  // One entry per person.
  const entries = new Map<string, Operator>();
  for (const o of file.operators) {
    const entry = entries.get(o.email);
    if (entry === undefined) entries.set(o.email, { email: o.email, credentials: [...o.credentials] });
    else entry.credentials.push(...o.credentials);
  }
  const viewers: string[] = [];
  const seen = new Set<string>();
  for (const v of file.viewers) {
    if (entries.has(v) || seen.has(v)) continue;
    seen.add(v);
    viewers.push(v);
  }

  // Every passkey once. A copy under the same operator reads once; a credential id or key under two people, or one id
  // with two keys, is refused: no reading stops one device counting twice without dropping a passkey.
  const byId = new Map<string, { email: string; alg: number; spki: string }>();
  const byKey = new Map<string, string>();
  const operators: Operator[] = [];
  for (const o of entries.values()) {
    const credentials: OperatorCredential[] = [];
    for (const k of o.credentials) {
      const spki = spkiOf(k.public_key);
      const id = byId.get(k.id);
      const holder = byKey.get(spki);
      if (id !== undefined && id.email !== o.email) {
        refusals.push(`credential ${k.id.slice(0, 12)}… is listed under ${id.email} and ${o.email}`);
      } else if (holder !== undefined && holder !== o.email) {
        refusals.push(`one public key is listed under ${holder} and ${o.email}`);
      } else if (id !== undefined && (id.alg !== k.alg || id.spki !== spki)) {
        refusals.push(`credential ${k.id.slice(0, 12)}… is listed twice under ${o.email} with different keys`);
      } else if (id === undefined) {
        byId.set(k.id, { email: o.email, alg: k.alg, spki });
        byKey.set(spki, o.email);
        credentials.push(k);
      }
    }
    operators.push({ email: o.email, credentials });
  }

  // Kept from StrictOperatorsFile: an overlay takes at least critical_suppress operators.
  const approvals = { ...file.approvals };
  if (approvals.overlay < approvals.critical_suppress) approvals.overlay = approvals.critical_suppress;
  // An admin must be an operator: a file naming an admin who is not one is read as not naming that admin.
  const named = new Set(file.admins);
  const admins = [...named].filter((e) => operators.some((o) => o.email === e));
  return { value: { viewers, operators, admins, approvals }, refusals };
}

// Read in place of a missing operators file: nobody may decide.
export const NO_OPERATORS: OperatorsFile = {
  viewers: [],
  operators: [],
  admins: [],
  approvals: { ...SOLO_APPROVALS },
};

// The operators who can actually sign a decision.
export function signerCount(o: Pick<OperatorsFile, "operators">): number {
  return o.operators.filter(
    (op) => op.credentials.length <= OPERATOR_LIMITS.passkeys && op.credentials.some((c) => publicKeyFor(c) !== null),
  ).length;
}

// Secret files. Values are never logged; log.ts redacts these names at any depth.
const HmacKeyB64 = z.base64().refine((s) => Buffer.from(s, "base64").length >= 32, "must decode to at least 32 bytes");

export const ScannerSecrets = z.strictObject({
  external_id: z.uuidv4().optional(),
  fingerprint_hmac_key: HmacKeyB64,
  fingerprint_hmac_key_prev: HmacKeyB64.optional(),
});
export type ScannerSecrets = z.infer<typeof ScannerSecrets>;

export function decodeHmacKey(b64: string): Uint8Array {
  return Buffer.from(b64, "base64");
}

// models.lock version 3: one model per role, every call through Bedrock Converse in the customer's account.
export const ModelRole = z.enum(["lead", "triage", "hunt", "refuter"]);
export type ModelRole = z.infer<typeof ModelRole>;
export const DRAFTING_ROLES = ["lead", "triage", "hunt"] as const satisfies readonly ModelRole[];

export const ModelMaker = z.enum(MODEL_MAKERS);
export type ModelMaker = z.infer<typeof ModelMaker>;

export { GEO_PROFILE_PREFIXES, makerOf };

// A Bedrock model id or geographic inference-profile id, as Converse takes it in its path (src/awslite/svc/bedrock-runtime.ts).
export const BedrockModelId = z
  .string()
  .regex(
    /^[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62}){1,2}(:[a-z0-9-]{1,63}){0,2}$/,
    "expected a Bedrock model id",
  );
export type BedrockModelId = z.infer<typeof BedrockModelId>;

const roleFields = {
  allow: z.array(BedrockModelId).min(1).max(8),
  max_in: PosInt,
  max_out: PosInt,
};
const DraftingClass = z.enum(["opus", "sonnet", "haiku"]);
export const DraftingRole = z.strictObject({
  maker: z.literal("anthropic"),
  class: DraftingClass,
  ...roleFields,
  escalate_to: z.literal("lead").optional(),
});
export type DraftingRole = z.infer<typeof DraftingRole>;
export const RefuterRole = z.strictObject({ maker: z.literal("not:anthropic"), ...roleFields });
export type RefuterRole = z.infer<typeof RefuterRole>;
// The Proof swarm's attack agents (src/proof/runner/swarm.ts). Not a ModelRole: no Watch agent job can name it, and
// nothing it answers is trusted; code scores what the attackers reached.
export const AttackerRole = z.strictObject({ maker: z.literal("anthropic"), class: DraftingClass, ...roleFields });
export type AttackerRole = z.infer<typeof AttackerRole>;

const RegionId = z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]$/, "expected a region");
// How Bedrock serves each allowed model (src/model/bedrock-serving.ts): bare-id on-demand regions, each geographic
// profile's destinations by source region, and the global profile.
export const ModelServing = z.record(
  BedrockModelId,
  z.strictObject({
    on_demand: z.array(RegionId).max(64),
    reason: z.string().min(1).max(400).optional(),
    profiles: z.record(BedrockModelId, z.record(RegionId, z.array(RegionId).min(1).max(64))),
    global: z.strictObject({ id: BedrockModelId, sources: z.array(RegionId).min(1).max(64) }).nullable(),
    // The model's Bedrock lifecycle when the lock was pinned (AWS's model lifecycle page): a Legacy model cannot be
    // called by an account that has not used it, and stops for everyone at its end-of-life date.
    lifecycle: z.strictObject({
      state: z.enum(["active", "legacy"]),
      eol: z
        .string()
        .regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/, "expected a date")
        .nullable(),
    }),
  }),
);
export type ModelServing = z.infer<typeof ModelServing>;

export const ModelsLock = z
  .strictObject({
    lock_version: z.literal(3),
    provider: z.literal("bedrock"),
    pinned_at: IsoDateTime.nullable(),
    prompt_version: z.string().regex(/^[a-z][0-9]+$/, "expected a prompt version"),
    schema_version: z.string().regex(/^[a-z][0-9]+$/, "expected a schema version"),
    roles: z.strictObject({
      lead: DraftingRole,
      triage: DraftingRole,
      hunt: DraftingRole,
      refuter: RefuterRole,
      attacker: AttackerRole.optional(),
    }),
    serving: ModelServing,
  })
  .check((ctx) => {
    const roles = ctx.value.roles;
    const bases = [...new Set(Object.values(roles).flatMap((r) => r.allow))];
    for (const problem of servingProblems(ctx.value.serving, bases)) addIssue(ctx, ["serving"], problem);
    for (const problem of preferredProblems(ctx.value.serving, roles)) addIssue(ctx, ["roles"], problem);
    for (const id of bases)
      if (isProfile(id))
        addIssue(ctx, ["roles"], `${id}: an allow list names base models; their profiles are in serving`);
    const drafters = new Set<string>();
    for (const role of DRAFTING_ROLES) {
      for (const [i, id] of roles[role].allow.entries()) {
        const maker = makerOf(id);
        if (maker !== roles[role].maker)
          addIssue(ctx, ["roles", role, "allow", i], `a ${role} model must be made by ${roles[role].maker}`);
        if (maker !== null) drafters.add(maker);
      }
    }
    for (const [i, id] of (roles.attacker?.allow ?? []).entries())
      if (makerOf(id) !== "anthropic")
        addIssue(ctx, ["roles", "attacker", "allow", i], "an attacker model must be made by anthropic");
    for (const [i, id] of roles.refuter.allow.entries()) {
      const maker = makerOf(id);
      if (maker === null) addIssue(ctx, ["roles", "refuter", "allow", i], "the refuter's maker is not known");
      else if (drafters.has(maker))
        addIssue(ctx, ["roles", "refuter", "allow", i], "the refuter must have a maker no drafting role has");
    }
    if (roles.triage.escalate_to !== "lead")
      addIssue(ctx, ["roles", "triage", "escalate_to"], "triage escalates to lead");
  });
export type ModelsLock = z.infer<typeof ModelsLock>;

// Enforced by src/agent/ceilings.ts.
export const AGENTS_STEP_WALL_MS = 405_000;

export const AGENT_MODES = ["normal", "attack"] as const;
export type AgentMode = (typeof AGENT_MODES)[number];

const CeilingUsd = (max: number) => z.number().min(0).max(max);
export const AGENT_WALL_MAX_MS = 600_000;

export const ModeCeilings = z.strictObject({
  run_tokens: PosInt.max(10_000_000),
  run_usd: CeilingUsd(100),
  run_wall_ms: PosInt.max(AGENT_WALL_MAX_MS),
  run_calls: PosInt.max(1_000),
  run_concurrency: PosInt.max(16),
  case_usd: CeilingUsd(100),
  case_queries: PosInt.max(1_000),
  case_reads: PosInt.max(1_000),
  // Follow-up reads per run.
  run_reads: PosInt.max(1_000),
  chat_day_usd: CeilingUsd(500),
  chat_day_turns: PosInt.max(1_000),
  day_gb_scanned: z.number().min(0).max(50),
});
export type ModeCeilings = z.infer<typeof ModeCeilings>;
export const MODE_CEILING_KEYS = Object.keys(ModeCeilings.shape) as readonly (keyof ModeCeilings)[];

export const AgentCeilings = z
  .strictObject({
    normal: ModeCeilings,
    attack: ModeCeilings,
    // The normal day pool, and the attack reserve only `active_attack` cases may draw on.
    day_usd: CeilingUsd(500),
    attack_reserve_usd: CeilingUsd(500),
    // Optional per-role day ceilings inside the pool and reserve; a role with none is bounded by those alone.
    role_day_usd: z.strictObject({
      lead: CeilingUsd(500).optional(),
      triage: CeilingUsd(500).optional(),
      hunt: CeilingUsd(500).optional(),
      refuter: CeilingUsd(500).optional(),
    }),
  })
  .check((ctx) => {
    for (const key of MODE_CEILING_KEYS) {
      if (ctx.value.attack[key] < ctx.value.normal[key])
        addIssue(ctx, ["attack", key], "an attack ceiling is never below its normal ceiling");
    }
  });
export type AgentCeilings = z.infer<typeof AgentCeilings>;

export const DEFAULT_AGENT_CEILINGS: AgentCeilings = AgentCeilings.parse({
  normal: {
    run_tokens: 300_000,
    run_usd: 0.75,
    run_wall_ms: 150_000,
    run_calls: 40,
    run_concurrency: 4,
    case_usd: 0.4,
    case_queries: 14,
    case_reads: 8,
    run_reads: 30,
    chat_day_usd: 3,
    chat_day_turns: 40,
    day_gb_scanned: 5,
  },
  attack: {
    run_tokens: 1_500_000,
    run_usd: 5,
    run_wall_ms: 420_000,
    run_calls: 160,
    run_concurrency: 4,
    case_usd: 2.5,
    case_queries: 40,
    case_reads: 30,
    run_reads: 120,
    chat_day_usd: 10,
    chat_day_turns: 40,
    day_gb_scanned: 20,
  },
  day_usd: 15,
  attack_reserve_usd: 30,
  role_day_usd: {},
});

export interface PolicyHashes {
  // sha256(RFC 8785(config.yaml document ∪ policy.yaml document))
  config_hash: string;
  suppressions_hash: string;
  allowlists_hash: string;
}

// Ignored and reported as CONFIG_INVALID, never silent.
export interface InvalidSuppression {
  index: number;
  issues: ConfigIssue[];
}

export interface LoadedConfig {
  config: WardenConfig;
  policy: PolicyFile;
  allowlists: Allowlists;
  // The ledger's signed `suppress` records (config/policy.ts withLedgerPolicy); the loader reads none.
  suppressions: Suppression[];
  // The ledger's signed `accept_class` records, put on the run with the suppressions; absent reads as none.
  class_acceptances?: ClassAcceptance[];
  invalid_suppressions: InvalidSuppression[];
  // Absent in fixtures predating the console; read as nobody.
  operators?: OperatorsFile;
  secrets?: ScannerSecrets;
  models?: ModelsLock;
  installedModelLock?: ModelsLock;
  hashes: PolicyHashes;
  warnings: string[];
  // "ecs" when the process started as an ECS task (config/load.ts ecsTask); absent on EKS, where Warden runs in a pod.
  // What the pages and the board say about what Warden's own runtime has and lacks follows it.
  hosting?: "ecs";
  /** Installed scanners obtain model access only through signed revision-specific lanes. */
  installedScanner?: true;
  /** The release a workstation reader was told by `setup reader`; absent wherever Warden is installed. */
  readerRelease?: {
    readonly release: { readonly release_sha256: string; readonly kernel_sha256: string };
    readonly bucket: string;
  };
}

// In config order.
export interface FlowLogSource {
  region: Region;
  bucket: string;
}

export function flowLogSources(
  config: Pick<WardenConfig, "flowlogs">,
  sensor?: PolicyFile["sensors"]["flowlogs"],
): FlowLogSource[] {
  if (sensor?.on === false) return [];
  const regions = sensor?.regions ?? [];
  return config.flowlogs.regions
    .map((region: Region, i: number) => ({
      region,
      bucket: config.flowlogs.buckets[i] ?? "",
    }))
    .filter((s) => regions.length === 0 || regions.includes(s.region));
}
