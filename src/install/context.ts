import { z } from "zod";
import { POLICY_DEFAULTS } from "../authority/kernel/policykeys.js";
import { ALB_EMAIL_PATTERN } from "../console/alb.js";
import type { ApprovalQuorum } from "../model/config.js";
import {
  anchorMinutes,
  gridPointAtOrBefore,
  nextGridPoint,
  SCAN_TICK_PERIOD_MS,
  tickMarkAtOrBefore,
} from "../model/grid.js";
import { HOSTNAME_PATTERN } from "../model/hostnames.js";
import { PSL_FILE } from "../model/psl.js";
import { conditionValues, coversAction, isNotFound, type PolicyStatement, parsePolicyDocument } from "./aws.js";
import { AwsCallError, type AwsCallOptions } from "./aws-call.js";
import type { BundleFiles } from "./bundle.js";
import {
  type CheckResult,
  type CheckStatus,
  type EdgeStackFacts,
  type EvidenceItem,
  type Fix,
  type InstallContext,
  RECHECK_SOON_SEC,
  type ReadOnlyAws,
  type RowId,
} from "./checks/types.js";
import {
  EDGE_OUTPUTS,
  EDGE_PARAMETERS,
  type EdgeOutputName,
  type EdgeParameterName,
  edgeNames,
  INSTALL_ROWS,
  type ResponderEnvName,
  releaseObjectUrl,
  STACK_NAMES,
  stackUuidOf,
} from "./contract.js";
import type { EcsReadiness } from "./ecs-ready.js";
import type { ControllersRead } from "./kube/controllers.js";
import type { ImagesPolicyRead } from "./kube/images-policy.js";
import type { ClusterAccess, ClusterApiReader } from "./kube/prerequisites.js";
import type { WorkloadsRead } from "./kube/workloads.js";
import { type GithubRepo, repoFromOidcSub, repoFromUrl } from "./links.js";
import { planOf } from "./plan.js";

export { type Finding, firstFinding, fixOf, type Part } from "./row-parts.js";

// What the setup responder knows before reading: its environment, the edge stack, and the shared reads.

export interface ResponderSettings {
  edgeStackName: string;
  albArn: string;
  // From the load balancer ARN: the page reads only its own region and account.
  region: string;
  account: string;
  userPoolId: string;
  clientId: string;
  cognitoDomain: string;
  consoleHostname: string;
  signingHostname: string;
  // Lower-cased; the only people admitted.
  setupOperators: readonly string[];
  clusterName: string;
  passkeySignIn: boolean;
  pslPath: string;
}

export type SettingsResult = { ok: true; settings: ResponderSettings } | { ok: false; invalid: ResponderEnvName[] };

const ALB_ARN =
  /^arn:aws:elasticloadbalancing:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):loadbalancer\/app\/wardensec-[a-z0-9-]+\/[0-9a-f]{16}$/;
const USER_POOL_ID = /^([a-z]{2}(?:-[a-z]+)+-[0-9])_[A-Za-z0-9]+$/;
const CLIENT_ID = /^[a-z0-9]{1,128}$/;
const COGNITO_DOMAIN = /^wardensec-edge-[a-z2-7]{8}\.auth\.([a-z0-9-]+)\.amazoncognito\.com$/;
const STACK_NAME = /^[A-Za-z][A-Za-z0-9-]{0,127}$/;
const CLUSTER_NAME = /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const EMAIL_MAX = 254;

// From the edge stack. Problems name a variable, never its value.
export function responderSettings(env: Readonly<Record<string, string | undefined>>): SettingsResult {
  const invalid: ResponderEnvName[] = [];
  const read = (name: ResponderEnvName, ok: (v: string) => boolean): string => {
    const value = (env[name] ?? "").trim();
    if (!ok(value)) invalid.push(name);
    return value;
  };
  const edgeStackName = read("WARDEN_EDGE_STACK_NAME", (v) => STACK_NAME.test(v));
  const albArn = read("WARDEN_ALB_ARN", (v) => ALB_ARN.test(v));
  const arn = ALB_ARN.exec(albArn);
  const region = arn?.[1] ?? "";
  const account = arn?.[2] ?? "";
  const userPoolId = read("WARDEN_USER_POOL_ID", (v) => USER_POOL_ID.exec(v)?.[1] === region && region !== "");
  const clientId = read("WARDEN_CLIENT_ID", (v) => CLIENT_ID.test(v));
  const cognitoDomain = read("WARDEN_COGNITO_DOMAIN", (v) => COGNITO_DOMAIN.exec(v)?.[1] === region && region !== "");
  const consoleHostname = read("WARDEN_CONSOLE_HOSTNAME", (v) => HOSTNAME_PATTERN.test(v));
  const signingHostname = read(
    "WARDEN_SIGNING_HOSTNAME",
    (v) => HOSTNAME_PATTERN.test(v) && v !== env.WARDEN_CONSOLE_HOSTNAME?.trim(),
  );
  // WARDEN_SETUP_OPERATORS is retired with the operators file.
  const operatorsText = read("WARDEN_FOUNDER_EMAIL", (v) => {
    const list = splitOperators(v);
    return list.length === 1 && list.every(isOperatorEmail);
  });
  const clusterName = read("WARDEN_CLUSTER_NAME", (v) => CLUSTER_NAME.test(v));
  const passkey = read("WARDEN_PASSKEY_SIGN_IN", (v) => v === "on" || v === "off");
  const pslPath = read("WARDEN_PSL_PATH", (v) => v.length > 0 && v.length <= 1024 && v.endsWith(PSL_FILE));
  if (invalid.length > 0) return { ok: false, invalid };
  return {
    ok: true,
    settings: {
      edgeStackName,
      albArn,
      region,
      account,
      userPoolId,
      clientId,
      cognitoDomain,
      consoleHostname,
      signingHostname,
      setupOperators: splitOperators(operatorsText),
      clusterName,
      passkeySignIn: passkey === "on",
      pslPath,
    },
  };
}

function splitOperators(text: string): string[] {
  return text
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
}

function isOperatorEmail(email: string): boolean {
  return email.length <= EMAIL_MAX && ALB_EMAIL_PATTERN.test(email);
}

// ---- stacks ----

const StackParameter = z.object({ ParameterKey: z.string(), ParameterValue: z.string().optional() });
const StackOutput = z.object({ OutputKey: z.string(), OutputValue: z.string().optional() });

export const DescribeStacksOutput = z.object({
  NextToken: z.string().optional(),
  Stacks: z
    .array(
      z.object({
        StackId: z.string(),
        StackName: z.string(),
        StackStatus: z.string(),
        RoleARN: z.string().optional(),
        CreationTime: z.date(),
        LastUpdatedTime: z.date().optional(),
        Parameters: z.array(StackParameter).optional(),
        Outputs: z.array(StackOutput).optional(),
      }),
    )
    .optional(),
});

export interface StackRecord {
  roleArn?: string;
  id: string;
  name: string;
  status: string;
  createdAt: Date;
  lastUpdatedAt: Date | null;
  parameters: Readonly<Record<string, string>>;
  outputs: Readonly<Record<string, string>>;
}

export interface StackReader {
  call<T>(
    service: "cloudformation",
    action: "DescribeStacks",
    input: Readonly<Record<string, unknown>>,
    output: z.ZodType<T>,
    opts?: AwsCallOptions,
  ): Promise<T>;
}

// Null when absent (DescribeStacks answers ValidationError).
export async function readStack(
  aws: StackReader,
  name: string,
  region?: string,
  options?: { readonly conclusive: true },
): Promise<StackRecord | null> {
  let out: z.infer<typeof DescribeStacksOutput>;
  try {
    out = await aws.call(
      "cloudformation",
      "DescribeStacks",
      { StackName: name },
      DescribeStacksOutput,
      region === undefined ? undefined : { region },
    );
  } catch (e) {
    if (
      isNotFound(e, "ValidationError") &&
      (options === undefined || (e instanceof AwsCallError && e.detail === "Stack does not exist"))
    )
      return null;
    throw e;
  }
  if (
    options?.conclusive &&
    (out.NextToken !== undefined || out.Stacks?.length !== 1 || out.Stacks[0]?.StackName !== name)
  )
    throw new Error("the exact stack read was incomplete");
  const stack = out.Stacks?.[0];
  if (stack === undefined) return null;
  if (options?.conclusive) {
    const keys = (stack.Parameters ?? []).map((p) => p.ParameterKey);
    const outputs = (stack.Outputs ?? []).map((o) => o.OutputKey);
    if (new Set(keys).size !== keys.length || new Set(outputs).size !== outputs.length)
      throw new Error("the exact stack read returned duplicate fields");
  }
  const parameters: Record<string, string> = {};
  for (const p of stack.Parameters ?? []) parameters[p.ParameterKey] = p.ParameterValue ?? "";
  const outputs: Record<string, string> = {};
  for (const o of stack.Outputs ?? []) outputs[o.OutputKey] = o.OutputValue ?? "";
  return {
    id: stack.StackId,
    ...(stack.RoleARN === undefined ? {} : { roleArn: stack.RoleARN }),
    name: stack.StackName,
    status: stack.StackStatus,
    createdAt: stack.CreationTime,
    lastUpdatedAt: stack.LastUpdatedTime ?? null,
    parameters,
    outputs,
  };
}

export async function readExecutedStack(aws: ReadOnlyAws, name: string, region?: string): Promise<StackRecord | null> {
  const stack = await readStack(aws, name, region);
  return stack === null || stack.status === "REVIEW_IN_PROGRESS" ? null : stack;
}

const EDGE_PARAMETER_NAMES: ReadonlySet<string> = new Set(EDGE_PARAMETERS.map((p) => p.name));
const EDGE_OUTPUT_NAMES: ReadonlySet<string> = new Set(EDGE_OUTPUTS);

export function edgeStackFacts(stack: StackRecord): EdgeStackFacts {
  const parameters: Partial<Record<EdgeParameterName, string>> = {};
  for (const [k, v] of Object.entries(stack.parameters)) {
    if (EDGE_PARAMETER_NAMES.has(k)) parameters[k as EdgeParameterName] = v;
  }
  const outputs: Partial<Record<EdgeOutputName, string>> = {};
  for (const [k, v] of Object.entries(stack.outputs)) {
    if (EDGE_OUTPUT_NAMES.has(k)) outputs[k as EdgeOutputName] = v;
  }
  return {
    stackId: stack.id,
    stackName: stack.name,
    status: stack.status,
    lastUpdatedTime: stack.lastUpdatedAt?.toISOString() ?? null,
    parameters,
    outputs,
  };
}

export function hubStack(ctx: InstallContext): Promise<StackRecord | null> {
  return readStack(ctx.aws, STACK_NAMES.hub);
}

// Named by the hub stack; INSTALL Step 6's names before a hub exists.
export const OPERATOR_ROLE_DEFAULTS = {
  IacDeployRoleName: "wardensec-iac-deploy",
  PolicyCheckRoleName: "wardensec-policy-check",
  AnalystRoleName: "wardensec-analyst",
  AuditorRoleName: "wardensec-auditor",
  OperatorRoleName: "wardensec-operator",
} as const;
export type OperatorRoleKey = keyof typeof OPERATOR_ROLE_DEFAULTS;
export const OPTIONAL_OPERATOR_ROLES: Readonly<Record<string, OperatorRoleKey>> = {
  analystRoleName: "AnalystRoleName",
  operatorRoleName: "OperatorRoleName",
};

const ROLE_NAME = /^[A-Za-z0-9+=,.@_-]{1,64}$/;

export function operatorRoleName(hub: StackRecord | null, key: OperatorRoleKey): string {
  const named = hub?.parameters[key]?.trim() ?? "";
  return ROLE_NAME.test(named) ? named : OPERATOR_ROLE_DEFAULTS[key];
}

export function edgeParameter(ctx: InstallContext, name: EdgeParameterName): string {
  return ctx.stack.parameters[name]?.trim() ?? "";
}

export function edgeOutput(ctx: InstallContext, name: EdgeOutputName): string {
  return ctx.stack.outputs[name]?.trim() ?? "";
}

export function firstOperatorEmail(ctx: InstallContext): string | null {
  const declared = edgeParameter(ctx, "FirstOperatorEmail").toLowerCase();
  return isOperatorEmail(declared) ? declared : null;
}

export function userPoolArn(settings: ResponderSettings): string {
  return `arn:aws:cognito-idp:${settings.region}:${settings.account}:userpool/${settings.userPoolId}`;
}

// ---- rows ----

export type SigningPasskeys =
  | {
      visible: true;
      approvals: ApprovalQuorum;
      operators: readonly { email: string; credentials: number }[];
    }
  | { visible: false };

export interface SigningPasskeySource {
  read(ctx: InstallContext): Promise<SigningPasskeys>;
}

export const CONSOLE_CHECKS_SIGNING: SigningPasskeySource = {
  read: () => Promise.resolve({ visible: false }),
};

export interface RowDeps {
  watcherZones?: (zone: string) => Promise<{ missing: string[] }>;
  verifyConsoleAlias?: (ctx: InstallContext) => Promise<import("./row-parts.js").Part>;
  probeSettle?: {
    readonly maxWaitMs: number;
    readonly beforeRetry?: (ms: number) => Promise<void>;
    readonly sleep?: (ms: number) => Promise<void>;
    readonly now?: () => number;
  };
  settings: ResponderSettings;
  bundle: BundleFiles;
  signing: SigningPasskeySource;
  // R13's first-run reader; only Warden's roles may read those records, so none is wired. Null: not read.
  firstRun?: (ctx: InstallContext) => Promise<FirstRunEvidence | null>;
  // R13's read of the lane, scanner Jobs and pod exits (setup's EKS token only); absent or unread, R13 claims nothing.
  workloads?: (cluster: ClusterAccess) => Promise<WorkloadsRead>;
  // R9's API discovery for the chart's kinds: setup's EKS token only; absent, R9 says so.
  clusterApis?: ClusterApiReader;
  // Null: R11 compares no images (window closed, or no adopted release after the first signature).
  chartRelease?: () => Promise<ChartRelease | null | { readonly unread: string }>;
  // the live images policy through the install service; absent, R11 never reads A11 done on this release.
  imagesPolicy?: () => Promise<ImagesPolicyRead>;
  // Whether position 0 exists (null: unread). True, R11 does not hold the console to the hub's setup code.
  genesis?: () => Promise<boolean | null>;
  // R11's read of gate/cluster.json (controllers at the last chart apply): setup only; absent, R11 says so.
  controllers?: () => Promise<ControllersRead>;
  // R8's target OUs (keepers' signed `targetOus`). Absent, R8 checks the hub's guards and waits on the OUs.
  targetOus?: readonly string[];
  // "ecs": Warden runs on Fargate, and R9, R11 and R13 read ECS instead of Kubernetes. Absent, Kubernetes.
  hosting?: "ecs";
  // Setup only: whether the last change it sent to this stack (by ARN) is one AWS put back, so the stack stands as before.
  putBack?: (stackId: string) => boolean;
  // Setup's read of ECS. On Fargate without one (the hosted page has none) the three rows say they did not read it.
  ecs?: EcsReadiness;
}

/** A release's name and image digests (`sha256:<hex>`). */
export interface ChartRelease {
  readonly name: string;
  readonly index: string;
  readonly platforms: readonly string[];
  readonly configs: readonly string[];
  readonly imageRef?: string;
  readonly bootstrapClosed?: true;
  /** After the first signature: is this the adopted release (null: unread). Absent in the window. */
  readonly adopted?: boolean | null;
}

// Beyond R13's run metric (OBSERVABILITY-FIT 1.3).
export interface FirstRunEvidence {
  // runs/<run_id>.telemetry.json.gz
  telemetry: boolean;
  // obs/counters/<profile>/<run_id>.json
  counters: boolean;
  // health_integrity, or null when unread.
  integrity: string | null;
}

export function needsOf(id: RowId): readonly RowId[] {
  return INSTALL_ROWS.find((row) => row.id === id)?.needs ?? [];
}

export type Evidence = EvidenceItem;

export function evidenceOf(label: string, value: string, link?: string): Evidence {
  const item: Evidence = { label, value };
  if (link !== undefined) item.link = link;
  return item;
}

export function rowResult(
  ctx: InstallContext,
  id: RowId,
  status: CheckStatus,
  summary: string,
  evidence: readonly Evidence[] = [],
  fix?: Fix,
  retryAfterSec?: number,
): CheckResult {
  const result: CheckResult = { id, status, summary, evidence: [...evidence], observedAt: ctx.now.toISOString() };
  if (fix !== undefined) result.fix = fix;
  if (status === "waiting") result.retryAfterSec = retryAfterSec ?? RECHECK_SOON_SEC;
  return result;
}

export const SATISFIED: ReadonlySet<CheckStatus> = new Set(["done", "not_needed", "waived"]);

// No link when a needed value is missing or malformed.
export function tryLink(build: () => string): string | undefined {
  try {
    return build();
  } catch {
    return undefined;
  }
}

// At A03's key for the manifest's hash; no link without one.
export function releaseTemplate(
  ctx: InstallContext,
  deps: { settings: ResponderSettings; bundle: BundleFiles },
  template: "edge" | "hub",
): string | undefined {
  return tryLink(() => {
    const sha256 = planOf(deps.bundle.capabilities(), template)?.template_sha256;
    if (sha256 === undefined) throw new Error(`the capability manifest records no ${template} template`);
    return releaseObjectUrl({ bucket: edgeParameter(ctx, "ReleaseBucket"), region: deps.settings.region, sha256 });
  });
}

// src/install/contract.ts edgeNames; null when the stack id is not one.
export function installNames(ctx: InstallContext, settings: ResponderSettings) {
  const names = edgeNames(
    settings.account,
    stackUuidOf(ctx.stack.stackId) ?? "",
    edgeParameter(ctx, "InstallId"),
    edgeParameter(ctx, "ConsoleTargetNaming") === "install",
    edgeParameter(ctx, "EdgeGeneration") || "1",
  );
  return names.ok ? names.names : null;
}

export function clip(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 1)}…`;
}

// ---- shared reads (one AWS call per page load, through the memoized caller) ----

const Listener = z.object({
  ListenerArn: z.string(),
  Port: z.number().optional(),
  Protocol: z.string().optional(),
  Certificates: z
    .array(z.object({ CertificateArn: z.string().optional(), IsDefault: z.boolean().optional() }))
    .optional(),
});
export type Listener = z.infer<typeof Listener>;

export async function httpsListener(ctx: InstallContext, albArn: string): Promise<Listener | null> {
  const out = await ctx.aws.call(
    "elasticloadbalancing",
    "DescribeListeners",
    { LoadBalancerArn: albArn },
    z.object({ Listeners: z.array(Listener).optional() }),
  );
  return out.Listeners?.find((l) => l.Port === 443 && l.Protocol === "HTTPS") ?? null;
}

const RuleAction = z.object({
  Type: z.string(),
  Order: z.number().optional(),
  TargetGroupArn: z.string().optional(),
  ForwardConfig: z
    .object({
      TargetGroups: z
        .array(z.object({ TargetGroupArn: z.string().optional(), Weight: z.number().optional() }))
        .optional(),
    })
    .optional(),
  AuthenticateCognitoConfig: z
    .object({
      UserPoolArn: z.string().optional(),
      UserPoolClientId: z.string().optional(),
      OnUnauthenticatedRequest: z.string().optional(),
    })
    .optional(),
});
const RuleConditionValues = z.object({
  Values: z.array(z.string()).optional(),
  RegexValues: z.array(z.string()).optional(),
});
const RuleCondition = z.object({
  Field: z.string().optional(),
  Values: z.array(z.string()).optional(),
  HostHeaderConfig: RuleConditionValues.optional(),
  PathPatternConfig: RuleConditionValues.optional(),
  HttpRequestMethodConfig: RuleConditionValues.optional(),
  SourceIpConfig: RuleConditionValues.optional(),
});
const ListenerRule = z.object({
  RuleArn: z.string(),
  Priority: z.string().optional(),
  IsDefault: z.boolean().optional(),
  Actions: z.array(RuleAction).optional(),
  Conditions: z.array(RuleCondition).optional(),
  Transforms: z.array(z.unknown()).optional(),
});
export type ListenerRule = z.infer<typeof ListenerRule>;

export async function listenerRules(ctx: InstallContext, listenerArn: string): Promise<ListenerRule[]> {
  const out = await ctx.aws.call(
    "elasticloadbalancing",
    "DescribeRules",
    { ListenerArn: listenerArn },
    z.object({ Rules: z.array(ListenerRule).optional() }),
  );
  return out.Rules ?? [];
}

export function sortedActions(rule: ListenerRule | undefined): z.infer<typeof RuleAction>[] {
  return [...(rule?.Actions ?? [])].sort((a, b) => (a.Order ?? 0) - (b.Order ?? 0));
}

const CognitoUser = z.object({
  Username: z.string().optional(),
  UserAttributes: z.array(z.object({ Name: z.string(), Value: z.string().optional() })).optional(),
  UserCreateDate: z.date().optional(),
  UserLastModifiedDate: z.date().optional(),
  Enabled: z.boolean().optional(),
  UserStatus: z.string().optional(),
  PreferredMfaSetting: z.string().optional(),
  UserMFASettingList: z.array(z.string()).optional(),
});
export type CognitoUser = z.infer<typeof CognitoUser>;

export async function cognitoUser(ctx: InstallContext, userPoolId: string, email: string): Promise<CognitoUser | null> {
  try {
    return await ctx.aws.call("cognito-idp", "AdminGetUser", { UserPoolId: userPoolId, Username: email }, CognitoUser);
  } catch (e) {
    if (isNotFound(e, "UserNotFoundException")) return null;
    throw e;
  }
}

export function cognitoAttribute(user: CognitoUser, name: string): string | null {
  return user.UserAttributes?.find((a) => a.Name === name)?.Value ?? null;
}

export type ReportedSecondFactor = "authenticator_app" | "not_reported";

// Less than the field names suggest.
export function reportedSecondFactor(user: CognitoUser): ReportedSecondFactor {
  const preference =
    (user.UserMFASettingList ?? []).includes("SOFTWARE_TOKEN_MFA") || user.PreferredMfaSetting === "SOFTWARE_TOKEN_MFA";
  return preference ? "authenticator_app" : "not_reported";
}

export type PoolMfaConfiguration = "ON" | "OPTIONAL" | "OFF";

export const UserPool = z.object({
  UserPool: z
    .object({ Id: z.string().optional(), Name: z.string().optional(), MfaConfiguration: z.string().optional() })
    .optional(),
});

export interface UserPoolMfa {
  // As DescribeUserPool reported it, so sentences name what was read.
  name: string;
  // null when absent or unknown.
  configuration: PoolMfaConfiguration | null;
}

export async function userPoolMfa(ctx: InstallContext, userPoolId: string): Promise<UserPoolMfa> {
  const out = await ctx.aws.call("cognito-idp", "DescribeUserPool", { UserPoolId: userPoolId }, UserPool);
  const setting = out.UserPool?.MfaConfiguration;
  return {
    name: out.UserPool?.Name ?? out.UserPool?.Id ?? userPoolId,
    configuration: setting === "ON" || setting === "OPTIONAL" || setting === "OFF" ? setting : null,
  };
}

export interface RoleFacts {
  name: string;
  arn: string;
  // null when not a policy.
  trust: PolicyStatement[] | null;
}

export async function readRole(ctx: InstallContext, name: string): Promise<RoleFacts | null> {
  try {
    const out = await ctx.aws.call(
      "iam",
      "GetRole",
      { RoleName: name },
      z.object({
        Role: z.object({ RoleName: z.string(), Arn: z.string(), AssumeRolePolicyDocument: z.string().optional() }),
      }),
    );
    const document = out.Role.AssumeRolePolicyDocument;
    return {
      name: out.Role.RoleName,
      arn: out.Role.Arn,
      trust: document === undefined ? null : parsePolicyDocument(document, "url"),
    };
  } catch (e) {
    if (isNotFound(e, "NoSuchEntity", "NoSuchEntityException")) return null;
    throw e;
  }
}

export const GITHUB_SUBJECT_KEY = "token.actions.githubusercontent.com:sub";

export function githubSubjects(trust: readonly PolicyStatement[]): string[] {
  return trust
    .filter((s) => s.effect === "Allow" && coversAction(s, "sts:AssumeRoleWithWebIdentity"))
    .flatMap((s) => conditionValues(s, ["StringEquals", "StringLike"], GITHUB_SUBJECT_KEY));
}

export function declaredRepository(ctx: InstallContext): GithubRepo | null {
  return repoFromUrl(edgeParameter(ctx, "RepositoryUrl"));
}

export async function githubRepository(ctx: InstallContext): Promise<GithubRepo | null> {
  const declared = declaredRepository(ctx);
  if (declared !== null) return declared;
  try {
    const hub = await hubStack(ctx);
    const role = await readRole(ctx, operatorRoleName(hub, "PolicyCheckRoleName"));
    for (const subject of role?.trust === null || role === null ? [] : githubSubjects(role.trust)) {
      const repo = repoFromOidcSub(subject);
      if (repo !== null) return repo;
    }
    return null;
  } catch {
    return null;
  }
}

const LookupEventsOutput = z.object({
  Events: z
    .array(
      z.object({
        EventName: z.string().optional(),
        EventTime: z.date().optional(),
        CloudTrailEvent: z.string().optional(),
      }),
    )
    .optional(),
});

const TrailRecord = z.object({
  eventName: z.string().optional(),
  eventTime: z.string().optional(),
  sourceIPAddress: z.string().optional(),
  userIdentity: z.object({ arn: z.string().optional() }).optional(),
  requestParameters: z.record(z.string(), z.unknown()).nullish(),
  additionalEventData: z.record(z.string(), z.unknown()).nullish(),
});

export interface TrailEvent {
  name: string;
  at: Date;
  ip: string | null;
  principal: string | null;
  request: Readonly<Record<string, unknown>>;
  additional: Readonly<Record<string, unknown>>;
}

const IPV4 = /^(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}$/;
const IPV6 = /^[0-9a-fA-F:]{2,39}$/;
const PRINCIPAL_ARN = /^arn:aws:(?:iam|sts)::[0-9]{12}:[A-Za-z0-9+=,.@_/-]{1,512}$/;
export const TRAIL_PAGE = 50;

// Up to 50 management events since a time; a record with fields elsewhere keeps them empty, never guessed.
export async function trailEvents(
  ctx: InstallContext,
  attribute: { key: "EventName" | "EventSource"; value: string },
  start: Date,
): Promise<TrailEvent[]> {
  const out = await ctx.aws.call(
    "cloudtrail",
    "LookupEvents",
    {
      LookupAttributes: [{ AttributeKey: attribute.key, AttributeValue: attribute.value }],
      StartTime: start,
      EndTime: ctx.now,
      MaxResults: TRAIL_PAGE,
    },
    LookupEventsOutput,
  );
  const events: TrailEvent[] = [];
  for (const event of out.Events ?? []) {
    if (event.CloudTrailEvent === undefined) continue;
    let raw: unknown;
    try {
      raw = JSON.parse(event.CloudTrailEvent);
    } catch {
      continue;
    }
    const parsed = TrailRecord.safeParse(raw);
    if (!parsed.success) continue;
    const record = parsed.data;
    const at = event.EventTime ?? (record.eventTime === undefined ? null : new Date(record.eventTime));
    if (at === null || Number.isNaN(at.getTime())) continue;
    const source = record.sourceIPAddress ?? "";
    const arn = record.userIdentity?.arn ?? "";
    events.push({
      name: event.EventName ?? record.eventName ?? "",
      at,
      ip: IPV4.test(source) || IPV6.test(source) ? source : null,
      principal: PRINCIPAL_ARN.test(arn) ? arn : null,
      request: record.requestParameters ?? {},
      additional: record.additionalEventData ?? {},
    });
  }
  return events.sort((a, b) => a.at.getTime() - b.at.getTime());
}

// arn:aws:iam::111111111111:user/alex -> user/alex.
export function principalShort(arn: string): string {
  return arn.split(":").slice(5).join(":") || arn;
}

export async function edgeCreatedAt(ctx: InstallContext): Promise<Date | null> {
  return (await readStack(ctx.aws, ctx.stack.stackName))?.createdAt ?? null;
}

// Run metrics (wardensec-hub filters, namespace Warden), over two days or since the edge stack, if shorter.
export const METRIC_WINDOW_MS = 48 * 3600 * 1000;
export const METRIC_PERIOD_S = 60;

export interface MetricPoint {
  at: Date;
  value: number;
}

export interface WardenMetrics {
  since: Date;
  // The hub's RanFilter: one point per finished full-profile run.
  ran: MetricPoint[];
  errors: MetricPoint[];
}

const MetricDataOutput = z.object({
  MetricDataResults: z
    .array(
      z.object({
        Id: z.string().optional(),
        Timestamps: z.array(z.date()).optional(),
        Values: z.array(z.number()).optional(),
      }),
    )
    .optional(),
});

function floorMinute(ms: number): Date {
  return new Date(Math.floor(ms / 60_000) * 60_000);
}

export async function wardenMetrics(ctx: InstallContext): Promise<WardenMetrics> {
  const created = await edgeCreatedAt(ctx);
  const start = Math.max(ctx.now.getTime() - METRIC_WINDOW_MS, created?.getTime() ?? 0);
  const since = floorMinute(start);
  const metric = (id: string, name: string) => ({
    Id: id,
    MetricStat: { Metric: { Namespace: "Wardensec", MetricName: name }, Period: METRIC_PERIOD_S, Stat: "Sum" },
    ReturnData: true,
  });
  const out = await ctx.aws.call(
    "cloudwatch",
    "GetMetricData",
    {
      MetricDataQueries: [metric("ran", "WardensecRan"), metric("errors", "WardensecErrors")],
      StartTime: since,
      EndTime: floorMinute(ctx.now.getTime() + 60_000),
      ScanBy: "TimestampDescending",
    },
    MetricDataOutput,
  );
  const series = (id: string): MetricPoint[] => {
    const found = out.MetricDataResults?.find((r) => r.Id === id);
    const times = found?.Timestamps ?? [];
    const values = found?.Values ?? [];
    return times
      .map((at, i) => ({ at, value: values[i] ?? 0 }))
      .filter((p) => p.value > 0)
      .sort((a, b) => b.at.getTime() - a.at.getTime());
  };
  return { since, ran: series("ran"), errors: series("errors") };
}

export const SHIPPED_SCAN: { readonly interval_seconds: number; readonly anchor_utc: string } = Object.freeze({
  interval_seconds: POLICY_DEFAULTS["scan.interval_seconds"] as number,
  anchor_utc: POLICY_DEFAULTS["scan.anchor_utc"] as string,
});
export const SCAN_INTERVAL_MS = SHIPPED_SCAN.interval_seconds * 1000;

// anchor + k x interval, the gate's own arithmetic.
export function nextScanRun(now: Date): Date {
  return new Date(nextGridPoint(now.getTime(), anchorMinutes(SHIPPED_SCAN.anchor_utc), SHIPPED_SCAN.interval_seconds));
}

// The newest point of the shipped grid at or before now: the gate starts a scheduled full scan at the first tick that
// finds none started since it (src/run/gate.ts dueAtOf), before the first signature as after it.
export function lastScanMark(now: Date): Date {
  return new Date(
    gridPointAtOrBefore(now.getTime(), anchorMinutes(SHIPPED_SCAN.anchor_utc), SHIPPED_SCAN.interval_seconds),
  );
}

// The scan CronJob's next five-minute tick (charts/wardensec/values.yaml scan.schedule, held to the tick period).
export function nextScanTick(now: Date): Date {
  return new Date(tickMarkAtOrBefore(now.getTime()) + SCAN_TICK_PERIOD_MS);
}
