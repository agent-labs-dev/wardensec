import type { LaneTrailProof } from "./lr-01.js";
// What every lane rule shares (step 3): the hit record, the context a rule may read, and the identity keys the window
// is keyed by.

import type { EmberControls } from "../../embers/controls.js";
import type { EmberMatchSet } from "../../embers/match.js";
import type { WatchedEmber } from "../../embers/registry.js";
import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const LANE_RULE_IDS = Object.freeze([
  "LR-01",
  "LR-02",
  "LR-03",
  "LR-04",
  "LR-05",
  "LR-06",
  "LR-07",
  "LR-08",
  "LR-09",
  "LR-10",
  "LR-11",
  "LR-12",
  "LR-13",
] as const);
export type LaneRuleId = (typeof LANE_RULE_IDS)[number];

// Each rule's closed reasons. A hit names exactly one.
export const STORED_LANE_REASONS = Object.freeze({
  "LR-01": ["trail_tamper", "detector_tamper", "hub_tamper", "flow_log_tamper", "recorder_tamper"],
  "LR-02": ["ember_credential", "ember_session", "ember_resource"],
  "LR-03": ["key_for_other", "login_profile_for_other", "login_profile_update"],
  "LR-04": ["lineage_fanout"],
  "LR-05": [
    "admin_managed_attached",
    "admin_customer_attached",
    "admin_inline",
    "admin_version",
    "unread_document",
    "trust_outside",
  ],
  "LR-06": [
    "snapshot_shared",
    "image_shared",
    "rds_snapshot_shared",
    "bucket_opened",
    "policy_or_block_change_requiring_verification",
    "function_url_open",
  ],
  "LR-07": ["gpu_family", "instance_count", "region_spread"],
  "LR-08": ["root_activity", "console_no_mfa", "signin_failures"],
  "LR-09": ["session_regions"],
  "LR-10": ["read_burst"],
  "LR-11": ["own_resource_write", "defend_policy_not_fence"],
  "LR-12": ["first_network_write"],
  "LR-13": ["invocation_logging_cut", "model_access_use_case", "first_bedrock_use"],
} as const satisfies Readonly<Record<LaneRuleId, readonly string[]>>);
// The outcome is derived from the admitted call. The frozen answer keeps its original vocabulary.
export const LANE_REASONS = Object.freeze({
  ...STORED_LANE_REASONS,
  "LR-01": [...STORED_LANE_REASONS["LR-01"], "logging_change_refused"],
  "LR-02": [...STORED_LANE_REASONS["LR-02"], "ember_drill", "ember_during_drill", "ember_excepted"],
  "LR-11": [...STORED_LANE_REASONS["LR-11"], "own_resource_write_refused", "defend_policy_refused"],
  "LR-13": [...STORED_LANE_REASONS["LR-13"], "invocation_logging_configured", "invocation_logging_refused"],
} as const);
export type LaneReason<R extends LaneRuleId = LaneRuleId> = (typeof LANE_REASONS)[R][number];

// A rule's answer on one event: closed fields only. It is the case seed of trigger `lane` (A1.7) when its severity is
// high or above.
export interface LaneHit {
  readonly rule: LaneRuleId;
  readonly severity: Severity;
  readonly eventId: string;
  readonly reason?: LaneReason;
}

/** The estate's facts a rule may read. Every set is of AWS ids or ARNs, never names a person typed into a field. */
export interface LaneRuleContext {
  readonly trailProof?: LaneTrailProof;
  /** The watched estate's accounts: a principal or share outside these is outside. */
  readonly estateAccounts: ReadonlySet<string>;
  /** IAM ARNs (role or user) Warden runs as, deploys with or applies through: LR-11 and LR-13 exempt these. */
  readonly ownPrincipalArns: ReadonlySet<string>;
  /** Role ARNs of the Defend act sessions: their Put*Policy must be fence documents (LR-11). */
  readonly defendRoleArns: ReadonlySet<string>;
  /** The principal ARNs that ran the install: PutUseCaseForModelAccess by anyone else is LR-13. */
  readonly installerArns: ReadonlySet<string>;
  /**
   * The install's deploy role and the gate roles that open its window, by exact ARN from the install's configuration
   * (LR-11). Absent: none is the install's deployment.
   */
  readonly installDeploy?: InstallDeploy;
  /** Resource ARNs, network ids and DNS names Warden owns (the inventory), beside its naming and tag keys (LR-11). */
  readonly ownResourceArns: ReadonlySet<string>;
  /** The signed ember salt and watched set (reconcileEmbers); null when nothing is registered. */
  readonly embers: {
    readonly salt: string;
    readonly watch: readonly WatchedEmber[];
    readonly match?: EmberMatchSet;
    readonly controls?: EmberControls;
    readonly registered?: ReadonlySet<string>;
  } | null;
  /** The event's VPC endpoint is one the last scan listed in the estate (LR-12). */
  readonly ownEndpoint?: boolean;
  readonly baselineGaps?: readonly ("first_network_write" | "first_bedrock_use")[];
  /** The full sweep's network baseline, read by version: has this principal called from this /24 or /48 before? */
  readonly networkBaseline?: (principal: string, network: string, event: TrailEvent) => "seen" | "new" | "unknown";
  /** The full sweep's Bedrock baseline: has this principal used Bedrock before? */
  readonly bedrockBaseline?: (principal: string, event: TrailEvent) => "seen" | "new" | "unknown";
  /** The cycle's clock, for an event whose eventTime was omitted. */
  readonly now: () => number;
}

export interface InstallDeploy {
  readonly partition: string;
  readonly account: string;
  readonly role: ReadonlySet<string>;
  readonly openers: ReadonlySet<string>;
  readonly fuseClock?: ReadonlySet<string>;
  readonly hosting?: "eks" | "ecs";
}

/** Raised after every rule has run when one or more threw; `hits` are the other rules' answers. */
export class LaneRulesFault extends Error {
  constructor(
    readonly hits: readonly LaneHit[],
    readonly rules: readonly LaneRuleId[],
  ) {
    super("live-event rule fault");
    this.name = "LaneRulesFault";
  }
}

export type LaneRule = (event: TrailEvent, window: LaneWindow, ctx: LaneRuleContext) => readonly LaneHit[];

export const MINUTE = 60_000;
const EVENT_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** The event's own time (AWS-written), else the cycle's clock. */
export function timeOf(e: TrailEvent, ctx: LaneRuleContext): number {
  if (e.eventTime !== null && EVENT_TIME.test(e.eventTime)) {
    const t = Date.parse(e.eventTime);
    if (Number.isFinite(t)) return t;
  }
  return ctx.now();
}

export function hit<R extends LaneRuleId>(rule: R, severity: Severity, e: TrailEvent, reason: LaneReason<R>): LaneHit {
  return Object.freeze({ rule, severity, eventId: e.eventId, reason });
}

export const succeeded = (e: TrailEvent): boolean => e.errorCode === null;

// IAM's own name grammar, and the parts of an IAM ARN.
export const IAM_NAME = /^[A-Za-z0-9_+=,.@-]{1,128}$/;
export const ACCOUNT = /^\d{12}$/;
const IAM_ARN = /^arn:aws(?:-[a-z]+)*:iam::(\d{12}):(user|role)\/(?:[\x21-\x7e]*\/)?([A-Za-z0-9_+=,.@-]{1,128})$/;
const ROOT_ARN = /^arn:aws(?:-[a-z]+)*:iam::(\d{12}):root$/;
const FED_ARN = /^arn:aws(?:-[a-z]+)*:sts::(\d{12}):federated-user\/([A-Za-z0-9_+=,.@-]{1,128})$/;

/** `user:<acct>:<name>`, `role:<acct>:<name>` or `root:<acct>` for an IAM ARN (paths dropped), else null. */
export function keyOfArn(arn: string): string | null {
  const m = IAM_ARN.exec(arn);
  if (m !== null) return `${m[2]}:${m[1]}:${m[3]}`;
  const r = ROOT_ARN.exec(arn);
  if (r !== null) return `root:${r[1]}`;
  const f = FED_ARN.exec(arn);
  if (f !== null) return `fed:${f[1]}:${f[2]}`;
  return null;
}

/** Who called, as a window key: the role behind a session, the user, the root, the federated user. */
export function principalOf(e: TrailEvent): string | null {
  const u = e.userIdentity;
  if (u.type === "Root") return `root:${u.accountId ?? e.account}`;
  if (u.arn === null && u.identityCenterKey !== undefined) return u.identityCenterKey;
  if (u.sessionIssuer?.arn) {
    const k = keyOfArn(u.sessionIssuer.arn);
    if (k !== null) return k;
  }
  if (u.arn !== null) {
    const k = keyOfArn(u.arn);
    if (k !== null) return k;
  }
  if (u.principalId !== null) return `pid:${e.account}:${u.principalId}`;
  return null;
}

/** The session that called: its access key, else its principal. */
export function sessionOf(e: TrailEvent): string | null {
  const k = e.userIdentity.accessKeyId;
  return k !== null ? `key:${k}` : principalOf(e);
}

const KEYS = new WeakMap<ReadonlySet<string>, ReadonlySet<string>>();

/** The window keys of a set of ARNs, computed once per set. */
export function keysOf(arns: ReadonlySet<string>): ReadonlySet<string> {
  const cached = KEYS.get(arns);
  if (cached !== undefined) return cached;
  const out = new Set<string>();
  for (const a of arns) {
    const k = keyOfArn(a);
    if (k !== null) out.add(k);
  }
  KEYS.set(arns, out);
  return out;
}

/** Whether the caller is one of `arns` (compared by account, kind and name, so a role path cannot step around). */
export function callerIn(e: TrailEvent, arns: ReadonlySet<string>): boolean {
  const p = principalOf(e);
  return p !== null && keysOf(arns).has(p);
}

const CLOUDFORMATION = "cloudformation.amazonaws.com";

// CloudFormation's own session of the install's deploy role: the install's deployment (normalise/events.ts
// isInstallDeploy). The same role's session used directly is judged.
export function attested(e: TrailEvent, d: InstallDeploy): boolean {
  return e.userIdentity.type === "AssumedRole" && e.userIdentity.invokedBy === CLOUDFORMATION && callerIn(e, d.role);
}

/** An AWS service acting on its own (not for a principal). */
export const isService = (e: TrailEvent): boolean => e.userIdentity.type === "AWSService";

/** The account in an AWS principal entry: a bare account id or an IAM/STS ARN. null when not an account form. */
export function accountOfPrincipal(p: string): string | null {
  if (ACCOUNT.test(p)) return p;
  const m = /^arn:aws(?:-[a-z]+)*:(?:iam|sts)::(\d{12}):/.exec(p);
  return m === null ? null : (m[1] ?? null);
}
