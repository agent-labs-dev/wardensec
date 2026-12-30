import { randomUUID } from "node:crypto";
import { parseUnknown } from "../json/parse.js";
import { redactString } from "../redact/log-text.js";
import { releaseCommand } from "../release/command.js";
import type { SettlementMarkers, WindowLease } from "./deploy-window.js";
import type { StackDeparture, StackSendReads, WindowHolder, WindowReport } from "./window-context.js";

export interface StackRef {
  readonly region: string;
  readonly stack: string;
  readonly exact?: { stackId: string; owner: string };
}

/** A stack operation a marker holds the window for: its stack and the ClientRequestToken the operation is started with. */
export interface OperationRef extends StackRef {
  readonly token: string;
  readonly owner?: string;
}

/** A marker as a closer read it: `token` null for a marker written before markers named their operation. */
export interface MarkedStack extends StackRef {
  readonly token: string | null;
  readonly owner?: string;
}

export interface WindowClosure {
  unresolved?(): Promise<
    readonly {
      key: string;
      id: string;
      policies: readonly string[];
      phase: OpenWindowReceipt;
      started: number;
    }[]
  >;
  pending(except?: string): Promise<string | null>;
  begin(key: string, policies: readonly string[]): Promise<string>;
  read(
    key: string,
    roleId: string,
    value: OpenWindowReceipt | "closed",
  ): Promise<Readonly<Record<string, string>> | null>;
  forget(key: string): void;
}

export interface SerialWindowControl {
  now(): Promise<number>;
  begin(lease: WindowLease, tags: Readonly<Record<string, string>>): Promise<void>;
  activate(lease: WindowLease): Promise<void>;
  claim(ref: OperationRef, request: Uint8Array): Promise<void>;
  dispatch(lease: WindowLease, departure?: StackDeparture): Promise<void>;
  /** Returns a claim this process just submitted to `granted`. Only for a request that cannot have left it. */
  undispatch?(): Promise<void>;
  /** Records that AWS answered. A failure here follows the send, so it rejects as an unknown outcome. */
  acknowledgeDispatch?(): Promise<void>;
  /** Only retire can release a verified deletion marker while handing the lease to its next stack. */
  terminal(retired?: WindowLease): Promise<void>;
  park(lease: WindowLease): Promise<void>;
  reopen(lease: WindowLease): Promise<void>;
  finish(lease: WindowLease): Promise<void>;
  reconcile(): Promise<void>;
}

export interface WindowPort {
  readonly openingPort?: () => Promise<WindowPort>;
  readonly serialWindow?: SerialWindowControl;
  /** The serial role's fenced close of a journaled window whose lease and settlement have ended. A live one is left. */
  readonly recoverExpired?: (port: WindowPort) => Promise<void>;
  readonly roleGeneration?: "2";
  /** Only the role-deleting removal calls this, with checks of its frozen identity and complete inventory. */
  readonly detachFuseForRemoval?: (frozen: {
    roleDigest: string;
    install: string;
    hosting: "eks" | "ecs";
    verifyRemoval: () => Promise<void>;
  }) => Promise<void>;
  readonly fuse: FusePort;
  readonly reportFuseDrift?: (notice: FuseDriftNotice) => void;
  readonly confirmClosedReceipt?: (key: string, verify: () => Promise<boolean>) => Promise<boolean>;
  readonly localOnly?: () => boolean;
  readonly settling?: (until: number) => void;
  readonly recordWrite?: (lease: string, event: WindowWrite) => void;
  readonly policyScope?: "eks" | "ecs";
  readonly legacyHosting?: true;
  readonly installationHosting?: () => Promise<WindowHosting | null>;
  readonly closure?: WindowClosure;
  readonly removalToken?: string;
  /** The ARNs of Wardensec-Deploy-1..n in this account and partition. */
  readonly policyArns: readonly string[];
  roleTags(): Promise<Readonly<Record<string, string>>>;
  /**
   * Writes tags. `prepare`, when given, is a re-read that runs before the send — on the shared-journal port after
   * its reservation, so a prepare that throws rolls the reservation back and nothing is sent. Every wrapper that
   * overrides this method forwards `prepare` after its own guard; there is no second, unguarded write path.
   */
  tagRole(tags: Readonly<Record<string, string>>, prepare?: () => Promise<void>): Promise<void>;
  untagRole(keys: readonly string[], markers?: SettlementMarkers): Promise<void>;
  attachedPolicies(): Promise<readonly string[]>;
  /** The names of the role's inline policies. */
  inlinePolicies(): Promise<readonly string[]>;
  attachPolicy(arn: string, owner?: string, prepare?: () => Promise<void>): Promise<void>;
  /** `asOf`: the time a sweep judged the policy unowned at, so the write's own check judges by the same clock. */
  detachPolicy(arn: string, except?: string, asOf?: number): Promise<void>;
  stackStatus(ref: StackRef): Promise<string | null>;
  /** The ClientRequestToken of the stack's newest event, null when it carries none; throws when unread. */
  stackOperation(ref: StackRef): Promise<string | null>;
  /** Newest first. An earlier exact operation needs the complete, ordered chain of approved terminal events. */
  stackHistory?(ref: OperationRef, tokens: readonly string[]): Promise<boolean>;
  /** Recovery's reads for a request the journal says was submitting when its process stopped. */
  readonly stackSends?: StackSendReads;
  now(): number;
  wallNow?(): number;
  /** S3's time from the shared journal, where one exists and takes writes; null or absent otherwise. */
  serverNow?(): Promise<number | null>;
  sleep(ms: number): Promise<void>;
  random(n: number): Uint8Array;
}

/** Product-authored diagnostics only. Never construct from AWS messages, inputs or filesystem paths. */
export class WindowDiagnostic extends Error {}
/**
 * A deploy-window guard reached again from its own checks, for the same lease: it stops at once, having sent nothing,
 * instead of checking itself until the lease runs out. The lease keeps the reason, so its close verifies in full.
 */
export function windowGuardReentered(lease: { verificationFailure?: string }): WindowDiagnostic {
  lease.verificationFailure =
    "The deployment stopped because the deploy window's own check called back into its guard before anything was sent. Its deploy-window marker was retained.";
  return new WindowDiagnostic(lease.verificationFailure);
}
/** Fuse policy missing or holding a nonconforming document. */
export class FuseDamagedError extends WindowDiagnostic {}
/** Fuse policy hit IAM's 5-version cap and could not prune a non-default version. */
export class FuseVersionCapError extends WindowDiagnostic {}
/** Fuse readback did not settle within bounds after bounded retries (not document damage). */
export class FuseReadbackError extends WindowDiagnostic {}
/** The live default version changed between GetPolicy and GetPolicyVersion. */
export class FuseDefaultChangedError extends Error {}
/**
 * An administrator's fuse lock store found the lock's bucket missing and read the account as a fresh A02 before
 * wardensec-applier: no wardensec-applier, no wardensec-gate and no Wardensec-Applier-Fuse, so no other fuse writer
 * exists. Only the fence below acts on it, and only before the write starts.
 */
export class FuseLockStoreAbsent extends Error {}

export const MAX_REATTACH = 2;
export const FUSE_CLOCK_FUNCTION = "wardensec-applier-fuse";

const DEPLOY_HOSTING_TAG = "wardensec:hosting";
export const DEPLOY_DEFEND_TAG = "wardensec:defend";

export interface WindowHosting {
  readonly hosting: "eks" | "ecs";
  readonly legacy?: boolean;
}

export class WindowHostingUnread extends WindowDiagnostic {}
export class WindowHostingMismatch extends WindowDiagnostic {}

export function hostingPolicyArns(
  arns: readonly string[],
  tags: Readonly<Record<string, string>>,
  installation: WindowHosting | null,
  roleName = DEPLOY_ROLE_NAME,
): readonly string[] {
  if (installation === null)
    throw new WindowHostingUnread(`The installation hosting could not be established for role/${roleName}.`);
  const tagged = tags[DEPLOY_HOSTING_TAG];
  if (tagged === undefined) {
    // A legacy install's role predates the hosting tag, not the fuse: its set is the EKS set like any other, and an
    // account whose base-deploy does not yet create the fuse refuses at the fuse read, never silently without it.
    if (installation.hosting === "eks" && installation.legacy === true) return windowPolicySets(arns).eks;
    throw new WindowHostingUnread(`Could not read the wardensec:hosting tag on role/${roleName}.`);
  }
  if (tagged !== installation.hosting)
    throw new WindowHostingMismatch("The deploy role hosting differs from the caller's policy scope.");
  const defend = tags[DEPLOY_DEFEND_TAG];
  if (defend !== undefined && defend !== "watch" && defend !== "defend")
    throw new WindowHostingMismatch("The deploy role's product tag is unknown.");
  return windowPolicySets(arns, defend === "defend")[installation.hosting];
}

export async function deploymentWindowHosting(
  port: Pick<WindowPort, "policyScope" | "legacyHosting" | "installationHosting">,
): Promise<WindowHosting | null> {
  if (port.policyScope !== undefined) return { hosting: port.policyScope, legacy: port.legacyHosting === true };
  return (await port.installationHosting?.()) ?? null;
}

export type WindowAttachmentScope = Pick<
  WindowPort,
  "policyArns" | "roleGeneration" | "policyScope" | "legacyHosting" | "installationHosting"
> &
  Partial<Pick<WindowPort, "roleTags">>;

/** The exact known fuse for this hosting is the only policy allowed to remain at rest. */
export async function nonFuseAttachments(
  port: WindowAttachmentScope,
  attached: readonly string[],
  tags?: Readonly<Record<string, string>>,
  hosting?: WindowHosting,
): Promise<readonly string[]> {
  if (port.roleGeneration !== "2") return attached;
  const roleName = windowDeployRoleName(port);
  const observed = tags ?? (await port.roleTags?.());
  if (!observed?.[DEPLOY_HOSTING_TAG])
    throw new WindowHostingUnread(`Could not read the wardensec:hosting tag on role/${roleName}.`);
  const scope = hostingPolicyArns(
    port.policyArns,
    observed,
    hosting ?? (await deploymentWindowHosting(port)),
    roleName,
  );
  const fuse = scope.find(isFusePolicy);
  return attached.filter((arn) => arn !== fuse);
}

export function errorCode(e: unknown): string {
  const o = e as { code?: unknown; name?: unknown } | null;
  const raw = typeof o?.code === "string" ? o.code : typeof o?.name === "string" ? o.name : "Error";
  return raw !== "Error" && /^[A-Za-z][A-Za-z0-9._]{0,63}$/.test(raw) && redactString(raw) === raw
    ? raw
    : "unclassified failure";
}

export const notAttached = (e: unknown): boolean => /^NoSuchEntity(Exception)?$/.test(errorCode(e));

export const FUSE_POLICY_NAMES: Readonly<Record<"eks" | "ecs", string>> = Object.freeze({
  eks: "Wardensec-Deploy-Fuse",
  ecs: "Wardensec-Deploy-Ecs-Fuse",
});

export function isFusePolicy(arn: string): boolean {
  return arn.endsWith(`:policy/${FUSE_POLICY_NAMES.eks}`) || arn.endsWith(`:policy/${FUSE_POLICY_NAMES.ecs}`);
}

export function fuseLast(arns: readonly string[]): string[] {
  return [...arns.filter((a) => !isFusePolicy(a)), ...arns.filter(isFusePolicy)];
}

export function fusePolicyArn(arns: readonly string[], hosting: "eks" | "ecs"): string {
  const namespace = arns[0]?.split(":policy/")[0];
  if (namespace === undefined) throw new WindowDiagnostic("the window's policy ARNs do not name an account");
  return `${namespace}:policy/${FUSE_POLICY_NAMES[hosting]}`;
}

export const FUSE_GRACE_SECONDS = 6 * 60 * 60;
export const FUSE_SANITY_SLACK_SECONDS = 25 * 60;
export const MAX_FUSE_SPAN_SECONDS = FUSE_GRACE_SECONDS + FUSE_SANITY_SLACK_SECONDS;
export const FUSE_EXTENSION_FLOOR_SECONDS = 30 * 60;
export const FUSE_TEMPLATE_DEADLINE_S = 0;
export const MAX_FUSE_EPOCH_S = 253_402_300_799; // 9999-12-31T23:59:59Z
export const FUSE_LOCK_TTL_MS = 60_000;
export const FUSE_LOCK_WRITE_HEADROOM_MS = 15_000;
export const FUSE_CLOCK_IAM_TIMEOUT_MS = 10_000;

export function fuseLockKey(hosting: "eks" | "ecs"): string {
  return `fuse-lock/${hosting}.json`;
}

export function fuseHostingFromArn(arn: string): "eks" | "ecs" | null {
  if (arn.endsWith(`:policy/${FUSE_POLICY_NAMES.ecs}`)) return "ecs";
  if (arn.endsWith(`:policy/${FUSE_POLICY_NAMES.eks}`)) return "eks";
  return null;
}

export function isValidClockMs(ms: number): boolean {
  return typeof ms === "number" && Number.isFinite(ms) && ms >= 0 && Math.floor(ms / 1000) <= MAX_FUSE_EPOCH_S;
}

export function isValidFuseEpochS(s: number): boolean {
  return typeof s === "number" && Number.isSafeInteger(s) && s >= 0 && s <= MAX_FUSE_EPOCH_S;
}

export type FuseDocument = ReturnType<typeof fuseDocument>;

const fuseIso = (deadlineS: number): string => new Date(deadlineS * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

export function fuseDocument(deadlineS: number) {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "FuseTime",
        Effect: "Deny",
        Action: "*",
        Resource: "*",
        Condition: { DateGreaterThan: { "aws:CurrentTime": fuseIso(deadlineS) } },
      },
      {
        Sid: "FuseMissing",
        Effect: "Deny",
        Action: "*",
        Resource: "*",
        Condition: { Null: { "aws:CurrentTime": "true" } },
      },
    ],
  } as const;
}

export function fuseDocumentText(deadlineS: number): string {
  return JSON.stringify(fuseDocument(deadlineS));
}

const FUSE_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

export function parseFuseDocument(text: string): { readonly deadlineS: number } | null {
  let value: unknown;
  try {
    value = parseUnknown(decodeURIComponent(text));
  } catch {
    return null;
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const doc = value as Record<string, unknown>;
  if (Object.keys(doc).length !== 2 || doc.Version !== "2012-10-17" || !Array.isArray(doc.Statement)) return null;
  if (doc.Statement.length !== 2) return null;
  let deadlineS: number | null = null;
  let missing = false;
  for (const raw of doc.Statement) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
    const s = raw as Record<string, unknown>;
    if (Object.keys(s).length !== 5 || s.Effect !== "Deny" || s.Action !== "*" || s.Resource !== "*") return null;
    const condition = s.Condition as Record<string, unknown> | null;
    if (condition === null || typeof condition !== "object" || Array.isArray(condition)) return null;
    if (s.Sid === "FuseTime") {
      if (deadlineS !== null || Object.keys(condition).length !== 1) return null;
      const timed = condition.DateGreaterThan as Record<string, unknown> | null;
      if (timed === null || typeof timed !== "object" || Array.isArray(timed)) return null;
      const at = timed["aws:CurrentTime"];
      if (Object.keys(timed).length !== 1 || typeof at !== "string" || !FUSE_ISO.test(at)) return null;
      const parsed = Date.parse(at);
      if (!Number.isSafeInteger(parsed) || parsed < 0 || fuseIso(parsed / 1000) !== at) return null;
      deadlineS = parsed / 1000;
    } else if (s.Sid === "FuseMissing") {
      if (missing || Object.keys(condition).length !== 1) return null;
      const nul = condition.Null as Record<string, unknown> | null;
      if (nul === null || typeof nul !== "object" || Array.isArray(nul)) return null;
      if (Object.keys(nul).length !== 1 || nul["aws:CurrentTime"] !== "true") return null;
      missing = true;
    } else return null;
  }
  return deadlineS !== null && missing ? { deadlineS } : null;
}

export function fuseDeadlineState(deadlineS: number, nowS: number): "past" | "live" | "above" {
  if (deadlineS <= nowS) return "past";
  return deadlineS <= nowS + MAX_FUSE_SPAN_SECONDS ? "live" : "above";
}

export interface FuseVersion {
  readonly id: string;
  readonly isDefault: boolean;
  readonly createDate?: number | null;
}

export interface FuseDocumentRead {
  readonly text: string;
  readonly versionId?: string;
}

export interface FuseClockReply {
  readonly deadlineS: number;
  readonly versionId?: string;
  readonly drift?: boolean;
}

export interface FuseDriftNotice {
  readonly fuseArn: string;
  readonly previousDeadlineS: number;
  readonly deadlineS: number;
}

export interface FuseLockStore {
  get(hosting: "eks" | "ecs"): Promise<{ readonly body: string; readonly etag: string } | null>;
  putIfAbsent(
    hosting: "eks" | "ecs",
    body: string,
  ): Promise<{ readonly ok: true; readonly etag: string | null } | { readonly ok: false }>;
  putIfMatch(
    hosting: "eks" | "ecs",
    body: string,
    etag: string,
  ): Promise<{ readonly ok: true; readonly etag: string | null } | { readonly ok: false }>;
}

/**
 * The fuse policy port. Runtime openers (gate, retire, applier) hold read-only IAM access (`document`) plus
 * `requestDeadline` invoking the administrator-owned `wardensec-applier-fuse` Lambda. Administrator sessions and
 * `wardensec-applier-fuse` itself use direct version writes (`setDocument`, `versions`, `deleteVersion`) fenced by
 * the estate-wide S3 ETag CAS lock (`lock`).
 */
export interface FusePort {
  document(arn: string): Promise<string | FuseDocumentRead>;
  requestDeadline?(arn: string, mode: "ensure" | "extend", requiredDeadlineS: number): Promise<FuseClockReply>;
  setDocument?(arn: string, text: string, beforeSend?: () => void): Promise<string | void>;
  versions?(arn: string): Promise<readonly FuseVersion[]>;
  deleteVersion?(arn: string, id: string, beforeSend?: () => void): Promise<void>;
  readonly lock?: FuseLockStore;
  readonly lockNow?: () => number;
  readonly lockSleep?: (ms: number) => Promise<void>;
}

const fuseName = (arn: string): string => arn.slice(arn.lastIndexOf("/") + 1) || "the fuse policy";

export const fuseMissing = (arn: string): FuseDamagedError =>
  new FuseDamagedError(
    `The deploy-window fuse policy ${fuseName(arn)} does not exist in this account. Run \`${releaseCommand("base-update", undefined, [], "<release>")}\` to create it, then resume.`,
  );

export const fuseDamaged = (arn: string): FuseDamagedError =>
  new FuseDamagedError(
    `The deploy-window fuse policy ${fuseName(arn)} does not hold the fuse document. Once the deploy window is idle and detached, an administrator must repair it by running \`${releaseCommand("base-update", undefined, [], "<release>")}\`.`,
  );

export const fuseVersionCap = (arn: string, pruneDetail?: string): FuseVersionCapError =>
  new FuseVersionCapError(
    `The deploy-window fuse policy ${fuseName(arn)} holds five versions and none could be deleted. An administrator must delete a non-default version of it.${pruneDetail ? ` Prune detail: ${pruneDetail}.` : ""}`,
  );

export type FuseRead =
  | { readonly deadlineS: number; readonly versionId?: string }
  | { readonly missing: true }
  | { readonly damaged: true; readonly versionId?: string };

export async function readFuse(port: Pick<WindowPort, "fuse">, arn: string): Promise<FuseRead> {
  for (let attempt = 0; attempt <= MAX_REATTACH; attempt++) {
    let raw: string | FuseDocumentRead;
    try {
      raw = await port.fuse.document(arn);
    } catch (e) {
      if (notAttached(e)) return { missing: true };
      if (e instanceof FuseDefaultChangedError && attempt < MAX_REATTACH) continue;
      throw e;
    }
    const text = typeof raw === "string" ? raw : raw.text;
    const versionId = typeof raw === "string" ? undefined : raw.versionId;
    const parsed = parseFuseDocument(text);
    return parsed === null
      ? { damaged: true, ...(versionId ? { versionId } : {}) }
      : { deadlineS: parsed.deadlineS, ...(versionId ? { versionId } : {}) };
  }
  throw new FuseReadbackError(
    `The deploy-window fuse policy ${fuseName(arn)} changed its default version repeatedly during readback.`,
  );
}

const FUSE_VERSION_KEEP = 3;

// Per-fuse serialization for direct writers so concurrent callers with distinct deadlines cannot interleave and regress.
const fuseWriteChains = new Map<string, Promise<void>>();

export async function withFuseLock<T>(arn: string, fn: () => Promise<T>): Promise<T> {
  const previous = fuseWriteChains.get(arn) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = previous.then(() => gate);
  fuseWriteChains.set(arn, chained);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (fuseWriteChains.get(arn) === chained) fuseWriteChains.delete(arn);
  }
}

function versionOrder(a: FuseVersion, b: FuseVersion): number {
  const ta = a.createDate ?? Number.NaN;
  const tb = b.createDate ?? Number.NaN;
  if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) return ta - tb;
  const na = /^v(\d+)$/.exec(a.id);
  const nb = /^v(\d+)$/.exec(b.id);
  if (na && nb) return Number(na[1]) - Number(nb[1]);
  return a.id.localeCompare(b.id);
}

const FUSE_LOCK_ATTEMPTS = 25;
const FUSE_PROPAGATION_ATTEMPTS = 4;

export interface FusePendingMutation {
  readonly holder: string;
  readonly startedAt: number;
  readonly baseVersionId: string;
  readonly targetDeadline: number;
  readonly acknowledgedVersionId?: string | null;
  readonly previousAcknowledgedVersionId?: string | null;
  readonly repair?: boolean;
}

export interface FuseLockLease {
  checkHeld(minHeadroomMs?: number): void;
  recordPendingMutation(
    baseVersionId: string,
    targetDeadline: number,
    opts?: { readonly repair?: boolean },
  ): Promise<void>;
  recordAcknowledgedVersion(versionId: string): Promise<void>;
  markMutationPending(): void;
  markMutationDefinitiveNoWrite(): Promise<void>;
  markConfirmed(versionId: string | undefined, deadlineS: number): void;
  readonly lastVersionId: string | null;
  readonly lastDeadline: number | null;
  readonly acknowledgedVersionId: string | null;
}

interface FuseLockRecord {
  readonly holder: string | null;
  readonly expiresAt: number;
  readonly lastVersionId: string | null;
  readonly lastDeadline: number | null;
  readonly pending: FusePendingMutation | null;
}

type PendingReconcileResult =
  | { readonly resolved: true; readonly versionId: string; readonly deadlineS: number | null }
  | { readonly resolved: false };

function parsePendingMutation(raw: unknown): FusePendingMutation | null | "invalid" {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return "invalid";
  const p = raw as Record<string, unknown>;
  if (
    typeof p.holder !== "string" ||
    p.holder.length === 0 ||
    typeof p.startedAt !== "number" ||
    !isValidClockMs(p.startedAt) ||
    typeof p.baseVersionId !== "string" ||
    p.baseVersionId.length === 0 ||
    typeof p.targetDeadline !== "number" ||
    !isValidFuseEpochS(p.targetDeadline)
  ) {
    return "invalid";
  }
  const ack =
    p.acknowledgedVersionId === undefined || p.acknowledgedVersionId === null
      ? null
      : typeof p.acknowledgedVersionId === "string" && p.acknowledgedVersionId.length > 0
        ? p.acknowledgedVersionId
        : "invalid";
  if (ack === "invalid") return "invalid";
  const prevAck =
    p.previousAcknowledgedVersionId === undefined || p.previousAcknowledgedVersionId === null
      ? null
      : typeof p.previousAcknowledgedVersionId === "string" && p.previousAcknowledgedVersionId.length > 0
        ? p.previousAcknowledgedVersionId
        : "invalid";
  if (prevAck === "invalid") return "invalid";
  if (p.repair !== undefined && typeof p.repair !== "boolean") return "invalid";
  return {
    holder: p.holder,
    startedAt: p.startedAt,
    baseVersionId: p.baseVersionId,
    targetDeadline: p.targetDeadline,
    ...(ack !== null ? { acknowledgedVersionId: ack } : {}),
    ...(prevAck !== null ? { previousAcknowledgedVersionId: prevAck } : {}),
    ...(p.repair === true ? { repair: true } : {}),
  };
}

function parseFuseLockRecord(body: string): FuseLockRecord | null | "malformed_pending" {
  let raw: unknown;
  try {
    raw = parseUnknown(body);
  } catch {
    return null;
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  const holder = o.holder;
  const expiresAt = o.expiresAt;
  if ((holder !== null && (typeof holder !== "string" || holder.length === 0)) || typeof expiresAt !== "number")
    return null;
  if (!Number.isFinite(expiresAt) || expiresAt < 0) return null;
  const lastVersionId = typeof o.lastVersionId === "string" && o.lastVersionId.length > 0 ? o.lastVersionId : null;
  const lastDeadline = typeof o.lastDeadline === "number" && isValidFuseEpochS(o.lastDeadline) ? o.lastDeadline : null;
  const pending = parsePendingMutation(o.pending);
  if (pending === "invalid") return "malformed_pending";
  return { holder, expiresAt, lastVersionId, lastDeadline, pending };
}

function isS3AccessDenied(e: unknown): boolean {
  if (!(e instanceof Error)) return false;
  const o = e as { status?: unknown; httpStatus?: unknown };
  const status = o.status ?? o.httpStatus;
  return status === 403 && /^AccessDenied(Exception)?$/.test(errorCode(e));
}

/**
 * Estate-wide S3 ETag Compare-And-Swap lease lock shared by all `wardensec-applier-fuse` containers and all direct
 * administrator fuse writers. Uses only `s3:GetObject` and conditional `s3:PutObject` (`If-None-Match` / `If-Match`).
 * On first use without `s3:ListBucket`, S3 returns 403 `AccessDenied` for a missing key; one conditional
 * `PutObject(If-None-Match: "*")` distinguishes a missing key (200) from an existing unreadable key (412/409) or true
 * permission denial (403). Persists a durable `pending` record before `CreatePolicyVersion`, preserves uncertainty
 * across failed S3 checkpoints and unpropagated IAM writes, and never auto-clears an unresolved mutation until IAM
 * readback catches up.
 */
export async function withS3FuseLock<T>(
  store: FuseLockStore,
  hosting: "eks" | "ecs",
  now: () => number,
  sleep: (ms: number) => Promise<void>,
  fn: (lease: FuseLockLease) => Promise<T>,
  reconcilePending?: (pending: FusePendingMutation) => Promise<PendingReconcileResult>,
): Promise<T> {
  const holder = randomUUID();
  let acquiredEtag: string | null = null;
  let expiresAt = 0;
  let prevLastVersionId: string | null = null;
  let prevLastDeadline: number | null = null;
  for (let attempt = 0; attempt < FUSE_LOCK_ATTEMPTS; attempt++) {
    const startMs = now();
    if (!isValidClockMs(startMs)) throw new FuseReadbackError("The fuse writer clock is outside valid bounds.");
    expiresAt = startMs + FUSE_LOCK_TTL_MS;
    let current: { readonly body: string; readonly etag: string } | null;
    try {
      current = await store.get(hosting);
    } catch (err) {
      if (!isS3AccessDenied(err)) throw err;
      const initPayload = JSON.stringify({
        holder,
        expiresAt,
        lastVersionId: null,
        lastDeadline: null,
        pending: null,
      });
      const put = await store.putIfAbsent(hosting, initPayload);
      if (put.ok && put.etag !== null) {
        acquiredEtag = put.etag;
        prevLastVersionId = null;
        prevLastDeadline = null;
        break;
      }
      // Key existed (412/409) so GetObject 403 was a genuine read denial, or S3 returned no ETag: fail closed.
      throw err;
    }
    if (current === null) {
      const payload = JSON.stringify({ holder, expiresAt, lastVersionId: null, lastDeadline: null, pending: null });
      const put = await store.putIfAbsent(hosting, payload);
      if (put.ok && put.etag !== null) {
        acquiredEtag = put.etag;
        prevLastVersionId = null;
        prevLastDeadline = null;
        break;
      }
    } else {
      const parsed = parseFuseLockRecord(current.body);
      if (parsed === "malformed_pending") {
        throw new FuseReadbackError(
          `The estate-wide fuse lock (${fuseLockKey(hosting)}) holds a malformed pending mutation record.`,
        );
      }
      if (parsed === null || parsed.holder === null || startMs >= parsed.expiresAt) {
        let carryVersionId = parsed?.lastVersionId ?? null;
        let carryDeadline = parsed?.lastDeadline ?? null;
        if (parsed?.pending) {
          const pending = parsed.pending;
          const reconciled = reconcilePending ? await reconcilePending(pending) : { resolved: false as const };
          if (reconciled.resolved) {
            carryVersionId = reconciled.versionId;
            if (pending.repair && reconciled.deadlineS === FUSE_TEMPLATE_DEADLINE_S) {
              carryDeadline = reconciled.deadlineS;
            } else if (reconciled.deadlineS !== null) {
              const nowS = Math.floor(startMs / 1000);
              const prevValid =
                carryDeadline !== null && fuseDeadlineState(carryDeadline, nowS) !== "above" ? carryDeadline : null;
              carryDeadline = prevValid !== null && reconciled.deadlineS < prevValid ? prevValid : reconciled.deadlineS;
            }
          } else if (pending.acknowledgedVersionId != null) {
            throw new FuseReadbackError(
              `The estate-wide fuse lock (${fuseLockKey(hosting)}) holds a positively acknowledged IAM mutation (${pending.acknowledgedVersionId}) that has not yet propagated to IAM readback.`,
            );
          } else if (pending.previousAcknowledgedVersionId != null) {
            throw new FuseReadbackError(
              `The estate-wide fuse lock (${fuseLockKey(hosting)}) holds an unresolved IAM mutation from ${pending.baseVersionId} after previously acknowledged mutation ${pending.previousAcknowledgedVersionId} that has not yet propagated to IAM readback.`,
            );
          } else {
            throw new FuseReadbackError(
              `The estate-wide fuse lock (${fuseLockKey(hosting)}) holds an unresolved IAM mutation from ${pending.baseVersionId} that has not yet propagated to IAM readback.`,
            );
          }
        }
        const payload = JSON.stringify({
          holder,
          expiresAt,
          lastVersionId: carryVersionId,
          lastDeadline: carryDeadline,
          pending: null,
        });
        const put = await store.putIfMatch(hosting, payload, current.etag);
        if (put.ok && put.etag !== null) {
          acquiredEtag = put.etag;
          prevLastVersionId = carryVersionId;
          prevLastDeadline = carryDeadline;
          break;
        }
      }
    }
    if (attempt + 1 < FUSE_LOCK_ATTEMPTS) await sleep(Math.min(250, 40 * (attempt + 1)));
  }
  if (acquiredEtag === null) {
    throw new FuseReadbackError(
      `The estate-wide fuse lock (${fuseLockKey(hosting)}) is held by another writer and could not be acquired.`,
    );
  }
  let currentEtag: string = acquiredEtag;
  let mutationUncertain = false;
  let anyUnconfirmedWrite = false;
  let wrotePending = false;
  let checkpointChanged = false;
  let released = false;
  let activePending: FusePendingMutation | null = null;
  let expectedVersionId: string | null = null;
  let confirmedVersionId = prevLastVersionId;
  let confirmedDeadline = prevLastDeadline;
  const lease: FuseLockLease = {
    checkHeld(minHeadroomMs = 0) {
      const t = now();
      if (!isValidClockMs(t) || t >= expiresAt || (minHeadroomMs > 0 && expiresAt - t < minHeadroomMs)) {
        throw new FuseReadbackError(
          `The estate-wide fuse lock (${fuseLockKey(hosting)}) expired or lacks sufficient headroom before the fuse write completed.`,
        );
      }
    },
    async recordPendingMutation(baseVersionId, targetDeadline, opts) {
      lease.checkHeld(FUSE_LOCK_WRITE_HEADROOM_MS);
      const startedAt = now();
      if (!isValidClockMs(startedAt)) {
        throw new FuseReadbackError("The fuse writer clock is outside valid bounds.");
      }
      const nextPending: FusePendingMutation = {
        holder,
        startedAt,
        baseVersionId,
        targetDeadline,
        ...(expectedVersionId !== null ? { previousAcknowledgedVersionId: expectedVersionId } : {}),
        ...(opts?.repair === true ? { repair: true } : {}),
      };
      const put = await store.putIfMatch(
        hosting,
        JSON.stringify({
          holder,
          expiresAt,
          lastVersionId: confirmedVersionId,
          lastDeadline: confirmedDeadline,
          pending: nextPending,
        }),
        currentEtag,
      );
      if (!put.ok || put.etag === null) {
        throw new FuseReadbackError(
          `The estate-wide fuse lock (${fuseLockKey(hosting)}) changed before persisting the pending IAM mutation.`,
        );
      }
      currentEtag = put.etag;
      activePending = nextPending;
      wrotePending = true;
      mutationUncertain = true;
      // Re-verify remaining headroom AFTER the S3 write completes so IAM is never called past lease expiry.
      // Because IAM has not been invoked yet, durably retire this pending attempt (preserving any earlier ack) on refusal.
      try {
        lease.checkHeld(FUSE_LOCK_WRITE_HEADROOM_MS);
      } catch (err) {
        await lease.markMutationDefinitiveNoWrite();
        throw err;
      }
    },
    async recordAcknowledgedVersion(versionId) {
      anyUnconfirmedWrite = true;
      mutationUncertain = true;
      if (versionId.length > 0) {
        expectedVersionId = versionId;
        if (activePending !== null) {
          const { previousAcknowledgedVersionId: _ignored, ...rest } = activePending;
          const updatedPending: FusePendingMutation = { ...rest, acknowledgedVersionId: versionId };
          activePending = updatedPending;
          let put: { readonly ok: true; readonly etag: string | null } | { readonly ok: false };
          try {
            put = await store.putIfMatch(
              hosting,
              JSON.stringify({
                holder,
                expiresAt,
                lastVersionId: confirmedVersionId,
                lastDeadline: confirmedDeadline,
                pending: updatedPending,
              }),
              currentEtag,
            );
          } catch {
            throw new FuseReadbackError(
              `The estate-wide fuse lock (${fuseLockKey(hosting)}) could not persist the acknowledged IAM mutation (${versionId}).`,
            );
          }
          if (!put.ok || put.etag === null) {
            throw new FuseReadbackError(
              `The estate-wide fuse lock (${fuseLockKey(hosting)}) changed before persisting the acknowledged IAM mutation (${versionId}).`,
            );
          }
          currentEtag = put.etag;
        }
      }
    },
    markMutationPending() {
      mutationUncertain = true;
    },
    async markMutationDefinitiveNoWrite() {
      if (!anyUnconfirmedWrite) {
        if (activePending !== null) {
          let put: { readonly ok: true; readonly etag: string | null } | { readonly ok: false };
          try {
            put = await store.putIfMatch(
              hosting,
              JSON.stringify({
                holder,
                expiresAt,
                lastVersionId: confirmedVersionId,
                lastDeadline: confirmedDeadline,
                pending: null,
              }),
              currentEtag,
            );
          } catch {
            throw new FuseReadbackError(
              `The estate-wide fuse lock (${fuseLockKey(hosting)}) could not clear a definitively refused IAM mutation.`,
            );
          }
          if (!put.ok || put.etag === null) {
            throw new FuseReadbackError(
              `The estate-wide fuse lock (${fuseLockKey(hosting)}) changed before clearing a definitively refused IAM mutation.`,
            );
          }
          currentEtag = put.etag;
          wrotePending = false;
        }
        mutationUncertain = false;
        activePending = null;
        return;
      }
      if (expectedVersionId !== null && activePending !== null) {
        const { previousAcknowledgedVersionId: _ignored, ...rest } = activePending;
        const restoredPending: FusePendingMutation = { ...rest, acknowledgedVersionId: expectedVersionId };
        activePending = restoredPending;
        let put: { readonly ok: true; readonly etag: string | null } | { readonly ok: false };
        try {
          put = await store.putIfMatch(
            hosting,
            JSON.stringify({
              holder,
              expiresAt,
              lastVersionId: confirmedVersionId,
              lastDeadline: confirmedDeadline,
              pending: restoredPending,
            }),
            currentEtag,
          );
        } catch {
          throw new FuseReadbackError(
            `The estate-wide fuse lock (${fuseLockKey(hosting)}) could not restore the earlier acknowledged IAM mutation (${expectedVersionId}).`,
          );
        }
        if (!put.ok || put.etag === null) {
          throw new FuseReadbackError(
            `The estate-wide fuse lock (${fuseLockKey(hosting)}) changed before restoring the earlier acknowledged IAM mutation (${expectedVersionId}).`,
          );
        }
        currentEtag = put.etag;
      }
    },
    markConfirmed(versionId, deadlineS) {
      if (versionId && versionId !== confirmedVersionId) {
        confirmedVersionId = versionId;
        checkpointChanged = true;
      }
      if (deadlineS !== confirmedDeadline) {
        confirmedDeadline = deadlineS;
        checkpointChanged = true;
      }
      mutationUncertain = false;
      anyUnconfirmedWrite = false;
      activePending = null;
      expectedVersionId = null;
    },
    get lastVersionId() {
      return prevLastVersionId;
    },
    get lastDeadline() {
      return prevLastDeadline;
    },
    get acknowledgedVersionId() {
      return expectedVersionId;
    },
  };
  try {
    const result = await fn(lease);
    if (!mutationUncertain && !anyUnconfirmedWrite && (wrotePending || checkpointChanged)) {
      let put: { readonly ok: true; readonly etag: string | null } | { readonly ok: false };
      try {
        put = await store.putIfMatch(
          hosting,
          JSON.stringify({
            holder: null,
            expiresAt: 0,
            lastVersionId: confirmedVersionId,
            lastDeadline: confirmedDeadline,
            pending: null,
          }),
          currentEtag,
        );
      } catch {
        throw new FuseReadbackError(
          `The estate-wide fuse lock (${fuseLockKey(hosting)}) could not persist the confirmed fuse checkpoint.`,
        );
      }
      if (!put.ok || put.etag === null) {
        throw new FuseReadbackError(
          `The estate-wide fuse lock (${fuseLockKey(hosting)}) changed before persisting the confirmed fuse checkpoint.`,
        );
      }
      currentEtag = put.etag;
      released = true;
    }
    return result;
  } finally {
    if (!released && !mutationUncertain && !anyUnconfirmedWrite && !wrotePending && !checkpointChanged) {
      await store
        .putIfMatch(
          hosting,
          JSON.stringify({
            holder: null,
            expiresAt: 0,
            lastVersionId: confirmedVersionId,
            lastDeadline: confirmedDeadline,
            pending: null,
          }),
          currentEtag,
        )
        .catch(() => undefined);
    }
  }
}

function makeNoopFuseLease(): FuseLockLease {
  let ack: string | null = null;
  return {
    checkHeld: () => undefined,
    recordPendingMutation: () => Promise.resolve(),
    recordAcknowledgedVersion: (versionId) => {
      if (versionId.length > 0) ack = versionId;
      return Promise.resolve();
    },
    markMutationPending: () => undefined,
    markMutationDefinitiveNoWrite: () => Promise.resolve(),
    markConfirmed: () => {
      ack = null;
    },
    lastVersionId: null,
    lastDeadline: null,
    get acknowledgedVersionId() {
      return ack;
    },
  };
}

async function withFuseWriteFence<T>(
  fuse: FusePort,
  arn: string,
  fn: (lease: FuseLockLease) => Promise<T>,
): Promise<T> {
  if (fuse.lock) {
    const hosting = fuseHostingFromArn(arn);
    if (hosting === null) throw new WindowDiagnostic(`The fuse ARN ${fuseName(arn)} does not name a known hosting.`);
    const now = fuse.lockNow ?? Date.now;
    const sleep = fuse.lockSleep ?? (() => Promise.resolve());
    const reconcilePending = async (pending: FusePendingMutation): Promise<PendingReconcileResult> => {
      const read = await readFuse({ fuse }, arn);
      if ("missing" in read || !read.versionId) return { resolved: false };
      const versions = fuse.versions ? await fuse.versions(arn).catch(() => null) : null;
      if (pending.acknowledgedVersionId != null) {
        if (!isAtOrAfterLastVersion(read.versionId, pending.acknowledgedVersionId, versions))
          return { resolved: false };
        return {
          resolved: true,
          versionId: read.versionId,
          deadlineS: "damaged" in read ? null : read.deadlineS,
        };
      }
      const movedPastBase =
        read.versionId !== pending.baseVersionId &&
        isAtOrAfterLastVersion(read.versionId, pending.baseVersionId, versions);
      const prevAck = pending.previousAcknowledgedVersionId ?? null;
      if (prevAck !== null) {
        const movedPastPrevAck =
          read.versionId !== prevAck && isAtOrAfterLastVersion(read.versionId, prevAck, versions);
        if (movedPastBase && movedPastPrevAck) {
          return {
            resolved: true,
            versionId: read.versionId,
            deadlineS: "damaged" in read ? null : read.deadlineS,
          };
        }
        return { resolved: false };
      }
      if (!movedPastBase) return { resolved: false };
      return {
        resolved: true,
        versionId: read.versionId,
        deadlineS: "damaged" in read ? null : read.deadlineS,
      };
    };
    let entered = false;
    try {
      return await withS3FuseLock(
        fuse.lock,
        hosting,
        now,
        sleep,
        (lease) => {
          entered = true;
          return fn(lease);
        },
        reconcilePending,
      );
    } catch (e) {
      // Only before the write: the store proved this administrator is the account's single fuse writer.
      if (entered || !(e instanceof FuseLockStoreAbsent)) throw e;
    }
  }
  return withFuseLock(arn, () => fn(makeNoopFuseLease()));
}

function versionNumber(id: string): number | null {
  const m = /^v([1-9][0-9]*)$/.exec(id);
  return m ? Number(m[1]) : null;
}

function highestVersionId(
  candidates: readonly (string | null | undefined)[],
  versions: readonly FuseVersion[],
): string | null {
  const unique = [...new Set(candidates.filter((id): id is string => typeof id === "string" && id.length > 0))];
  const [first, ...rest] = unique;
  if (first === undefined) return null;
  let best = first;
  for (const next of rest) {
    const bestEntry = versions.find((v) => v.id === best);
    const nextEntry = versions.find((v) => v.id === next);
    if (bestEntry !== undefined && nextEntry !== undefined) {
      if (versionOrder(bestEntry, nextEntry) < 0) best = next;
      continue;
    }
    const bestN = versionNumber(best);
    const nextN = versionNumber(next);
    if (bestN !== null && nextN !== null) {
      if (nextN > bestN) best = next;
      continue;
    }
    if (nextEntry?.isDefault && !bestEntry?.isDefault) best = next;
  }
  return best;
}

function isAtOrAfterLastVersion(
  currentId: string | undefined,
  lastId: string,
  versions: readonly FuseVersion[] | null,
): boolean {
  if (currentId === lastId) return true;
  if (currentId === undefined || versions === null) return false;
  const curEntry = versions.find((v) => v.id === currentId);
  if (!curEntry?.isDefault) return false;
  const lastEntry = versions.find((v) => v.id === lastId);
  if (lastEntry !== undefined) return versionOrder(lastEntry, curEntry) < 0;
  const curN = versionNumber(currentId);
  const lastN = versionNumber(lastId);
  return curN !== null && lastN !== null && curN > lastN;
}

async function readFuseAtOrAfterLastVersion(
  port: Pick<WindowPort, "fuse">,
  arn: string,
  lease: FuseLockLease,
  opts: {
    readonly expectedVersionId?: string | null;
    readonly allowDeadlineRegression?: boolean;
    readonly nowS?: number;
  } = {},
): Promise<FuseRead> {
  const sleep = port.fuse.lockSleep ?? (() => Promise.resolve());
  const minVersionId = opts.expectedVersionId ?? lease.acknowledgedVersionId ?? lease.lastVersionId;
  let lastStaleReason = `The deploy-window fuse policy ${fuseName(arn)} returned a stale IAM default version behind ${minVersionId ?? "the last write"}.`;
  for (let attempt = 0; attempt < FUSE_PROPAGATION_ATTEMPTS; attempt++) {
    lease.checkHeld();
    const read = await readFuse(port, arn);
    if ("missing" in read) return read;
    let versionOk = minVersionId === null || read.versionId === minVersionId;
    if (!versionOk && minVersionId !== null) {
      const versions = port.fuse.versions ? await port.fuse.versions(arn).catch(() => null) : null;
      versionOk = isAtOrAfterLastVersion(read.versionId, minVersionId, versions);
      if (!versionOk) {
        lastStaleReason = `The deploy-window fuse policy ${fuseName(arn)} returned a stale IAM default version behind ${minVersionId}.`;
      }
    }
    let deadlineOk = true;
    if (versionOk && !opts.allowDeadlineRegression && !("damaged" in read) && lease.lastDeadline !== null) {
      const checkNowS = opts.nowS ?? Math.floor((port.fuse.lockNow?.() ?? Date.now()) / 1000);
      if (fuseDeadlineState(lease.lastDeadline, checkNowS) !== "above" && read.deadlineS < lease.lastDeadline) {
        deadlineOk = false;
        lastStaleReason = `The deploy-window fuse policy ${fuseName(arn)} returned a stale deadline (${read.deadlineS}) behind the last confirmed deadline (${lease.lastDeadline}).`;
      }
    }
    if (versionOk && deadlineOk) return read;
    if (attempt + 1 < FUSE_PROPAGATION_ATTEMPTS) await sleep(150);
  }
  throw new FuseReadbackError(lastStaleReason);
}

/** Direct version write (administrator or FuseClockFunction): prunes oldest verified non-default, writes, trims. */
export async function setFuseDeadlineDirect(
  fuse: FusePort,
  arn: string,
  deadlineS: number,
  leaseOrCheck?: FuseLockLease | (() => void),
  baseVersionId?: string,
  opts?: { readonly repair?: boolean },
): Promise<{ readonly limitExceeded: boolean; readonly versionId?: string }> {
  if (!fuse.versions || !fuse.setDocument || !fuse.deleteVersion)
    throw new WindowDiagnostic(`Direct fuse version writes are unavailable for ${fuseName(arn)}.`);
  if (!isValidFuseEpochS(deadlineS))
    throw new FuseReadbackError(`The fuse deadline for ${fuseName(arn)} is outside representable bounds.`);
  const lease: FuseLockLease =
    typeof leaseOrCheck === "function"
      ? { ...makeNoopFuseLease(), checkHeld: () => leaseOrCheck() }
      : (leaseOrCheck ?? makeNoopFuseLease());
  lease.checkHeld(FUSE_LOCK_WRITE_HEADROOM_MS);
  let versions = [...(await fuse.versions(arn))];
  const dropOldest = async (atCap: boolean) => {
    const candidates = versions.filter((v) => !v.isDefault).sort(versionOrder);
    const victim = candidates[0];
    if (victim === undefined) return false;
    lease.checkHeld(atCap ? FUSE_LOCK_WRITE_HEADROOM_MS : 0);
    if (atCap) lease.markMutationPending();
    let prunePreSendBlocked = false;
    const checkPruneBeforeSend = () => {
      try {
        lease.checkHeld(atCap ? FUSE_LOCK_WRITE_HEADROOM_MS : 0);
      } catch (err) {
        prunePreSendBlocked = true;
        throw err;
      }
    };
    try {
      await fuse.deleteVersion?.(arn, victim.id, checkPruneBeforeSend);
    } catch (e) {
      if (prunePreSendBlocked) {
        await lease.markMutationDefinitiveNoWrite();
        throw e;
      }
      if (e instanceof FuseReadbackError) throw e;
      if (notAttached(e)) {
        versions = versions.filter((v) => v.id !== victim.id);
        return true;
      }
      if (atCap) throw fuseVersionCap(arn, errorCode(e));
      throw e;
    }
    versions = versions.filter((v) => v.id !== victim.id);
    return true;
  };
  while (versions.length >= 5) {
    if (!(await dropOldest(true))) throw fuseVersionCap(arn);
  }
  const currentDefault = versions.find((v) => v.isDefault)?.id;
  const resolvedBase =
    highestVersionId([baseVersionId, currentDefault, lease.lastVersionId, ...versions.map((v) => v.id)], versions) ??
    "unknown";
  await lease.recordPendingMutation(resolvedBase, deadlineS, opts);
  let preSendBlocked = false;
  const checkCreateBeforeSend = () => {
    try {
      lease.checkHeld(FUSE_LOCK_WRITE_HEADROOM_MS);
    } catch (err) {
      preSendBlocked = true;
      throw err;
    }
  };
  let createdVersionId: string | undefined;
  try {
    const created = await fuse.setDocument(arn, fuseDocumentText(deadlineS), checkCreateBeforeSend);
    if (typeof created === "string" && created.length > 0) createdVersionId = created;
  } catch (e) {
    const code = errorCode(e);
    if (/^LimitExceeded(Exception)?$/.test(code)) {
      await lease.markMutationDefinitiveNoWrite();
      return { limitExceeded: true };
    }
    if (
      preSendBlocked ||
      definiteIamRefusal(e) ||
      code === "SdkUnavailable" ||
      code === "InvalidRegion" ||
      code === "ActionNotAllowed"
    ) {
      await lease.markMutationDefinitiveNoWrite();
    }
    throw e;
  }
  await lease.recordAcknowledgedVersion(createdVersionId ?? "");
  versions = [...(await fuse.versions(arn).catch(() => versions))];
  while (versions.length > FUSE_VERSION_KEEP) {
    if (!(await dropOldest(false).catch(() => false))) break;
  }
  return { limitExceeded: false, ...(createdVersionId ? { versionId: createdVersionId } : {}) };
}

export class FuseRepairNoWrite extends WindowDiagnostic {}

/** Repairs an idle damaged fuse policy back to the expired template document under an administrator session. */
export function repairDamagedFuse(
  port: Pick<WindowPort, "fuse"> &
    Partial<Pick<WindowPort, "roleTags" | "attachedPolicies" | "inlinePolicies" | "policyArns">>,
  arn: string,
  verifyIdle?: () => Promise<string | null>,
): Promise<{ readonly versionId?: string }> {
  return withFuseWriteFence(port.fuse, arn, async (lease) => {
    const checkIdleInLock = async () => {
      if (verifyIdle) {
        const hold = await verifyIdle();
        if (hold !== null) {
          throw new WindowDiagnostic(`The deploy window is no longer idle (${hold}); fuse repair was refused.`);
        }
      }
      if (port.attachedPolicies && port.inlinePolicies) {
        const [attached, inline] = await Promise.all([port.attachedPolicies(), port.inlinePolicies()]);
        const windowArns = port.policyArns ? allWindowPolicies(port.policyArns) : [arn];
        if (attached.some((a) => isFusePolicy(a) || windowArns.includes(a)) || inline.length > 0) {
          throw new WindowDiagnostic(
            "The deploy role still carries window or inline policies; fuse repair was refused.",
          );
        }
      }
      if (!verifyIdle && port.roleTags) {
        const tags = await port.roleTags();
        if (
          Object.keys(tags).some((k) =>
            /^wardensec:window:(?:gate|retire|admin|stack|targets|proof|orphan|unconfirmed)/.test(k),
          )
        ) {
          throw new WindowDiagnostic("The deploy role still holds active window tags; fuse repair was refused.");
        }
      }
    };
    const current = await readFuseAtOrAfterLastVersion(port, arn, lease, { allowDeadlineRegression: true });
    if ("missing" in current) throw fuseMissing(arn);
    await checkIdleInLock();
    if (!("damaged" in current)) {
      if (current.deadlineS === FUSE_TEMPLATE_DEADLINE_S) {
        lease.markConfirmed(current.versionId, FUSE_TEMPLATE_DEADLINE_S);
        return { ...(current.versionId ? { versionId: current.versionId } : {}) };
      }
      throw new FuseReadbackError(
        `The deploy-window fuse policy ${fuseName(arn)} is no longer damaged and was not reset.`,
      );
    }
    let sawCap = false;
    let lastBaseVersion = current.versionId;
    for (let round = 0; round <= MAX_REATTACH; round++) {
      await checkIdleInLock();
      const write = await setFuseDeadlineDirect(port.fuse, arn, FUSE_TEMPLATE_DEADLINE_S, lease, lastBaseVersion, {
        repair: true,
      }).catch((error: unknown) => {
        if (
          round === 0 &&
          error !== null &&
          typeof error === "object" &&
          "action" in error &&
          error.action === "CreatePolicyVersion" &&
          definiteIamRefusal(error)
        )
          throw new FuseRepairNoWrite(
            `IAM refused the fuse repair before writing a policy version (${errorCode(error)}).`,
          );
        throw error;
      });
      if (write.limitExceeded) sawCap = true;
      const read = await readFuse(port, arn);
      if ("missing" in read) throw fuseMissing(arn);
      if (read.versionId) lastBaseVersion = read.versionId;
      const ackId = lease.acknowledgedVersionId;
      let ackMatches = ackId === null || read.versionId === ackId;
      if (!ackMatches && ackId !== null) {
        const versions = port.fuse.versions ? await port.fuse.versions(arn).catch(() => null) : null;
        ackMatches = isAtOrAfterLastVersion(read.versionId, ackId, versions);
      }
      if (!("damaged" in read) && read.deadlineS === FUSE_TEMPLATE_DEADLINE_S && ackMatches) {
        lease.markConfirmed(read.versionId, FUSE_TEMPLATE_DEADLINE_S);
        return { ...(read.versionId ? { versionId: read.versionId } : {}) };
      }
    }
    if (sawCap) throw fuseVersionCap(arn);
    throw new FuseReadbackError(
      `The deploy-window fuse policy ${fuseName(arn)} did not read back its repaired template document after ${MAX_REATTACH + 1} attempts.`,
    );
  });
}

function resolveNowS(nowS: number | (() => number)): number {
  const value = typeof nowS === "function" ? nowS() : nowS;
  if (!isValidFuseEpochS(value)) {
    throw new FuseReadbackError("The deploy-window fuse clock is outside valid bounds.");
  }
  return value;
}

function clampRequiredDeadline(requiredS: number, nowS: number): number {
  if (!isValidFuseEpochS(nowS) || !Number.isFinite(requiredS))
    throw new FuseReadbackError("The deploy-window fuse clock or requested deadline is outside valid bounds.");
  const maxS = Math.min(MAX_FUSE_EPOCH_S, nowS + MAX_FUSE_SPAN_SECONDS);
  return Math.max(nowS, Math.min(Math.floor(requiredS), maxS));
}

function isAcceptableDeadline(deadlineS: number, requiredS: number, nowS: number): boolean {
  return deadlineS >= requiredS && fuseDeadlineState(deadlineS, nowS) !== "above";
}

async function ensureFuseInLock(
  port: Pick<WindowPort, "fuse">,
  arn: string,
  requiredS: number,
  nowS: number | (() => number),
  lease: FuseLockLease,
  requireLive: boolean,
  allowHalfGraceSkip: boolean,
): Promise<{
  readonly deadlineS: number;
  readonly versionId?: string;
  readonly drift?: true;
  readonly previousDeadlineS?: number;
}> {
  let drift = false;
  let previousDeadlineS: number | undefined;
  let sawLimitExceeded = false;
  let wrote = false;
  const matchesAcknowledged = async (versionId: string | undefined): Promise<boolean> => {
    const ackId = lease.acknowledgedVersionId;
    if (ackId === null || versionId === ackId) return true;
    const versions = port.fuse.versions ? await port.fuse.versions(arn).catch(() => null) : null;
    return isAtOrAfterLastVersion(versionId, ackId, versions);
  };
  for (let round = 0; round <= MAX_REATTACH; round++) {
    const currentNowS = resolveNowS(nowS);
    const targetS = clampRequiredDeadline(requiredS, currentNowS);
    const read =
      round === 0
        ? await readFuseAtOrAfterLastVersion(port, arn, lease, { nowS: currentNowS })
        : await readFuse(port, arn);
    if ("missing" in read) throw fuseMissing(arn);
    if ("damaged" in read) throw fuseDamaged(arn);
    const state = fuseDeadlineState(read.deadlineS, currentNowS);
    if (round === 0 && allowHalfGraceSkip && state === "live" && read.deadlineS >= targetS - FUSE_GRACE_SECONDS / 2) {
      return read;
    }
    if (state === "above") {
      previousDeadlineS ??= read.deadlineS;
      const w = await setFuseDeadlineDirect(port.fuse, arn, targetS, lease, read.versionId);
      if (w.limitExceeded) sawLimitExceeded = true;
      wrote = true;
      drift = true;
      continue;
    }
    const ackOk = !wrote || (await matchesAcknowledged(read.versionId));
    const ok =
      ackOk && isAcceptableDeadline(read.deadlineS, targetS, currentNowS) && (!requireLive || state === "live");
    if (ok) {
      if (wrote) lease.markConfirmed(read.versionId, read.deadlineS);
      return drift ? { ...read, drift: true, previousDeadlineS } : read;
    }
    const w = await setFuseDeadlineDirect(port.fuse, arn, targetS, lease, read.versionId);
    if (w.limitExceeded) sawLimitExceeded = true;
    wrote = true;
  }
  const finalNowS = resolveNowS(nowS);
  const finalTargetS = clampRequiredDeadline(requiredS, finalNowS);
  const last = await readFuse(port, arn);
  if ("missing" in last) throw fuseMissing(arn);
  if ("damaged" in last) throw fuseDamaged(arn);
  const lastState = fuseDeadlineState(last.deadlineS, finalNowS);
  const lastAckOk = !wrote || (await matchesAcknowledged(last.versionId));
  if (
    !lastAckOk ||
    !isAcceptableDeadline(last.deadlineS, finalTargetS, finalNowS) ||
    (requireLive && lastState !== "live")
  ) {
    if (sawLimitExceeded) throw fuseVersionCap(arn);
    throw new FuseReadbackError(
      `The deploy-window fuse policy ${fuseName(arn)} did not read back a valid bounded deadline after ${MAX_REATTACH + 1} sets.`,
    );
  }
  if (wrote) lease.markConfirmed(last.versionId, last.deadlineS);
  return drift ? { ...last, drift: true, previousDeadlineS } : last;
}

export async function ensureFuse(
  port: Pick<WindowPort, "fuse">,
  arn: string,
  requiredS: number,
  nowS: number | (() => number),
): Promise<{
  readonly deadlineS: number;
  readonly versionId?: string;
  readonly drift?: true;
  readonly previousDeadlineS?: number;
}> {
  if (port.fuse.requestDeadline) {
    const currentNowS = resolveNowS(nowS);
    const targetS = clampRequiredDeadline(requiredS, currentNowS);
    const before = await readFuse(port, arn);
    if ("missing" in before) throw fuseMissing(arn);
    if ("damaged" in before) throw fuseDamaged(arn);
    const previousAbove = fuseDeadlineState(before.deadlineS, currentNowS) === "above";
    if (!previousAbove && isAcceptableDeadline(before.deadlineS, targetS, currentNowS)) return before;
    const reply = await port.fuse.requestDeadline(arn, "ensure", targetS);
    const afterNowS = resolveNowS(nowS);
    const afterTargetS = clampRequiredDeadline(requiredS, afterNowS);
    const after = await readFuse(port, arn);
    if ("missing" in after) throw fuseMissing(arn);
    if ("damaged" in after) throw fuseDamaged(arn);
    if (!isAcceptableDeadline(after.deadlineS, afterTargetS, afterNowS)) {
      throw new FuseReadbackError(
        `The deploy-window fuse policy ${fuseName(arn)} did not read back a valid bounded deadline after fuse-clock update.`,
      );
    }
    const drifted = previousAbove || reply.drift === true;
    return drifted ? { ...after, drift: true, previousDeadlineS: before.deadlineS } : after;
  }
  return withFuseWriteFence(port.fuse, arn, (lease) =>
    ensureFuseInLock(port, arn, requiredS, nowS, lease, false, false),
  );
}

export async function extendFuseIfDue(
  port: Pick<WindowPort, "fuse">,
  arn: string,
  requiredS: number,
  nowS: number | (() => number),
): Promise<{ readonly deadlineS: number; readonly versionId?: string }> {
  if (port.fuse.requestDeadline) {
    const currentNowS = resolveNowS(nowS);
    const targetS = clampRequiredDeadline(requiredS, currentNowS);
    const read = await readFuse(port, arn);
    if ("missing" in read) throw fuseMissing(arn);
    if ("damaged" in read) throw fuseDamaged(arn);
    // Early no-write return requires a genuinely live (future) bounded deadline within half-grace hysteresis.
    if (fuseDeadlineState(read.deadlineS, currentNowS) === "live" && read.deadlineS >= targetS - FUSE_GRACE_SECONDS / 2)
      return read;
    await port.fuse.requestDeadline(arn, "extend", targetS);
    const afterNowS = resolveNowS(nowS);
    const afterTargetS = clampRequiredDeadline(requiredS, afterNowS);
    const after = await readFuse(port, arn);
    if ("missing" in after) throw fuseMissing(arn);
    if ("damaged" in after) throw fuseDamaged(arn);
    if (
      !isAcceptableDeadline(after.deadlineS, afterTargetS, afterNowS) ||
      fuseDeadlineState(after.deadlineS, afterNowS) !== "live"
    ) {
      throw new FuseReadbackError(
        `The deploy-window fuse policy ${fuseName(arn)} did not read back a valid live bounded deadline after extension.`,
      );
    }
    return after;
  }
  return withFuseWriteFence(port.fuse, arn, (lease) => ensureFuseInLock(port, arn, requiredS, nowS, lease, true, true));
}

export interface HostingFuseCheck {
  readonly fuseArn: string;
  readonly grantArns: readonly string[];
}

/**
 * Evaluates per-hosting fuse state from fresh attachment and document evidence. Distinguishes absent attachment
 * (while grants remain attached), invalid/missing document, unread results, and failed extensions, and preserves
 * every real failure across multi-hosting aggregation.
 */
export async function bellFuseReport(
  port: Pick<WindowPort, "fuse" | "attachedPolicies" | "now">,
  hostings: readonly HostingFuseCheck[],
  judgedHold: boolean,
  holdUntil: number,
): Promise<WindowReport["fuse"]> {
  if (hostings.length === 0) return undefined;
  const nowS = () => Math.floor(port.now() / 1000);
  let attachedNow: ReadonlySet<string> | null = null;
  try {
    attachedNow = new Set(await port.attachedPolicies());
  } catch {
    return { attached: false, deadlineS: null, expired: false, unread: true };
  }
  let anyAttached = false;
  let primaryDeadlineS: number | null = null;
  let primaryVersionId: string | undefined;
  let primaryPolicyArn: string | undefined;
  let anyExpired = false;
  let expiredDeadlineS: number | null = null;
  let expiredVersionId: string | undefined;
  let expiredPolicyArn: string | undefined;
  let damaged = false;
  let extensionFailed = false;
  let unread = false;
  let missingAttachment = false;

  const recordExpired = (deadlineS: number, versionId: string | undefined, policyArn: string) => {
    if (!anyExpired) {
      anyExpired = true;
      expiredDeadlineS = deadlineS;
      expiredVersionId = versionId;
      expiredPolicyArn = policyArn;
    }
  };

  for (const { fuseArn, grantArns } of hostings) {
    const fuseAttached = attachedNow.has(fuseArn);
    const grantsAttached = grantArns.some((a) => attachedNow.has(a));
    if (fuseAttached) anyAttached = true;
    if (grantsAttached && !fuseAttached) missingAttachment = true;
    // Always perform an observation read first so a failed read is never misclassified as extensionFailed
    // and an above-window deadline on an idle/observed fuse is always flagged as damaged.
    let observed: { readonly deadlineS: number; readonly versionId?: string };
    try {
      const r = await readFuse(port, fuseArn);
      if ("missing" in r) throw fuseMissing(fuseArn);
      if ("damaged" in r) throw fuseDamaged(fuseArn);
      observed = r;
    } catch (e) {
      if (e instanceof FuseDamagedError) damaged = true;
      else unread = true;
      continue;
    }
    const observedNowS = nowS();
    const observedState = fuseDeadlineState(observed.deadlineS, observedNowS);
    const extending = judgedHold && fuseAttached;
    if (!extending && observedState === "above") {
      damaged = true;
      continue;
    }
    let res = observed;
    if (extending) {
      try {
        res = await extendFuseIfDue(port, fuseArn, holdUntil + FUSE_GRACE_SECONDS, () => nowS());
      } catch (e) {
        if (fuseAttached && observed.deadlineS <= observedNowS) {
          recordExpired(observed.deadlineS, observed.versionId, fuseArn);
        }
        if (e instanceof FuseDamagedError) damaged = true;
        else extensionFailed = true;
        continue;
      }
    }
    const expired = res.deadlineS <= nowS();
    if (fuseAttached && expired) {
      recordExpired(res.deadlineS, res.versionId, fuseArn);
    }
    if (fuseAttached || primaryDeadlineS === null) {
      primaryDeadlineS = res.deadlineS;
      primaryVersionId = res.versionId;
      primaryPolicyArn = fuseArn;
    }
  }

  const anyError = damaged || extensionFailed || unread;
  // Preserve confirmed attached expiry (and its policy ARN / deadline) even when another fuse fails or extension fails.
  const finalDeadlineS = anyExpired ? expiredDeadlineS : anyError ? null : primaryDeadlineS;
  const finalVersionId = anyExpired ? expiredVersionId : anyError ? undefined : primaryVersionId;
  const finalPolicyArn = anyExpired ? expiredPolicyArn : anyError ? undefined : primaryPolicyArn;
  return {
    attached: anyAttached,
    deadlineS: finalDeadlineS,
    expired: anyExpired,
    ...(finalVersionId ? { versionId: finalVersionId } : {}),
    ...(finalPolicyArn ? { policyArn: finalPolicyArn } : {}),
    ...(damaged ? { damaged: true as const } : {}),
    ...(extensionFailed ? { extensionFailed: true as const } : {}),
    ...(unread ? { unread: true as const } : {}),
    ...(missingAttachment ? { missingAttachment: true as const } : {}),
  };
}

/**
 * Verifies via fresh IAM reads that the hosting's fuse policy is currently attached, holds a canonical undamaged
 * default document, and satisfies both the upper bound and any lease-derived minimum deadline.
 */
export async function verifyAttachedFuseForGrant(
  port: Pick<WindowPort, "fuse" | "attachedPolicies" | "now" | "roleGeneration">,
  fuseArn: string,
  minDeadlineS?: number,
): Promise<void> {
  const attached = await port.attachedPolicies();
  if (!attached.includes(fuseArn)) {
    throw new FuseReadbackError(
      `The deploy-window fuse policy ${fuseName(fuseArn)} is not attached to role/${windowDeployRoleName(port)}.`,
    );
  }
  const read = await readFuse(port, fuseArn);
  if ("missing" in read) throw fuseMissing(fuseArn);
  if ("damaged" in read) throw fuseDamaged(fuseArn);
  const nowS = Math.floor(port.now() / 1000);
  if (
    fuseDeadlineState(read.deadlineS, nowS) !== "live" ||
    (minDeadlineS !== undefined && read.deadlineS < minDeadlineS)
  ) {
    throw new FuseReadbackError(
      `The deploy-window fuse policy ${fuseName(fuseArn)} does not hold a live bounded deadline covering this lease.`,
    );
  }
}

/**
 * Verifies via fresh paginated managed and inline policy readbacks that ZERO non-fuse managed policies (neither any
 * known grant nor any foreign managed policy) and ZERO inline policies remain on role/Wardensec-Deploy.
 */
export async function assertSafeToDetachFuse(
  port: Pick<WindowPort, "policyArns" | "attachedPolicies" | "inlinePolicies" | "roleGeneration">,
): Promise<void> {
  const knownFuses = new Set(allWindowPolicies(port.policyArns).filter(isFusePolicy));
  const [attached, inline] = await Promise.all([port.attachedPolicies(), port.inlinePolicies()]);
  const otherManaged = attached.filter((arn) => !knownFuses.has(arn));
  if (otherManaged.length > 0) {
    throw new WindowDiagnostic(
      `Cannot detach the deploy-window fuse while non-fuse managed policies remain attached on role/${windowDeployRoleName(port)}.`,
    );
  }
  if (inline.length > 0) {
    throw new WindowDiagnostic(
      `Cannot detach the deploy-window fuse while inline policies remain on role/${windowDeployRoleName(port)}.`,
    );
  }
}

export type VerifiedAttachOutcome =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly kind: "fuse_invalid" | "ownership_lost" | "fuse_unsettled";
      readonly reason: string;
    };

/**
 * How long a grant this window newly attached is given to take effect before anything runs under it. IAM lists an
 * attached policy at once, but evaluates it only once the attachment has propagated: live, CloudFormation was
 * refused an action 7 s after the only grant allowing it read back as attached, and the gate rolled back.
 */
export const GRANT_PROPAGATION_MS = 20_000;

/**
 * The ONE shared attachment primitive for open, retry, dispatch repair, and close-time restoration:
 * verifies the effective fuse document, deadline bounds, ownership, and fuse attachment BEFORE attaching any grant,
 * AND re-verifies hosted fuse attachment, canonical default, and lease-derived minimum deadline INSIDE the guarded
 * send of every grant. When it attached any grant itself, it returns only once GRANT_PROPAGATION_MS has passed
 * since the last one, so the operation the window opens for never runs on a grant IAM has not yet applied; a grant
 * already attached waits for nothing. Close-time restoration, which runs nothing itself, passes `propagate: false`.
 */
export async function attachWindowPoliciesWithVerifiedFuse(
  port: Pick<WindowPort, "fuse" | "attachedPolicies" | "attachPolicy" | "now" | "sleep">,
  policies: readonly string[],
  verifyOwnership: () => Promise<boolean>,
  opts: {
    readonly owner?: string;
    readonly minDeadlineS?: number;
    readonly onAttachError?: (e: unknown) => void;
    readonly authorize?: () => Promise<void>;
    readonly propagate?: boolean;
  } = {},
): Promise<VerifiedAttachOutcome> {
  const fuseArn = policies.find(isFusePolicy);
  if (fuseArn === undefined)
    return { ok: false, kind: "fuse_invalid", reason: "the window's policy set names no fuse" };
  const nowS = Math.floor(port.now() / 1000);
  const read = await readFuse(port, fuseArn);
  if ("missing" in read) return { ok: false, kind: "fuse_invalid", reason: fuseMissing(fuseArn).message };
  if ("damaged" in read) return { ok: false, kind: "fuse_invalid", reason: fuseDamaged(fuseArn).message };
  if (
    fuseDeadlineState(read.deadlineS, nowS) !== "live" ||
    (opts.minDeadlineS !== undefined && read.deadlineS < opts.minDeadlineS)
  ) {
    return {
      ok: false,
      kind: "fuse_invalid",
      reason: `The deploy-window fuse policy ${fuseName(fuseArn)} does not hold a live bounded deadline.`,
    };
  }
  if (!(await verifyOwnership()))
    return { ok: false, kind: "ownership_lost", reason: "its lease or complete policy record could not be verified" };
  const attachOne = async (arn: string, prepare?: () => Promise<void>) => {
    await opts.authorize?.();
    try {
      await port.attachPolicy(arn, opts.owner, prepare);
    } catch (e) {
      opts.onAttachError?.(e);
      throw e;
    }
  };
  let held = new Set(await port.attachedPolicies());
  if (!held.has(fuseArn)) {
    if (!(await verifyOwnership()))
      return { ok: false, kind: "ownership_lost", reason: "window ownership changed before attaching the fuse" };
    await attachOne(fuseArn);
    held = new Set(await port.attachedPolicies());
    if (!held.has(fuseArn))
      return { ok: false, kind: "fuse_unsettled", reason: "the deploy-window fuse did not read back as attached" };
  }
  const verifyGrantFuse = () => verifyAttachedFuseForGrant(port, fuseArn, opts.minDeadlineS);
  let lastGrantMs: number | null = null;
  for (const arn of policies.filter((a) => !isFusePolicy(a))) {
    if (held.has(arn)) continue;
    if (!(await verifyOwnership()))
      return { ok: false, kind: "ownership_lost", reason: "window ownership changed before attaching grants" };
    try {
      await attachOne(arn, verifyGrantFuse);
      lastGrantMs = port.now();
    } catch (e) {
      if (e instanceof FuseDamagedError || e instanceof FuseReadbackError) {
        return { ok: false, kind: "fuse_invalid", reason: e.message };
      }
      throw e;
    }
  }
  if (lastGrantMs !== null && opts.propagate !== false) {
    const wait = Math.min(GRANT_PROPAGATION_MS, lastGrantMs + GRANT_PROPAGATION_MS - port.now());
    if (wait > 0) await port.sleep(wait);
  }
  return { ok: true };
}

/** Immediate stale-alarm words for fuse failures; null when no fuse failure is present. */
export function fuseStaleWords(report: WindowReport, roleName: string): string | null {
  if (report.fuse?.damaged) {
    const idle = roleName === SERIAL_DEPLOY_ROLE_NAME ? "closed" : "idle and detached";
    return `The deploy window's fuse policy on role/${roleName} does not hold the fuse document. Once the deploy window is ${idle}, an administrator must repair it by running \`${releaseCommand("base-update", undefined, [], "<release>")}\`.`;
  }
  if (report.fuse?.missingAttachment)
    return `role/${roleName} holds deploy-window grants without its fuse policy attached.`;
  if (report.fuse?.unread)
    return `The deploy window's fuse policy or attachment state on role/${roleName} could not be read.`;
  if (report.fuse?.extensionFailed)
    return `The deploy window's fuse policy on role/${roleName} could not be extended ahead of the held operation.`;
  return null;
}

export interface WindowWrite {
  action: "attach" | "detach" | "tag" | "untag" | "empty";
  at: number;
  state: "intent" | "confirmed";
  target: string;
}

export const FROZEN_WINDOW =
  "Removal has frozen the deploy window. Resume warden uninstall on the administrator workstation.";
export class WindowJournalHold extends WindowDiagnostic {}
export class WindowUnconfirmed extends WindowJournalHold {
  constructor() {
    super("An IAM deployment write is unconfirmed. The original journal and its marker were retained.");
  }
}
export class WindowSettling extends WindowJournalHold {
  constructor(readonly retryAt: number) {
    super(`The deploy window is settling. Recheck at ${new Date(retryAt).toISOString()}.`);
  }
}

export class WindowHeld extends WindowJournalHold {
  constructor(
    message: string,
    readonly holder: WindowHolder,
  ) {
    super(message);
  }
}

export class RenewalRefused extends WindowDiagnostic {
  constructor(
    readonly reason: "expired" | "uncertain" | "failed" | "cap" | "changed" | "fuse",
    message: string,
  ) {
    super(message);
  }
}

export function definiteIamRefusal(error: unknown): boolean {
  if (error === null || typeof error !== "object") return false;
  const detail = error as {
    service?: unknown;
    code?: unknown;
    status?: unknown;
    httpStatus?: unknown;
    attempts?: unknown;
  };
  const status = detail.httpStatus ?? detail.status;
  return (
    detail.service === "iam" &&
    (detail.attempts === undefined || detail.attempts === 1) &&
    typeof status === "number" &&
    status >= 400 &&
    status < 500 &&
    typeof detail.code === "string" &&
    /^(?:AccessDenied(?:Exception)?|NoSuchEntity(?:Exception)?|InvalidInput)$/.test(detail.code)
  );
}

export const DEPLOY_ROLE_NAME = "Wardensec-Deploy";
export const SERIAL_DEPLOY_ROLE_NAME = "Wardensec-DeployV2";

export function deployRoleArnOf(scope: { account: string; partition: string; deployRoleSuffix?: "V2" }): string {
  const name = scope.deployRoleSuffix === "V2" ? SERIAL_DEPLOY_ROLE_NAME : DEPLOY_ROLE_NAME;
  return `arn:${scope.partition}:iam::${scope.account}:role/${name}`;
}

export function windowDeployRoleName(port: Pick<WindowPort, "roleGeneration">): string {
  return port.roleGeneration === "2" ? SERIAL_DEPLOY_ROLE_NAME : DEPLOY_ROLE_NAME;
}
export const DEPLOY_POLICY_COUNT = 6;
export const ECS_DEPLOY_POLICY_COUNT = 6;
export const DEPLOY_POLICY_NAMES: readonly string[] = Object.freeze(
  Array.from({ length: DEPLOY_POLICY_COUNT }, (_, i) => `Wardensec-Deploy-${i + 1}`),
);
export const DEFEND_DEPLOY_POLICY_NAMES = ["Wardensec-Deploy-Defend-1", "Wardensec-Deploy-Defend-2"] as const;
export const ECS_DEFEND_DEPLOY_POLICY_NAMES = ["Wardensec-Deploy-Ecs-Defend-1"] as const;
export const WINDOW_TAG_PREFIX = "wardensec:window:";
export const WINDOW_IDLE_KEY = "wardensec:window:idle";
export const WINDOW_OPENERS = ["gate", "retire", "admin"] as const;
export type WindowOpener = (typeof WINDOW_OPENERS)[number];
export const WINDOW_CLOSURE_SETTLEMENT_MS = 60_000;
export const LEASE_TTL_SECONDS = 20 * 60;
export const LEASE_RENEW_SECONDS = 5 * 60;
export const HELD_CAP_MS = 60 * 60_000;
export const CLOCK_SKEW_SECONDS = 5 * 60;
export const MAX_LIVE_LEASES = 10;
export const MAX_WINDOW_TAGS = 30;
export const IDLE_STALE_SECONDS = 60 * 60;
export const WINDOW_SETTLE_MS = 10_000;
export const SETTLE_RETRY_WITHIN_MS = 60_000;

export const FUSE_CLOCK_ACTIONS = [
  ["iam", "CreatePolicyVersion"],
  ["iam", "DeletePolicyVersion"],
  ["iam", "ListPolicyVersions"],
] as const;

export const WINDOW_ACTIONS = [
  ["iam", "ListRoleTags"],
  ["iam", "TagRole"],
  ["iam", "UntagRole"],
  ["iam", "AttachRolePolicy"],
  ["iam", "DetachRolePolicy"],
  ["iam", "ListAttachedRolePolicies"],
  ["iam", "ListRolePolicies"],
  ...FUSE_CLOCK_ACTIONS,
  ["iam", "GetPolicy"],
  ["iam", "GetPolicyVersion"],
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeStackEvents"],
] as const;

export type WindowCode = "GATE_DEPLOY_WINDOW_BUSY" | "GATE_DEPLOY_NOT_SETTLED" | "GATE_DEPLOY_WINDOW_REFUSED";

export type OpenWindowReceipt = "open" | "owed" | `owed:${number}:${"running" | "close"}`;
export function isOpenWindowReceipt(value: string | undefined): value is OpenWindowReceipt {
  return value === "open" || value === "owed" || /^owed:[0-9]{1,12}:(running|close)$/.test(value ?? "");
}

export function windowPolicySets(
  arns: readonly string[],
  defend = false,
): Readonly<Record<"eks" | "ecs", readonly string[]>> {
  const ecs = arns
    .slice(0, ECS_DEPLOY_POLICY_COUNT)
    .map((arn) => arn.replace(/(Wardensec-Deploy-)([1-6])$/, "$1Ecs-$2"));
  const namespace = arns[0]?.split(":policy/")[0];
  const extra = (names: readonly string[]) =>
    defend && namespace ? names.map((name) => `${namespace}:policy/${name}`) : [];
  return {
    eks: [...arns, ...extra(DEFEND_DEPLOY_POLICY_NAMES), fusePolicyArn(arns, "eks")],
    ecs: [...ecs, ...extra(ECS_DEFEND_DEPLOY_POLICY_NAMES), fusePolicyArn(arns, "ecs")],
  };
}

export function allWindowPolicies(arns: readonly string[]): readonly string[] {
  const sets = windowPolicySets(arns, true);
  return [...sets.eks, ...sets.ecs];
}

export function completeWindowSet(arns: readonly string[], policies: readonly string[]): "eks" | "ecs" | null {
  for (const defend of [false, true]) {
    const sets = windowPolicySets(arns, defend);
    for (const hosting of ["eks", "ecs"] as const) {
      const set = sets[hosting];
      if (
        policies.length === set.length &&
        new Set(policies).size === set.length &&
        set.every((a) => policies.includes(a))
      )
        return hosting;
    }
  }
  return null;
}

export function attachmentRecord(policies: readonly string[]): string {
  const namespace = policies[0]?.split(":policy/")[0];
  const grants = policies.filter((arn) => !isFusePolicy(arn)).map((arn) => arn.slice(`${namespace}:policy/`.length));
  const fuse = policies.find(isFusePolicy);
  const extra = grants.filter((name) => name.includes("-Defend-"));
  const base = [`${namespace}:role/${DEPLOY_ROLE_NAME}`, ...grants.filter((name) => !name.includes("-Defend-"))].join(
    " ",
  );
  // Shipped alpha.4 validates the six grants before `@`. The compact suffix also leaves room for a removal token.
  if (fuse === undefined) return base;
  return `${base}@${extra.length === 0 ? "w" : "d"}`;
}

/** One attachment record's policies, only when it names its role and exactly one hosting's complete set. */
export function recordValue(arns: readonly string[], value: string | undefined): readonly string[] | null {
  if (value === undefined) return null;
  const namespace = arns[0]?.split(":policy/")[0];
  const parts = value.split("@");
  const [role, ...names] = parts[0]?.split(" ") ?? [];
  const compact = parts[1] === "w" || parts[1] === "d";
  const encodedHosting = names[0]?.startsWith("Wardensec-Deploy-Ecs-") ? "ecs" : "eks";
  const fuseSuffix = compact ? FUSE_POLICY_NAMES[encodedHosting] : parts[1];
  const hosting = fuseSuffix === FUSE_POLICY_NAMES.eks ? "eks" : fuseSuffix === FUSE_POLICY_NAMES.ecs ? "ecs" : null;
  const expandedDefend = !compact && parts[2] === "defend";
  const defend = parts[1] === "d" || expandedDefend;
  const tokenAt = expandedDefend ? 3 : 2;
  const token = parts[tokenAt];
  if (
    parts.length > tokenAt + 1 ||
    (parts.length > 1 && hosting === null) ||
    (token !== undefined &&
      !/^(?:wardensec-remove-[0-9a-f]{24}(?:-retain-cert)?|wd-edge-unprotect-[0-9a-f]{24})$/.test(token)) ||
    names.some((name) => name.includes("-Defend-"))
  )
    return null;
  const extra = defend ? (hosting === "ecs" ? ECS_DEFEND_DEPLOY_POLICY_NAMES : DEFEND_DEPLOY_POLICY_NAMES) : [];
  const allNames = fuseSuffix === undefined ? names : [...names, ...extra, fuseSuffix];
  const targets = allNames.map((name) => `${namespace}:policy/${name}`);
  const whole = role === `${namespace}:role/${DEPLOY_ROLE_NAME}` && completeWindowSet(arns, targets) !== null;
  return whole ? targets : null;
}

/** Exact six-policy alpha.4 attachment record: used ONLY for ownership/hold decisions, NEVER to open or restore. */
export function legacyRecordValue(arns: readonly string[], value: string | undefined): readonly string[] | null {
  if (value === undefined) return null;
  const parts = value.split("@");
  if ([FUSE_POLICY_NAMES.eks, FUSE_POLICY_NAMES.ecs, "w", "d"].some((suffix) => suffix === parts[1])) return null;
  const namespace = arns[0]?.split(":policy/")[0];
  const [role, ...names] = parts[0]?.split(" ") ?? [];
  if (role !== `${namespace}:role/${DEPLOY_ROLE_NAME}`) return null;
  const targets = names.map((name) => `${namespace}:policy/${name}`);
  const sets = windowPolicySets(arns);
  for (const full of [sets.eks, sets.ecs]) {
    const legacy = full.filter((a) => !isFusePolicy(a));
    if (
      targets.length === legacy.length &&
      new Set(targets).size === legacy.length &&
      legacy.every((a) => targets.includes(a))
    )
      return targets;
  }
  return null;
}

export function windowStale(report: WindowReport, nowMs: number): boolean {
  if (report.foreign > 0) return true;
  if (report.fuse?.damaged || report.fuse?.missingAttachment || report.fuse?.unread || report.fuse?.extensionFailed)
    return true;
  if (report.fuse?.attached && report.fuse.expired) return false;
  return (
    report.attached && report.idleSince !== null && Math.floor(nowMs / 1000) - report.idleSince > IDLE_STALE_SECONDS
  );
}

export function staleWords(report: WindowReport): string {
  const role = windowDeployRoleName(report);
  const fuseWords = fuseStaleWords(report, role);
  if (fuseWords !== null) return fuseWords;
  if (report.foreign > 0) {
    const n = report.foreign === 1 ? "1 grant" : `${report.foreign} grants`;
    const last = DEPLOY_POLICY_NAMES.length;
    return `role/${role} holds ${n} the deploy window never gives: an inline policy, or a policy other than ${DEPLOY_ROLE_NAME}-1..${last}.`;
  }
  const named = (refs: readonly { readonly stack: string; readonly region: string }[]) =>
    refs.map((r) => `${r.stack} in ${r.region}`).join(", ");
  const parts: string[] = [];
  if (report.inProgress.length > 0) parts.push(`still in progress: ${named(report.inProgress)}`);
  if (report.unread.length > 0) parts.push(`not read: ${named(report.unread)}`);
  if (report.unnamed > 0) parts.push(`${report.unnamed} marker${report.unnamed === 1 ? "" : "s"} naming no stack`);
  return parts.length > 0
    ? `The deploy window stays open: ${parts.join("; ")}.`
    : `The deploy window stays open with no stack in progress: the detach from role/${role} is failing.`;
}
