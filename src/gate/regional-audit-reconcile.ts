import type { FoldState } from "../authority/kernel/fold.js";
import { REGION } from "../authority/kernel/kinds/read.js";
import { AwsError } from "../awslite/http.js";
import { StackDoesNotExist } from "../awslite/query.js";
import type { Stack } from "../awslite/svc/cloudformation.js";
import {
  memberAuditName,
  REGIONAL_AUDIT_CAUSES,
  REGIONAL_AUDIT_LAST_ATTEMPTS,
  REGIONAL_AUDIT_RECEIPTS,
  type RegionalAuditLastAttempt,
  type RegionalAuditReceipt,
  readRegionalAuditLastAttempt,
  readRegionalAuditReceipt,
  regionalAuditParametersMatch,
  WATCH_RULES,
} from "../install/regional-audit.js";
import { clearForm, signedState } from "./apply/carry.js";
import { installationHold } from "./decommission.js";

/** A failed repair attempt is not retried through the applier until this much time has passed. */
export const REGIONAL_AUDIT_RETRY_BACKOFF_MS = 3_600_000;
const GLOBAL_REGION = "us-east-1";

export interface RegionalAuditGatePorts {
  readonly account: string;
  readonly partition: string;
  readonly homeRegion: string;
  readonly installId: string;
  readonly deployRoleArn: string;
  readonly now: () => number;
  readonly random: (bytes: number) => Uint8Array;
  readonly sleep: (ms: number) => Promise<void>;
  readonly timeLeftMs: () => number;
  readonly readHub: () => Promise<{ readonly params: Readonly<Record<string, string>> } | null>;
  readonly describeStack: (
    region: string,
    stackName: string,
  ) => Promise<{ readonly items: readonly Stack[]; readonly next: string | null }>;
  /** One forwarding rule by exact name: null when it does not exist; a failed read throws. */
  readonly describeRule: (
    region: string,
    ruleName: string,
  ) => Promise<{ readonly name: string; readonly arn: string; readonly state: string } | null>;
  readonly listReceipts: (prefix: string, limit: number) => Promise<readonly { readonly key: string }[]>;
  readonly getReceipt: (key: string) => Promise<Uint8Array | null>;
  readonly putReceipt: (key: string, body: Uint8Array) => Promise<unknown>;
  /** Versioned read of the single per-Region last-attempt object so updates bind to the decision ETag. */
  readonly getLastAttempt?: (
    key: string,
  ) => Promise<{ readonly body: Uint8Array; readonly etag: string | null } | null>;
  /**
   * Conditionally writes the single per-Region last-attempt object bound to expectedEtag (null = If-None-Match: *).
   * Returns false on CAS precondition conflict instead of overwriting a newer version.
   */
  readonly putLastAttempt?: (
    key: string,
    body: Uint8Array,
    expectedEtag: string | null,
  ) => Promise<boolean | undefined>;
  readonly invokeApplier: (payload: {
    readonly op: "reconcile-regional-audit";
    readonly region: string;
  }) => Promise<string | null>;
  readonly throttleAnswer: string;
}

export type ObservedRegionalAudit =
  | { readonly kind: "deployed"; readonly stackId: string }
  | { readonly kind: "drifted"; readonly stackId: string; readonly rulesMissing: boolean }
  | { readonly kind: "in_progress"; readonly stackId: string }
  | { readonly kind: "review_in_progress"; readonly stackId: string }
  | { readonly kind: "absent" }
  | { readonly kind: "read_failed" }
  | { readonly kind: "stack_failed"; readonly stackId: string }
  | { readonly kind: "unverified" };

export interface RegionalAuditReconcileSummary {
  readonly checked: readonly string[];
  readonly repaired: readonly string[];
  readonly alreadyCurrent: readonly string[];
  readonly failed: readonly string[];
  readonly throttled: boolean;
  readonly attemptWriteConflicts: readonly string[];
}

function isStackAbsentError(error: unknown): boolean {
  return (
    error instanceof StackDoesNotExist ||
    (error instanceof AwsError && error.code === "ValidationError" && /does not exist/i.test(error.message))
  );
}

function ownedStackOf(
  ports: Pick<RegionalAuditGatePorts, "account" | "partition" | "installId" | "deployRoleArn">,
  target: string,
  name: string,
  page: { readonly items: readonly Stack[]; readonly next: string | null },
): Stack | null {
  const row = page.items[0];
  if (page.next !== null || page.items.length !== 1 || row === undefined) return null;
  const tag = row.tags.filter((item) => item.key === "wardensec:install");
  return row.stackName === name &&
    row.roleArn === ports.deployRoleArn &&
    tag.length === 1 &&
    tag[0]?.value === ports.installId &&
    row.stackId.startsWith(`arn:${ports.partition}:cloudformation:${target}:${ports.account}:stack/${name}/`)
    ? row
    : null;
}

export async function writeAuditReceipt(
  ports: Pick<RegionalAuditGatePorts, "now" | "random" | "putReceipt">,
  target: string,
  state: RegionalAuditReceipt["state"],
  cause: string | null,
  id: string | null = null,
): Promise<void> {
  const at = new Date(ports.now()).toISOString();
  const key = `${REGIONAL_AUDIT_RECEIPTS}${target}/${at}-${Buffer.from(ports.random(8)).toString("hex")}.json`;
  await ports.putReceipt(
    key,
    new TextEncoder().encode(
      JSON.stringify({
        region: target,
        at,
        state,
        cause,
        stack_id: id,
        next_step: state === "failed" ? "inspect_stack_events" : "wait_for_event",
      } satisfies RegionalAuditReceipt),
    ),
  );
}

export async function approvedAuditRegion(
  ports: Pick<RegionalAuditGatePorts, "homeRegion" | "readHub">,
  target: string,
): Promise<boolean> {
  if (memberAuditName(target) === null || target === ports.homeRegion) return false;
  const hub = await ports.readHub().catch(() => null);
  return hub?.params.RegionalAuditRegions?.split(",").includes(target) ?? false;
}

/**
 * Resolves the post-genesis approved regional forwarding list strictly from the signed ledger
 * (`install.params` / genesis snapshot), cross-checked against the live hub parameters when needed.
 */
export async function approvedAuditRegionsFromFold(
  ports: Pick<RegionalAuditGatePorts, "homeRegion" | "readHub">,
  state: FoldState,
): Promise<string[]> {
  if (state.status !== "folded" || state.degraded !== null || state.genesis === null) return [];
  const hubSigned = signedState(state.install_records.params, "hub", state.genesis.commitment);
  const signedRegions = hubSigned.get("RegionalAuditRegions");
  if (signedRegions === undefined) return [];
  const signedOptOut = hubSigned.get("RegionalAuditOptOut");
  let regionsRaw = clearForm(signedRegions, undefined, null);
  let optOutRaw = signedOptOut === undefined ? "" : clearForm(signedOptOut, undefined, "");
  if (regionsRaw === null || optOutRaw === null) {
    const hub = await ports.readHub().catch(() => null);
    if (hub === null) return [];
    if (regionsRaw === null) regionsRaw = clearForm(signedRegions, hub.params.RegionalAuditRegions, null);
    if (optOutRaw === null && signedOptOut !== undefined) {
      optOutRaw = clearForm(signedOptOut, hub.params.RegionalAuditOptOut, "");
    }
  }
  if (regionsRaw === null || optOutRaw === null) return [];
  const optedOut = new Set(optOutRaw.split(",").filter((entry) => entry.length > 0));
  return [
    ...new Set(
      regionsRaw.split(",").filter((entry) => REGION.test(entry) && entry !== ports.homeRegion && !optedOut.has(entry)),
    ),
  ].sort();
}

function auditParametersOf(
  ports: Pick<RegionalAuditGatePorts, "account" | "homeRegion" | "installId">,
  trailLogGroupName: string,
): Readonly<Record<string, string>> {
  return {
    InstallId: ports.installId,
    HubAccountId: ports.account,
    HubRegion: ports.homeRegion,
    GlobalRegion: GLOBAL_REGION,
    HubClusterName: "",
    TrailLogGroupName: trailLogGroupName,
    StateBucketName: `wardensec-state-${ports.account}-${ports.installId}`,
    VpceIds: "",
    NatEgressCidrs: "",
    ReconEnabled: "no",
    RegionalAuditOnly: "yes",
  };
}

/**
 * The approved regional parameters from the signed ledger, cross-checked against the live hub stack exactly as
 * the applier derives them. Null when any part is unsigned or unreadable: no expected configuration, no deployed.
 */
export async function approvedAuditParametersFromFold(
  ports: Pick<RegionalAuditGatePorts, "account" | "homeRegion" | "installId" | "readHub">,
  state: FoldState,
  target: string,
): Promise<Readonly<Record<string, string>> | null> {
  if (state.status !== "folded" || state.degraded !== null || state.genesis === null) return null;
  const regions = await approvedAuditRegionsFromFold(ports, state);
  if (!regions.includes(target)) return null;
  const hubSigned = signedState(state.install_records.params, "hub", state.genesis.commitment);
  const signedTrail = hubSigned.get("TrailLogGroupName");
  if (signedTrail === undefined) return null;
  let trail = clearForm(signedTrail, undefined, null);
  if (trail === null) {
    const hub = await ports.readHub().catch(() => null);
    if (hub === null) return null;
    trail = clearForm(signedTrail, hub.params.TrailLogGroupName, null);
  }
  if (trail === null || trail.length === 0) return null;
  return auditParametersOf(ports, trail);
}

/**
 * The expected regional parameters from the live hub stack, for observations made outside a folded-ledger sweep
 * (the bootstrap path that just applied the stack). Null when the hub cannot be read or does not approve the Region.
 */
export async function expectedAuditParameters(
  ports: Pick<RegionalAuditGatePorts, "account" | "homeRegion" | "installId" | "readHub">,
  target: string,
): Promise<Readonly<Record<string, string>> | null> {
  const hub = await ports.readHub().catch(() => null);
  if (hub === null) return null;
  const trail = hub.params.TrailLogGroupName;
  if (
    trail === undefined ||
    trail.length === 0 ||
    !(hub.params.RegionalAuditRegions?.split(",").includes(target) ?? false)
  )
    return null;
  return auditParametersOf(ports, trail);
}

async function rulesPresent(
  ports: Pick<RegionalAuditGatePorts, "account" | "partition" | "describeRule">,
  target: string,
): Promise<boolean> {
  for (const name of Object.values(WATCH_RULES)) {
    const rule = await ports.describeRule(target, name);
    if (
      rule === null ||
      rule.name !== name ||
      rule.state !== "ENABLED" ||
      rule.arn !== `arn:${ports.partition}:events:${target}:${ports.account}:rule/${name}`
    )
      return false;
  }
  return true;
}

async function readTargetStack(
  ports: Pick<
    RegionalAuditGatePorts,
    "account" | "partition" | "installId" | "deployRoleArn" | "describeStack" | "describeRule"
  >,
  target: string,
  expected: Readonly<Record<string, string>> | null,
): Promise<ObservedRegionalAudit> {
  const name = memberAuditName(target);
  if (name === null) return { kind: "unverified" };
  let page: { readonly items: readonly Stack[]; readonly next: string | null };
  try {
    page = await ports.describeStack(target, name);
  } catch (error: unknown) {
    return isStackAbsentError(error) ? { kind: "absent" } : { kind: "read_failed" };
  }
  if (page.items.length === 0 && page.next === null) return { kind: "absent" };
  const owned = ownedStackOf(ports, target, name, page);
  if (owned === null) return { kind: "unverified" };
  const status = owned.stackStatus;
  if (status === "REVIEW_IN_PROGRESS") return { kind: "review_in_progress", stackId: owned.stackId };
  if (status === "CREATE_COMPLETE" || status === "UPDATE_COMPLETE" || status === "IMPORT_COMPLETE") {
    // Deployed is a comparison, not a status: the approved parameters and the three rules, or it is drifted.
    if (expected === null) return { kind: "unverified" };
    if (!regionalAuditParametersMatch(owned.parameters, expected))
      return { kind: "drifted", stackId: owned.stackId, rulesMissing: false };
    let present: boolean;
    try {
      present = await rulesPresent(ports, target);
    } catch {
      return { kind: "read_failed" };
    }
    return present
      ? { kind: "deployed", stackId: owned.stackId }
      : { kind: "drifted", stackId: owned.stackId, rulesMissing: true };
  }
  if (/FAILED|ROLLBACK/.test(status)) return { kind: "stack_failed", stackId: owned.stackId };
  return { kind: "in_progress", stackId: owned.stackId };
}

/** Observes one Region's forwarder stack and records an exact, truthful receipt without collapsing read errors. */
export async function observeRegionalAudit(
  ports: Pick<
    RegionalAuditGatePorts,
    | "account"
    | "partition"
    | "homeRegion"
    | "installId"
    | "deployRoleArn"
    | "now"
    | "random"
    | "sleep"
    | "readHub"
    | "describeStack"
    | "describeRule"
    | "putReceipt"
  >,
  target: string,
  settle = false,
): Promise<ObservedRegionalAudit> {
  const expected = await expectedAuditParameters(ports, target);
  let observed = await readTargetStack(ports, target, expected);
  for (let check = 0; !settle && check < 4 && observed.kind === "in_progress"; check++) {
    await ports.sleep(2000);
    observed = await readTargetStack(ports, target, expected);
  }
  switch (observed.kind) {
    case "deployed":
      await writeAuditReceipt(ports, target, "deployed", null, observed.stackId);
      return observed;
    case "drifted":
      // Emit drifted until the applier confirms APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED for this exact stack ID.
      await writeAuditReceipt(ports, target, "failed", REGIONAL_AUDIT_CAUSES.drifted, observed.stackId);
      return observed;
    case "in_progress":
      if (!settle) await writeAuditReceipt(ports, target, "submitted", null, observed.stackId);
      return observed;
    case "review_in_progress":
      await writeAuditReceipt(ports, target, "failed", REGIONAL_AUDIT_CAUSES.reviewInProgress, observed.stackId);
      return observed;
    case "absent":
      await writeAuditReceipt(ports, target, "failed", REGIONAL_AUDIT_CAUSES.absent, null);
      return observed;
    case "read_failed":
      await writeAuditReceipt(ports, target, "failed", REGIONAL_AUDIT_CAUSES.readFailed, null);
      return observed;
    case "stack_failed":
      await writeAuditReceipt(ports, target, "failed", REGIONAL_AUDIT_CAUSES.stackFailed, observed.stackId);
      return observed;
    case "unverified":
      await writeAuditReceipt(ports, target, "failed", REGIONAL_AUDIT_CAUSES.unverified, null);
      return observed;
  }
}

async function latestReceipt(
  ports: Pick<RegionalAuditGatePorts, "listReceipts" | "getReceipt">,
  target: string,
): Promise<{ readonly receipt: RegionalAuditReceipt | null; readonly capped: boolean }> {
  const keys = await ports.listReceipts(`${REGIONAL_AUDIT_RECEIPTS}${target}/`, 200);
  const latest = keys.at(-1);
  if (latest === undefined) return { receipt: null, capped: false };
  const bytes = await ports.getReceipt(latest.key);
  return {
    receipt: bytes === null ? null : readRegionalAuditReceipt(bytes),
    capped: keys.length >= 200,
  };
}

export async function settleRegionalAudit(ports: RegionalAuditGatePorts): Promise<void> {
  const hub = await ports.readHub().catch(() => null);
  const regions =
    hub?.params.RegionalAuditRegions?.split(",").filter((target) => memberAuditName(target) !== null) ?? [];
  for (const target of regions.slice(0, 64)) {
    try {
      const { receipt, capped } = await latestReceipt(ports, target);
      if (receipt === null) {
        if (!capped) await observeRegionalAudit(ports, target, true);
        continue;
      }
      if (capped) continue;
      if (receipt.state === "submitted") await observeRegionalAudit(ports, target, true);
    } catch {
      // The previous dated receipt remains visible until an independent read completes.
    }
  }
}

function applierAccepted(raw: string): boolean {
  try {
    const parsed = JSON.parse(raw) as { ok?: unknown };
    return parsed?.ok === true;
  } catch {
    return false;
  }
}

function applierRebuildRequired(raw: string | null, expectedStackId: string | null): boolean {
  if (raw === null || expectedStackId === null) return false;
  try {
    const parsed = JSON.parse(raw) as { ok?: unknown; code?: unknown; stackId?: unknown };
    return (
      parsed?.ok === false &&
      parsed?.code === "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED" &&
      parsed?.stackId === expectedStackId
    );
  } catch {
    return false;
  }
}

const lastAttemptKey = (target: string) => `${REGIONAL_AUDIT_LAST_ATTEMPTS}${target}.json`;

export interface RegionalAuditAttemptS3 {
  getObject(
    bucket: string,
    key: string,
    options?: { readonly maxBytes?: number },
  ): Promise<{ readonly body: Uint8Array; readonly etag: string | null }>;
  putObjectIfMatch(
    bucket: string,
    key: string,
    body: Uint8Array,
    etag: string,
    options?: { readonly contentType?: string },
  ): Promise<{ readonly ok: boolean }>;
  putObjectIfAbsent(
    bucket: string,
    key: string,
    body: Uint8Array,
    options?: { readonly contentType?: string },
  ): Promise<{ readonly ok: boolean }>;
}

/**
 * Production S3 CAS adapter for the per-Region last-attempt object: reads the object with its ETag once
 * for the decision, and binds the matching write strictly to that ETag (returning false on precondition conflict).
 */
export function regionalAuditLastAttemptStore(
  s3: RegionalAuditAttemptS3,
  releaseBucket: string,
): Pick<Required<RegionalAuditGatePorts>, "getLastAttempt" | "putLastAttempt"> {
  return {
    getLastAttempt: async (key: string) => {
      try {
        const existing = await s3.getObject(releaseBucket, key, { maxBytes: 4096 });
        return { body: existing.body, etag: existing.etag };
      } catch (error) {
        if (error instanceof AwsError && (error.status === 404 || error.code === "NoSuchKey")) return null;
        throw error;
      }
    },
    putLastAttempt: async (key: string, body: Uint8Array, expectedEtag: string | null) => {
      const result =
        expectedEtag !== null
          ? await s3.putObjectIfMatch(releaseBucket, key, body, expectedEtag, { contentType: "application/json" })
          : await s3.putObjectIfAbsent(releaseBucket, key, body, { contentType: "application/json" });
      return result.ok;
    },
  };
}

async function readLastAttempt(
  ports: Pick<RegionalAuditGatePorts, "getReceipt" | "getLastAttempt">,
  target: string,
): Promise<{ readonly record: RegionalAuditLastAttempt | null; readonly etag: string | null }> {
  const key = lastAttemptKey(target);
  if (ports.getLastAttempt !== undefined) {
    const got = await ports.getLastAttempt(key);
    return got === null
      ? { record: null, etag: null }
      : { record: readRegionalAuditLastAttempt(got.body), etag: got.etag };
  }
  const bytes = await ports.getReceipt(key);
  return bytes === null ? { record: null, etag: null } : { record: readRegionalAuditLastAttempt(bytes), etag: null };
}

async function writeLastAttempt(
  ports: Pick<RegionalAuditGatePorts, "putReceipt" | "putLastAttempt">,
  target: string,
  atMs: number,
  cause: string,
  stackId: string | null,
  consecutiveFailures: number,
  expectedEtag: string | null,
): Promise<boolean> {
  const record: RegionalAuditLastAttempt = {
    region: target,
    at: new Date(atMs).toISOString(),
    cause,
    stack_id: stackId,
    consecutive_failures: consecutiveFailures,
  };
  const body = new TextEncoder().encode(JSON.stringify(record));
  if (ports.putLastAttempt !== undefined) {
    const written = await ports.putLastAttempt(lastAttemptKey(target), body, expectedEtag);
    return written !== false;
  }
  await ports.putReceipt(lastAttemptKey(target), body);
  return true;
}

const MAX_LAST_ATTEMPT_CAS_ATTEMPTS = 4;

async function commitLastAttempt(
  ports: Pick<RegionalAuditGatePorts, "getReceipt" | "putReceipt" | "getLastAttempt" | "putLastAttempt">,
  target: string,
  decisionAtMs: number,
  initial: { readonly record: RegionalAuditLastAttempt | null; readonly etag: string | null },
  decide: (current: RegionalAuditLastAttempt | null) => {
    readonly cause: string;
    readonly stackId: string | null;
    readonly consecutiveFailures: number;
  } | null,
): Promise<{ readonly committed: boolean; readonly skippedNewer: boolean }> {
  let current = initial;
  for (let attempt = 0; attempt < MAX_LAST_ATTEMPT_CAS_ATTEMPTS; attempt++) {
    const decision = decide(current.record);
    if (decision === null) return { committed: true, skippedNewer: false };
    // Anchor ordering strictly to the observation/decision timestamp so CAS retries on an advancing
    // clock never overwrite a newer record (different stack/cause, or a newer failure when resetting).
    // Two overlapping failed sweeps for the exact same (cause, stackId) merge their failure count
    // while keeping the monotonic timestamp max(decisionAtMs, currentAtMs).
    const currentAtMs = current.record !== null ? Date.parse(current.record.at) : Number.NaN;
    let writeAtMs = decisionAtMs;
    if (Number.isFinite(currentAtMs) && currentAtMs > decisionAtMs) {
      const sameOngoingFailure =
        decision.consecutiveFailures > 0 &&
        current.record !== null &&
        current.record.consecutive_failures > 0 &&
        current.record.cause === decision.cause &&
        current.record.stack_id === decision.stackId;
      if (!sameOngoingFailure) {
        return { committed: true, skippedNewer: true };
      }
      writeAtMs = currentAtMs;
    }
    const wrote = await writeLastAttempt(
      ports,
      target,
      writeAtMs,
      decision.cause,
      decision.stackId,
      decision.consecutiveFailures,
      current.etag,
    );
    if (wrote) return { committed: true, skippedNewer: false };
    if (attempt + 1 >= MAX_LAST_ATTEMPT_CAS_ATTEMPTS) break;
    current = await readLastAttempt(ports, target);
  }
  return { committed: false, skippedNewer: false };
}

/**
 * Post-genesis regional forwarding repair through the signed install-parameters + applier path.
 * Never touches already-healthy Regions and never reopens GateBootstrap.
 */
export async function reconcileRegionalAudit(
  ports: RegionalAuditGatePorts,
  state: FoldState,
  pending: ReadonlySet<string> = new Set(),
): Promise<RegionalAuditReconcileSummary> {
  const checked: string[] = [];
  const repaired: string[] = [];
  const alreadyCurrent: string[] = [];
  const failed: string[] = [];
  const attemptWriteConflicts: string[] = [];
  let throttled = false;

  if (
    state.status !== "folded" ||
    state.degraded !== null ||
    state.genesis === null ||
    installationHold(state) !== null
  ) {
    return { checked, repaired, alreadyCurrent, failed, throttled, attemptWriteConflicts };
  }

  const regions = await approvedAuditRegionsFromFold(ports, state);
  for (const target of regions.slice(0, 64)) {
    if (ports.timeLeftMs() <= 5000) break;
    if (pending.has(target)) continue;
    checked.push(target);
    const expected = await approvedAuditParametersFromFold(ports, state, target);
    const observed = await readTargetStack(ports, target, expected);
    const observedAtMs = ports.now();

    if (observed.kind === "deployed") {
      alreadyCurrent.push(target);
      try {
        const attempt = await readLastAttempt(ports, target);
        const outcome = await commitLastAttempt(ports, target, observedAtMs, attempt, (current) =>
          current !== null && current.consecutive_failures > 0
            ? { cause: "DEPLOYED", stackId: observed.stackId, consecutiveFailures: 0 }
            : null,
        );
        if (!outcome.committed) attemptWriteConflicts.push(target);
      } catch {
        attemptWriteConflicts.push(target);
      }
      try {
        const { receipt, capped } = await latestReceipt(ports, target);
        if (!capped && (receipt?.state !== "deployed" || receipt.stack_id !== observed.stackId)) {
          await writeAuditReceipt(ports, target, "deployed", null, observed.stackId);
        }
      } catch {
        // Keep the live stack healthy even if receipt refresh fails.
      }
      continue;
    }

    if (observed.kind === "in_progress") {
      continue;
    }

    if (observed.kind === "read_failed") {
      failed.push(target);
      await writeAuditReceipt(ports, target, "failed", REGIONAL_AUDIT_CAUSES.readFailed, null).catch(() => undefined);
      continue;
    }

    if (observed.kind === "unverified") {
      failed.push(target);
      await writeAuditReceipt(ports, target, "failed", REGIONAL_AUDIT_CAUSES.unverified, null).catch(() => undefined);
      continue;
    }

    if (observed.kind === "stack_failed") {
      failed.push(target);
      await writeAuditReceipt(ports, target, "failed", REGIONAL_AUDIT_CAUSES.stackFailed, observed.stackId).catch(
        () => undefined,
      );
      continue;
    }

    // Absent, owned REVIEW_IN_PROGRESS, or complete-but-different: repair through the signed applier path.
    // A Region whose last attempt failed recently is not retried until the backoff in its per-Region attempt record has passed.
    const failureCause =
      observed.kind === "review_in_progress"
        ? REGIONAL_AUDIT_CAUSES.reviewInProgress
        : observed.kind === "drifted"
          ? observed.rulesMissing
            ? REGIONAL_AUDIT_CAUSES.rulesMissing
            : REGIONAL_AUDIT_CAUSES.drifted
          : REGIONAL_AUDIT_CAUSES.absent;
    const failureStackId = observed.kind === "absent" ? null : observed.stackId;
    // Two consecutive failed attempts for this same cause and stack back off via one exact-key object per Region,
    // independent of how many historical receipts exist under the Region's prefix.
    let priorAttempt: RegionalAuditLastAttempt | null = null;
    let priorEtag: string | null = null;
    let backingOff = false;
    try {
      const read = await readLastAttempt(ports, target);
      priorAttempt = read.record;
      priorEtag = read.etag;
      if (priorAttempt !== null) {
        backingOff =
          priorAttempt.consecutive_failures >= 2 &&
          priorAttempt.cause === failureCause &&
          priorAttempt.stack_id === failureStackId &&
          ports.now() - Date.parse(priorAttempt.at) < REGIONAL_AUDIT_RETRY_BACKOFF_MS;
      } else {
        const keys = await ports.listReceipts(`${REGIONAL_AUDIT_RECEIPTS}${target}/`, 200);
        if (keys.length < 200) {
          const readLast = async (key: string | undefined) => {
            if (key === undefined) return null;
            const bytes = await ports.getReceipt(key);
            return bytes === null ? null : readRegionalAuditReceipt(bytes);
          };
          const newest = await readLast(keys.at(-1)?.key);
          const prior = await readLast(keys.at(-2)?.key);
          const sameCause = (cause: string | null) =>
            cause === failureCause ||
            (failureCause === REGIONAL_AUDIT_CAUSES.drifted && cause === REGIONAL_AUDIT_CAUSES.repairRefused) ||
            (failureCause === REGIONAL_AUDIT_CAUSES.rulesMissing && cause === REGIONAL_AUDIT_CAUSES.drifted);
          backingOff =
            newest?.state === "failed" &&
            prior?.state === "failed" &&
            sameCause(newest.cause) &&
            sameCause(prior.cause) &&
            newest.stack_id === failureStackId &&
            prior.stack_id === failureStackId &&
            ports.now() - Date.parse(newest.at) < REGIONAL_AUDIT_RETRY_BACKOFF_MS;
        }
      }
    } catch {
      backingOff = false;
    }
    if (backingOff) {
      failed.push(target);
      continue;
    }
    const raw = await ports.invokeApplier({ op: "reconcile-regional-audit", region: target });
    if (raw === ports.throttleAnswer) {
      throttled = true;
      break;
    }
    const applierReplyAtMs = ports.now();
    if (raw !== null && applierAccepted(raw)) {
      repaired.push(target);
      try {
        const outcome = await commitLastAttempt(
          ports,
          target,
          applierReplyAtMs,
          { record: priorAttempt, etag: priorEtag },
          () => ({
            cause: failureCause,
            stackId: failureStackId,
            consecutiveFailures: 0,
          }),
        );
        if (!outcome.committed) attemptWriteConflicts.push(target);
      } catch {
        attemptWriteConflicts.push(target);
      }
      await observeRegionalAudit(ports, target, false).catch(() => undefined);
      continue;
    }

    const nextConsecutive = (record: RegionalAuditLastAttempt | null) =>
      record !== null && record.cause === failureCause && record.stack_id === failureStackId
        ? record.consecutive_failures + 1
        : 1;
    // Deletion/rebuild advice for missing rules or parameter drift is emitted only when the applier
    // confirms APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED for this exact verified owned stack ID.
    const receiptCause =
      observed.kind === "drifted"
        ? applierRebuildRequired(raw, observed.stackId)
          ? observed.rulesMissing
            ? REGIONAL_AUDIT_CAUSES.rulesMissing
            : REGIONAL_AUDIT_CAUSES.repairRefused
          : REGIONAL_AUDIT_CAUSES.drifted
        : failureCause;
    failed.push(target);
    try {
      const outcome = await commitLastAttempt(
        ports,
        target,
        applierReplyAtMs,
        { record: priorAttempt, etag: priorEtag },
        (current) => ({
          cause: failureCause,
          stackId: failureStackId,
          consecutiveFailures: nextConsecutive(current),
        }),
      );
      if (!outcome.committed) attemptWriteConflicts.push(target);
    } catch {
      attemptWriteConflicts.push(target);
    }
    await writeAuditReceipt(ports, target, "failed", receiptCause, failureStackId).catch(() => undefined);
  }

  return { checked, repaired, alreadyCurrent, failed, throttled, attemptWriteConflicts };
}
