import { AwsError, THROTTLE_CODES, type Transport, TransportError } from "../awslite/http.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import { lambdaVersionsClient } from "../awslite/svc/lambda-versions.js";
import { type AdoptionProof, unread } from "../gate/adoption-proof.js";
import { type AliasReads, gateAliasProof } from "../gate/code-pin.js";
import { inRegion, isAccessDenied, isTimeout } from "../install/aws.js";
import {
  AwsCallError,
  type AwsCaller,
  callAllPages,
  isThrottleCode,
  isTransient,
  type SdkLoader,
} from "../install/aws-call.js";
import type { StackRecord } from "../install/context.js";
import { inProgress } from "../install/deploy-window.js";
import { ExitCode } from "../model/exit.js";
import { releaseCommand } from "../release/command.js";
import { type InstallHosting, installHosting } from "../verifier/inputs.js";
import type { SetupAws } from "./aws.js";
import { awsFailureLines } from "./aws-failure-words.js";
import { ChangeSetOut } from "./changeset.js";
import { setupCredentialSource } from "./gate-client.js";
import { formatSetupRefusal } from "./refusal.js";
import { classifyExpiry, formatDuration } from "./session.js";
import { describeOneStack } from "./stack-reads.js";

export const UPGRADE_OBSERVE_STEPS = [
  "stack_status",
  "changeset_status",
  "gate_status",
  "lambda_alias",
  "workload_readback",
] as const;
export type UpgradeObserveStep = (typeof UPGRADE_OBSERVE_STEPS)[number];

export type UpgradeObserveErrorClass =
  | "throttled"
  | "server_5xx"
  | "timeout"
  | "network"
  | "denied"
  | "expired"
  | "malformed"
  | "client"
  | "unknown";

export interface ClassifiedObserveError {
  readonly errorClass: UpgradeObserveErrorClass;
  readonly transient: boolean;
  readonly code: string;
}

export interface ObserveClock {
  now(): number;
  sleep(ms: number): Promise<void>;
}

export type ObserveVerdict<T> =
  | { readonly kind: "settled"; readonly value: T; readonly state: string }
  | { readonly kind: "pending"; readonly state: string; readonly retryableFault?: UpgradeObserveErrorClass }
  | {
      readonly kind: "permanent";
      readonly value?: T;
      readonly state: string;
      readonly errorClass: UpgradeObserveErrorClass;
      readonly errorCode?: string | null;
      readonly detail: string;
    };

export interface ObserveRolloutDeps<T> {
  readonly read: () => Promise<T>;
  readonly evaluate: (value: T) => ObserveVerdict<T>;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  readonly onPendingFirst?: (state: string) => void;
}

export interface ObserveRolloutTarget {
  readonly step: UpgradeObserveStep;
  readonly subject: string;
  readonly continuationCommand: string;
  readonly initialState?: string;
}

export interface ObserveRolloutBound {
  readonly maxTransientAttempts: number;
  readonly maxWaitMs: number;
  readonly baseBackoffMs: number;
  readonly maxBackoffMs: number;
  readonly pollIntervalMs: number;
  readonly maxPolls: number;
}

export interface ObserveRolloutSuccess<T> {
  readonly ok: true;
  readonly value: T;
  readonly state: string;
  readonly attempts: number;
  readonly transientRetries: number;
  readonly observedAtMs: number;
}

export interface ObserveRolloutFailure<T = unknown> {
  readonly ok: false;
  readonly reason: "permanent" | "exhausted" | "unsettled";
  readonly step: UpgradeObserveStep;
  readonly subject: string;
  readonly errorClass: UpgradeObserveErrorClass | "unsettled";
  readonly errorCode: string | null;
  readonly detail: string;
  readonly lastObservedState: string;
  readonly observationAgeMs: number | null;
  readonly elapsedMs: number;
  readonly attempts: number;
  readonly transientRetries: number;
  readonly continuationCommand: string;
  readonly awsError?: AwsCallError;
  readonly value?: T;
}

export type ObserveRolloutResult<T> = ObserveRolloutSuccess<T> | ObserveRolloutFailure<T>;

export class ObserveRolloutError extends Error {
  override readonly name = "ObserveRolloutError";
  constructor(readonly failure: ObserveRolloutFailure<unknown>) {
    super(formatObserveFailure(failure, false));
  }
}

export const UPGRADE_STACK_WAIT_MS = 30 * 60_000;
export const UPGRADE_STACK_POLL_MS = 5_000;

export const DEFAULT_OBSERVE_BOUND: ObserveRolloutBound = Object.freeze({
  maxTransientAttempts: 4,
  maxWaitMs: 30_000,
  baseBackoffMs: 200,
  maxBackoffMs: 2_000,
  pollIntervalMs: 5_000,
  maxPolls: 0,
});

const UNREAD_DEGRADED = /could not be listed|is unreadable/;

export function isTransientDegradedCause(cause: string | undefined): boolean {
  return cause === undefined || UNREAD_DEGRADED.test(cause);
}

const TIMEOUT_CODES: ReadonlySet<string> = new Set([
  "Timeout",
  "TimeoutError",
  "RequestTimeout",
  "RequestTimeoutException",
  "ETIMEDOUT",
  "UND_ERR_CONNECT_TIMEOUT",
  "AbortError",
]);

const SERVER_5XX_CODES: ReadonlySet<string> = new Set([
  "ServiceUnavailable",
  "ServiceUnavailableException",
  "InternalError",
  "InternalFailure",
  "InternalServerError",
  "ServiceException",
  "BadGateway",
  "GatewayTimeout",
]);

const DENIED_CODES: ReadonlySet<string> = new Set([
  "AccessDenied",
  "AccessDeniedException",
  "AuthorizationError",
  "AuthorizationErrorException",
  "UnauthorizedOperation",
  "UnauthorizedException",
]);

const MALFORMED_CODES: ReadonlySet<string> = new Set([
  "InvalidResponse",
  "MalformedPage",
  "MalformedResponse",
  "SyntaxError",
  "ZodError",
]);

function readHttpStatus(error: unknown): number | null {
  if (typeof error !== "object" || error === null) return null;
  const raw = error as { $metadata?: { httpStatusCode?: unknown }; statusCode?: unknown; status?: unknown };
  const candidate = raw.$metadata?.httpStatusCode ?? raw.statusCode ?? raw.status;
  return typeof candidate === "number" && Number.isInteger(candidate) ? candidate : null;
}

function readCode(error: unknown): string {
  if (typeof error !== "object" || error === null) return "Error";
  const raw = error as { name?: unknown; code?: unknown; message?: unknown };
  const name = typeof raw.name === "string" && raw.name !== "" ? raw.name : "Error";
  if (name !== "Error") return name;
  if (typeof raw.code === "string" && raw.code !== "") return raw.code;
  if (typeof raw.message === "string") {
    const trimmed = raw.message.trim();
    if (DENIED_CODES.has(trimmed) || THROTTLE_CODES.has(trimmed) || SERVER_5XX_CODES.has(trimmed)) return trimmed;
    if (/\btimeout\b|\btimed out\b/i.test(trimmed)) return "Timeout";
  }
  return "Error";
}

export function classifyUpgradeObserveError(error: unknown): ClassifiedObserveError {
  if (error instanceof AwsError) {
    if (classifyExpiry(error) === "expired") return { errorClass: "expired", transient: false, code: error.code };
    if (error.kind === "throttled") return { errorClass: "throttled", transient: true, code: error.code };
    if (error.kind === "server") return { errorClass: "server_5xx", transient: true, code: error.code };
    if (error.kind === "denied") return { errorClass: "denied", transient: false, code: error.code };
    if (error.kind === "malformed") return { errorClass: "malformed", transient: false, code: error.code };
    if (TIMEOUT_CODES.has(error.code)) return { errorClass: "timeout", transient: true, code: error.code };
    if (isTransient(error.code, error.status)) return { errorClass: "network", transient: true, code: error.code };
    return { errorClass: "client", transient: false, code: error.code };
  }
  if (error instanceof TransportError) {
    if (error.failure === "deadline") return { errorClass: "timeout", transient: true, code: "Timeout" };
    if (error.failure === "network") return { errorClass: "network", transient: true, code: "NetworkingError" };
    return { errorClass: "malformed", transient: false, code: error.failure };
  }
  if (error instanceof AwsCallError) {
    const { code, httpStatus } = error;
    const denied = isAccessDenied(error);
    const timedOut = isTimeout(error);
    if (classifyExpiry(error) === "expired") return { errorClass: "expired", transient: false, code };
    if (denied || httpStatus === 403) return { errorClass: "denied", transient: false, code };
    if (MALFORMED_CODES.has(code)) return { errorClass: "malformed", transient: false, code };
    if (isThrottleCode(code) || THROTTLE_CODES.has(code) || httpStatus === 429) {
      return { errorClass: "throttled", transient: true, code };
    }
    if (timedOut || TIMEOUT_CODES.has(code)) return { errorClass: "timeout", transient: true, code };
    if ((httpStatus !== null && httpStatus >= 500 && httpStatus <= 599) || SERVER_5XX_CODES.has(code)) {
      return { errorClass: "server_5xx", transient: true, code };
    }
    if (isTransient(code, httpStatus)) return { errorClass: "network", transient: true, code };
    if (httpStatus !== null && httpStatus >= 400 && httpStatus < 500) {
      return { errorClass: "client", transient: false, code };
    }
    return { errorClass: "unknown", transient: false, code };
  }

  const code = readCode(error);
  const status = readHttpStatus(error);
  if (error instanceof SyntaxError || MALFORMED_CODES.has(code)) {
    return { errorClass: "malformed", transient: false, code };
  }
  const expiry = classifyExpiry(error);
  if (expiry === "expired") return { errorClass: "expired", transient: false, code };
  if (expiry === "denied" || DENIED_CODES.has(code) || status === 403) {
    return { errorClass: "denied", transient: false, code };
  }
  if (status === 429 || THROTTLE_CODES.has(code) || isThrottleCode(code)) {
    return { errorClass: "throttled", transient: true, code };
  }
  if (TIMEOUT_CODES.has(code)) return { errorClass: "timeout", transient: true, code };
  if ((status !== null && status >= 500 && status <= 599) || SERVER_5XX_CODES.has(code)) {
    return { errorClass: "server_5xx", transient: true, code };
  }
  if (expiry === "network" || isTransient(code, status)) return { errorClass: "network", transient: true, code };
  if (status !== null && status >= 400 && status < 500) return { errorClass: "client", transient: false, code };
  return { errorClass: "unknown", transient: false, code };
}

export async function observeUpgradeRollout<T>(
  deps: ObserveRolloutDeps<T>,
  target: ObserveRolloutTarget,
  boundOverride: Partial<ObserveRolloutBound> = {},
): Promise<ObserveRolloutResult<T>> {
  const bound: ObserveRolloutBound = { ...DEFAULT_OBSERVE_BOUND, ...boundOverride };
  const startedAtMs = deps.now();
  let lastObservedState = target.initialState ?? `no ${target.subject} observation yet`;
  let lastObservedAtMs: number | null = null;
  let lastValue: T | undefined;
  let attempts = 0;
  let consecutiveTransient = 0;
  let transientRetries = 0;
  let pendingPolls = 0;

  const fail = (
    reason: ObserveRolloutFailure<T>["reason"],
    errorClass: ObserveRolloutFailure<T>["errorClass"],
    errorCode: string | null,
    detail: string,
    value?: T,
    awsError?: AwsCallError,
  ): ObserveRolloutFailure<T> => {
    const nowMs = deps.now();
    return {
      ok: false,
      reason,
      step: target.step,
      subject: target.subject,
      errorClass,
      errorCode,
      detail,
      lastObservedState,
      observationAgeMs: lastObservedAtMs === null ? null : Math.max(0, nowMs - lastObservedAtMs),
      elapsedMs: Math.max(0, nowMs - startedAtMs),
      attempts,
      transientRetries,
      continuationCommand: target.continuationCommand,
      ...(awsError === undefined ? {} : { awsError }),
      ...(value === undefined ? (lastValue === undefined ? {} : { value: lastValue }) : { value }),
    };
  };

  for (;;) {
    attempts += 1;
    let value: T;
    try {
      value = await deps.read();
    } catch (error) {
      if (error instanceof ObserveRolloutError) return error.failure as ObserveRolloutFailure<T>;
      const classified = classifyUpgradeObserveError(error);
      if (!classified.transient) {
        return fail(
          "permanent",
          classified.errorClass,
          classified.code,
          `${target.subject} read failed (${classified.code})`,
          undefined,
          error instanceof AwsCallError ? error : undefined,
        );
      }
      consecutiveTransient += 1;
      const elapsedMs = Math.max(0, deps.now() - startedAtMs);
      const delay = Math.min(bound.maxBackoffMs, bound.baseBackoffMs * 2 ** (consecutiveTransient - 1));
      if (consecutiveTransient >= bound.maxTransientAttempts || (bound.maxWaitMs > 0 && elapsedMs >= bound.maxWaitMs)) {
        return fail(
          "exhausted",
          classified.errorClass,
          classified.code,
          `${target.subject} read failed (${classified.code})`,
          undefined,
          error instanceof AwsCallError ? error : undefined,
        );
      }
      transientRetries += 1;
      const sleepMs = bound.maxWaitMs > 0 ? Math.min(delay, Math.max(0, bound.maxWaitMs - elapsedMs)) : delay;
      await deps.sleep(sleepMs);
      continue;
    }

    const verdict = deps.evaluate(value);
    if (verdict.kind === "settled") {
      return {
        ok: true,
        value: verdict.value,
        state: verdict.state,
        attempts,
        transientRetries,
        observedAtMs: deps.now(),
      };
    }
    if (verdict.kind === "permanent") {
      lastObservedState = verdict.state;
      lastObservedAtMs = deps.now();
      return fail("permanent", verdict.errorClass, verdict.errorCode ?? null, verdict.detail, verdict.value ?? value);
    }

    lastValue = value;
    if (verdict.retryableFault !== undefined) {
      if (lastObservedAtMs === null) {
        lastObservedState = verdict.state;
        lastObservedAtMs = deps.now();
      }
      consecutiveTransient += 1;
      const elapsedMs = Math.max(0, deps.now() - startedAtMs);
      const delay = Math.min(bound.maxBackoffMs, bound.baseBackoffMs * 2 ** (consecutiveTransient - 1));
      if (consecutiveTransient >= bound.maxTransientAttempts || (bound.maxWaitMs > 0 && elapsedMs >= bound.maxWaitMs)) {
        return fail("exhausted", verdict.retryableFault, null, verdict.state, value);
      }
      transientRetries += 1;
      const sleepMs = bound.maxWaitMs > 0 ? Math.min(delay, Math.max(0, bound.maxWaitMs - elapsedMs)) : delay;
      await deps.sleep(sleepMs);
      continue;
    }

    consecutiveTransient = 0;
    lastObservedState = verdict.state;
    lastObservedAtMs = deps.now();
    if (pendingPolls === 0) deps.onPendingFirst?.(verdict.state);
    const elapsedMs = Math.max(0, deps.now() - startedAtMs);
    if (pendingPolls >= bound.maxPolls || (bound.maxWaitMs > 0 && elapsedMs >= bound.maxWaitMs)) {
      return fail("unsettled", "unsettled", null, verdict.state, value);
    }
    pendingPolls += 1;
    const sleepMs =
      bound.maxWaitMs > 0
        ? Math.min(bound.pollIntervalMs, Math.max(0, bound.maxWaitMs - elapsedMs))
        : bound.pollIntervalMs;
    await deps.sleep(sleepMs);
  }
}

export function formatObserveFailure(failure: ObserveRolloutFailure<unknown>, includeProvider = true): string {
  if (includeProvider && failure.awsError?.providerMessage != null && failure.errorClass !== "expired") {
    return awsFailureLines(failure.subject, failure.awsError, {
      command: "upgrade",
      resume: `\`${failure.continuationCommand}\``,
    }).join("\n");
  }
  const codePart = failure.errorCode ? `, ${failure.errorCode}` : "";
  const cause =
    failure.errorClass === "unsettled"
      ? `did not settle within ${formatDuration(failure.elapsedMs)}`
      : failure.errorClass === "denied"
        ? `AWS denied read (error class: denied${codePart})`
        : failure.errorClass === "expired"
          ? `AWS session expired (error class: expired${codePart})`
          : failure.errorClass === "malformed"
            ? `malformed response (error class: malformed${codePart})`
            : failure.reason === "exhausted"
              ? `transient AWS failure past retry bound (error class: ${failure.errorClass}${codePart})`
              : `read failed (error class: ${failure.errorClass}${codePart})`;
  const observed =
    failure.observationAgeMs === null
      ? `last observed: ${failure.lastObservedState} (no successful observation over ${formatDuration(failure.elapsedMs)})`
      : `last observed ${formatDuration(failure.observationAgeMs)} ago: ${failure.lastObservedState}`;
  return `${cause}; ${observed}. The previously admitted release and running state remain intact. Run \`${failure.continuationCommand}\` to resume observation.`;
}

export interface StackWaitOutcome {
  readonly stack: StackRecord | null;
  readonly timedOut: boolean;
  readonly failure: ObserveRolloutFailure<StackRecord | null> | null;
}

export async function waitForUpgradeStack(
  read: () => Promise<StackRecord | null>,
  name: string,
  io: ObserveClock & { out(lines: readonly string[]): void },
  continuationCommand: string,
  boundOverride?: Partial<ObserveRolloutBound>,
): Promise<StackWaitOutcome> {
  const observed = await observeUpgradeRollout<StackRecord | null>(
    {
      read,
      evaluate: (stack) => {
        if (stack === null) return { kind: "settled", value: null, state: `${name} absent` };
        if (stack.name === name && inProgress(stack.status)) {
          return { kind: "pending", state: `${name} ${stack.status}` };
        }
        return { kind: "settled", value: stack, state: `${stack.name} ${stack.status}` };
      },
      now: () => io.now(),
      sleep: (ms) => io.sleep(ms),
      onPendingFirst: () => io.out([`Waiting for CloudFormation to finish updating ${name}.`]),
    },
    { step: "stack_status", subject: `${name} stack`, continuationCommand },
    {
      maxWaitMs: UPGRADE_STACK_WAIT_MS,
      pollIntervalMs: UPGRADE_STACK_POLL_MS,
      maxPolls: UPGRADE_STACK_WAIT_MS / UPGRADE_STACK_POLL_MS,
      ...boundOverride,
    },
  );
  if (observed.ok) return { stack: observed.value, timedOut: false, failure: null };
  return {
    stack: observed.value ?? null,
    timedOut: observed.reason !== "permanent",
    failure: observed,
  };
}

export function formatStackWaitDetail(name: string, failure: ObserveRolloutFailure<unknown>): string {
  const retry =
    name === "wardensec-gate"
      ? "Rerun the same upgrade command after the stack settles"
      : "Rerun the same upgrade command after the hub stack settles";
  if (failure.reason === "unsettled") {
    const observed =
      failure.observationAgeMs === null
        ? `last observed: ${failure.lastObservedState}`
        : `last observed ${formatDuration(failure.observationAgeMs)} ago: ${failure.lastObservedState}`;
    return `CloudFormation did not confirm that ${name} settled within 30 minutes (${observed}). The previously admitted release and running state remain intact. ${retry}: \`${failure.continuationCommand}\`.`;
  }
  return `CloudFormation did not confirm ${name}: ${formatObserveFailure(failure)}`;
}

export function formatGateWaitStop(failure: ObserveRolloutFailure<unknown>): string {
  return formatSetupRefusal("GATE_DEPLOY_NOT_SETTLED", "APPROVED", formatStackWaitDetail("wardensec-gate", failure));
}

export function formatRollbackPending(version: string, failure: ObserveRolloutFailure<unknown>): string {
  return failure.reason === "unsettled"
    ? "Rollback is pending. Rerun this rollback command after the install service verifies the running workloads and narrows image admission."
    : `Could not verify rollback now (${version}): ${formatObserveFailure(failure)}`;
}

export async function verifyGateAliases(
  reads: AliasReads,
  sha: string,
  hosting: InstallHosting,
  io: ObserveClock,
  continuationCommand: string,
  boundOverride?: Partial<ObserveRolloutBound>,
): Promise<AdoptionProof> {
  let observedFailure: ObserveRolloutFailure<unknown> | null = null;
  const retrying: AliasReads = {
    aliases: {
      getAlias: async (name, alias) => {
        let deniedError: unknown = null;
        const obs = await observeUpgradeRollout(
          {
            read: async () => {
              try {
                return await reads.aliases.getAlias(name, alias);
              } catch (error) {
                if (classifyUpgradeObserveError(error).errorClass === "denied") deniedError = error;
                throw error;
              }
            },
            evaluate: (value) => ({ kind: "settled", value, state: `${name}:${alias} v${value.functionVersion}` }),
            now: () => io.now(),
            sleep: (ms) => io.sleep(ms),
          },
          { step: "lambda_alias", subject: `${name}:${alias} alias`, continuationCommand },
          boundOverride,
        );
        if (obs.ok) return obs.value;
        if (deniedError !== null) throw deniedError;
        if (observedFailure === null) observedFailure = obs;
        throw new ObserveRolloutError(obs);
      },
    },
    versions: {
      listVersions: async (name, marker) => {
        let deniedError: unknown = null;
        const obs = await observeUpgradeRollout(
          {
            read: async () => {
              try {
                return await reads.versions.listVersions(name, marker);
              } catch (error) {
                if (classifyUpgradeObserveError(error).errorClass === "denied") deniedError = error;
                throw error;
              }
            },
            evaluate: (value) => ({ kind: "settled", value, state: `${name} versions (${value.items.length})` }),
            now: () => io.now(),
            sleep: (ms) => io.sleep(ms),
          },
          { step: "lambda_alias", subject: `${name} versions`, continuationCommand },
          boundOverride,
        );
        if (obs.ok) return obs.value;
        if (deniedError !== null) throw deniedError;
        if (observedFailure === null) observedFailure = obs;
        throw new ObserveRolloutError(obs);
      },
    },
  };
  const proof = await gateAliasProof(retrying, sha, hosting);
  if (proof.kind === "unread" && !proof.refused && observedFailure !== null) {
    throw new ObserveRolloutError(observedFailure);
  }
  return proof;
}

export async function observeAliasProof(
  verify: () => Promise<AdoptionProof>,
  io: ObserveClock,
  continuationCommand: string,
  boundOverride?: Partial<ObserveRolloutBound>,
): Promise<{ readonly ok: true; readonly proof: AdoptionProof } | ObserveRolloutFailure<AdoptionProof>> {
  const obs = await observeUpgradeRollout<AdoptionProof>(
    {
      read: verify,
      evaluate: (proof) => ({
        kind: "settled",
        value: proof,
        state: proof.kind === "proven" ? "live aliases verified" : `live aliases ${proof.kind}`,
      }),
      now: () => io.now(),
      sleep: (ms) => io.sleep(ms),
    },
    { step: "lambda_alias", subject: "live Lambda aliases", continuationCommand },
    boundOverride,
  );
  if (obs.ok) return { ok: true, proof: obs.value };
  if (obs.errorClass === "denied") return { ok: true, proof: unread("function alias", true) };
  return obs;
}

export function observeGateStatus<
  S extends { readonly mode: "pre_genesis" | "post_genesis" | "degraded"; readonly degraded_cause?: string },
>(
  read: () => Promise<S>,
  io: ObserveClock,
  continuationCommand: string,
  boundOverride?: Partial<ObserveRolloutBound>,
): Promise<ObserveRolloutResult<S>> {
  return observeUpgradeRollout<S>(
    {
      read,
      evaluate: (st) => {
        if (st.mode === "degraded" && isTransientDegradedCause(st.degraded_cause)) {
          return {
            kind: "pending",
            state: "install service degraded (ledger unreadable)",
            retryableFault: "unknown",
          };
        }
        return { kind: "settled", value: st, state: `install service ${st.mode}` };
      },
      now: () => io.now(),
      sleep: (ms) => io.sleep(ms),
    },
    { step: "gate_status", subject: "install service status", continuationCommand },
    boundOverride,
  );
}

export function observeReadback(
  read: () => Promise<boolean>,
  subject: string,
  io: ObserveClock,
  continuationCommand: string,
  boundOverride?: Partial<ObserveRolloutBound>,
): Promise<ObserveRolloutResult<boolean>> {
  return observeUpgradeRollout<boolean>(
    {
      read,
      evaluate: (confirmed) =>
        confirmed
          ? { kind: "settled", value: true, state: `${subject} verified` }
          : { kind: "pending", state: `${subject} not yet confirmed` },
      now: () => io.now(),
      sleep: (ms) => io.sleep(ms),
    },
    { step: "workload_readback", subject, continuationCommand },
    boundOverride,
  );
}

export function observeValue<T>(
  step: UpgradeObserveStep,
  subject: string,
  read: () => Promise<T>,
  io: ObserveClock,
  continuationCommand: string,
  boundOverride?: Partial<ObserveRolloutBound>,
): Promise<ObserveRolloutResult<T>> {
  return observeUpgradeRollout<T>(
    {
      read,
      evaluate: (value) => ({ kind: "settled", value, state: `${subject} read` }),
      now: () => io.now(),
      sleep: (ms) => io.sleep(ms),
    },
    { step, subject, continuationCommand },
    boundOverride,
  );
}

export async function confirmGateRollout(opts: {
  readonly readback: () => Promise<boolean>;
  readonly reconcile?: () => Promise<{ readonly ok: boolean }>;
  readonly version: string;
  readonly upgradeCmd: string;
  readonly planOnly: boolean;
  readonly pinInstaller?: () => void;
  readonly io: ObserveClock & { out(lines: readonly string[]): void };
}): Promise<number> {
  const { io } = opts;
  const aliases = "The live installation service aliases verified at the adopted ZIP.";
  const readSettled = () =>
    observeReadback(opts.readback, `workload delivery for ${opts.version}`, io, opts.upgradeCmd);
  if (!opts.planOnly) opts.pinInstaller?.();
  const first = await readSettled();
  if (first.ok) {
    io.out([aliases, "The install service verified that the workloads have settled."]);
  } else if (first.reason !== "unsettled") {
    io.out([`${aliases} Workload delivery for ${opts.version} could not be confirmed: ${formatObserveFailure(first)}`]);
    return first.reason === "permanent" ? ExitCode.FAILED : ExitCode.PARTIAL;
  } else if (opts.planOnly) {
    io.out([aliases, `Run ${opts.upgradeCmd} to request reconciliation.`]);
  } else if ((await opts.reconcile?.().catch(() => null))?.ok) {
    io.out([
      "The live installation service aliases verified at the adopted ZIP, and the install service's reconcile ran.",
    ]);
  } else {
    const again = await readSettled();
    if (again.ok) {
      io.out([aliases]);
    } else if (again.reason !== "unsettled") {
      io.out([
        `${aliases} Workload delivery for ${opts.version} could not be confirmed: ${formatObserveFailure(again)}`,
      ]);
      return again.reason === "permanent" ? ExitCode.FAILED : ExitCode.PARTIAL;
    } else {
      io.out([`${aliases} Rerun the same upgrade command to request reconciliation.`]);
    }
  }
  return ExitCode.OK;
}

export function formatAliasObserveStop(failure: ObserveRolloutFailure<unknown>): string {
  return formatSetupRefusal(
    "GATE_ALIAS_UNREAD",
    "APPROVED",
    `Live Lambda alias verification did not complete: ${formatObserveFailure(failure)}`,
  );
}

export function makeLiveAliasVerifier(opts: {
  readonly region: string;
  readonly loader?: SdkLoader;
  readonly transport?: Transport;
  readonly io: ObserveClock;
  readonly release: string;
}): (sha: string, hosting: string) => Promise<AdoptionProof> {
  const { io } = opts;
  const cmd = releaseCommand("upgrade", undefined, [], opts.release);
  return async (sha, hosting) => {
    try {
      const session = await setupCredentialSource(opts.loader)();
      const clientOpts = {
        region: opts.region,
        credentials: () => session,
        ...(opts.transport === undefined ? {} : { transport: opts.transport }),
      };
      const reads = { aliases: lambdaClient(clientOpts), versions: lambdaVersionsClient(clientOpts) };
      return await verifyGateAliases(reads, sha, installHosting(hosting), io, cmd);
    } catch (error) {
      if (error instanceof ObserveRolloutError) throw error;
      return unread("function alias");
    }
  };
}

export async function verifyHubChangeSet(opts: {
  readonly aws: AwsCaller;
  readonly arn: string | null | undefined;
  readonly stackId: string;
  readonly changes: readonly string[];
  readonly name: string;
  readonly io: ObserveClock;
  readonly upgradeCmd: string;
}): Promise<boolean> {
  if (opts.arn == null) return false;
  const { arn, io } = opts;
  const setObs = await observeValue(
    "changeset_status",
    `${opts.name} change set`,
    () => callAllPages(opts.aws, "cloudformation", "DescribeChangeSet", { ChangeSetName: arn }, ChangeSetOut),
    io,
    opts.upgradeCmd,
  );
  const pages = setObs.ok ? setObs.value : null;
  const set = pages?.length === 1 ? pages[0] : null;
  return (
    set?.ChangeSetId === arn &&
    set.StackId === opts.stackId &&
    set.ExecutionStatus === "AVAILABLE" &&
    !set.NextToken &&
    (set.Changes?.length ?? 0) === opts.changes.length &&
    set.Changes?.every(({ ResourceChange: row }) => {
      if (row === undefined || !row.LogicalResourceId || !row.Details?.length) return false;
      const allowed = HUB_ALARM_PROPERTIES[row.LogicalResourceId];
      return (
        opts.changes.includes(
          `${row.Action} ${row.LogicalResourceId} (${row.ResourceType}), replacement ${row.Replacement}`,
        ) &&
        row.Details.every(
          ({ Target }) => Target?.Attribute === "Properties" && Target.Name !== undefined && allowed?.has(Target.Name),
        )
      );
    }) === true
  );
}

export type RepairTarget = { readonly name: string; readonly region: string };

export async function repairableStack(
  aws: SetupAws,
  account: string,
  installId: string,
  target: RepairTarget,
): Promise<(RepairTarget & { readonly reason: string }) | null> {
  const { name, region } = target;
  const read = await describeOneStack(inRegion(aws, region), name, true).catch(() => null);
  const stackId = `arn:aws:cloudformation:${region}:${account}:stack/${name}/`;
  return read?.StackStatus === "UPDATE_ROLLBACK_COMPLETE" &&
    read.StackId?.startsWith(stackId) &&
    read.Parameters?.some(
      ({ ParameterKey, ParameterValue }) => ParameterKey === "InstallId" && ParameterValue === installId,
    )
    ? { name, region, reason: read.StackStatusReason ?? "" }
    : null;
}

export const HUB_ALARM_CHANGES = new Set(
  ["DeadmanAlarm", "LogDeadmanAlarm"].map((id) => `Modify ${id} (AWS::CloudWatch::Alarm), replacement False`),
);

export const HUB_ALARM_PROPERTIES: Readonly<Record<string, ReadonlySet<string>>> = {
  DeadmanAlarm: new Set(["TreatMissingData"]),
  LogDeadmanAlarm: new Set(["Metrics", "MetricName", "Namespace", "Statistic", "Period", "TreatMissingData"]),
};
