import { AsyncLocalStorage } from "node:async_hooks";
import { canon } from "../authority/kernel/canon.js";
import type { MarkedStack, StackRef } from "./deploy-window.js";

export type WindowGuard = <T>(
  send: () => Promise<T>,
  denied: (error: unknown) => boolean,
  allowReplay: boolean,
  beforeSend?: () => void,
) => Promise<T>;
export const heldDispatchCheck = new AsyncLocalStorage<() => void>();
export const freshRoleAdmission = new AsyncLocalStorage<() => Promise<void>>();
export interface SignedIamRequest {
  readonly method?: unknown;
  readonly hostname?: unknown;
  readonly path?: unknown;
  readonly body?: unknown;
  readonly headers?: Readonly<Record<string, unknown>>;
}
export type IamReservationCheck = (() => Promise<void>) & {
  /** Present for reservations that must record the date of the signed request before transport. */
  signed?: (amzDate: unknown, request?: SignedIamRequest) => Promise<void>;
};
export const iamReservation = new AsyncLocalStorage<IamReservationCheck>();
export const windowContext = new AsyncLocalStorage<WindowGuard>();
/** The lease whose deploy-window guard is running its own checks: a guarded call from inside them re-entered it. */
export const windowGuardCheck = new AsyncLocalStorage<object>();

export function dispatchCloudFormation<T>(
  send: () => Promise<T>,
  denied: (error: unknown) => boolean,
  allowReplay = true,
  beforeSend?: () => void,
): Promise<T> {
  const guard = windowContext.getStore();
  return guard ? guard(send, denied, allowReplay, beforeSend) : send();
}

/**
 * How long after its claim was recorded as submitting a stack request may be signed and sent. Recovery waits this long
 * and a signature's whole life on top. The SDK leaves a clock less than five minutes out uncorrected.
 */
export const STACK_SEND_WINDOW_MS = 6 * 60_000;

/** A signed request's x-amz-date in milliseconds, or null when it is not one. */
export function amzDateMs(value: unknown): number | null {
  const at = typeof value === "string" && /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/.exec(value);
  const ms = at ? Date.parse(`${at[1]}-${at[2]}-${at[3]}T${at[4]}:${at[5]}:${at[6]}Z`) : Number.NaN;
  return Number.isSafeInteger(ms) && new Date(ms).toISOString().replace(/[:-]|\.\d{3}/g, "") === value ? ms : null;
}

/**
 * Whether the one CloudFormation write a durable claim covers can have left this process. Only the AWS caller that
 * tracks its own transport can say it has not; with any other sender, handing the request over counts as sending it.
 * `now`, the server's time, and `leaseEnds` are asked last, next to the wire.
 */
export function stackDeparture(now: () => number, leaseEnds: () => number) {
  let state: "held" | "handed over" | "tracked" | "left" | "withheld" = "held";
  let late: string | null = null;
  let sendBy = Number.POSITIVE_INFINITY;
  const inTime = (dated = 0) => {
    const at = now();
    if (at >= leaseEnds()) late = "its lease ended before the CloudFormation request was sent";
    else if (!(Math.max(at, dated) <= sendBy)) late = "its CloudFormation request was not signed and sent in time";
    if (late !== null) throw new Error(`The deployment stopped because ${late}.`);
  };
  return {
    /** The last moment, on the server's clock, to sign and send the request just recorded as submitting. */
    submitted(until: number) {
      sendBy = until;
    },
    handOver() {
      inTime();
      state = "handed over";
    },
    track() {
      if (state === "handed over") state = "tracked";
    },
    /** The transport's last step before the wire, with the signature's date. */
    leave(signed?: unknown) {
      if (state === "withheld") throw new Error("The CloudFormation request was withdrawn before it was sent.");
      // AWS judges a signature by its own date, so that date is held to the limit too. An unreadable one is late.
      inTime(amzDateMs(signed) ?? Number.POSITIVE_INFINITY);
      state = "left";
    },
    /** Why the request was stopped as too late, or null. Nothing was sent. */
    get late(): string | null {
      return late;
    },
    /** True only when the request is still here; from then on it can never leave. */
    withhold(): boolean {
      if (state !== "held" && state !== "tracked") return false;
      state = "withheld";
      return true;
    },
  };
}
export type StackDeparture = ReturnType<typeof stackDeparture>;
export const stackDepartureContext = new AsyncLocalStorage<StackDeparture>();

/** The exact CloudFormation request that will be handed to the caller after the window check. */
export const serialStackRequest = new AsyncLocalStorage<Uint8Array | null>();
export function serialStackRequestBytes(region: string, action: string, input: Readonly<Record<string, unknown>>) {
  const present = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(present);
    if (value === null || typeof value !== "object") return value;
    return Object.fromEntries(
      Object.entries(value).flatMap(([key, value]) => (value === undefined ? [] : [[key, present(value)]])),
    );
  };
  return Buffer.from(canon({ region, action, input: present(input) }));
}

/** Recovery's own reads of the one stack a saved request names. Each throws when it cannot read the whole answer. */
export interface StackSendReads {
  /** The client token of every event on every page; empty for a stack name that does not exist. */
  tokens(ref: StackRef): Promise<readonly (string | null)[]>;
  /** The named change set, or null when CloudFormation answers that it does not exist. */
  changeSet(
    ref: StackRef,
    name: string,
  ): Promise<{ readonly status: string; readonly executionStatus: string | null } | null>;
}

/** Who holds the window, as its journal records it, and the server time from which recovery may close it. */
export interface WindowHolder {
  /** The step that opened it, from its lease key; null when the journal records a write but no lease. */
  readonly opener: string | null;
  readonly plan: string;
  /** The same approved run as the one refused: an earlier attempt of its own. */
  readonly own: boolean;
  readonly untilMs: number;
}

/**
 * What a close found and did. `unread` names a marked stack that could not be read, or a marker that names none;
 * `foreign` counts the role's inline policies and its attachments that are not the window's own.
 */
export interface WindowReport {
  readonly roleGeneration?: "2";
  readonly attached: boolean;
  readonly detached: boolean;
  readonly restored: boolean;
  /** Live openers found during the close whose attachment record is missing or incomplete: nothing was restored for them. */
  readonly unrecorded?: number;
  readonly outsideScope?: true;
  readonly settledOtherHosting?: true;
  readonly settlingUntil?: number;
  readonly detachFailed: boolean;
  readonly detachError?: string;
  readonly unleasedAttachment?: true;
  readonly liveLeases: number;
  readonly unresolved?: true;
  readonly inProgress: readonly MarkedStack[];
  readonly unread: readonly MarkedStack[];
  readonly unnamed: number;
  readonly idleSince: number | null;
  readonly foreign: number;
  /**
   * The fuse as this close read it, where a fuse was attached or a grant was: its deadline (epoch seconds, null
   * where it could not be read whole), whether that deadline has passed (attached but inert is its own state, not
   * a stale grant), and damage or a failed extension, each of which the caller pages on.
   */
  readonly fuse?: {
    readonly attached: boolean;
    readonly deadlineS: number | null;
    readonly expired: boolean;
    readonly versionId?: string;
    readonly policyArn?: string;
    readonly damaged?: true;
    readonly extensionFailed?: true;
    readonly unread?: true;
    readonly missingAttachment?: true;
  };
}
