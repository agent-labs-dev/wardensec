import type { EvidenceSource } from "../../model/evidence.js";
import type { ApiName, IamAction, JsonValue, Sha256Hex, Token } from "../../model/primitives.js";
import type { CollectorId, ReceiptReason } from "../../model/receipt.js";
import { logId } from "../../obs/fields.js";
import { untrusted } from "../../obs/untrusted.js";
import type { ReceiptBuilder } from "../receipt.js";
import { type AwsErrorClass, classifyAwsError, type DenialCause, knownCause } from "./errors.js";
import { jsonReady, pageBytes, pageDigest, withoutMetadata } from "./json.js";
import { backoffMs, type TokenBucket } from "./ratelimit.js";
import type { RawPage, ScopeContext } from "./types.js";

// Paginate to exhaustion (stage 2): every page is counted, hashed and streamed; a stop is a named cause that becomes a
// receipt reason, never a silent truncation.
export type StopReason =
  | "PageBudget"
  | "ApiBudget"
  | "SecondsBudget"
  | "ByteBudget"
  | "Throttled"
  | "AccessDenied"
  | "Timeout"
  | "NotFound"
  | "Error"
  // No paginator stops for this: an event source that never carries the name (the lane's forwarders).
  | "NotForwarded";

export const STOP_REASON: Readonly<Record<StopReason, ReceiptReason>> = {
  PageBudget: "PaginationIncomplete",
  ApiBudget: "BudgetExhausted",
  SecondsBudget: "BudgetExhausted",
  ByteBudget: "ByteBudget",
  Throttled: "Throttled",
  AccessDenied: "AccessDenied",
  Timeout: "Timeout",
  // The pages after the failure were never fetched, but the failure is the fact: errors[] carries the API and the code,
  // and `PaginationIncomplete` is reserved for a token that was never followed.
  NotFound: "ReadFailed",
  Error: "ReadFailed",
  NotForwarded: "NotForwarded",
};

// The one halting policy every collector shares.
export const SCOPE_HALTING: ReadonlySet<StopReason> = new Set(["ApiBudget", "SecondsBudget", "ByteBudget"]);
export const FANOUT_HALTING: ReadonlySet<StopReason> = new Set([...SCOPE_HALTING, "Throttled"]);

const STOP_FOR_CLASS: Readonly<Record<AwsErrorClass, StopReason>> = {
  Throttled: "Throttled",
  AccessDenied: "AccessDenied",
  Timeout: "Timeout",
  Transient: "Error",
  NotFound: "NotFound",
  Other: "Error",
};

export type RequestParams = EvidenceSource["request"];

/** A final page has no marker. Null means the page contradicts its continuation flag. */
export function pageMarker(truncated: boolean | undefined, marker: string | undefined): string | undefined | null {
  if (truncated === true) return marker?.trim() ? marker : null;
  return marker === undefined ? undefined : null;
}

export interface PageSpec<O extends object> {
  api: ApiName;
  // Rate-limiter key: "<service>" or "<service>/<scope>" (ratelimit.ts).
  bucket: string;
  // Allowlisted request parameters recorded in source.request: tokens, numbers, booleans only.
  request: RequestParams;
  send(token: string | undefined): Promise<O>;
  nextToken(out: O): string | undefined | null;
  // A next token equal to the one just sent ends every read. Opt in to refuse any token seen before in the read, when
  // a repeated token makes the policy inventory unsuitable for a completeness claim.
  rejectRepeatedTokens?: boolean;
  items(out: O): number;
  // Scrub hook applied before hashing and emission; default strips $metadata only.
  body?(out: O): unknown;
  maxPages?: number;
  // A cap the caller counts itself (rows that spend it, not pages): asked before each page after the first, and true
  // ends the read at PageBudget like maxPages does.
  capReached?(): boolean;
  // A shared call allowance across pages and resources. Checked before each attempt, including retries.
  callCapReached?(): boolean;
  deadline_ms?: number;
  // Controls/C1h/ run outside the family budgets.
  exemptFromDeadline?: boolean;
  // The token a read stopped at its page cap handed back: the read goes on from that page.
  startToken?: string;
  // NotFound is this API's answer (no password policy set): stop NotFound without counting an error.
  // Some services give an additional error code for a known absence on a specific read.
  expectNotFound?: boolean | { also: Token };
  // The identifier from a preceding inventory. Only its keyed hash enters the receipt.
  listedResource?: string;
}

export interface PageEnvelope<O> {
  page: number;
  out: O;
  body: JsonValue;
  response_sha256: Sha256Hex;
  bytes: number;
  items: number;
}

export interface PaginateOutcome {
  pages: number;
  items: number;
  bytes: number;
  exhausted: boolean;
  stop?: StopReason;
  code?: Token;
  // AccessDenied only: which policy layer refused (see denialCause).
  cause?: DenialCause;
  // The proxy refused the host by its allow list (ClassifiedError.hostRefused).
  hostRefused?: true;
  // PageBudget only: the token of the first page not read, which a later read may go on from (startToken).
  next?: string;
}

export type SendResult<O> =
  | { ok: true; out: O }
  | { ok: false; stop: StopReason; code: Token; cause?: DenialCause; hostRefused?: true };

function effectiveDeadline<O extends object>(ctx: ScopeContext, spec: PageSpec<O>): number | undefined {
  if (spec.exemptFromDeadline) return undefined;
  const candidates = [ctx.budget.deadline_ms, spec.deadline_ms].filter((d): d is number => d !== undefined);
  return candidates.length === 0 ? undefined : Math.min(...candidates);
}

// How long a call that ends billed work may take, its waits and retries included.
export const ENDING_CALL_WALL_MS = 10_000;

interface SendSpec<O> {
  callCapReached?(): boolean;
  api: ApiName;
  // Handed the signal that ends the call, for the client to drop its request with.
  send(signal?: AbortSignal): Promise<O>;
  // A poll: an abort or its deadline ends the wait for its answer at once. Never set on a call whose answer names work
  // to be ended.
  interruptible?: boolean;
  expectNotFound?: PageSpec<object>["expectNotFound"];
  listedResource?: string;
  // A call that must go out whatever ran out, time, calls or the run itself: the StopQuery that ends a billed query. It
  // runs under its own wall, ENDING_CALL_WALL_MS.
  exemptFromDeadline?: boolean;
}

const INTERRUPTED = Symbol("interrupted");

/** The call's answer, or INTERRUPTED as soon as the signal aborts. What the call answers after that is dropped. */
function answerOrAbort<T>(call: Promise<T>, signal: AbortSignal): Promise<T | typeof INTERRUPTED> {
  return new Promise((resolve, reject) => {
    const stop = (): void => resolve(INTERRUPTED);
    const settled = (): void => signal.removeEventListener("abort", stop);
    signal.addEventListener("abort", stop, { once: true });
    if (signal.aborted) stop();
    call.then(resolve, reject).finally(settled);
  });
}

// The longest delay a timer takes; a larger one would fire at once.
const TIMER_MAX_MS = 2 ** 31 - 1;

/** Runs `work` under a signal that aborts with `parent`, or once `ms` have passed. */
export async function bounded<T>(
  parent: AbortSignal | undefined,
  ms: number,
  work: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const end = new AbortController();
  const stop = (): void => end.abort(parent?.reason);
  const timer = setTimeout(() => end.abort(), Math.min(Math.max(0, ms), TIMER_MAX_MS));
  parent?.addEventListener("abort", stop, { once: true });
  if (parent?.aborted) stop();
  try {
    return await work(end.signal);
  } finally {
    clearTimeout(timer);
    parent?.removeEventListener("abort", stop);
  }
}

/** The wait between two polls. An abort ends it early, without an error: the caller reads the signal next. */
async function pollWait(ctx: Pick<ScopeContext, "clock" | "signal">, ms: number): Promise<void> {
  await ctx.clock.sleep(ms, ctx.signal).catch((error: unknown) => {
    if (!ctx.signal?.aborted) throw error;
  });
}

async function sendWithRetry<O>(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  bucket: TokenBucket,
  spec: SendSpec<O>,
  deadline: number | undefined,
  signal: AbortSignal | undefined = ctx.signal,
): Promise<SendResult<O>> {
  let lastCode: Token | undefined;
  const pastDeadline = (): boolean =>
    signal?.aborted === true || (deadline !== undefined && ctx.clock.now() >= deadline);
  // An interrupted wait has the same result as reaching the time budget between attempts.
  const onInterrupted = (error: unknown) => {
    if (!signal?.aborted) throw error;
  };
  // The service's last error, or what ended the read when the service gave none.
  const outOfTime = (): SendResult<O> => {
    const ended = deadline === undefined || ctx.signal?.aborted === true ? "Interrupted" : "StepDeadline";
    return { ok: false, stop: "SecondsBudget", code: lastCode ?? ended };
  };
  for (let attempt = 0; ; attempt += 1) {
    // The limiter's wait is time too: a call that would leave after the deadline is not made, before or after it.
    if (pastDeadline()) return outOfTime();
    const affordable = spec.callCapReached?.() !== true && ctx.budget.api_calls.take();
    if (!affordable && !spec.exemptFromDeadline) return { ok: false, stop: "ApiBudget", code: lastCode ?? "ApiBudget" };
    await bucket.take(signal).catch(onInterrupted);
    if (pastDeadline()) return outOfTime();
    receipt.call();
    try {
      const call = spec.send(signal);
      const races = signal !== undefined && (spec.interruptible === true || spec.exemptFromDeadline === true);
      const out = races ? await answerOrAbort(call, signal) : await call;
      if (out === INTERRUPTED) {
        if (!spec.exemptFromDeadline) return outOfTime();
        receipt.error(spec.api, "TimeoutError");
        return { ok: false, stop: "Timeout", code: "TimeoutError" };
      }
      bucket.reward();
      return { ok: true, out };
    } catch (err) {
      const c = classifyAwsError(err);
      lastCode = c.code;
      const absent =
        c.cls === "NotFound" ||
        (c.cls === "Other" && typeof spec.expectNotFound === "object" && c.code === spec.expectNotFound.also);
      if (absent && (spec.expectNotFound || spec.listedResource !== undefined)) {
        if (spec.listedResource !== undefined)
          receipt.listedReadGap(spec.api, "vanished", ctx.keyed?.(spec.listedResource));
        return { ok: false, stop: "NotFound", code: c.code };
      }
      receipt.error(spec.api, c.code, knownCause(c.cause));
      // The service's error code is written as its hash; the class is closed.
      ctx.log.debug("collect.api.failed", {
        api: untrusted(spec.api),
        account: logId("account_id", ctx.account),
        region: logId("region", ctx.region),
        code: untrusted(c.code),
        cls: c.cls,
        attempt,
      });
      if (c.cls === "Throttled") bucket.penalize();
      const stop = STOP_FOR_CLASS[c.cls];
      const cause = {
        ...(c.cause === undefined ? {} : { cause: c.cause }),
        ...(c.hostRefused ? { hostRefused: true as const } : {}),
      };
      if (!c.retryable || attempt + 1 >= ctx.retry.maxAttempts) return { ok: false, stop, code: c.code, ...cause };
      const delay = backoffMs(ctx.retry, attempt);
      if (deadline !== undefined && ctx.clock.now() + delay >= deadline)
        return { ok: false, stop, code: c.code, ...cause };
      await ctx.clock.sleep(delay, signal).catch(onInterrupted);
    }
  }
}

export async function paginate<O extends object>(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  spec: PageSpec<O>,
  onPage: (env: PageEnvelope<O>) => void | Promise<void>,
): Promise<PaginateOutcome> {
  const bucket = ctx.limiters.bucket(spec.bucket);
  const deadline = effectiveDeadline(ctx, spec);
  let token: string | undefined = spec.startToken;
  let pages = 0;
  let items = 0;
  let bytes = 0;
  const seenTokens = spec.rejectRepeatedTokens ? new Set<string>() : undefined;
  if (token !== undefined) seenTokens?.add(token);
  const done = (
    exhausted: boolean,
    stop?: StopReason,
    code?: Token,
    cause?: DenialCause,
    hostRefused?: true,
  ): PaginateOutcome => ({
    pages,
    items,
    bytes,
    exhausted,
    ...(stop !== undefined ? { stop } : {}),
    ...(code !== undefined ? { code } : {}),
    ...(cause !== undefined ? { cause } : {}),
    ...(hostRefused ? { hostRefused } : {}),
    ...(stop === "PageBudget" && token !== undefined ? { next: token } : {}),
  });

  for (;;) {
    if (spec.maxPages !== undefined && pages >= spec.maxPages) return done(false, "PageBudget");
    if (pages > 0 && spec.capReached?.() === true) return done(false, "PageBudget");
    if (deadline !== undefined && ctx.clock.now() >= deadline) return done(false, "SecondsBudget");
    const current = token;
    const r = await sendWithRetry(
      ctx,
      receipt,
      bucket,
      {
        api: spec.api,
        send: () => spec.send(current),
        ...(spec.callCapReached === undefined ? {} : { callCapReached: spec.callCapReached }),
        ...(spec.expectNotFound ? { expectNotFound: spec.expectNotFound } : {}),
        ...(spec.listedResource === undefined ? {} : { listedResource: spec.listedResource }),
      },
      deadline,
    );
    if (!r.ok) return done(false, r.stop, r.code, r.cause, r.hostRefused);
    pages += 1;
    const body = jsonReady(spec.body ? spec.body(r.out) : withoutMetadata(r.out));
    const n = spec.items(r.out);
    const b = pageBytes(body);
    items += n;
    bytes += b;
    receipt.page(b, n);
    await onPage({ page: pages, out: r.out, body, response_sha256: pageDigest(body), bytes: b, items: n });
    const next = spec.nextToken(r.out);
    if (next === null) {
      receipt.error(spec.api, "InvalidPageToken");
      return done(false, "Error");
    }
    token = next;
    if (token === undefined || token === "") return done(true);
    if (token === current || seenTokens?.has(token)) {
      receipt.error(spec.api, "RepeatedPageToken");
      return done(false, "Error");
    }
    seenTokens?.add(token);
    if (receipt.counts.bytes >= ctx.budget.bytes_per_collector) return done(false, "ByteBudget");
  }
}

// One call that is not a page: a query poll, a stop, a read whose answer is not evidence. Counted on the receipt as a
// call (and as an error when it fails) and retried like a page, but never measured or hashed as one.
export async function sendOnce<O>(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  bucket: string,
  spec: SendSpec<O>,
  deadline_ms?: number,
): Promise<SendResult<O>> {
  const limiter = ctx.limiters.bucket(bucket);
  if (spec.exemptFromDeadline) {
    // The run's own signal may be what ended the work, so this call answers to another.
    return await bounded(undefined, ENDING_CALL_WALL_MS, (signal) =>
      sendWithRetry(ctx, receipt, limiter, spec, undefined, signal),
    );
  }
  const candidates = [ctx.budget.deadline_ms, deadline_ms].filter((d): d is number => d !== undefined);
  const deadline = candidates.length === 0 ? undefined : Math.min(...candidates);
  if (deadline === undefined || !spec.interruptible) return sendWithRetry(ctx, receipt, limiter, spec, deadline);
  return await bounded(ctx.signal, deadline - ctx.clock.now(), (signal) =>
    sendWithRetry(ctx, receipt, limiter, spec, deadline, signal),
  );
}

export interface QueryPoll<O> {
  api: ApiName;
  // The wait before this poll.
  wait_ms: number;
  // The clock time the query itself may run to.
  wall_ms: number;
  send(signal?: AbortSignal): Promise<O>;
}

/**
 * The next poll of a billed query, its wait included. The query's wall, the step's deadline and the run each end it at
 * once, whatever it was waiting for, so the caller stops the query on time. The receipt names which one did.
 */
export async function pollQuery<O>(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  bucket: string,
  poll: QueryPoll<O>,
): Promise<SendResult<O>> {
  const { api, send, wait_ms, wall_ms } = poll;
  const step = ctx.budget.deadline_ms;
  const deadline = Math.min(wall_ms, step ?? wall_ms);
  const outOfTime = (): SendResult<O> => {
    const byRun = ctx.signal?.aborted === true || step === deadline;
    const code = byRun ? "StepDeadline" : "QueryWall";
    receipt.error(api, code);
    return { ok: false, stop: byRun ? "SecondsBudget" : "Timeout", code };
  };
  await pollWait(ctx, Math.max(0, Math.min(wait_ms, deadline - ctx.clock.now())));
  if (ctx.signal?.aborted === true || ctx.clock.now() >= deadline) return outOfTime();
  const r = await sendOnce(ctx, receipt, bucket, { api, send, interruptible: true }, wall_ms);
  if (r.ok) return r;
  if (r.stop === "SecondsBudget") return outOfTime();
  noteDenied(receipt, r, api);
  return r;
}

/**
 * Ends a query AWS bills until it ends. One that could not be ended may still be scanning, so the receipt says why and
 * names the action when it was refused: the read is then not the clean end of a configured cap. `send` answers whether
 * the service confirmed the stop.
 */
export async function stopQuery(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  bucket: string,
  stop: { api: ApiName; send(signal?: AbortSignal): Promise<boolean> },
): Promise<void> {
  const r = await sendOnce(ctx, receipt, bucket, { ...stop, exemptFromDeadline: true });
  if (r.ok && r.out) return;
  if (r.ok) {
    receipt.error(stop.api, "StopUnconfirmed");
    receipt.partial(STOP_REASON.Error);
    return;
  }
  noteDenied(receipt, r, stop.api);
  receipt.partial(STOP_REASON[r.stop]);
}

export type SingleSpec<O extends object> = Omit<PageSpec<O>, "nextToken" | "items" | "maxPages"> & {
  items?(out: O): number;
};

export type SingleOutcome<O> =
  | { ok: true; env: PageEnvelope<O> }
  | { ok: false; stop: StopReason; code?: Token; cause?: DenialCause; hostRefused?: true };

// One-shot API: a single page or a named stop.
export async function callOnce<O extends object>(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  spec: SingleSpec<O>,
): Promise<SingleOutcome<O>> {
  let captured: PageEnvelope<O> | undefined;
  const outcome = await paginate<O>(
    ctx,
    receipt,
    { ...spec, nextToken: () => undefined, items: spec.items ?? (() => 1), maxPages: 1 },
    (env) => {
      captured = env;
    },
  );
  if (captured !== undefined) return { ok: true, env: captured };
  return {
    ok: false,
    stop: outcome.stop ?? "Error",
    ...(outcome.code !== undefined ? { code: outcome.code } : {}),
    ...(outcome.cause !== undefined ? { cause: outcome.cause } : {}),
    ...(outcome.hostRefused ? { hostRefused: true as const } : {}),
  };
}

export function rawPage<O>(
  collector: CollectorId,
  ctx: ScopeContext,
  spec: { api: ApiName; request: RequestParams },
  env: PageEnvelope<O>,
): RawPage {
  return {
    collector,
    source: {
      api: spec.api,
      account: ctx.account,
      region: ctx.region,
      page: env.page,
      response_sha256: env.response_sha256,
      request: spec.request,
    },
    observed_at: new Date(ctx.clock.now()).toISOString(),
    items: env.items,
    body: env.body,
  };
}

export interface AbsorbOptions {
  // The collector's first API: nothing fetched ⇒ FAILED rather than PARTIAL.
  primary?: boolean;
  // The IAM action behind the API, recorded as expected_actions_denied on an AccessDenied Warden's own allow set
  // could have granted (never on one the estate's layers refuse: outsideAllowSet).
  action?: IamAction;
}

// The layers whose refusal no widening of Warden's role lifts: a service control policy, the VPC endpoint policy
// (the install's own network layer) and a resource policy refuse everyone, the estate's administrators included.
const ESTATE_DENIAL_CAUSES: ReadonlySet<DenialCause> = new Set(["ScpDeny", "VpceDeny", "ResourcePolicy"]);

export function outsideAllowSet(outcome: { stop?: StopReason; cause?: DenialCause }): boolean {
  return outcome.stop === "AccessDenied" && outcome.cause !== undefined && ESTATE_DENIAL_CAUSES.has(outcome.cause);
}

/** Names the refused action on the receipt, when Warden's own allow set could have granted it. */
export function noteDenied(
  receipt: ReceiptBuilder,
  outcome: { stop?: StopReason; cause?: DenialCause },
  action: IamAction,
): void {
  if (outcome.stop === "AccessDenied" && !outsideAllowSet(outcome)) receipt.deniedAction(action);
}

// A refusal that names no policy layer: AWS's answer when the caller's account is not one the API serves (a member
// account asking for an organization-wide list), as opposed to a layer it named. Only such a refusal may be read as a
// read that cannot apply here; a named layer is a policy someone wrote and stays a denial.
export function unnamedDenial(outcome: { stop?: StopReason; cause?: DenialCause }): boolean {
  return outcome.stop === "AccessDenied" && (outcome.cause === undefined || outcome.cause === "Unknown");
}

// Folds a pagination outcome into the receipt. NotFound is left to the caller: for some APIs it is the answer.
export function absorb(receipt: ReceiptBuilder, outcome: PaginateOutcome, opts: AbsorbOptions = {}): void {
  if (outcome.stop === undefined) return;
  if (!outcome.exhausted) receipt.undrained();
  const reason = STOP_REASON[outcome.stop];
  if (opts.action !== undefined) noteDenied(receipt, outcome, opts.action);
  if (opts.primary && outcome.pages === 0) receipt.fail(reason);
  else receipt.partial(reason);
}

export function absorbSingle<O>(receipt: ReceiptBuilder, outcome: SingleOutcome<O>, opts: AbsorbOptions = {}): void {
  if (outcome.ok) return;
  absorb(
    receipt,
    {
      pages: 0,
      items: 0,
      bytes: 0,
      exhausted: false,
      stop: outcome.stop,
      ...(outcome.code ? { code: outcome.code } : {}),
      ...(outcome.cause ? { cause: outcome.cause } : {}),
    },
    opts,
  );
}
