// Write-ahead execution and crash reconciliation.
//
// - **Write-ahead.** Before each effecting call an `intent` (forward) or `revert_intent` (inverse) is appended with the
//   call and the session it will use; if that append fails, no call is made. After the call: `applied` (outcome `ok`
//   or `already`), or for a forward call that answered an error, `step_failed`. A call whose answer is lost leaves its
//   intent open, for the next sweep to reconcile.
// - **All or back, per item.** On a failed forward step the inverse of every forward step of the item that has an
//   intent runs in reverse, under `revert` credentials, then `compensated` ends the item. Items are independent.
// - **Reconciliation.** An unanswered intent first waits out the service's propagation window. Live state and the
//   session's CloudTrail evidence can then confirm the effect. A standalone act only reissues a forward call before
//   its effective box, warrant, and convergence deadline. When evidence is inconclusive once that window closes,
//   the write stays uncertain and the item compensates. Plan and standing-order reconciliation use their own gates,
//   and no item of any kind is sent forward once its box has ended: it is only read and undone.
// - **Cleanup.** Open undo intents are reissued under revert credentials. Compensation retries are bounded for every
//   item, and the first remaining inverse is recorded (`revert_failed`) when an operator needs to review it. A plan step
//   or a firing gets one try even past the bound; one that cannot be tried pages as late. An item reads as `failed`
//   only once its undo has ended.
// - Every effecting call first asks the sweep's effect gate; a shut gate leaves the rest to the next sweep.
//
// The hands (S23 onward) are behind `Hands`: they build sessions, read live state, search the trail and make calls.
// Continuing a revert by expiry (moot, held, revert_failed) is the revert engine's (S30); here only its open
// `revert_intent` is re-issued.

import { formatUtcSeconds } from "../authority/kernel/clock.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { LATE_UNDO_WORDS } from "../defend/words.js";
import { STEP_OPS, type StepOp } from "./actions/table.js";
import { RESHARE_TASK } from "./actions/unshare.js";
import type { HeldRecord } from "./hold.js";
import { HELD_GRACE_S } from "./judge/quorum.js";
import { actBodyOf, type DefendEntry, type Ledger } from "./ledger.js";

type Obj = { readonly [key: string]: Json };

/** How long an open intent waits before its target is read, by the service its op calls. */
export const PROPAGATION_MS = Object.freeze({ iam: 60_000, ec2: 30_000, s3: 60_000, eks: 60_000, k8s: 0 });
/** An open forward intent younger than this (from the act's acceptance) converges forward; older converges back. */
export const CONVERGE_FORWARD_MS = 10 * 60_000;
const COMPENSATION_RETRY_MS = 10 * 60_000;

export type CallMode = "act" | "revert";

/** An isolated instance after its undo: ready to serve, or the closed reason it is not. */
export type HostState =
  | "ready"
  | "HostNotRunning"
  | "RestoreUnverified"
  | "TargetIdentityMissing"
  | "InterfaceRetained";

/** One call before its session: what the plan binds (forward) or the hands derive (inverse). */
export interface CallDraft {
  readonly item: number;
  readonly step: number;
  readonly op: string;
  readonly account: string;
  readonly region: string;
  readonly resource_arn: string;
  readonly params: Obj;
  readonly recorded_prior?: Json;
}

export interface CallAnswer {
  /** `ok`, `already`, or the AWS or Kubernetes error code the call answered. */
  readonly outcome: string;
  readonly aws_request_id?: string;
}

/** A forward deadline by the wall clock, or what it is now, given that clock's reading (absent, it is read). */
export type ForwardUntil = number | ((at?: number) => number);

/** What reconciliation needs from the hands. Every method may throw; a throw is never read as an answer. */
export interface Hands {
  /** Assumes the role for one call in `mode`; the session fields the intent records. */
  session(act_hash: string, call: CallDraft, mode: CallMode | "observe"): Promise<Obj>;
  /**
   * Makes the call with that session's credentials. Throws when the call times out or its answer is lost. A deadline
   * that can move while the call reads is a function, asked again before each write (`ForwardUntil`).
   */
  call(act_hash: string, call: Obj, forwardUntil?: ForwardUntil): Promise<CallAnswer>;
  /** A closed refusal for an unavailable signed pin, used when a prior read already failed. */
  identityRefusal?(act_hash: string, item: number, principalOnly?: boolean): Promise<string | null>;
  /** Live state of a forward call's effect, read in `observe` mode. */
  observe(act_hash: string, call: Obj): Promise<"effect" | "none">;
  /** CloudTrail for the call's session access key id: whether the call is recorded. */
  trail(act_hash: string, call: Obj): Promise<"seen" | "not_seen">;
  /** The live prior a forward call will change, read in `observe` mode, for its intent; undefined when none. */
  prior(act_hash: string, call: CallDraft): Promise<Json | undefined>;
  /**
   * The inverse of a forward call, from the prior recorded on its first intent; null when the step has nothing to undo
   * (it only made an inert object of Warden's own that is never deleted, as `prepare` does).
   */
  inverse(act_hash: string, forward: Obj): CallDraft | null;
  /** Reads an item's whole effect back after its last forward step; absent, no read-back is recorded. */
  readBack?(act_hash: string, forward: readonly Obj[]): Promise<boolean>;
  /**
   * What surrounds an `isolate_enis` call as its first intent recorded it: `lost` when its isolation group cannot be
   * sealed again as signed, `added` when an attached interface is not isolated, else `held`. Throws when unread.
   */
  isolation?(act_hash: string, call: Obj): Promise<"held" | "added" | "lost">;
  /**
   * An item's isolated instance, read now: `ready` while it runs with every interface's groups and its metadata endpoint
   * read back as its undo last sent them. Null for any other target. Throws when unread.
   */
  host?(act_hash: string, item: number): Promise<HostState | null>;
  /**
   * The live default version of the fixed policy a forward call puts on its principal, read in `observe` mode and
   * compared with the template's document (actions/held-docs.ts); null for a call that puts none. Throws when unread.
   */
  heldDocument?(act_hash: string, call: Obj): Promise<"match" | "mismatch" | null>;
}

export interface ReconcileContext {
  readonly ledger: Ledger;
  readonly hands: Hands;
  /** Epoch milliseconds. */
  readonly now: () => number;
  /** The sweep's effect gate (sweep.ts `mayStartEffect`). */
  readonly mayStartEffect: () => boolean;
  readonly allowFiring?: (entry: DefendEntry) => Promise<boolean>;
  /** Whether nothing new may start now: an item with no proven change of its own then makes no forward call. */
  readonly startsBarred?: () => boolean;
  /** Only a hold that governed acceptance can extend a standalone warrant through its remaining grace. */
  readonly initialHold?: HeldRecord | null;
  readonly acceptedHold?: (item: ItemView) => Promise<HeldRecord | null>;
}

/** `unread`, `no_session` and `deferred` made no call: what it needs did not read, no session was had, no time was left. */
export type StepResult = "done" | "error" | "in_flight" | "unwritten" | "unread" | "no_session" | "deferred" | "stuck";

export const IDENTITY_REFUSALS: ReadonlySet<string> = new Set([
  "TargetIdentityChanged",
  "TargetIdentityMissing",
  "TargetIdentityUnread",
  "TargetKeyMissing",
]);

const OK_OUTCOMES: readonly string[] = ["ok", "already"];

/** The service an op calls, from the action table's API list; an op not in the table waits the longest window. */
function serviceOf(op: string): keyof typeof PROPAGATION_MS {
  const api = Object.hasOwn(STEP_OPS, op) ? (STEP_OPS[op as StepOp].api[0] ?? "") : "";
  const prefix = api.slice(0, api.indexOf(":"));
  if (prefix === "autoscaling") return "ec2";
  return prefix === "ec2" || prefix === "s3" || prefix === "eks" || prefix === "k8s" ? prefix : "iam";
}

const ms = (at: Json | undefined): number => Date.parse(String(at));

function withoutPrior(c: Obj): Obj {
  const { recorded_prior: _p, ...rest } = c;
  return rest;
}

/** The outcome of one write-ahead call, and the call as its intent recorded it (null when no intent was written). */
export interface StepRun {
  readonly result: StepResult;
  readonly call: Obj | null;
  /** The code the call answered, when it answered. */
  readonly outcome?: string;
}

/**
 * One write-ahead call: session, `intent` or `revert_intent`, the call, then its outcome entry. Nothing is called
 * unless the intent is stored; a lost answer leaves the intent open. A forward call re-issued after a crash keeps
 * the prior recorded on its first intent (`draft.recorded_prior`): the prior read now may already be our own effect.
 * Hands read a prior for forward ops, and for an inverse only where the trail compare needs it (`unblock_address`).
 */
export async function runStep(
  ctx: ReconcileContext,
  act_hash: string,
  draft: CallDraft,
  mode: CallMode,
  forwardUntil?: number,
  recordUndoError: boolean | "signed" = false,
): Promise<StepRun> {
  const none = (result: StepResult): StepRun => ({ result, call: null });
  const expired = () => forwardUntil !== undefined && ctx.now() >= forwardUntil;
  if (expired()) return { ...none("error"), outcome: "ForwardWindowClosed" };
  if (!ctx.mayStartEffect()) return none("deferred");
  let session: Obj;
  let prior: Json | undefined = draft.recorded_prior;
  let blocked: string | null = null;
  try {
    // An inverse records a prior too when its hand reads one (the block set's unblock): each re-issue reads afresh,
    // since an inverse is drafted anew every sweep.
    if (!Object.hasOwn(draft, "recorded_prior")) prior = await ctx.hands.prior(act_hash, draft);
    // The groups' restore reads which recorded groups still exist, so its intent names what it will write. When that
    // read fails the whole recorded list is sent, which AWS refuses if a group is gone.
    else if (draft.op === "restore_eni_groups")
      prior = (await ctx.hands.prior(act_hash, draft).catch(() => undefined)) ?? prior;
  } catch {
    blocked = (await ctx.hands.identityRefusal?.(act_hash, draft.item)) ?? null;
    if (blocked === null) return none("unread");
  }
  try {
    session = await ctx.hands.session(
      act_hash,
      prior === undefined ? draft : { ...draft, recorded_prior: prior },
      mode,
    );
  } catch {
    return none("no_session");
  }
  const { recorded_prior: _p, ...bare } = draft;
  const call = { ...bare, ...(prior === undefined ? {} : { recorded_prior: prior }), session } as Obj;
  const kind = mode === "act" ? "intent" : "revert_intent";
  const intent = await ctx.ledger.append({ kind, act_hash, call });
  if (!intent.ok) return none("unwritten");
  let answer: CallAnswer;
  try {
    answer =
      blocked !== null
        ? { outcome: blocked }
        : expired()
          ? { outcome: "ForwardWindowClosed" }
          : await ctx.hands.call(act_hash, call, forwardUntil);
  } catch {
    return { result: "in_flight", call };
  }
  const missing =
    mode === "revert" &&
    (answer.outcome === "TargetIdentityMissing" ||
      (draft.op === "reactivate_access_key" && answer.outcome === "TargetKeyMissing"));
  const ok = OK_OUTCOMES.includes(answer.outcome) || missing;
  // A restore marked applied has since changed. Older verifiers skip that restore and would return the host
  // to service on retry. Record the stop as the outcome itself, with no retryable failure in between.
  const stuck = draft.op === "exit_standby" && answer.outcome === "RestoreUnverified";
  // Record inverse refusals for bounded standalone recovery. Other callers keep the historical open-intent behavior.
  if (!ok && !stuck && mode === "revert" && !IDENTITY_REFUSALS.has(answer.outcome) && !recordUndoError)
    return { result: "error", call, outcome: answer.outcome };
  if (ok && !missing && inverseReadBack(draft) && !(await ctx.hands.readBack?.(act_hash, [call]).catch(() => false)))
    return { result: "in_flight", call };
  const outcome = { ...withoutPrior(call), outcome: answer.outcome } as Obj;
  const done = await ctx.ledger.append({
    kind: ok ? "applied" : stuck ? "revert_failed" : "step_failed",
    act_hash,
    call:
      answer.aws_request_id === undefined ? outcome : ({ ...outcome, aws_request_id: answer.aws_request_id } as Obj),
  });
  if (!done.ok) return { result: "unwritten", call };
  return { result: ok ? "done" : stuck ? "stuck" : "error", call, outcome: answer.outcome };
}

// ---- The ledger's view of one item.

type FwdState = "open" | "applied" | "failed";
interface Slot<S> {
  /** The first intent's call on this step: its recorded prior is the one the inverse restores. */
  first: Obj;
  /** When the newest intent on this step was written, epoch ms: the propagation window runs from here. */
  at: number;
  state: S;
  /** A forward step failed with an answer AWS (or the hand) gave: the call did not happen. */
  refused?: boolean;
  /** A checked identity mismatch or unread pin stopped this particular call before its mutation. */
  identityRefused?: boolean;
  /** Forward intents on this step: past one, an earlier call went unanswered and may have landed. */
  intents?: number;
  /** Closed as applied with no evidence that its call happened. */
  unproven?: boolean;
}

/** Whether a `revert_held` entry says an undo is late and still tried, not that someone else changed the target. */
export const lateUndo = (e: DefendEntry): boolean =>
  e.kind === "revert_held" && Object.hasOwn(LATE_UNDO_WORDS, String((e.call as Obj | undefined)?.outcome));

/** Records once, which pages, that an item's undo is late: true when this call wrote it, null when the ledger did not. */
export async function recordLate(
  ctx: ReconcileContext,
  v: ItemView,
  outcome: keyof typeof LATE_UNDO_WORDS,
): Promise<boolean | null> {
  const call = v.last ?? [...v.fwd.values()][0]?.first;
  if (call === undefined || v.late?.has(outcome)) return false;
  const late = { ...withoutPrior(call), outcome };
  if (!(await ctx.ledger.append({ kind: "revert_held", act_hash: v.act_hash, call: late })).ok) return null;
  v.late ??= new Map();
  v.late.set(outcome, ctx.now());
  return true;
}

export interface ItemView {
  readonly firing?: DefendEntry;
  historyBlocked?: boolean;
  readonly act_hash: string;
  readonly item: number;
  readonly accepted_ms: number;
  /** Standalone warrant admission and original signed item box. Plans and standing firings have their own gates. */
  readonly warrantEnd?: number;
  readonly originalEnd?: number;
  renewedEnd?: number;
  recoverySince?: number;
  undoAt?: number;
  cleanupFailed?: boolean;
  compensating?: boolean;
  keeperTasks?: Set<string>;
  verified?: boolean;
  cleanupReason?: string;
  /** When each late-undo alert of the current box or signed undo was written, by its outcome. */
  late?: Map<string, number>;
  readonly forward: readonly CallDraft[];
  readonly fwd: Map<number, Slot<FwdState>>;
  readonly inv: Map<number, Slot<"open" | "applied">>;
  /** A forward step failed: the item is being undone, and part of it may still be in place. */
  broken: boolean;
  /** The item was broken and its undo has ended: nothing of it is left in place. */
  failed: boolean;
  revertStarted: boolean;
  /** A `read_back_ok` or `read_back_failed` names this item. */
  readBack: boolean;
  last: Obj | null;
  /** The error code of the forward call that failed (a plan step's `failed` names it). */
  error: string | null;
}

function forwardOf(item: Obj, n: number): CallDraft[] {
  return callsOf(((item.binding as Obj).forward as readonly Obj[]) ?? [], n);
}

function callsOf(steps: readonly Obj[], n: number): CallDraft[] {
  return steps.map((s, i) => ({
    item: n,
    step: i,
    op: String(s.op),
    account: String(s.account),
    region: String(s.region),
    resource_arn: String(s.resource_arn),
    params: s.params as Obj,
  }));
}

function newView(accepted: DefendEntry, n: number, item: Obj): ItemView {
  return {
    act_hash: accepted.act_hash as string,
    item: n,
    accepted_ms: ms(accepted.at),
    ...(accepted.kind === "standing_fired" ? { firing: accepted } : {}),
    ...(accepted.kind === "accepted"
      ? {
          warrantEnd: ms(actBodyOf(accepted)?.not_after),
          originalEnd: Math.min(ms(accepted.expires_at), ms(accepted.at) + Number(item.time_box_s) * 1000),
        }
      : {}),
    forward: forwardOf(item, n),
    fwd: new Map(),
    inv: new Map(),
    broken: false,
    failed: false,
    revertStarted: false,
    readBack: false,
    last: null,
    error: null,
  };
}

/** A plan step's view, seeded from its `plan_cursor`: item `n`, its bound calls, its own start. */
function cursorView(e: DefendEntry): ItemView {
  const c = e.cursor as Obj;
  return {
    act_hash: e.act_hash as string,
    item: c.n as number,
    accepted_ms: ms(e.at),
    forward: callsOf(c.forward as readonly Obj[], c.n as number),
    fwd: new Map(),
    inv: new Map(),
    broken: false,
    failed: false,
    revertStarted: false,
    readBack: false,
    last: null,
    error: null,
  };
}

function itemsOf(accepted: DefendEntry): readonly Obj[] {
  const body = actBodyOf(accepted);
  if (body === null || body.intent !== "apply" || body.drill !== false) return [];
  return (body.plan as Obj).items as readonly Obj[];
}

/** Records one intent on the view (newest wins the window; the first keeps the prior). */
function noteIntent(v: ItemView, call: Obj, at: number, forward: boolean): void {
  const step = call.step as number;
  v.last = withoutPrior(call);
  if (forward) {
    const was = v.fwd.get(step);
    // A forward step once applied stays applied: a later intent on it is a re-assertion (reassert.ts), whose error or
    // unanswered call must never mark the item failed and so compensate it before its box ends.
    if (was?.state === "applied") return;
    v.fwd.set(step, { first: was?.first ?? call, at, state: "open", intents: (was?.intents ?? 0) + 1 });
  } else {
    const was = v.inv.get(step);
    v.inv.set(step, { first: was?.first ?? call, at, state: "open" });
    // Only an item whose every forward step is applied can be under a revert by expiry; an inverse on an
    // incomplete item is compensation (a failed step, or an old act), which `continueItem` resumes to `compensated`.
    if (!v.broken && v.forward.every((d) => v.fwd.get(d.step)?.state === "applied")) v.revertStarted = true;
    else if (v.warrantEnd !== undefined) v.compensating = true;
  }
}

/** The live items' views, from the entries (oldest first) and the items the ledger still holds active. */
export function itemViews(entries: readonly DefendEntry[], active: ReadonlySet<string>): ItemView[] {
  const views = new Map<string, ItemView>();
  for (const e of entries) {
    const h = e.act_hash as string | undefined;
    if (h === undefined) continue;
    if (actBodyOf(e) !== null) {
      for (const [n, item] of itemsOf(e).entries()) {
        if (active.has(`${h.slice(0, 12)}.${n}`)) views.set(`${h}/${n}`, newView(e, n, item));
      }
      continue;
    }
    if (e.kind === "plan_cursor") {
      const n = String((e.cursor as Obj).n);
      if (e.drill === false && active.has(`${h.slice(0, 12)}.${n}`)) views.set(`${h}/${n}`, cursorView(e));
      continue;
    }
    if (e.kind === "revert_accepted") {
      for (const v of views.values()) {
        if (v.act_hash !== h) continue;
        delete v.late;
        // Signed after the undo was given up on: it runs again, with its own hour.
        if (v.cleanupFailed) {
          v.cleanupFailed = false;
          delete v.cleanupReason;
          delete v.undoAt;
        }
        v.undoAt ??= ms(e.at);
        v.revertStarted = true;
      }
    }
    if (e.kind === "renewed") {
      for (const v of views.values()) {
        if (v.act_hash !== h) continue;
        delete v.late;
        if (v.warrantEnd !== undefined) v.renewedEnd = ms(e.expires_at);
      }
    }
    if (e.kind === "keeper_task") {
      const task = e.task as Obj;
      const item = views.get(`${h}/${String(task.item)}`);
      if (item !== undefined) {
        item.keeperTasks ??= new Set();
        item.keeperTasks.add(String(task.op));
      }
    }
    const c = e.call as Obj | undefined;
    const v = c === undefined ? undefined : views.get(`${h}/${String(c.item)}`);
    if (c === undefined || v === undefined) continue;
    const step = c.step as number;
    if (["compensated", "reverted", "moot", "undone_externally"].includes(e.kind)) v.failed = v.broken;
    if (e.kind === "revert_failed") {
      v.cleanupFailed = true;
      // Given up part way: what is in place is a person's to read.
      if (v.broken && !v.readBack) v.readBack = true;
    }
    if (lateUndo(e)) {
      v.late ??= new Map();
      v.late.set(String(c.outcome), ms(e.at));
    }
    if (e.kind === "revert_intent") {
      v.recoverySince ??= ms(e.at);
      // An interface with no group left stays the reason while its host's other interfaces are restored.
      if (v.cleanupReason !== "RecordedGroupMissing") delete v.cleanupReason;
    }
    if (e.kind === "intent" || e.kind === "revert_intent") {
      noteIntent(v, c, ms(e.at), e.kind === "intent");
      continue;
    }
    if (e.kind === "read_back_ok" || e.kind === "read_back_failed") {
      v.readBack = true;
      v.verified = e.kind === "read_back_ok";
      if (c.outcome === "FenceMismatch") {
        v.broken = true;
        v.error = "FenceMismatch";
      }
      continue;
    }
    if (e.kind !== "applied" && e.kind !== "step_failed") continue;
    v.last = withoutPrior(c);
    // An outcome closes the open intent on its step whose op it names.
    const f = v.fwd.get(step);
    if (f !== undefined && f.state === "open" && f.first.op === c.op) {
      f.state = e.kind === "applied" ? "applied" : "failed";
      f.unproven = c.outcome === "unknown";
      if (e.kind === "step_failed" || (v.warrantEnd !== undefined && c.outcome === "unknown")) {
        v.broken = true;
        v.recoverySince ??= ms(e.at);
        if (typeof c.outcome === "string") {
          v.error = c.outcome;
          f.refused = e.kind === "step_failed";
          f.identityRefused = IDENTITY_REFUSALS.has(c.outcome) || c.outcome === "ForwardWindowClosed";
        }
      }
      continue;
    }
    const i = v.inv.get(step);
    if (i !== undefined && i.state === "open" && i.first.op === c.op) {
      if (e.kind === "applied") i.state = "applied";
      else if (typeof c.outcome === "string") v.cleanupReason = c.outcome;
    }
  }
  return [...views.values()];
}

// ---- Reconciliation (sweep step 4) and the item's continuation.

export interface ReconcileReport {
  readonly items: number;
  readonly waiting: number;
  readonly reissued: number;
  readonly already: number;
  readonly unknown: number;
  readonly compensated: number;
  readonly stopped: boolean;
}

type Tally = { -readonly [K in keyof ReconcileReport]: ReconcileReport[K] };
const newTally = (): Tally => ({
  items: 0,
  waiting: 0,
  reissued: 0,
  already: 0,
  unknown: 0,
  compensated: 0,
  stopped: false,
});

type Go = "go" | "stop" | "wait";

/** The effective standalone box tracks a signed renewal, if one was recorded. */
export const standaloneEnd = (v: ItemView): number | undefined => v.renewedEnd ?? v.originalEnd;

/** When an item's box ends: its live item's expiry, or a standalone act's own when that is sooner. */
export const boxEnd = (ctx: ReconcileContext, v: ItemView): number =>
  Math.min(
    ms(ctx.ledger.state.active.get(`${v.act_hash.slice(0, 12)}.${v.item}`)?.expires_at),
    standaloneEnd(v) ?? Infinity,
  );

export function forwardDeadline(ctx: ReconcileContext, v: ItemView, reassert = false): number | undefined {
  if (v.warrantEnd === undefined) return undefined;
  const verifiedHold = reassert && v.verified;
  const hold = ctx.initialHold;
  const warrant =
    !reassert && hold?.act_hash === v.act_hash
      ? Math.max(v.warrantEnd, ms(hold.hold_until) + HELD_GRACE_S * 1000 + 1)
      : v.warrantEnd;
  return (
    Math.min(
      verifiedHold ? Infinity : warrant,
      standaloneEnd(v) ?? 0,
      ms(ctx.ledger.state.active.get(`${v.act_hash.slice(0, 12)}.${v.item}`)?.expires_at),
      verifiedHold ? Infinity : v.accepted_ms + CONVERGE_FORWARD_MS,
    ) || 0
  );
}

const inForwardWindow = (ctx: ReconcileContext, v: ItemView): boolean =>
  ctx.now() < Math.min(forwardDeadline(ctx, v) ?? v.accepted_ms + CONVERGE_FORWARD_MS, boxEnd(ctx, v));
const forwardOpen = (ctx: ReconcileContext, v: ItemView): boolean => !v.historyBlocked && inForwardWindow(ctx, v);

/**
 * Whether the item may make no forward call now. An intent is written before its call, so alone it proves no change:
 * only an answer, a read-back, or live state with the trail does.
 */
const barred = (ctx: ReconcileContext, v: ItemView): boolean =>
  ctx.startsBarred?.() === true &&
  v.verified !== true &&
  ![...v.fwd.values()].some((slot) => slot.state === "applied" && !slot.unproven);

/** Every standing forward call, including re-assertion, reads its bound history before taking a write session. */
export async function runForward(
  ctx: ReconcileContext,
  v: ItemView,
  draft: CallDraft,
  reassert = false,
): Promise<StepRun> {
  if (barred(ctx, v) || (v.firing && !(await ctx.allowFiring?.(v.firing)))) return { result: "deferred", call: null };
  // An item that is not live has no box end: 0, so nothing is sent.
  const box = () => boxEnd(ctx, v) || 0;
  const end = v.firing === undefined ? (forwardDeadline(ctx, v, reassert) ?? box()) : ms(v.firing.expires_at);
  return runStep(ctx, v.act_hash, draft, "act", end);
}

/** Applies one write-ahead forward call to the view. */
async function forwardStep(ctx: ReconcileContext, v: ItemView, draft: CallDraft): Promise<StepResult> {
  const was = v.fwd.get(draft.step);
  const prior =
    was === undefined || !Object.hasOwn(was.first, "recorded_prior")
      ? {}
      : { recorded_prior: was.first.recorded_prior };
  const run = await runForward(ctx, v, { ...draft, ...prior });
  if (run.call !== null) noteIntent(v, run.call, ctx.now(), true);
  const slot = v.fwd.get(draft.step);
  if (slot !== undefined && run.result === "done") slot.state = "applied";
  if (slot !== undefined && run.call !== null && run.result === "error") {
    slot.state = "failed";
    slot.refused = true;
    slot.identityRefused =
      run.outcome !== undefined && (IDENTITY_REFUSALS.has(run.outcome) || run.outcome === "ForwardWindowClosed");
    v.recoverySince ??= ctx.now();
    v.broken = true;
    v.error = run.outcome ?? null;
  }
  return run.result;
}

/** Decides one open forward intent after its window. */
async function settleForward(ctx: ReconcileContext, v: ItemView, step: number, t: Tally): Promise<Go> {
  const slot = v.fwd.get(step) as Slot<FwdState>;
  const call = slot.first;
  const read = await ctx.hands
    .observe(v.act_hash, call)
    .catch((e: unknown) => ((e as { outcome?: unknown } | null)?.outcome === "FenceMismatch" ? "mismatch" : null));
  const trail = await ctx.hands.trail(v.act_hash, call).catch(() => null);
  // Trail lookup can outlast the observation. Check the pin again before crediting the effect.
  const refusal = v.warrantEnd === undefined ? null : await ctx.hands.identityRefusal?.(v.act_hash, v.item);
  if (read === "mismatch") {
    const r = await ctx.ledger.append({
      kind: "step_failed",
      act_hash: v.act_hash,
      call: { ...withoutPrior(call), outcome: "FenceMismatch" },
    });
    if (!r.ok) return "stop";
    slot.state = "failed";
    v.broken = true;
    v.error = "FenceMismatch";
    v.recoverySince ??= ctx.now();
    return "go";
  }
  const both = read === "effect" && trail === "seen" && refusal == null;
  const none = read === "none" && trail === "not_seen";
  const forward = !both && !v.compensating && !v.revertStarted;
  // The evidence is read again each sweep until it shows the call, the bar lifts or the window ends.
  if (forward && barred(ctx, v) && inForwardWindow(ctx, v)) return "wait";
  if (forward && forwardOpen(ctx, v)) {
    t.reissued++;
    const draft = v.forward[step];
    if (draft === undefined) return "stop";
    const r = await forwardStep(ctx, v, draft);
    return r === "done" || r === "error" ? "go" : "stop";
  }
  if (none && v.warrantEnd === undefined) {
    const r = await ctx.ledger.append({ kind: "step_failed", act_hash: v.act_hash, call: withoutPrior(call) });
    if (!r.ok) return "stop";
    slot.state = "failed";
    v.broken = true;
    return "go";
  }
  const outcome = both ? "already" : "unknown";
  if (both) t.already++;
  else t.unknown++;
  const r = await ctx.ledger.append({
    kind: "applied",
    act_hash: v.act_hash,
    call: { ...withoutPrior(call), outcome },
  });
  if (!r.ok) return "stop";
  slot.state = "applied";
  slot.unproven = !both;
  if (!both && v.warrantEnd !== undefined) {
    v.broken = true;
    v.recoverySince ??= ctx.now();
    if (refusal != null) v.cleanupReason = refusal;
  }
  return "go";
}

/**
 * Whether a failed forward step wrote nothing: an op of one write, called once, whose call was refused, so the
 * answer says the call did not happen. A step re-issued over an unanswered call may have landed, so it never counts.
 * A standalone action skips this undo. The legacy paths may still check its inverse once.
 */
function wroteNothing(v: ItemView, step: number): boolean {
  const slot = v.fwd.get(step);
  if (slot?.state !== "failed" || slot.refused !== true || slot.intents !== 1 || v.error === "FenceMismatch")
    return false;
  const op = String(slot.first.op);
  return Object.hasOwn(STEP_OPS, op) && STEP_OPS[op as StepOp].api.length === 1;
}

/** An undo not retried keeps its answer: `compensated` then carries the undo's call and the code it answered. */
function skippedUndo(v: ItemView, run: StepRun): void {
  if (run.call !== null && run.outcome !== undefined) v.last = { ...withoutPrior(run.call), outcome: run.outcome };
}

function knownNoMutation(v: ItemView, step: number, slot: Slot<FwdState>): boolean {
  return (slot.identityRefused === true && slot.intents === 1) || (v.warrantEnd !== undefined && wroteNothing(v, step));
}

const SERVICE_LAST = ["exit_standby", "untag_instance"];

/**
 * Inverses newest first, but an instance rejoins its group only after its network and metadata are restored, and its
 * hold tag comes off last. Every other action keeps its order: a fence's policy comes off before the tag it needs.
 */
export function serviceLast<T extends { readonly draft: CallDraft }>(todo: T[]): T[] {
  return todo.sort((a, b) => SERVICE_LAST.indexOf(a.draft.op) - SERVICE_LAST.indexOf(b.draft.op));
}

function pendingCompensation(ctx: ReconcileContext, v: ItemView): { step: number; draft: CallDraft }[] {
  const todo: { step: number; draft: CallDraft }[] = [];
  for (const [step, slot] of [...v.fwd.entries()].sort(([a], [b]) => b - a)) {
    if (v.inv.get(step)?.state === "applied" || knownNoMutation(v, step, slot)) continue;
    const draft = ctx.hands.inverse(v.act_hash, slot.first);
    if (draft === null) continue;
    const params = draft.op === "restore_eni_groups" ? { ...draft.params, CompensateRefused: true } : draft.params;
    todo.push({ step, draft: params === draft.params ? draft : { ...draft, params } });
  }
  return serviceLast(todo);
}

function compensationCutoff(ctx: ReconcileContext, v: ItemView): number {
  // The durable first failure/undo and the forward deadline bound retries across cold starts.
  const end = forwardDeadline(ctx, v) ?? v.accepted_ms + CONVERGE_FORWARD_MS;
  return Math.min(v.recoverySince ?? Infinity, end) + COMPENSATION_RETRY_MS;
}

export const signedOnly = (draft: CallDraft): boolean => STEP_OPS[draft.op as StepOp]?.signed_only === true;
export const inverseReadBack = (draft: CallDraft): boolean =>
  signedOnly(draft) || draft.op === "restore_eni_groups" || draft.op === "restore_metadata";

/** Records the exact retained inverse reference once, including after a cold restart. */
export async function recordKeeperTasks(
  ctx: ReconcileContext,
  v: ItemView,
  todo: readonly { draft: CallDraft }[],
): Promise<boolean> {
  for (const { draft } of todo) {
    if (v.keeperTasks?.has(draft.op)) continue;
    const task = {
      code: RESHARE_TASK,
      item: v.item,
      op: draft.op,
      account: draft.account,
      region: draft.region,
      resource_arn: draft.resource_arn,
      since: formatUtcSeconds(Math.floor(v.accepted_ms / 1000) * 1000),
    };
    if (!(await ctx.ledger.append({ kind: "keeper_task", act_hash: v.act_hash, task })).ok) return false;
    v.keeperTasks ??= new Set();
    v.keeperTasks.add(draft.op);
  }
  return true;
}

/** Undo a partial action in inverse order, and record its end only once every required inverse is verified. */
async function compensate(ctx: ReconcileContext, v: ItemView, t: Tally): Promise<Go> {
  const todo = pendingCompensation(ctx, v);
  const left = todo.filter(({ draft }) => signedOnly(draft));
  if (!(await recordKeeperTasks(ctx, v, left))) return "stop";
  const overdue = (draft: CallDraft): boolean =>
    ctx.now() >= compensationCutoff(ctx, v) &&
    v.last !== null &&
    v.cleanupReason !== "FenceProtocolUnavailable" &&
    !(v.cleanupReason === undefined && /^remove_(role|user)_fence$/.test(draft.op));
  const giveUp = async (draft: CallDraft): Promise<Go> => {
    const { recorded_prior: _p, ...remaining } = draft;
    const identity = await ctx.hands.identityRefusal?.(v.act_hash, v.item, true);
    const reason = identity ?? v.cleanupReason ?? "UndoUnverified";
    // Deleting the signed IAM principal also deletes its policies and tags, even when an undo never started.
    const gone = identity === "TargetIdentityMissing" && remaining.resource_arn.includes(":iam:");
    const r = await ctx.ledger.append({
      kind: gone ? "moot" : "revert_failed",
      act_hash: v.act_hash,
      call: { ...remaining, session: v.last?.session ?? null, outcome: reason },
    });
    if (!r.ok) return "stop";
    // As a cold start reads the entry: nothing is left, or what is in place is a person's to read.
    if (gone) v.failed = v.broken;
    else {
      v.cleanupFailed = true;
      v.readBack ||= v.broken;
    }
    return "go";
  };
  for (const { step, draft } of todo) {
    if (signedOnly(draft)) continue;
    if (v.warrantEnd !== undefined && overdue(draft)) return giveUp(draft);
    const run = await runStep(ctx, v.act_hash, draft, "revert", undefined, v.warrantEnd !== undefined);
    if (run.result === "stuck") return "go";
    if (run.result === "error" && wroteNothing(v, step)) {
      skippedUndo(v, run);
      continue;
    }
    if (run.result !== "done") {
      v.cleanupReason = run.outcome ?? "UndoUnverified";
      if (v.warrantEnd !== undefined || !overdue(draft)) return "stop";
      // A plan step or a firing is given up only on a try: a call that was made, and not a first one whose answer was
      // lost. Without one, a person is told that the undo is late, and every sweep still tries.
      if (run.call !== null && (run.result !== "in_flight" || v.inv.has(step))) return giveUp(draft);
      if (ctx.now() >= compensationCutoff(ctx, v) + COMPENSATION_RETRY_MS) await recordLate(ctx, v, "UndoDeferred");
      return "stop";
    }
    v.inv.set(step, { first: run.call as Obj, at: ctx.now(), state: "applied" });
  }
  const legacyCall = v.warrantEnd === undefined && v.fwd.size > 0;
  let last = v.last;
  if (last === null) {
    const first = v.forward[0];
    if (first === undefined) return "stop";
    try {
      last = {
        ...first,
        session: await ctx.hands.session(v.act_hash, first, legacyCall ? "revert" : "observe"),
      } as Obj;
    } catch {
      return "stop";
    }
  }
  const noMutation = [...v.fwd.entries()].every(([step, slot]) => knownNoMutation(v, step, slot));
  const r = await ctx.ledger.append({
    kind: "compensated",
    act_hash: v.act_hash,
    call: legacyCall
      ? last
      : { ...last, outcome: noMutation ? "NoMutation" : left.length > 0 ? "KeeperUndoRequired" : "UndoVerified" },
  });
  if (!r.ok) return "stop";
  v.failed = v.broken;
  t.compensated++;
  return "go";
}

export const windowOf = (call: Obj): number => PROPAGATION_MS[serviceOf(String(call.op))];

/** Brings one item to rest: settle what is open, then forward (young) or back (old, or a step failed). */
async function continueItem(ctx: ReconcileContext, v: ItemView, t: Tally): Promise<Go> {
  if (v.cleanupFailed) return "go";
  if (v.undoAt !== undefined && !v.fwd.size) return compensate(ctx, v, t);
  if (v.firing !== undefined && v.forward.some((d) => v.fwd.get(d.step)?.state !== "applied")) {
    v.historyBlocked = (await ctx.allowFiring?.(v.firing)) !== true;
    if (v.historyBlocked && v.fwd.size === 0)
      return ctx.now() < v.accepted_ms + CONVERGE_FORWARD_MS ? "wait" : compensate(ctx, v, t);
  }
  const now = ctx.now();
  // Past the box, the revert engine alone sends an inverse.
  if (v.undoAt === undefined && v.revertStarted && now >= boxEnd(ctx, v)) return "go";
  for (const [step, slot] of [...v.fwd.entries()].sort((a, b) => a[0] - b[0])) {
    if (slot.state !== "open") continue;
    if (now - slot.at < windowOf(slot.first)) return "wait";
    const settled = await settleForward(ctx, v, step, t);
    if (settled !== "go") return settled;
  }
  if (v.undoAt !== undefined) return "go";
  if (
    !v.revertStarted &&
    v.fwd.size > 0 &&
    (v.compensating ||
      v.broken ||
      (!forwardOpen(ctx, v) && v.forward.some((d) => v.fwd.get(d.step)?.state !== "applied")))
  ) {
    // This branch owns every incomplete item, including open inverse intents from an earlier sweep.
    const pending = [...v.inv.values()].some((slot) => slot.state === "open" && now - slot.at < windowOf(slot.first));
    return pending && now < compensationCutoff(ctx, v) ? "wait" : compensate(ctx, v, t);
  }
  for (const [step, slot] of [...v.inv.entries()].sort((a, b) => b[0] - a[0])) {
    if (slot.state !== "open") continue;
    if (now - slot.at < windowOf(slot.first)) return "wait";
    // Inverses are always re-issued, never skipped on a read.
    t.reissued++;
    const fwd = v.fwd.get(step);
    const draft =
      fwd === undefined ? (withoutPrior(slot.first) as unknown as CallDraft) : ctx.hands.inverse(v.act_hash, fwd.first);
    if (draft === null) {
      slot.state = "applied";
      continue;
    }
    if (signedOnly(draft)) {
      if (!(await recordKeeperTasks(ctx, v, [{ draft }]))) return "stop";
      continue;
    }
    const run = await runStep(ctx, v.act_hash, draft, "revert", undefined, v.warrantEnd !== undefined);
    // The undo of a step that wrote nothing has nothing to undo: a refusal ends it, never a retry every sweep.
    if (run.result !== "done" && !(run.result === "error" && wroteNothing(v, step))) return "stop";
    if (run.result === "error") skippedUndo(v, run);
    slot.state = "applied";
  }
  if (v.revertStarted) return "go"; // a revert by expiry is the revert engine's from here (S30)
  const remaining = v.forward.filter((d) => v.fwd.get(d.step)?.state !== "applied");
  if (v.broken && v.error === "FenceMismatch") return compensate(ctx, v, t);
  if (remaining.length === 0) return readBack(ctx, v);
  if (v.broken || !forwardOpen(ctx, v)) return compensate(ctx, v, t);
  for (const d of remaining) {
    const r = await forwardStep(ctx, v, d);
    if (r === "done") continue;
    if (r === "error") return compensate(ctx, v, t);
    return "stop";
  }
  return readBack(ctx, v);
}

/** After the last forward step: read the item back once and record it. Not an effect: the gate does not bind. */
async function readBack(ctx: ReconcileContext, v: ItemView): Promise<Go> {
  if (v.readBack || ctx.hands.readBack === undefined || v.last === null) return "go";
  const forward = v.forward.map((d) => (v.fwd.get(d.step) as Slot<FwdState>).first);
  const last = withoutPrior(v.last);
  const back = await ctx.hands.readBack(v.act_hash, forward).then(
    (ok) => ({ ok, call: last }),
    (e: unknown) => {
      const outcome = (e as { outcome?: unknown } | null)?.outcome;
      return {
        ok: false,
        call:
          typeof outcome === "string" && (IDENTITY_REFUSALS.has(outcome) || outcome === "FenceMismatch")
            ? { ...last, outcome }
            : last,
      };
    },
  );
  if (back.call.outcome === "FenceMismatch") {
    v.error = "FenceMismatch";
    v.broken = true;
  }
  const r = await ctx.ledger.append({
    kind: back.ok ? "read_back_ok" : "read_back_failed",
    act_hash: v.act_hash,
    call: back.call,
  });
  if (!r.ok) return "stop";
  v.readBack = true;
  v.verified = back.ok;
  return "go";
}

/**
 * Sweep step 4: brings every live item with work left to rest. `entries` are the ledger's entries oldest first;
 * the live set is the ledger's own fold. Stops at the first ledger write that fails (the ledger stops itself).
 */
export async function reconcile(ctx: ReconcileContext, entries: readonly DefendEntry[]): Promise<ReconcileReport> {
  const t = newTally();
  for (const v of itemViews(entries, new Set(ctx.ledger.state.active.keys()))) {
    t.items++;
    const hold =
      ctx.acceptedHold &&
      v.warrantEnd !== undefined &&
      v.accepted_ms >= v.warrantEnd &&
      !v.readBack &&
      !v.revertStarted &&
      !v.broken &&
      ctx.now() < v.accepted_ms + CONVERGE_FORWARD_MS
        ? await ctx.acceptedHold(v)
        : null;
    const r = await continueItem(hold ? { ...ctx, initialHold: hold } : ctx, v, t);
    if (r === "wait") t.waiting++;
    if (ctx.ledger.stopped) {
      t.stopped = true;
      break;
    }
  }
  return Object.freeze({ ...t });
}

/**
 * Brings one item to rest (as reconciliation does) and says how far it got: `go` (at rest: complete, or compensated
 * after a failure), `wait` (an intent inside its propagation window) or `stop` (a write failed, the gate shut or an
 * answer was lost; a later sweep's reconciliation continues it).
 */
export function runItem(ctx: ReconcileContext, v: ItemView): Promise<"go" | "stop" | "wait"> {
  return continueItem(ctx, v, newTally());
}

/**
 * Executes the forward steps of every item of a freshly `accepted` entry, write-ahead, all or back per item. A lost
 * answer or a shut gate leaves the rest to reconciliation in a later sweep.
 */
export function executeAccepted(ctx: ReconcileContext, accepted: DefendEntry): Promise<ReconcileReport> {
  return reconcile(ctx, [accepted]);
}
