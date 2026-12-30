// The revert engine: what happens to a live item at the end of its time box.
//
// One clock, the sweep. For every live item past its `expires_at`, whose every forward step is applied:
//
// - **Renewal first.** A validly signed renew request that names the act and was written before the expiry is
//   processed before any revert (the judge's; `renewalPending` asks). While one is pending the item waits.
// - **Before reverting**, live state is compared with the post-state the act produced (each forward step's effect,
//   read in `observe` mode), and CloudTrail is searched for writes on the target since the act by any principal whose
//   session issuer is not a Defend role (`foreignWrites`):
//   - unchanged (no foreign write): every inverse, newest step first but an instance's return to service (reconcile.ts
//     `serviceLast`), write-ahead under `revert` credentials, then `reverted`. An inverse whose effect is already gone
//     is the hands' `already`.
//   - no effect of ours remains, or the target is gone: `moot`.
//   - someone changed it, and every inverse still needed undoes only Warden's own part (an `owned` op: detach
//     DenyAll, our tag, label or annotation, our boundary, our groups): those inverses, then `reverted`.
//   - someone changed it otherwise: held. Nothing is written over a change Warden did not make; `revert_held` is
//     recorded once, the finding `DEFEND_REVERT_HELD` (high) is raised each sweep, and the console offers "revert
//     anyway" as a fresh critical act. A held item is bounded like any other: still held 60 minutes after expiry, it is
//     stuck (below), so an effect left past its box always ends in an alarm.
// - **A revert once started is finished**: its open inverses are re-issued and the rest run, without deciding again.
// - **A changed restore.** If a host loses the network or metadata we restored, keep it in
//   Standby and record a stuck undo immediately. A person must check the host and sign a retry.
// - **Stuck.** An item not reverted (or decided moot) within 60 minutes of its expiry, for any reason (a failing
//   inverse, an unreadable target, a throttled trail, a renewal that never lands), gets `revert_failed` once and
//   `DEFEND_REVERT_STUCK` (critical), with the exact remaining inverse for the act page and the e-mail. It is not
//   retried after that unless a person signs an undo, which runs with its own 60 minutes: until then the remaining
//   inverse is a person's to run (`defend undo --print`). An inverse never tried is tried once first, however late: a
//   box that ended while nothing could run is undone by the first sweep that can, not given up.
// - **Late.** Past the 60 minutes, an undo that could not start (no time left in the sweep, or no session), or one never
//   tried whose checks could not be read, is not given up: `revert_held` with a late outcome pages once
//   (DEFEND_REVERT_STUCK). The checks get UNREAD_RETRY_MS from the first sweep that could work; then the item is stuck
//   like any other. What an inverse's run came to decides which, never what the sweep could have done.
// - **One dispatcher.** An inverse is sent at most once per propagation window, whichever path comes to it. Past the box
//   only this engine sends one; before it, reconciliation and a deviation's revert honour each other's intent.
// - **A gone host.** Its item closes only once every interface it had reads as gone or released. Until then it stays
//   live, pages once as late, and is stuck in the end.
// - **At once.** `revertNow` reverts every live item of an act regardless of its box (a CloudTrail deviation, S29):
//   every inverse, then `reverted`. An item given up on is left alone unless a person signed the undo.
// - **Never re-shares by itself**. An inverse marked `signed_only` (re-sharing a
//   snapshot or an image with outside accounts) runs only from a keeper's signed early revert (`revertNow` with
//   `signed: true`, the judge's critical early-revert class). At the box's end, and on any revert Defend starts itself,
//   the item runs only its other inverses (Warden's own tag), ends `reverted`, and the report carries the keeper
//   task "re-share yourself if it was intended" (`tasks`).
//
// The renewal and the trail search are ports; reading and calling are the hands' (reconcile.ts `Hands`).

import type { Json } from "../authority/kernel/strictjson.js";
import { ENDING_MIN_MS, endingLeadMs } from "../defend/ending.js";
import { type DefendFinding, STEP_OPS, type StepOp } from "./actions/table.js";
import { RESHARE_TASK } from "./actions/unshare.js";
import { RETAINED } from "./hands/common.js";
import type { DefendEntry } from "./ledger.js";
import {
  boxEnd,
  type CallDraft,
  IDENTITY_REFUSALS,
  type ItemView,
  itemViews,
  lateUndo,
  type ReconcileContext,
  recordKeeperTasks,
  recordLate,
  runStep,
  type StepResult,
  serviceLast,
  signedOnly,
  windowOf,
} from "./reconcile.js";

type Obj = { readonly [key: string]: Json };

/** A revert not finished this long after expiry is `revert_failed`. */
export const STUCK_AFTER_MS = 60 * 60_000;
/** How long an overdue undo never tried may wait for checks that did not read, from the first sweep that could work. */
export const UNREAD_RETRY_MS = 10 * 60_000;

export type RevertFinding = Extract<DefendFinding, "DEFEND_REVERT_HELD" | "DEFEND_REVERT_STUCK">;

export interface RevertContext extends ReconcileContext {
  /** Whether a validly signed renewal naming the act, written before `expires_at`, awaits the judge. */
  readonly renewalPending: (act_hash: string, expires_at: string) => Promise<boolean>;
  /** CloudTrail writes on the item's target since `since` by principals that are not Defend roles. */
  readonly foreignWrites: (act_hash: string, item: number, since: Date) => Promise<"none" | "some" | "unknown">;
}

export interface RevertReport {
  readonly due: number;
  readonly reverted: number;
  readonly moot: number;
  readonly held: number;
  readonly waiting: number;
  readonly failed: number;
  readonly findings: readonly {
    readonly code: RevertFinding;
    readonly act_hash: string;
    readonly item: number;
    /** For a stuck item: the inverse calls still to run, newest step first. */
    readonly remaining?: readonly CallDraft[];
  }[];
  /** What the box's end left to a keeper instead of an inverse it never runs by itself. */
  readonly tasks: readonly RevertTask[];
  readonly stopped: boolean;
}

/** A keeper task the box's end leaves: the inverse it did not run, and when the act took effect. */
export interface RevertTask {
  readonly code: typeof RESHARE_TASK;
  readonly act_hash: string;
  readonly item: number;
  /** The op left to the keeper (the re-share), with its recorded prior. */
  readonly left: CallDraft;
  /** When the act was accepted, epoch milliseconds. */
  readonly since_ms: number;
}

type Tally = { due: number; reverted: number; moot: number; held: number; waiting: number; failed: number };
type Findings = { code: RevertFinding; act_hash: string; item: number; remaining?: readonly CallDraft[] }[];

const GONE =
  /(NotFound|NoSuchEntity|NoSuchBucket|ResourceNotFoundException|WAFNonexistentItemException|InvalidAMIID\.Unavailable)$/;

/** Whether a failed read says the target does not exist. */
function gone(e: unknown): boolean {
  const x = e as { kind?: unknown; code?: unknown; outcome?: unknown } | null;
  if (x === null || typeof x !== "object") return false;
  if (x.kind === "not_found") return true;
  const code = typeof x.code === "string" ? x.code : typeof x.outcome === "string" ? x.outcome : "";
  return GONE.test(code);
}

function withoutPrior(c: Obj): Obj {
  const { recorded_prior: _p, ...rest } = c;
  return rest;
}

/** The item's forward calls as their first intents recorded them, oldest step first. */
const forwardCalls = (v: ItemView): Obj[] =>
  v.forward.map((d) => v.fwd.get(d.step)?.first).filter((c): c is Obj => c !== undefined);

/** The inverse drafts still to run, in the order they run (an inverse already applied, or none, is skipped). */
function remaining(ctx: RevertContext, v: ItemView): { step: number; draft: CallDraft }[] {
  const out: { step: number; draft: CallDraft }[] = [];
  for (const f of [...forwardCalls(v)].reverse()) {
    const step = f.step as number;
    if (v.inv.get(step)?.state === "applied") continue;
    const draft = ctx.hands.inverse(v.act_hash, f);
    if (draft !== null) out.push({ step, draft });
  }
  return serviceLast(out);
}

/**
 * Runs the given inverses write-ahead, then ends the item with `reverted` (`done`) or `moot`. Anything else is what the
 * first inverse that did not land came to; `sent` is one whose last intent is still inside its propagation window.
 */
async function runInverses(
  ctx: RevertContext,
  v: ItemView,
  todo: { step: number; draft: CallDraft }[],
): Promise<StepResult | "moot" | "sent"> {
  let last: Obj | null = v.last;
  let groupMissing = false;
  for (const { step, draft } of todo) {
    // An interface left isolated keeps its host out of service and held; its other interfaces are still restored.
    if (groupMissing && draft.op !== "restore_eni_groups") return "error";
    const pending = v.inv.get(step);
    if (signedOnly(draft) && pending?.state === "open") {
      if (v.cleanupReason || !(await ctx.hands.readBack?.(v.act_hash, [pending.first]).catch(() => false)))
        return "error";
      last = withoutPrior(pending.first);
      if (
        !(await ctx.ledger.append({ kind: "applied", act_hash: v.act_hash, call: { ...last, outcome: "already" } })).ok
      )
        return "unwritten";
      continue;
    }
    if (pending?.state === "open" && ctx.now() - pending.at < windowOf(pending.first)) return "sent";
    const mode = v.undoAt !== undefined ? "signed" : v.warrantEnd !== undefined;
    const run = await runStep(ctx, v.act_hash, draft, "revert", undefined, mode);
    if (run.call !== null) last = withoutPrior(run.call);
    if (run.result === "done" && run.outcome === "TargetIdentityMissing") {
      v.cleanupReason = run.outcome;
      return (await moot(ctx, v)) ? "moot" : "unread";
    }
    if (run.result !== "done") {
      if (run.outcome !== undefined) v.cleanupReason = run.outcome;
      groupMissing ||= run.outcome === "RecordedGroupMissing";
      if (run.outcome === "RecordedGroupMissing") continue;
      // A signed or resumed undo skips the expiry observation. Never restore rules after the task is gone.
      if (run.result === "error" && draft.op === "restore_task_rules" && run.outcome === "TargetIdentityMissing")
        return (await moot(ctx, v)) ? "moot" : "unread";
      return run.result;
    }
    v.inv.set(step, { first: run.call as Obj, at: ctx.now(), state: "applied" });
  }
  if (last === null || groupMissing) return "error";
  const call = v.cleanupReason === "FenceMismatch" ? { ...last, outcome: v.cleanupReason } : last;
  return (await ctx.ledger.append({ kind: "reverted", act_hash: v.act_hash, call })).ok ? "done" : "unwritten";
}

type Live = "gone" | Map<number, "effect" | "none"> | null;

/** Each forward step's effect, read now; "gone" when the target does not exist; null when a read failed. */
async function liveEffects(ctx: RevertContext, v: ItemView): Promise<Live> {
  const out = new Map<number, "effect" | "none">();
  for (const f of forwardCalls(v)) {
    try {
      out.set(f.step as number, await ctx.hands.observe(v.act_hash, f));
    } catch (e) {
      const outcome = (e as { outcome?: unknown } | null)?.outcome;
      if (outcome === "FenceMismatch") {
        v.cleanupReason = outcome;
        out.set(f.step as number, "effect");
        continue;
      }
      if (typeof outcome === "string" && (IDENTITY_REFUSALS.has(outcome) || outcome === "ListenerPolicyChanged")) {
        v.cleanupReason = outcome;
      }
      return gone(e) || outcome === "TargetIdentityMissing" ? "gone" : null;
    }
  }
  return out;
}

type Decision = "revert" | "separable" | "moot" | "held" | "wait";

async function decide(ctx: RevertContext, v: ItemView, expires_at: string): Promise<Decision> {
  if (await ctx.renewalPending(v.act_hash, expires_at).catch(() => true)) return "wait";
  const live = await liveEffects(ctx, v);
  if (live === "gone") return "moot";
  if (live === null) return "wait";
  if ([...live.values()].every((s) => s === "none")) {
    if (v.warrantEnd !== undefined) {
      const reason = await ctx.hands.identityRefusal?.(v.act_hash, v.item);
      if (reason != null) v.cleanupReason = reason;
      if (reason === "TargetIdentityChanged" || reason === "TargetIdentityUnread") return "wait";
    }
    return "moot";
  }
  if (v.cleanupReason === "FenceMismatch") return "separable";
  const foreign = await ctx.foreignWrites(v.act_hash, v.item, new Date(v.accepted_ms)).catch(() => "unknown" as const);
  if (foreign === "unknown") return "wait";
  if (foreign === "none") return "revert";
  // Someone else wrote to the target: only inverses that touch nothing but Warden's own part may run, for every
  // step whose effect is still in place.
  const needed = remaining(ctx, v).filter(
    ({ step, draft }) => live.get(step) === "effect" && (v.undoAt !== undefined || !signedOnly(draft)),
  );
  return needed.every(({ draft }) => STEP_OPS[draft.op as StepOp]?.owned === true) ? "separable" : "held";
}

/** Ends an item with nothing left to undo; false while an interface of a host that is gone may still be isolated. */
async function moot(ctx: RevertContext, v: ItemView): Promise<boolean> {
  if ((await ctx.hands.host?.(v.act_hash, v.item).catch(() => RETAINED)) === RETAINED) {
    v.cleanupReason = RETAINED;
    return false;
  }
  if (v.cleanupReason === RETAINED) delete v.cleanupReason;
  const call = v.last ?? forwardCalls(v)[0];
  if (call === undefined) return false;
  return (
    await ctx.ledger.append({
      kind: "moot",
      act_hash: v.act_hash,
      call: { ...withoutPrior(call), ...(v.cleanupReason === undefined ? {} : { outcome: v.cleanupReason }) },
    })
  ).ok;
}

/** The items' views with what the engine needs beyond reconciliation: expiry and whether it already gave up. */
function liveItems(ctx: RevertContext, entries: readonly DefendEntry[]) {
  const held = new Set<string>();
  for (const e of entries) {
    if (e.kind !== "revert_held" || lateUndo(e) || typeof e.act_hash !== "string") continue;
    const c = e.call as Obj | undefined;
    held.add(`${e.act_hash.slice(0, 12)}.${String(c?.item ?? "")}`);
  }
  const active = ctx.ledger.state.active;
  return itemViews(entries, new Set(active.keys())).map((v) => {
    const k = `${v.act_hash.slice(0, 12)}.${v.item}`;
    const expires_at = active.get(k)?.expires_at ?? "";
    return { v, expires_at, end: boxEnd(ctx, v), failed: v.cleanupFailed, held: held.has(k) };
  });
}

const complete = (v: ItemView): boolean => v.forward.every((d) => v.fwd.get(d.step)?.state === "applied");

/** Sweep step: brings every expired live item to `reverted`, `moot`, or `revert_failed` (held ones on the way). */
export async function revertDue(ctx: RevertContext, entries: readonly DefendEntry[]): Promise<RevertReport> {
  const t: Tally = { due: 0, reverted: 0, moot: 0, held: 0, waiting: 0, failed: 0 };
  const findings: Findings = [];
  const tasks: RevertTask[] = [];
  const report = (stopped: boolean): RevertReport =>
    Object.freeze({ ...t, findings: Object.freeze(findings), tasks: Object.freeze(tasks), stopped });
  // The box's end never runs a signed-only inverse: it is left to the keeper, once, when the item ends.
  const unsigned = (todo: { step: number; draft: CallDraft }[]) => {
    const left = todo.filter(({ draft }) => signedOnly(draft));
    return { run: todo.filter(({ draft }) => !signedOnly(draft)), left };
  };
  const leave = (v: ItemView, left: { step: number; draft: CallDraft }[]) => {
    for (const { draft } of left) {
      tasks.push({ code: RESHARE_TASK, act_hash: v.act_hash, item: v.item, left: draft, since_ms: v.accepted_ms });
    }
  };
  for (const { v, expires_at, end, failed, held } of liveItems(ctx, entries)) {
    const signed = v.undoAt !== undefined;
    const expiry = v.undoAt ?? end;
    if (failed || !Number.isFinite(expiry) || ctx.now() < expiry) continue;
    if (signed && [...v.fwd.values()].some((slot) => slot.state === "open")) continue;
    if (!signed && !v.revertStarted && (!complete(v) || v.broken)) continue;
    t.due++;
    let done = false;
    let isHeld = false;
    let ran: Awaited<ReturnType<typeof runInverses>> | null = null;
    const beforeDeadline = ctx.now() - expiry < STUCK_AFTER_MS;
    const refused = () =>
      signed && ["TargetIdentityChanged", "TargetIdentityMissing", "TargetKeyMissing"].includes(v.cleanupReason ?? "");
    const fencePending = v.cleanupReason === "FenceProtocolUnavailable";
    // No inverse was tried without landing: a lost first intent, or no sweep that could work, leaves no attempt.
    const untried = [...v.inv.values()].every(({ state }) => state === "applied");
    const mayTry =
      beforeDeadline || untried || (!signed && v.warrantEnd === undefined) || (v.revertStarted && fencePending);
    // A signed undo may arrive after deletion, including while a prior inverse awaits its read-back.
    // A missing key alone does not release the user from its remaining tag cleanup.
    const missing = signed && (await ctx.hands.identityRefusal?.(v.act_hash, v.item, true)) === "TargetIdentityMissing";
    if (missing) v.cleanupReason = "TargetIdentityMissing";
    const d = missing ? "moot" : signed || (v.revertStarted && mayTry) ? "revert" : await decide(ctx, v, expires_at);
    if (d === "moot") {
      done = await moot(ctx, v);
      if (done) t.moot++;
      else ran = "unread";
    } else if ((d === "revert" || d === "separable") && mayTry && !refused()) {
      const todo = remaining(ctx, v);
      const { run, left } = signed ? { run: todo, left: [] } : unsigned(todo);
      if (!(await recordKeeperTasks(ctx, v, left))) return report(true);
      ran = await runInverses(
        ctx,
        v,
        d === "revert" ? run : run.filter(({ draft }) => STEP_OPS[draft.op as StepOp]?.owned),
      );
      done = ran === "done" || ran === "moot";
      if (ran === "moot" || (done && v.cleanupReason === "TargetIdentityMissing")) t.moot++;
      else if (done) {
        t.reverted++;
        leave(v, left);
      }
    } else if (
      d === "wait" &&
      v.warrantEnd !== undefined &&
      v.cleanupReason !== undefined &&
      !held &&
      v.last !== null &&
      ctx.now() - expiry < STUCK_AFTER_MS
    ) {
      const r = await ctx.ledger.append({
        kind: "revert_held",
        act_hash: v.act_hash,
        call: { ...withoutPrior(v.last), outcome: v.cleanupReason },
      });
      if (!r.ok) return report(true);
    } else if (d === "held") {
      isHeld = true;
      t.held++;
      findings.push({ code: "DEFEND_REVERT_HELD", act_hash: v.act_hash, item: v.item });
      const call = v.last ?? forwardCalls(v)[0];
      if (!held && call !== undefined) {
        const r = await ctx.ledger.append({ kind: "revert_held", act_hash: v.act_hash, call: withoutPrior(call) });
        if (!r.ok) return report(true);
      }
    }
    if (ctx.ledger.stopped) return report(true);
    if (done) continue;
    if (!isHeld) t.waiting++;
    if (ran === "sent") continue;
    const retained = v.cleanupReason === RETAINED;
    if (retained && ctx.now() - expiry >= UNREAD_RETRY_MS && (await recordLate(ctx, v, RETAINED)) === null)
      return report(true);
    const fence = v.cleanupReason === "FenceProtocolUnavailable";
    if (ran !== "stuck" && beforeDeadline && (!refused() || fence)) continue;
    const todo = remaining(ctx, v).map(({ draft }) => draft);
    const stuck = {
      code: "DEFEND_REVERT_STUCK",
      act_hash: v.act_hash,
      item: v.item,
      remaining: Object.freeze(todo),
    } as const;
    if (ran === "stuck") {
      t.failed++;
      findings.push(stuck);
      continue;
    }
    // A run that could not start tried nothing: the next sweep does. Nor is an undo given up on checks that did not
    // read, until they had their time. Either way a person is told.
    const unread = (d === "wait" || ran === "unread") && untried && v.cleanupReason !== "TargetIdentityChanged";
    const deferred = ran === "no_session" || ran === "deferred" || (unread && !ctx.mayStartEffect());
    const late = fence || deferred ? "UndoDeferred" : retained ? RETAINED : "UndoUnread";
    const reading = unread && ctx.now() - (v.late?.get(late) ?? ctx.now()) < UNREAD_RETRY_MS;
    if (fence || (!refused() && (deferred || reading))) {
      const told = await recordLate(ctx, v, late);
      if (told === null) return report(true);
      if (told) findings.push(stuck);
      continue;
    }
    let call = v.last ?? forwardCalls(v)[0];
    if (call === undefined) continue;
    if (signed || retained || v.warrantEnd !== undefined) {
      const next = todo.find((x) => (retained ? x.op === "restore_eni_groups" : signed || !signedOnly(x))) ?? todo[0];
      if (next !== undefined) {
        const { recorded_prior: _p, ...draft } = next;
        call = { ...draft, session: call.session ?? null };
      }
      const reason =
        v.cleanupReason ?? (await ctx.hands.identityRefusal?.(v.act_hash, v.item, true)) ?? "UndoUnverified";
      call = { ...call, outcome: reason };
    }
    const r = await ctx.ledger.append({ kind: "revert_failed", act_hash: v.act_hash, call: withoutPrior(call) });
    if (!r.ok) return report(true);
    t.failed++;
    findings.push(stuck);
  }
  return report(false);
}

export { ENDING_MIN_MS, endingLeadMs };

/**
 * Sweep step: one `expiring` entry per act or plan and box, written once its first item's end is within its notice
 * (endingLeadMs). It changes nothing in AWS; its mail (ENDING) tells the approvers so they can renew. Not for an item
 * already reverting, held or given up on, and not after the end: then the revert's own mail speaks. A renewal starts a
 * new box, so it gets its own notice. Returns how many were written.
 */
export async function endingDue(ctx: RevertContext, entries: readonly DefendEntry[]): Promise<number> {
  // One notice per act or plan per box: a plan's steps share its hash, so its first ending step speaks for the plan.
  const noticed = new Map<string, number>();
  // The current box starts at the act's (or plan's) latest renewal, else when the item took effect.
  const renewed = new Map<string, number>();
  for (const e of entries) {
    if (typeof e.act_hash !== "string") continue;
    if (e.kind === "expiring") noticed.set(e.act_hash, Date.parse(String(e.at)));
    if (e.kind === "renewed") renewed.set(e.act_hash, Date.parse(String(e.at)));
  }
  let n = 0;
  for (const { v, expires_at, end, failed, held } of liveItems(ctx, entries)) {
    if (
      v.undoAt !== undefined ||
      failed ||
      held ||
      v.revertStarted ||
      v.broken ||
      !complete(v) ||
      !Number.isFinite(end)
    )
      continue;
    const now = ctx.now();
    const start = Math.max(v.accepted_ms, renewed.get(v.act_hash) ?? 0);
    if (now >= end || now < end - endingLeadMs(end - start)) continue;
    if ((noticed.get(v.act_hash) ?? Number.NEGATIVE_INFINITY) >= start) continue;
    if (!(await ctx.ledger.append({ kind: "expiring", act_hash: v.act_hash, expires_at })).ok) return n;
    noticed.set(v.act_hash, now);
    n++;
  }
  return n;
}

/**
 * Reverts every live item of one act now, whatever its box (S29's deviation). True when every item is reverted. Only a
 * keeper's signed early revert (`signed: true`) runs a signed-only inverse; any other leaves it undone.
 */
export async function revertNow(
  ctx: RevertContext,
  entries: readonly DefendEntry[],
  act_hash: string,
  o: { readonly signed?: boolean; readonly items?: ReadonlySet<number> } = {},
): Promise<boolean> {
  let all = true;
  for (const { v, end, failed } of liveItems(ctx, entries)) {
    // A contradicted follow firing undoes its own items only, never the plan's other items.
    if (v.undoAt !== undefined || v.act_hash !== act_hash || (o.items !== undefined && !o.items.has(v.item))) continue;
    // Only a person reopens an undo given up on, and past the box `revertDue` finishes what was started.
    if (o.signed !== true && (failed || (v.revertStarted && ctx.now() >= end))) {
      all = false;
      continue;
    }
    const all_ = remaining(ctx, v);
    const todo = all_.filter(({ draft }) => o.signed === true || !signedOnly(draft));
    // An inverse a revert Defend starts itself never runs is left to a keeper, recorded as at a box's end.
    const left = all_.filter((x) => !todo.includes(x));
    if (!(await recordKeeperTasks(ctx, v, left))) return false;
    if (!["done", "moot"].includes(await runInverses(ctx, v, todo))) all = false;
    if (ctx.ledger.stopped) return false;
  }
  return all;
}
