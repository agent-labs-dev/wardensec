// What every AWS hand shares: how an AWS error becomes a call's outcome, and the read-back loop.
//
// - An error AWS answered (a refusal, a quota, a conflict) is the call's outcome code; a throttle, a server error, a
//   malformed answer or a lost connection throws, so the intent stays open for reconciliation. To an inverse, an
//   error saying the target is gone is `already`.
// - Read-back retries for up to 30 seconds (IAM and EC2 are eventually consistent), within the sweep's budget.
// - `routeHands` joins the hands an action needs (isolation: EC2 and Auto Scaling) into one, by op.

import type { Json } from "../../authority/kernel/strictjson.js";
import type { DefendEntry } from "../ledger.js";
import type { CallAnswer, CallDraft, HostState } from "../reconcile.js";

export type Obj = { readonly [key: string]: Json };

/** How long a read-back retries, and the pause between tries. */
export const READ_BACK_MS = 30_000;
const READ_BACK_PAUSE_MS = 2_000;
const OUTCOME = /^[A-Za-z][A-Za-z0-9.]{1,63}$/;
/** AWS error kinds that are an answer: the call did not happen. Anything else may have landed. */
const ANSWERED = new Set(["denied", "not_found", "precondition", "conflict", "client"]);

/** An isolated host is gone, and an interface it had is still isolated or could not be read. */
export const RETAINED = "InterfaceRetained";

/** A refusal the hand decided itself, before or instead of a write: the call's outcome. */
export class Answer extends Error {
  constructor(readonly outcome: string) {
    super(outcome);
  }
}

/** The outcome of a call that threw: an `Answer`, or an error AWS answered. Anything else is rethrown. */
export function answerOf(e: unknown, inverse: boolean, gone: (code: string) => boolean): CallAnswer {
  if (e instanceof Answer) return { outcome: e.outcome };
  const x = e as { kind?: unknown; code?: unknown } | null;
  if (x === null || typeof x !== "object" || typeof x.code !== "string" || !OUTCOME.test(x.code)) throw e;
  if (typeof x.kind !== "string" || !ANSWERED.has(x.kind)) throw e;
  if (inverse && gone(x.code)) return { outcome: "already" };
  return { outcome: x.code };
}

export interface Clock {
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

/** Retry only the pending result. The caller decides whether a failed read counts as pending. */
export async function retryRead<T>(clock: Clock, pending: T, read: () => Promise<T>): Promise<T> {
  const start = clock.now();
  for (;;) {
    const result = await read();
    if (result !== pending) return result;
    const left = READ_BACK_MS - (clock.now() - start);
    if (left <= 0) return result;
    await clock.sleep(Math.min(READ_BACK_PAUSE_MS, left));
  }
}

/** True once every forward call's effect reads as in place; false after READ_BACK_MS. A failed read is "not yet". */
export function readBackLoop(
  clock: Clock,
  forward: readonly Obj[],
  effect: (call: Obj) => Promise<boolean>,
): Promise<boolean> {
  return retryRead(clock, false, async () => {
    for (const c of forward) {
      if (!(await effect(c).catch(() => false))) return false;
    }
    return true;
  });
}

/** What each hand offers reconciliation (reconcile.ts `Hands`, less the session and the trail). */
export interface Hand {
  prior(act_hash: string, draft: CallDraft): Promise<Json | undefined>;
  call(act_hash: string, call: Obj): Promise<CallAnswer>;
  observe(act_hash: string, call: Obj): Promise<"effect" | "none">;
  inverse(act_hash: string, forward: Obj): CallDraft | null;
  readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean>;
  /** reconcile.ts `Hands.isolation`, for the hand that isolates an instance. */
  isolation?(act_hash: string, call: Obj): Promise<"held" | "added" | "lost">;
  /** reconcile.ts `Hands.host`, over the ledger's entries: the restores to check are the item's own. */
  host?(act_hash: string, item: number, entries: readonly DefendEntry[]): Promise<HostState | null>;
}

/** One hand over several, each serving the ops it names (forward and inverse); an op none names is refused. */
export function routeHands(routes: readonly (readonly [readonly string[], Hand])[]): Hand {
  const of = (op: unknown): Hand => {
    const r = routes.find(([ops]) => ops.includes(String(op)));
    if (r === undefined) throw new RangeError("no hand makes this op");
    return r[1];
  };
  return Object.freeze({
    prior: (h: string, d: CallDraft) => of(d.op).prior(h, d),
    call: (h: string, c: Obj) => of(c.op).call(h, c),
    observe: (h: string, c: Obj) => of(c.op).observe(h, c),
    inverse: (h: string, f: Obj) => of(f.op).inverse(h, f),
    async readBack(h: string, forward: readonly Obj[]): Promise<boolean> {
      for (const [ops, hand] of routes) {
        const mine = forward.filter((c) => ops.includes(String(c.op)));
        if (mine.length > 0 && !(await hand.readBack(h, mine))) return false;
      }
      return true;
    },
  });
}
