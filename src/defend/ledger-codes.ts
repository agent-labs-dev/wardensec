// The verifier's own codes, routed to V-025 (open item). A signal names a closed code, an act's or an order's code
// reference and counts: never a target, an account, an event id or anything else from an event record.

import type { AccountId } from "../model/index.js";
import { tokenOr } from "../model/primitives.js";
import type { SelfCode } from "../rules/selfcodes/index.js";
import type { SelfSignal } from "../rules/types.js";
import type { SelfCheckReceipt } from "../selfcheck/receipt.js";
import { firingResults } from "../verifier/standing/firing-notice.js";
import { orderRef } from "../verifier/standing/night-page.js";
import { LATE_UNDO_WORDS } from "./words.js";

type Json = null | boolean | number | string | readonly Json[] | { readonly [key: string]: Json };
type Obj = { readonly [key: string]: Json };

/** How far back a run raises what the ledger recorded: a day, so the hourly run never misses one and nothing lingers. */
export const LEDGER_CODES_WINDOW_MS = 24 * 3_600_000;

/** The codes this router raises, each from the entries that record it. */
export const ROUTED_CODES = Object.freeze([
  "NIGHT_WATCH_FIRED",
  "DEFEND_ORDER_HELD",
  "DEFEND_CAP_HIT",
  "DEFEND_CONFIRM_FAILED",
  "DEFEND_UNDONE",
  "DEFEND_HOLD_UNDONE",
  "DEFEND_POLICY_TAMPERED",
  "DEFEND_REVERT_HELD",
  "DEFEND_REVERT_STUCK",
  "DEFEND_DEVIATION",
  "DEFEND_PAUSED",
  "DEFEND_LEDGER_TAMPERED",
  "DEFEND_FIRING_CONTRADICTED",
] as const satisfies readonly SelfCode[]);

/** Refusals that are a cap: the manual-act hour or day, the blast cap, a target already held. */
const CAP_REFUSALS: ReadonlySet<string> = new Set(["rate_limited", "blast_cap", "target_busy"]);

/** One entry kind's act code, per act. */
const ACT_CODES: Readonly<Record<string, SelfCode>> = {
  undone_externally: "DEFEND_UNDONE",
  reasserted: "DEFEND_HOLD_UNDONE",
  held_contested: "DEFEND_HOLD_UNDONE",
  policy_tampered: "DEFEND_POLICY_TAMPERED",
  revert_held: "DEFEND_REVERT_HELD",
  revert_failed: "DEFEND_REVERT_STUCK",
  deviation: "DEFEND_DEVIATION",
};

/** Whether a `revert_held` entry says the undo is late, not that someone else changed the target. */
const lateUndo = (e: Obj): boolean =>
  e.kind === "revert_held" && Object.hasOwn(LATE_UNDO_WORDS, String((e.call as Obj | undefined)?.outcome));

const s = (v: Json | undefined): string | null => (typeof v === "string" ? v : null);
const act12 = (e: Obj): string | null => {
  const h = s(e.act_hash);
  return h !== null && /^[0-9a-f]{64}$/.test(h) ? h.slice(0, 12) : null;
};

export interface LedgerCodes {
  readonly signals: SelfSignal[];
  readonly receipts: SelfCheckReceipt[];
}

/**
 * The self signals the ledger's entries of the last day record, and a receipt for every routed code: complete when the
 * ledger was read, unobserved when it was not (`entries` null), never passed in silence.
 */
export function ledgerCodes(
  entries: readonly Obj[] | null,
  paused: { readonly by: string } | null,
  now: number,
  hub: AccountId,
): LedgerCodes {
  if (entries === null) {
    return {
      signals: [],
      receipts: ROUTED_CODES.map((code) => ({
        code,
        status: "unobserved",
        sentence: "The undo ledger was not read, so what the verifier recorded is not known.",
      })),
    };
  }
  const since = now - LEDGER_CODES_WINDOW_MS;
  const recent = entries.filter((e) => {
    const t = Date.parse(String(e.at));
    return Number.isFinite(t) && t >= since && t <= now && e.drill !== true;
  });
  const signals: SelfSignal[] = [];
  // Night watch: one signal per order, its acts and its holds counted.
  const results = firingResults(recent);
  const orders = new Map<
    string,
    { frozen: number; failed: number; pending: number; unverified: number; held: number }
  >();
  let caps = 0;
  const contradicted = new Map<string, number>();
  for (const e of recent) {
    const order = s(e.order);
    if (order !== null && /^[0-9a-f]{64}$/.test(order) && (e.kind === "standing_fired" || e.kind === "held_firing")) {
      const o = orders.get(order) ?? { frozen: 0, failed: 0, pending: 0, unverified: 0, held: 0 };
      if (e.kind === "standing_fired" && typeof e.act_hash === "string") {
        const result = results.get(e.act_hash);
        if (result === undefined) continue;
        o[result.state]++;
      }
      if (e.kind === "held_firing") o.held += 1;
      orders.set(order, o);
    }
    if (
      (e.kind === "held_firing" && e.hold === "budget") ||
      (e.kind === "refused" && CAP_REFUSALS.has(String(e.refusal)))
    )
      caps += 1;
    if (e.kind === "firing_contradicted" && order !== null && /^[0-9a-f]{64}$/.test(order))
      contradicted.set(order, (contradicted.get(order) ?? 0) + 1);
  }
  for (const [order, count] of [...contradicted].sort(([a], [b]) => (a < b ? -1 : 1)))
    signals.push({
      code: "DEFEND_FIRING_CONTRADICTED",
      account: hub,
      subject: tokenOr(`order:${orderRef(order)}`, "order"),
      facts: { count },
    });
  for (const [order, o] of [...orders].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const subject = tokenOr(`order:${orderRef(order)}`, "order");
    signals.push({ code: "NIGHT_WATCH_FIRED", account: hub, subject, facts: o });
    if (o.held > 0) signals.push({ code: "DEFEND_ORDER_HELD", account: hub, subject, facts: { held: o.held } });
  }
  if (caps > 0)
    signals.push({
      code: "DEFEND_CAP_HIT",
      account: hub,
      subject: tokenOr("defend.caps", "defend"),
      facts: { count: caps },
    });
  // Per act: a confirmation voided, an undo by someone else, a hold contested or re-asserted, a revert held, late or
  // given up on, a deviation.
  const seen = new Set<string>();
  for (const e of recent) {
    const a = act12(e);
    const code =
      e.kind === "refused" && e.refusal === "confirm_failed"
        ? "DEFEND_CONFIRM_FAILED"
        : lateUndo(e)
          ? "DEFEND_REVERT_STUCK"
          : ACT_CODES[String(e.kind)];
    if (a === null || code === undefined || seen.has(`${code}:${a}`)) continue;
    seen.add(`${code}:${a}`);
    signals.push({ code, account: hub, subject: tokenOr(`act:${a}`, "act") });
  }
  if (paused !== null)
    signals.push({
      code: "DEFEND_PAUSED",
      account: hub,
      subject: tokenOr("defend.pause", "defend"),
      facts: { by: paused.by },
    });
  // A pause by tamper is the verifier's DEFEND_LEDGER_TAMPERED: a Defend record went missing or changed.
  if (paused?.by === "tamper")
    signals.push({ code: "DEFEND_LEDGER_TAMPERED", account: hub, subject: tokenOr("defend.ledger", "defend") });
  return { signals, receipts: ROUTED_CODES.map((code) => ({ code, status: "complete", sentence: null })) };
}
