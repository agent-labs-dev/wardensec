import type { Json } from "../../authority/kernel/strictjson.js";
import {
  ChainError,
  EMPTY_STATE,
  fold,
  type LedgerState,
  type DefendEntry as StoredEntry,
} from "../../verifier/ledger.js";
import { HOLD_REASONS } from "../../verifier/parse.js";
import type { DefendEntry, Read } from "./records.js";
import { isoS, isRead } from "./records.js";

// Defend's ledger as the drill reads it: every stored entry from the first, each read by the verifier's own strict
// entry reader and folded by its own chain check (verifier/ledger.ts `fold`: the shape, the hash, the sequence, the
// link to the entry before). One entry that does not hold makes the whole ledger unread, never partly counted. A held
// firing's reason is one of the verifier's closed hold reasons, or the drill's two named outcomes below.

/**
 * The reasons a statement may give for a decoy held for a person: the verifier's hold reasons (parse.ts HOLD_REASONS),
 * `rehearsing` for an order still in its rehearsal, and `unstated` for a held firing that names no reason.
 */
export const DRILL_HELD_REASONS: readonly string[] = Object.freeze([...HOLD_REASONS, "rehearsing", "unstated"]);

const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

/** Every `resource_arn` named anywhere under a value: a plan's, request's or firing's targets. */
function arns(v: unknown, out: string[] = []): string[] {
  if (Array.isArray(v)) for (const x of v) arns(x, out);
  else if (v !== null && typeof v === "object")
    for (const [k, x] of Object.entries(v)) {
      if (k === "resource_arn" && typeof x === "string") out.push(x);
      else arns(x, out);
    }
  return out;
}

/** One entry the chain check accepted, reduced to what the drill reads. */
export function defendEntryOf(o: StoredEntry): DefendEntry {
  const event = o.event as Record<string, unknown> | undefined;
  const call = o.call as Record<string, unknown> | undefined;
  return {
    seq: o.seq,
    at: o.at as string,
    kind: o.kind,
    drill: o.drill === true,
    act_hash: str(o.act_hash),
    event_id: str(event?.event_id),
    hold: str(o.hold),
    expires_at: str(o.expires_at),
    call:
      call === undefined
        ? null
        : {
            op: str(call.op) ?? "",
            resource_arn: str(call.resource_arn) ?? "",
            aws_request_id: str(call.aws_request_id),
            outcome: str(call.outcome),
          },
    targets: [...new Set(arns({ request: o.request, plan: o.plan, firing: o.firing }))],
  };
}

/**
 * The whole stored chain, checked, then the entries written over [from, to]. Unread when the chain does not hold from
 * its first entry to its last.
 */
export function readDefendLedger(raw: Read<Json>, fromMs: number, toMs: number): Read<DefendEntry> {
  if (!isRead(raw)) return raw;
  let state: LedgerState = EMPTY_STATE;
  const out: DefendEntry[] = [];
  try {
    for (const x of raw.items) {
      state = fold(state, x as StoredEntry);
      const e = defendEntryOf(x as StoredEntry);
      if (e.hold !== null && !DRILL_HELD_REASONS.includes(e.hold)) throw new ChainError(e.seq, "entry.hold");
      const t = Date.parse(e.at);
      if (t >= fromMs && t <= toMs) out.push(e);
    }
  } catch (e) {
    if (e instanceof ChainError) return { read_at: null, unread: `Defend's ledger does not hold: ${e.message}` };
    throw e;
  }
  return { read_at: raw.read_at ?? isoS(Date.now()), items: out };
}
