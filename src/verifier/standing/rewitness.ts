// REWITNESS over the verifier's own event index: night watch's second trigger, LR-04's mint fan-out, re-proved from
// authentic AWS events only, never from the scanner's or the lane's word.
//
// A record counts only when all of these hold:
//   1. its body passes DEF 3.14 step 3 again (authentic.ts: an `aws.` source, a forwarder detail type, an account in
//      Defend scope equal to the record's own);
//   2. the verifier's index holds that account:id, and the SHA-256 of these exact bytes is the index's;
//   3. it is the first such body for that account:id.
// So a forged body, an altered one, one the index never saw, or a body from outside Defend scope never adds a mint and
// never forms a creator link. The trigger itself must be such a record, and the record night watch judges must be the
// same one: its decision digest (delivery.ts) equals the indexed record's.
//
// The clause (src/rules/clauses/LR-04.ts) replays them; the witness hands night watch a `fanout` that is true only for
// that trigger, and the lineage's counted mints as `offspring`, each the indexed record itself.

import { parseUnknown } from "../../json/parse.js";
import { own } from "../../rules/clauses/event-fields.js";
import { type FanoutRecord, type FanoutWhy, LR04_LOOKBACK_MS, mintFanout } from "../../rules/clauses/LR-04.js";
import { authenticEvent, type IntakeScope } from "../intake/authentic.js";
import { type IndexEntry, type IntakeStore, readBodies, readIndex, refOf } from "../intake/event-index.js";
import { decisionDigest } from "./accept.js";
import type { Delivered } from "./firing.js";

/** Why a witness does not hold: the clause's reason, or what kept the records from being proved. */
export type WitnessWhy =
  | FanoutWhy
  | "unreadable"
  | "index_unread"
  | "bodies_unread"
  | "bodies_capped"
  | "trigger_differs";

export interface FanoutWitness {
  readonly holds: boolean;
  readonly why: WitnessWhy | null;
  /** The count the clause found (0 when it never ran). */
  readonly count: number;
  /** For NightWatchContext.fanout: true only for the trigger this witness proved, and only when it holds. */
  readonly fanout: (trigger: Delivered) => boolean;
  /** The lineage's counted mints, oldest first, each the indexed record (the trigger's included). */
  readonly offspring: readonly Delivered[];
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** How long after its event time an event may still reach the intake (CloudTrail's delivery, with margin). */
export const WITNESS_LATE_MS = 30 * 60_000;

export function refOfRaw(raw: unknown): { readonly account: string; readonly event_id: string } | null {
  const account = own(raw, "recipientAccountId");
  const id = own(raw, "eventID");
  if (typeof account !== "string" || typeof id !== "string" || !UUID.test(id)) return null;
  return { account, event_id: id };
}

const never = (): boolean => false;
const not = (why: WitnessWhy, count = 0): FanoutWitness => ({ holds: false, why, count, fanout: never, offspring: [] });

/** The pure witness: the clause over the bodies the index vouches for. */
export function witnessFanout(
  trigger: Delivered,
  bodies: readonly string[],
  index: ReadonlyMap<string, IndexEntry>,
  scope: IntakeScope,
): FanoutWitness {
  const ref = refOfRaw(trigger.raw);
  if (ref === null) return not("unreadable");
  const proved = new Map<string, FanoutRecord>();
  for (const b of bodies) {
    const a = authenticEvent(b, scope);
    if (!a.ok) continue;
    const key = refOf(a.event);
    if (proved.has(key)) continue;
    const entry = index.get(key);
    if (entry === undefined || entry.sha256 !== a.event.sha256) continue;
    proved.set(key, { account: a.event.account, detail: a.event.detail });
  }
  const mine = proved.get(refOf(ref));
  if (mine === undefined) return not("trigger_absent");
  if (decisionDigest(mine.detail) !== trigger.sha256) return not("trigger_differs");
  const v = mintFanout(ref, [...proved.values()]);
  if (!v.holds) return not(v.why ?? "below_threshold", v.count);
  const offspring: Delivered[] = [];
  for (const id of v.mints) {
    const r = proved.get(`${ref.account}:${id}`);
    if (r !== undefined) offspring.push({ raw: r.detail, sha256: decisionDigest(r.detail), delivery: "eventbridge" });
  }
  const digest = trigger.sha256;
  return {
    holds: true,
    why: null,
    count: v.count,
    fanout: (t) => t.sha256 === digest && refOfRaw(t.raw)?.event_id === ref.event_id,
    offspring,
  };
}

/** A kept body the clause can replay for a trigger at `t`: a successful call whose event time is in its look-back. */
function replayable(t: number): (body: string) => boolean {
  return (body) => {
    let detail: unknown;
    try {
      detail = own(parseUnknown(body), "detail");
    } catch {
      return false;
    }
    const err = own(detail, "errorCode");
    if (err !== undefined && err !== null) return false;
    const at = Date.parse(String(own(detail, "eventTime") ?? ""));
    return Number.isFinite(at) && at >= t - LR04_LOOKBACK_MS && at <= t;
  };
}

/**
 * The witness for one trigger, read from the intake's own objects: every index minute from the lineage's look-back
 * before the event to `nowMs`, keeping only the bodies the clause can replay (successful, in the look-back, up to the
 * trigger), so the cap counts those alone. Any object it cannot read says nothing (`bodies_unread`); one capped, or
 * more replayable bodies than the cap, says nothing too, as `bodies_capped`, which raises DEFEND_WITNESS_CAPPED
 * (`witnessAlarms`): proof or silence, never quiet.
 */
export async function readFanoutWitness(
  store: IntakeStore,
  trigger: Delivered,
  scope: IntakeScope,
  nowMs: number,
): Promise<FanoutWitness> {
  const t = Date.parse(String(own(trigger.raw, "eventTime") ?? ""));
  if (Number.isNaN(t) || !Number.isSafeInteger(nowMs) || nowMs < t) return not("unreadable");
  const from = t - LR04_LOOKBACK_MS;
  const to = Math.min(nowMs, t + WITNESS_LATE_MS);
  const index = await readIndex(store, from, to);
  if (!index.complete) return not("index_unread");
  const bodies = await readBodies(store, from, to, replayable(t));
  if (!bodies.complete) return not(bodies.why === "partial" ? "bodies_capped" : "bodies_unread");
  return witnessFanout(trigger, bodies.bodies, index.entries, scope);
}

/** The alarm a witness raises: DEFEND_WITNESS_CAPPED when the cap, not the events, kept it from being proved. */
export function witnessAlarms(w: FanoutWitness): readonly "DEFEND_WITNESS_CAPPED"[] {
  return w.why === "bodies_capped" ? ["DEFEND_WITNESS_CAPPED"] : [];
}
