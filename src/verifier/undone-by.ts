// Who undid a held effect (`undoneBy`).
//
// Re-assertion (reassert.ts) reads each live forward step in `observe` mode; when one is undone it asks this module who
// made the newest write on the item's target since the act (or its last re-assertion) began. The answer is read from
// CloudTrail under the item's own `confirm` session (hands/transport.ts `trailOf.onTarget`), newest first:
//
// - **Our own writes are not the undo.** A write under a Defend role (transport.ts `DEFEND_ROLES`: the act role's own
//   calls, its re-assertions and reverts) is skipped: the verifier's own revert is recorded write-ahead in the ledger,
//   and reassert.ts never looks at an item whose revert has started.
// - **Named.** The newest other write names its principal by `undoerOf` (AWS-written fields only). The caller decides
//   whether that principal is never fought.
// - **One step of an isolated host.** Asked about a step, only the writes that can undo it count, read from their
//   request parameters: a new description on an interface, or anything on another interface, says nothing. A write
//   whose parameters do not settle it counts as one that may have.
// - **Earlier.** When someone whose undo stands made such a write, or may have, and a newer certain one of theirs does
//   not say so, the step is left to a person: Warden never undoes what may be theirs.
// - **Unnamed.** A write was delivered and `undoerOf` cannot name who made it: `unnamed`, which reassert.ts treats as
//   foreign (every never-fought identity is nameable from AWS-written fields).
// - **Unknown, bounded.** No other write delivered yet, or the trail could not be read: `unknown`, so the undo waits for
//   its event, but only for UNDO_GRACE_MS from the first sweep that saw it waiting. After that the undo is foreign
//   (`unnamed`): DEFEND_HOLD_UNDONE and re-assert. Silence never keeps an undo standing (principle 6). The grace is
//   kept by the warm process per undo (the item and the instant re-assertion counts from); a cold start restarts it,
//   which only delays.
//
// The intake's event index (intake/event-index.ts) is not read here: it keeps each delivered event's id and hash, not who made it or
// what it touched, so it cannot name an undoer; CloudTrail's own record under a confirm session is what names one. The
// event record is attacker-influenced JSON: parsed strictly by `undoerOf`, compared, never logged.

import { ISOLATED_KEY } from "./hands/ec2.js";
import { foreignWrite, movesInstance, type TrailOwner, type TrailRecord } from "./hands/transport.js";
import { type ReassertContext, undoerOf } from "./reassert.js";
import type { CallDraft } from "./reconcile.js";
import { DELIVERY_MS, paramsOf, record, strings, tagsOf } from "./trail-confirm.js";

/** How long an undo whose event has not been delivered may wait for it: CloudTrail's delivery bound. */
export const UNDO_GRACE_MS = DELIVERY_MS;

/** Whether a write can have undone one step of an isolated host; null when its parameters do not say. */
export function touches(e: TrailRecord, step: CallDraft, host: string): boolean | null {
  if (step.op === "enter_standby") return movesInstance(e, host);
  const r = record(e);
  if (typeof r?.errorCode === "string") return false;
  const p = r === null ? new Map<string, never>() : paramsOf(r);
  const unclear = p.size === 0 || p.has("duplicateParameter");
  const prior = step.recorded_prior as
    | { readonly Enis?: readonly { readonly NetworkInterfaceId: string }[] }
    | undefined;
  const ids = step.op === "isolate_enis" ? (prior?.Enis ?? []).map((x) => x.NetworkInterfaceId) : [host];
  const names = (key: string, among: readonly string[]): boolean | null => {
    const id = p.get(key);
    return typeof id === "string" ? among.includes(id) : null;
  };
  switch (e.eventName) {
    case "CreateTags":
    case "DeleteTags": {
      if (step.op === "disable_metadata") return false;
      const on = strings(p.get("resourcesSet"), "resourceId");
      const tags = tagsOf(p);
      if (unclear || on === null || tags === null) return null;
      // A delete that names no tag removes them all.
      return on.some((id) => ids.includes(id)) && (tags.length === 0 || tags.some((t) => t.key === ISOLATED_KEY));
    }
    case "ModifyNetworkInterfaceAttribute":
    case "ModifyInstanceAttribute":
      if (step.op !== "isolate_enis") return false;
      if (unclear) return null;
      if (!p.has("groupSet")) return false;
      return e.eventName === "ModifyInstanceAttribute" ? names("instanceId", [host]) : names("networkInterfaceId", ids);
    case "DetachNetworkInterface":
      return step.op === "isolate_enis" ? null : false;
    case "ModifyInstanceMetadataOptions":
      if (step.op !== "disable_metadata") return false;
      return unclear ? null : p.has("httpEndpoint") && names("instanceId", [host]);
    default:
      return false;
  }
}

export interface UndoneByPorts {
  /** Every write on the item's target since `since`, or null when the trail could not be read. */
  readonly onTarget: (act_hash: string, item: number, since: Date) => Promise<readonly TrailRecord[] | null>;
  readonly owner: (act_hash: string, item: number) => TrailOwner;
  readonly now: () => number;
  /** When each undo (an act item, since its last re-assertion) was first seen waiting for its event; the warm process's. */
  readonly waiting: Map<string, number>;
}

/** The writes on the target that a Defend role did not make, newest first. */
function foreignWrites(events: readonly TrailRecord[], owner: TrailOwner): TrailRecord[] {
  const writes = events.filter((e) => foreignWrite(e, owner));
  return writes.sort((a, b) => b.eventTime.getTime() - a.eventTime.getTime());
}

/** reassert.ts's `undoneBy` over CloudTrail, with `unknown` bounded by UNDO_GRACE_MS. Never throws. */
export function undoneByOf(p: UndoneByPorts): ReassertContext["undoneBy"] {
  return async (act_hash, item, since, stands, of) => {
    const key = `${act_hash}/${item}/${since.getTime()}${of === undefined ? "" : `/${of.step.step}`}`;
    const events = await p.onTarget(act_hash, item, since).catch(() => null);
    const writes = foreignWrites(events ?? [], p.owner(act_hash, item)).flatMap((e) => {
      const sure = of === undefined || touches(e, of.step, of.host);
      return sure === false ? [] : [{ sure, by: undoerOf(e.cloudTrailEvent) }];
    });
    const newest = writes[0];
    if (newest !== undefined) {
      p.waiting.delete(key);
      const spared = (w: typeof newest): boolean => w.by !== null && stands?.(w.by) === true;
      if (!(newest.sure && spared(newest)) && of !== undefined && writes.some(spared)) return "earlier";
      return newest.by ?? "unnamed";
    }
    const first = p.waiting.get(key) ?? p.now();
    p.waiting.set(key, first);
    return p.now() - first >= UNDO_GRACE_MS ? "unnamed" : "unknown";
  };
}
