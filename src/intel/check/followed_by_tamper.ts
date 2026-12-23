import type { EventFamily, EventRecord } from "../../model/event.js";
import { EVENT_FAMILIES, familyOf } from "../../model/event.js";
import type { KeyedHash } from "../../model/primitives.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import { type EvidenceStore, judgedCall } from "../store.js";
import { cite, confirmed, eventNameAbsenceVouched, eventOf, rejected, undecidable, windowInStore } from "./common.js";
import { cutDirection } from "./cut.js";

// `followed_by_tamper`: after the anchor, within the window, a successful `tamper` or `alert_cut` call by the same
// actor, by credential or session lineage: the anchor's key, a key or session it minted, and what those minted in turn,
// to depth 3 (the lineage depth of 3.11.1). Only judged calls count, for the mints and the hit: a call made before the
// install first watched, or one proven the install's own deployment, is no tamper hit and extends no lineage.
// Only a call that cuts confirms (./cut.ts): one that stops, deletes, disables or narrows what records or alerts. A call
// that creates, starts, enables or widens is no hit; one whose direction its fields do not carry leaves the claim
// undecided, never confirmed.

const FAMILIES: readonly EventFamily[] = ["tamper", "alert_cut"];
export const LINEAGE_DEPTH = 3;

// The anchor's key and its descendants by mint, in the store.
function keyLineage(root: KeyedHash, store: EvidenceStore): ReadonlySet<KeyedHash> {
  const keys = new Set<KeyedHash>([root]);
  let frontier = new Set<KeyedHash>([root]);
  for (let depth = 0; depth < LINEAGE_DEPTH && frontier.size > 0; depth++) {
    const next = new Set<KeyedHash>();
    for (const e of store.events.values()) {
      const child = e.response_ref?.access_key_h;
      const by = e.principal.access_key_h;
      if (e.error_code !== undefined || child === undefined || by === undefined || !frontier.has(by)) continue;
      if (!judgedCall(store, e)) continue;
      if (!keys.has(child)) next.add(child);
      keys.add(child);
    }
    frontier = next;
  }
  return keys;
}

export function checkFollowedByTamper(c: ClaimOf<"followed_by_tamper">, store: EvidenceStore): CheckResult {
  const r = eventOf(c.anchor, store);
  if (!r.ok) return r.result;
  const anchor = r.v;
  const root = anchor.principal.access_key_h;
  if (root === undefined) return undecidable("FIELD_ABSENT");
  const lineage = new Set(keyLineage(root, store));
  if (anchor.response_ref !== undefined && anchor.error_code === undefined) {
    for (const k of keyLineage(anchor.response_ref.access_key_h, store)) lineage.add(k);
  }
  const from = Date.parse(anchor.time);
  const to = from + c.within_minutes * 60_000;
  const calls = FAMILIES.flatMap((f) => store.byFamily.get(f) ?? [])
    .map((t) => store.events.get(t))
    .filter((e): e is EventRecord => e !== undefined)
    .sort((a, b) => Date.parse(a.time) - Date.parse(b.time) || (a.tid < b.tid ? -1 : 1))
    .filter((e) => {
      const at = Date.parse(e.time);
      const fam = familyOf(e.event_source, e.event_name);
      return (
        fam !== undefined &&
        FAMILIES.includes(fam) &&
        e.error_code === undefined &&
        judgedCall(store, e) &&
        at > from &&
        at <= to &&
        e.principal.access_key_h !== undefined &&
        lineage.has(e.principal.access_key_h)
      );
    });
  const direction = new Map(calls.map((e) => [e.tid, cutDirection(e, store)]));
  const hit = calls.find((e) => direction.get(e.tid) === "cut");
  if (hit !== undefined) {
    return confirmed([
      cite(anchor, ["time", "principal.access_key_h"]),
      cite(hit, ["event_name", "time", "principal.access_key_h"]),
    ]);
  }
  // A call by the lineage that may have cut, but whose fields do not say: the claim stays open.
  if (calls.some((e) => direction.get(e.tid) === "unresolved")) return undecidable("FIELD_ABSENT");
  if (!windowInStore(from, to, store)) return undecidable("OUTSIDE_WINDOW");
  const vouched = FAMILIES.every((f) => EVENT_FAMILIES[f].every((n) => eventNameAbsenceVouched(n, store)));
  return vouched ? rejected("NOT_FOUND") : undecidable("NOT_COVERED");
}
