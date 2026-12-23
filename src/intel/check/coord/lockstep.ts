import type { EventRecord, KeyedHash, Tid } from "../../../model/index.js";
import type { CheckResult, ClaimOf } from "../../claims.js";
import { type EvidenceStore, judgedCall } from "../../store.js";
import { cite, confirmed, rejected, undecidable } from "../common.js";
import { callsOf } from "./pace.js";

// `lockstep(set)`: at least 3 distinct actors made calls of the same name within 2 seconds of one
// another at least 5 times. A coordination claim: what it joins is only ever `linked`, never lineage, and it
// never feeds the response.

export const LOCKSTEP = Object.freeze({
  actors_min: 3,
  actors_max: 16,
  within_ms: 2_000,
  times_min: 5,
  // The work bound: proposing partners looks at no more than `window_max` store events around one
  // anchor call and `visits_max` in all. Lockstep is never rejected and only ever links, so a cut costs at most a
  // linked proposal, never a lineage edge.
  window_max: 64,
  visits_max: 200_000,
});

/** What makes two references one actor: the AWS-issued key a held event was made with, else the principal. */
export function identityOf(ref: string, store: EvidenceStore): KeyedHash | undefined {
  if (ref.startsWith("t/")) {
    const e = store.events.get(ref as Tid);
    return e?.principal.access_key_h ?? e?.principal.arn_h;
  }
  return store.handles.get(ref);
}

const ms = (e: EventRecord): number => Date.parse(e.time);

/**
 * The moments at which every member made a call of the anchor's name within LOCKSTEP.within_ms of the anchor's call,
 * each member call used once, in anchor order.
 */
export function lockstepMoments(members: readonly (readonly EventRecord[])[]): EventRecord[][] {
  const [first, ...others] = members;
  if (first === undefined) return [];
  const anchor = timeOrdered(first);
  // Each member's calls of one name in time order, with a pointer to the earliest one not yet used and not already too
  // old for the current anchor call.
  const byName = others.map((calls) => {
    const m = new Map<string, { list: EventRecord[]; next: number }>();
    for (const e of timeOrdered(calls)) {
      const slot = m.get(e.event_name) ?? { list: [], next: 0 };
      slot.list.push(e);
      m.set(e.event_name, slot);
    }
    return m;
  });
  const moments: EventRecord[][] = [];
  for (const a of anchor) {
    const t = ms(a);
    const slots: { list: EventRecord[]; next: number }[] = [];
    for (let k = 0; k < others.length; k++) {
      const slot = byName[k]?.get(a.event_name);
      if (slot === undefined) break;
      while (slot.next < slot.list.length && ms(slot.list[slot.next] as EventRecord) < t - LOCKSTEP.within_ms) {
        slot.next++;
      }
      const hit = slot.list[slot.next];
      if (hit === undefined || ms(hit) > t + LOCKSTEP.within_ms) break;
      slots.push(slot);
    }
    if (slots.length !== others.length) continue;
    const picks = slots.map((slot) => slot.list[slot.next++] as EventRecord);
    moments.push([a, ...picks]);
  }
  return moments;
}

function timeOrdered(calls: readonly EventRecord[]): EventRecord[] {
  return [...calls].sort((x, y) => ms(x) - ms(y) || (x.tid < y.tid ? -1 : x.tid > y.tid ? 1 : 0));
}

export function checkLockstep(c: ClaimOf<"lockstep">, store: EvidenceStore): CheckResult {
  const ids = new Set<KeyedHash>();
  const members: EventRecord[][] = [];
  for (const ref of c.set) {
    const id = identityOf(ref, store);
    const calls = callsOf(ref, store);
    if (id === undefined || !calls.ok) return undecidable("REF_UNRESOLVED");
    if (ids.has(id)) return rejected("MISMATCH");
    ids.add(id);
    members.push(calls.v);
  }
  const moments = lockstepMoments(members);
  if (moments.length < LOCKSTEP.times_min) return undecidable("NOT_COVERED");
  const fields = ["time", "event_name"];
  const first = moments[0] as EventRecord[];
  const last = moments[LOCKSTEP.times_min - 1] as EventRecord[];
  return confirmed([...first, ...last].map((e) => cite(e, fields)));
}

/**
 * Other principals that moved in lockstep with one actor, pairwise, at least LOCKSTEP.times_min times: one held event
 * of each, by its first matched call, in time order.
 */
export function lockstepPartners(anchorRef: string, store: EvidenceStore): Tid[] {
  const anchor = callsOf(anchorRef, store);
  const self = identityOf(anchorRef, store);
  if (!anchor.ok || self === undefined) return [];
  const own = new Set(anchor.v.map((e) => e.principal.arn_h));
  const candidates = new Map<KeyedHash, EventRecord[]>();
  let visits = 0;
  for (const a of anchor.v) {
    if (visits >= LOCKSTEP.visits_max) break;
    // The store's name index is in time order: look only within the 2 seconds around the call.
    const named = store.byEventName.get(a.event_name) ?? [];
    const at = (k: number): number => Date.parse(store.events.get(named[k] as Tid)?.time ?? "");
    let lo = 0;
    let hi = named.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (at(mid) < ms(a) - LOCKSTEP.within_ms) lo = mid + 1;
      else hi = mid;
    }
    visits += Math.ceil(Math.log2(named.length + 1));
    const end = Math.min(named.length, lo + LOCKSTEP.window_max);
    for (let k = lo; k < end && at(k) <= ms(a) + LOCKSTEP.within_ms; k++) {
      visits++;
      const e = store.events.get(named[k] as Tid);
      if (e === undefined || own.has(e.principal.arn_h) || e.principal.access_key_h === self) continue;
      // Only a judged call moves in step: history and the install's own deployment are nobody's partner.
      if (!judgedCall(store, e)) continue;
      const list = candidates.get(e.principal.arn_h) ?? [];
      list.push(e);
      candidates.set(e.principal.arn_h, list);
    }
  }
  const out: EventRecord[] = [];
  for (const calls of candidates.values()) {
    const sorted = [...new Map(calls.map((e) => [e.tid, e])).values()].sort((x, y) => ms(x) - ms(y));
    const moments = lockstepMoments([anchor.v, sorted]);
    if (moments.length >= LOCKSTEP.times_min) out.push((moments[0] as EventRecord[])[1] as EventRecord);
  }
  return out
    .sort((x, y) => ms(x) - ms(y) || (x.tid < y.tid ? -1 : 1))
    .slice(0, LOCKSTEP.actors_max - 1)
    .map((e) => e.tid);
}
