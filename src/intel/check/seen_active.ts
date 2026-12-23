import type { EventRecord } from "../../model/event.js";
import type { KeyedHash, Tid } from "../../model/primitives.js";
import type { CheckResult, CodeClaimOf } from "../claims.js";
import { type EvidenceStore, judgedCall } from "../store.js";
import { cite, confirmed, eventOf, type Resolved, undecidable } from "./common.js";

// `seen_active`, code only: a credential or session of the case lineage made a successful judged call between
// `horizon − 2 h` and the horizon (a call before the install first watched, or its own deployment, is no sighting).

export const SEEN_ACTIVE_WINDOW_MS = 2 * 3_600_000;

export interface SubjectKey {
  readonly key: KeyedHash;
  readonly session: boolean;
  readonly event: EventRecord;
}

/** The credential a subject names: the AWS-issued key its held event was made with. */
export function subjectKey(ref: string, store: EvidenceStore): Resolved<SubjectKey> {
  if (!ref.startsWith("t/")) return { ok: false, result: undecidable("REF_UNRESOLVED") };
  const e = eventOf(ref as Tid, store);
  if (!e.ok) return e;
  const key = e.v.principal.access_key_h;
  if (key === undefined) return { ok: false, result: undecidable("FIELD_ABSENT") };
  const p = e.v.principal;
  const session = p.session_issuer_h !== undefined || p.type === "AssumedRole" || p.type === "FederatedUser";
  return { ok: true, v: { key, session, event: e.v } };
}

/** Every held event made with this key, oldest first. */
export function eventsByKey(key: KeyedHash, store: EvidenceStore): EventRecord[] {
  const out: EventRecord[] = [];
  for (const e of store.events.values()) if (e.principal.access_key_h === key) out.push(e);
  return out.sort((a, b) => (a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : 1));
}

export function checkSeenActive(c: CodeClaimOf<"seen_active">, store: EvidenceStore): CheckResult {
  const s = subjectKey(c.subject, store);
  if (!s.ok) return s.result;
  const horizon = Date.parse(store.horizon);
  const from = horizon - SEEN_ACTIVE_WINDOW_MS;
  const seen = eventsByKey(s.v.key, store).filter((e) => {
    const t = Date.parse(e.time);
    return e.error_code === undefined && t >= from && t <= horizon && judgedCall(store, e);
  });
  const last = seen[seen.length - 1];
  if (last === undefined) return undecidable("NOT_COVERED");
  return confirmed([cite(last, ["principal.access_key_h", "time"])]);
}
