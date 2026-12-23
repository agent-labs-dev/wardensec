import type { EventRecord } from "../../model/event.js";
import type { KeyedHash, Tid } from "../../model/primitives.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import { type EvidenceStore, judgedCall } from "../store.js";
import { cite, confirmed, eventOf, principalOf, type Resolved, rejected, undecidable } from "./common.js";

// `minted`: a successful judged CreateAccessKey, AssumeRole, GetFederationToken or GetSessionToken by the parent whose
// response key is the child. A mint made before the install watched, or by its own deployment, links nothing.

export const MINT_NAMES: ReadonlySet<string> = new Set([
  "CreateAccessKey",
  "AssumeRole",
  "GetFederationToken",
  "GetSessionToken",
]);

function childKey(ref: string, store: EvidenceStore): Resolved<{ key: KeyedHash; use?: EventRecord }> {
  if (!ref.startsWith("t/")) return { ok: false, result: undecidable("REF_UNRESOLVED") };
  const e = eventOf(ref as Tid, store);
  if (!e.ok) return e;
  const key = e.v.principal.access_key_h;
  if (key === undefined) return { ok: false, result: undecidable("FIELD_ABSENT") };
  return { ok: true, v: { key, use: e.v } };
}

export function checkMinted(c: ClaimOf<"minted">, store: EvidenceStore): CheckResult {
  const parent = principalOf(c.parent, store);
  if (!parent.ok) return parent.result;
  const child = childKey(c.child, store);
  if (!child.ok) return child.result;
  const { key, use } = child.v;
  const mints: EventRecord[] = [];
  for (const name of [...MINT_NAMES].sort()) {
    for (const t of store.byEventName.get(name) ?? []) {
      const e = store.events.get(t);
      if (e === undefined || e.error_code !== undefined || e.response_ref?.access_key_h !== key) continue;
      if (judgedCall(store, e)) mints.push(e);
    }
  }
  mints.sort((a, b) => (a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : 1));
  const fields = ["event_name", "principal.arn_h", "response_ref.access_key_h"];
  const own = mints.find((e) => e.principal.arn_h === parent.v);
  if (own !== undefined) {
    const cites = [cite(own, fields)];
    if (use !== undefined && use.tid !== own.tid) cites.push(cite(use, ["principal.access_key_h"]));
    return confirmed(cites);
  }
  const other = mints[0];
  if (other !== undefined) return rejected("MISMATCH", [cite(other, fields)]);
  return undecidable("NOT_COVERED");
}
