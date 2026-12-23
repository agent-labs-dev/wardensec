import type { EventRecord } from "../../model/event.js";
import type { FieldPath, KeyedHash, Tid } from "../../model/primitives.js";
import { citeEvent } from "../../rules/build.js";
import type { CheckReason, CheckResult } from "../claims.js";
import { FQ_LIMITS } from "../fq/types.js";
import type { EvidenceStore } from "../store.js";

// What every checker shares: result builders, reference resolution against the store, and when the event reads vouch
// for an absence.

// The case the claim is checked for: every reference the claim carries must be in its closure.
export interface CheckContext {
  readonly closure: readonly string[];
}

const HOUR_MS = 3_600_000;
const EVENTS_COLLECTOR = "cloudtrail-events";

export function confirmed(cites: CheckResult["cites"]): CheckResult {
  return { status: "confirmed", cites };
}

export function rejected(reason: CheckReason, cites: CheckResult["cites"] = []): CheckResult {
  return { status: "rejected", reason, cites };
}

export function undecidable(reason: CheckReason): CheckResult {
  return { status: "undecidable", reason, cites: [] };
}

export function cite(e: EventRecord, fields: FieldPath[]): CheckResult["cites"][number] {
  return citeEvent(e, fields);
}

export type Resolved<T> = { readonly ok: true; readonly v: T } | { readonly ok: false; readonly result: CheckResult };

const unresolved = { ok: false, result: undecidable("REF_UNRESOLVED") } as const;

export function eventOf(tid: Tid, store: EvidenceStore): Resolved<EventRecord> {
  const e = store.events.get(tid);
  return e === undefined ? unresolved : { ok: true, v: e };
}

// A principal: a user- handle the store resolves to one identity, or the principal of a held event.
export function principalOf(ref: string, store: EvidenceStore): Resolved<KeyedHash> {
  if (ref.startsWith("t/")) {
    const e = eventOf(ref as Tid, store);
    return e.ok ? { ok: true, v: e.v.principal.arn_h } : e;
  }
  const k = store.handles.get(ref);
  return k === undefined ? unresolved : { ok: true, v: k };
}

// A resource: a res- handle the store resolves, or the stable id of held evidence.
export function resourceOf(ref: string, store: EvidenceStore): Resolved<KeyedHash> {
  const k = ref.startsWith("e/") ? store.evidence.get(ref)?.resource.stable_id_h : store.handles.get(ref);
  return k === undefined ? unresolved : { ok: true, v: k };
}

export function hourOf(iso: string): string {
  return iso.slice(0, 13);
}

function hourStart(bucket: string): number {
  return Date.parse(`${bucket}:00:00Z`);
}

// An hour the event reads can speak for: complete before the horizon and inside the FQ window.
export function hourInWindow(bucket: string, store: EvidenceStore): boolean {
  const start = hourStart(bucket);
  const horizon = Date.parse(store.horizon);
  if (Number.isNaN(start)) return false;
  return start + HOUR_MS <= horizon && start >= horizon - FQ_LIMITS.window_days * 24 * HOUR_MS;
}

/**
 * Whether an absence of events means anything: every enabled region of every account in the run has an event read, and
 * every event read settled OK, drained its pages and declared no gap.
 */
export function eventAbsenceVouched(store: EvidenceStore): boolean {
  const reads = store.coverage.receipts.filter((r) => r.collector === EVENTS_COLLECTOR);
  if (reads.length === 0) return false;
  const clean = reads.every(
    (r) => r.status === "OK" && r.next_token_exhausted && (r.declared === undefined || r.declared.length === 0),
  );
  if (!clean) return false;
  const accounts = Object.entries(store.coverage.regions_by_account);
  if (accounts.length === 0) return false;
  return accounts.every(([account, regions]) =>
    regions.every((region) => reads.some((r) => r.account === account && r.region === region)),
  );
}

/**
 * Whether the absence of one event name means anything (3.11: undecidable unless the claim's exact names are covered):
 * the event reads vouch as above, and in every enabled region of every account a family that lists the name was looked
 * up and that name drained.
 */
export function eventNameAbsenceVouched(name: string, store: EvidenceStore): boolean {
  if (!eventAbsenceVouched(store)) return false;
  const read = store.coverage.event_families;
  if (read === undefined) return false;
  return Object.entries(store.coverage.regions_by_account).every(([account, regions]) =>
    regions.every((region) =>
      read.some(
        (r) =>
          r.account === account &&
          r.region === region &&
          r.families.some((f) => f.names.some((n) => n.name === name && n.exhausted)),
      ),
    ),
  );
}

// An interval the event reads can speak for: it ends at or before the horizon and starts inside the FQ window.
export function windowInStore(fromMs: number, toMs: number, store: EvidenceStore): boolean {
  const horizon = Date.parse(store.horizon);
  return toMs <= horizon && fromMs >= horizon - FQ_LIMITS.window_days * 24 * HOUR_MS;
}

// A successful call made with an AWS-issued key: what a baseline learns from and what counts as a use.
export function authenticatedSuccess(e: EventRecord): boolean {
  return e.error_code === undefined && e.principal.access_key_h !== undefined;
}

// The store's events in its own order (time, then tid), by one principal.
export function eventsBy(principal: KeyedHash, store: EvidenceStore): EventRecord[] {
  return (store.byPrincipal.get(principal) ?? [])
    .map((t) => store.events.get(t))
    .filter((e): e is EventRecord => e !== undefined);
}
