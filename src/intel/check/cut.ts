import type { EventKey, EventRecord } from "../../model/event.js";
import { EVENT_FAMILY_KEYS, eventKey } from "../../model/event.js";
import { type CutDirection, REQUEST_READERS } from "../../normalise/direction.js";
import type { EvidenceStore } from "../store.js";

// Which way a tamper or alert-cut call moved what records or alerts (normalise/direction.ts says what each verdict
// means). Most names are read from the call's own request fields; a bucket's lifecycle or policy and Config's recorder
// are read with what the store already holds of the state before the call. A claim that logging or alerting was cut is
// confirmed only by a `cut` call; an `unresolved` one leaves it open and a `not_cut` one is no evidence of a cut at all.
export type { CutDirection };

type CutStore = Pick<EvidenceStore, "events" | "evidence" | "byKind" | "byEventName" | "findings">;
type Reader = (e: EventRecord, store: CutStore) => CutDirection;

const bool = (e: EventRecord, k: string): boolean | undefined => {
  const v = e.request[k];
  return typeof v === "boolean" ? v : undefined;
};
const num = (e: EventRecord, k: string): number | undefined => {
  const v = e.request[k];
  return typeof v === "number" ? v : undefined;
};
const str = (e: EventRecord, k: string): string | undefined => {
  const v = e.request[k];
  return typeof v === "string" ? v : undefined;
};

// Whether V-002's tamper row on this call resolved its bucket as the trail's.
function onTrailBucket(e: EventRecord, store: CutStore): boolean {
  for (const f of store.findings.values()) {
    if (f.rule_id !== "V-002" || f.facts.keyed_by !== "event" || f.facts.target !== "trail_bucket") continue;
    if (f.evidence.some((c) => c.ref === e.tid)) return true;
  }
  return false;
}

// A bucket's lifecycle or policy: a cut of logging only where the bucket is the trail's. An expiry or a policy removed
// elsewhere destroys or opens data (the impact rules' business) but cuts no record, and where the bucket was not
// resolved the call cannot say which it was. A lifecycle rule that expires nothing deletes nothing.
const bucketWrite: Reader = (e, store) => {
  const destroys =
    e.event_name === "DeleteBucketPolicy" ||
    (num(e, "lifecycle.expirations") ?? 0) > 0 ||
    (num(e, "lifecycle.noncurrentExpirations") ?? 0) > 0 ||
    num(e, "lifecycle.expirationDays") !== undefined;
  if (!destroys) return num(e, "lifecycle.rules") === undefined ? "unresolved" : "not_cut";
  return onTrailBucket(e, store) ? "cut" : "unresolved";
};

// Config's recorder written; only allSupported, the exclusion count and the strategy are carried. Recording less cuts
// only where the store knows a recorder in that scope before the call. Recording everything is no cut only where none
// is known (the account's first): a rewrite may drop the global types, the frequency or the role, which are not carried.
function recorderNarrows(e: EventRecord): boolean {
  const useOnly = str(e, "recorder.useOnly");
  return (
    bool(e, "recorder.allSupported") === false ||
    (num(e, "recorder.excluded.count") ?? 0) > 0 ||
    (useOnly !== undefined && useOnly !== "ALL_SUPPORTED_RESOURCE_TYPES")
  );
}
function recorderExistedBefore(e: EventRecord, store: CutStore): boolean {
  const at = Date.parse(e.time);
  const read = (store.byKind.get("config.recorder") ?? []).some((id) => {
    const r = store.evidence.get(id);
    return (
      r !== undefined &&
      r.source.account === e.account &&
      r.source.region === e.region &&
      Date.parse(r.observed_at) < at
    );
  });
  if (read) return true;
  return (store.byEventName.get(e.event_name) ?? []).some((t) => {
    const p = store.events.get(t);
    return (
      p !== undefined &&
      p.event_source === e.event_source &&
      p.error_code === undefined &&
      p.account === e.account &&
      p.region === e.region &&
      Date.parse(p.time) < at
    );
  });
}
const putConfigurationRecorder: Reader = (e, store) => {
  const existed = recorderExistedBefore(e, store);
  if (recorderNarrows(e)) return existed ? "cut" : "unresolved";
  if (bool(e, "recorder.allSupported") !== true || existed) return "unresolved";
  return "not_cut";
};

// Every name of the tamper and alert_cut families, each with how its direction is read
// (src/intel/check/cut.test.ts holds the table to the families).
export const CUT_READERS: ReadonlyMap<EventKey, Reader> = new Map<EventKey, Reader>([
  ...[...REQUEST_READERS].map(([k, r]): [EventKey, Reader] => [k, (e) => r(e)]),
  [eventKey("s3.amazonaws.com", "PutBucketLifecycle"), bucketWrite],
  [eventKey("s3.amazonaws.com", "PutBucketLifecycleConfiguration"), bucketWrite],
  [eventKey("s3.amazonaws.com", "DeleteBucketPolicy"), bucketWrite],
  [eventKey("config.amazonaws.com", "PutConfigurationRecorder"), putConfigurationRecorder],
]);

// The families whose calls can confirm a cut.
export const CUT_FAMILY_KEYS: readonly EventKey[] = [...EVENT_FAMILY_KEYS.tamper, ...EVENT_FAMILY_KEYS.alert_cut];

// The direction of one call; undefined for a call of neither family, which this table does not read (an alarm-path
// call is judged by its target, never by its direction).
export function cutDirection(e: EventRecord, store: CutStore): CutDirection | undefined {
  return CUT_READERS.get(eventKey(e.event_source, e.event_name))?.(e, store);
}
