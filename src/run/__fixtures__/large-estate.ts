import type { CollectorReceipt, EventRecord, EvidenceRecord } from "../../model/index.js";
import { eidFor } from "../../model/index.js";
import { compositionOf } from "../composition.js";
import type { RunArtifacts, Stage } from "../lifecycle.js";

// A large estate grown from the offline one (estate.ts): every evidence record, baseline record, event and receipt
// the offline estate's run holds when the diff step starts, repeated for `accounts` synthetic member accounts, with
// each account's events repeated `eventCopies` times. The copies are independent objects with their own eids and
// event ids, as records parsed from separate API pages would be, so the heap a step holds grows with the estate the
// way a live one does. The baseline grows by the same records and its run's receipts by the same scopes, so the
// differ reads the copies as unchanged and the lifecycle joins every one of them, as on a quiet day of a big estate.
// Nothing here names a real estate: the account ids are a fictional block, everything else is the offline estate's.

export interface LargeEstateSize {
  accounts: number;
  eventCopies: number;
}

export interface Grown {
  evidence: number;
  baseline: number;
  events: number;
  receipts: number;
}

// Zero-padded counters from 000000001000 up: the fictional shape tools/no-estate-values.test.ts declares, clear of the
// fixtures' own 000000000001-000000000012.
const FIRST_ACCOUNT = 1000;

export function syntheticAccount(i: number): string {
  return String(FIRST_ACCOUNT + i).padStart(12, "0");
}

function hex(n: number, width: number): string {
  return n.toString(16).padStart(width, "0").slice(-width);
}

function recordFor(e: EvidenceRecord, account: string): EvidenceRecord {
  const copy = structuredClone(e);
  copy.eid = eidFor(copy.kind, account, copy.source.region, e.eid);
  copy.source.account = account;
  return copy;
}

function eventFor(t: EventRecord, account: string, n: number): EventRecord {
  const copy = structuredClone(t);
  copy.tid = `t/${hex(n, 8)}-0000-4000-8000-${hex(n, 12)}`;
  copy.account = account;
  return copy;
}

// Grows the run's current evidence, events and receipts and the composition's baseline snapshot in place.
export function growEstate(a: RunArtifacts, size: LargeEstateSize): Grown {
  const c = compositionOf(a);
  const current = a.evidence;
  const baseline = c.baselineSnapshot?.evidence ?? [];
  const events = a.events;
  const receipts = a.receipts;
  // The baseline run's receipts, which say which of its scopes the differ may trust: grown with the rest, or every
  // synthetic account's baseline would read as unobserved and today's copies as new.
  const baselineReceipts = (c.baseline?.manifest?.coverage.receipts ?? []) as CollectorReceipt[];
  const n = {
    current: current.length,
    baseline: baseline.length,
    events: events.length,
    receipts: receipts.length,
    baselineReceipts: baselineReceipts.length,
  };
  let tid = 0;
  for (let i = 0; i < size.accounts; i += 1) {
    const account = syntheticAccount(i);
    for (let j = 0; j < n.current; j += 1) current.push(recordFor(current[j] as EvidenceRecord, account));
    for (let j = 0; j < n.baseline; j += 1) baseline.push(recordFor(baseline[j] as EvidenceRecord, account));
    for (let k = 0; k < size.eventCopies; k += 1) {
      for (let j = 0; j < n.events; j += 1) {
        tid += 1;
        events.push(eventFor(events[j] as EventRecord, account, tid));
      }
    }
    for (let j = 0; j < n.receipts; j += 1) {
      receipts.push({ ...structuredClone(receipts[j] as CollectorReceipt), account });
    }
    for (let j = 0; j < n.baselineReceipts; j += 1) {
      baselineReceipts.push({ ...structuredClone(baselineReceipts[j] as CollectorReceipt), account });
    }
  }
  return { evidence: current.length, baseline: baseline.length, events: events.length, receipts: receipts.length };
}

// The diff stage, entered on a grown estate: the growth happens inside the step, so the step before it records the
// offline estate's heap and the diff step records the grown one.
export function growingBeforeDiff(diff: Stage, size: LargeEstateSize, seen: (grown: Grown) => void): Stage {
  return (ctx, a) => {
    seen(growEstate(a, size));
    return diff(ctx, a);
  };
}
