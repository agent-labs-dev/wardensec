import { describe, expect, it } from "vitest";
import { buildEvidenceStore, type EvidenceStoreInput } from "../intel/store.js";
import {
  aggregates,
  EID,
  event,
  evidence,
  finding,
  RUN_ID,
  receipt,
  T0,
  T1,
  TID,
} from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/index.js";
import { AddendumBuilder, unionStore } from "./addendum.js";

// acceptance: follow-up results enter an EvidenceAddendum with its own hash; the sealed store is untouched and checkers
// read store ∪ addendum.

const TID_NEW = "t/00000000-0000-4000-8000-00000000abcd";
const TID_NEW2 = "t/00000000-0000-4000-8000-00000000abce";

function input(): EvidenceStoreInput {
  return {
    run_id: RUN_ID,
    profile: "full",
    aws_now: T1,
    horizon: T0,
    evidence: [evidence()],
    events: [event()],
    findings: [finding()],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: { receipts: [receipt()], controls: [], regions_by_account: {}, clusters: [] },
  };
}

const fresh = (tid: string, name = "ListBuckets"): EventRecord => ({ ...event(), tid, event_name: name });

describe("evidence addendum", () => {
  it("holds only what the store lacks, and leaves the sealed store as it was", () => {
    const i = input();
    const base = buildEvidenceStore(i);
    const before = base.store_sha256;
    const b = new AddendumBuilder(base);
    expect(b.add({ events: [event(), fresh(TID_NEW)], evidence: [evidence()] })).toEqual({
      added: 1,
      conflicts: 0,
      refused: 0,
    });
    // The same id with other content is a conflict, never a replacement.
    expect(b.add({ events: [fresh(TID_NEW, "GetObject")] })).toEqual({ added: 0, conflicts: 1, refused: 0 });
    const a = b.build();
    expect(a.events.map((e) => e.tid)).toEqual([TID_NEW]);
    expect(a.evidence).toEqual([]);
    expect(base.store_sha256).toBe(before);
    const u = unionStore(i, a);
    expect(u.events.has(TID_NEW)).toBe(true);
    expect(u.events.has(TID)).toBe(true);
    expect(u.evidence.has(EID)).toBe(true);
  });

  it("has its own hash: order-free, and moved by any change of content", () => {
    const base = buildEvidenceStore(input());
    const one = new AddendumBuilder(base);
    one.add({ events: [fresh(TID_NEW), fresh(TID_NEW2)] });
    const two = new AddendumBuilder(base);
    two.add({ events: [fresh(TID_NEW2)] });
    two.add({ events: [fresh(TID_NEW)] });
    expect(one.build().sha256).toBe(two.build().sha256);
    const three = new AddendumBuilder(base);
    three.add({ events: [fresh(TID_NEW), fresh(TID_NEW2, "GetObject")] });
    expect(three.build().sha256).not.toBe(one.build().sha256);
    expect(new AddendumBuilder(base).build().sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("refuses a record that does not parse as the collectors' own", () => {
    const b = new AddendumBuilder(buildEvidenceStore(input()));
    const bad = { ...fresh(TID_NEW), tid: "t/not-a-uuid" } as EventRecord;
    expect(b.add({ events: [bad] })).toEqual({ added: 0, conflicts: 0, refused: 1 });
    expect(b.build().events).toEqual([]);
  });
});
