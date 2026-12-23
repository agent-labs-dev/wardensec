import { expect } from "vitest";
import { diffEvidence } from "../../diff/evidence.js";
import { computeLifecycle } from "../../diff/lifecycle.js";
import type { EventRecord, Finding, IsoDateTime } from "../../model/index.js";
import { PER_CALL_MAX } from "../shared/per-call.js";

// A silencing call by the same actor on the same target, made again later while the first one's finding is held
// (as the day-0 baseline, or open): the second call must be a NEW finding citing only itself, and the first keeps its
// id. `findingsOf` runs the rule over the given events and returns the findings of the check under test.
export function expectRepeatFiledNew(
  findingsOf: (events: EventRecord[]) => readonly Finding[],
  first: EventRecord,
  second: EventRecord,
  now: string,
): void {
  const empty = diffEvidence({ current: [], baseline: [], receipts: [] });
  const lifecycle = (current: readonly Finding[], baseline: readonly Finding[] | null) =>
    computeLifecycle({ now: now as IsoDateTime, current, baseline, diff: empty, receipts: [] });
  const [held] = findingsOf([first]);
  expect(held, "the first call files a finding").toBeDefined();
  const both = findingsOf([first, second]);
  expect(both).toHaveLength(2);
  for (const state of ["BASELINE", "NEW"] as const) {
    const board = lifecycle([held as Finding], null).findings.map((f) => ({ ...f, state }));
    const next = lifecycle(both, board).findings;
    const kept = next.find((f) => f.fingerprint === held?.fingerprint);
    expect(kept?.state, `the ${state} finding keeps its id`).toBe("PERSISTING");
    const filed = next.filter((f) => f.state === "NEW");
    expect(filed, `over a ${state} finding`).toHaveLength(1);
    const refs = filed[0]?.evidence.map((e) => e.ref) ?? [];
    expect(refs).toContain(second.tid);
    expect(refs).not.toContain(first.tid);
  }
}

// A scripted burst of the same call by one principal: the first PER_CALL_MAX calls are a finding each, the rest one
// finding gathering them, so the alarm is raised every time and the board stays bounded.
export function expectBurstBounded(
  findingsOf: (events: EventRecord[]) => readonly Finding[],
  calls: EventRecord[],
): void {
  const out = findingsOf(calls);
  expect(out).toHaveLength(PER_CALL_MAX + 1);
  expect(out.filter((f) => f.facts.per_call === true)).toHaveLength(PER_CALL_MAX);
  const more = out.filter((f) => f.facts.per_call_more === true);
  expect(more).toHaveLength(1);
  expect(new Set(out.map((f) => f.fingerprint)).size).toBe(out.length);
}
