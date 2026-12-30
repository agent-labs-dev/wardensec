import { describe, expect, it } from "vitest";
import { ACCOUNT, event, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import { buildCaseSeeds, freshState, missedSeeds } from "./cases.js";
import { buildEvidenceStore } from "./store.js";

// The findings that were new to a run whose cases nobody published are only "open" to the next run, and an open finding
// seeds no case. missedSeeds seeds from exactly those, by the rules a new finding is seeded by.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();

function ev(n: number): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: T(n),
      event_name: "ListUsers",
      read_only: true,
      request: {},
      response_ref: undefined,
      resources: [],
      // Each call by its own caller, so each finding is a case of its own.
      principal: {
        ...base.principal,
        arn_h: String(1000 + n).padStart(32, "0"),
        handle: `user-${n}`,
        access_key_h: String(2000 + n).padStart(32, "0"),
      },
      src: { ...base.src, ip_h: String(3000 + n).padStart(32, "0") },
    }),
  ) as EventRecord;
}

function fnd(n: number, state: Finding["state"]): Finding {
  const fingerprint = fingerprintFor("V-004", 1, [`missed-${n}`]);
  return {
    ...finding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: "V-004",
    state,
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    first_seen: T(n),
    last_seen: T(n),
    resources: [{ handle: `user-${n}`, type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: [{ ref: tid(n), fields: ["event_name"], ahash_at_eval: "a".repeat(64) }],
    facts: {},
  } as Finding;
}

const storeOf = (findings: Finding[]) =>
  buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: [],
    events: findings.map((_, i) => ev(i + 1)),
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  });

describe("missedSeeds", () => {
  const [one, two] = [fnd(1, "PERSISTING"), fnd(2, "PERSISTING")] as const;
  const store = storeOf([one, two]);

  it("seeds a finding that was new to the unpublished run and is only open now", () => {
    expect(freshState(one)).toBe(false);
    expect(buildCaseSeeds(store, []).cases).toEqual([]);
    const seeds = missedSeeds(store, [], [one.fingerprint], []);
    expect(seeds.map((s) => s.seed_findings)).toEqual([[one.finding_id]]);
  });

  it("leaves out what a published case already holds, and what was never new", () => {
    const was = [one.fingerprint, two.fingerprint];
    expect(missedSeeds(store, [], was, was)).toEqual([]);
    expect(missedSeeds(store, [], was, [one.fingerprint]).map((s) => s.seed_findings)).toEqual([[two.finding_id]]);
    expect(missedSeeds(store, [], [], [])).toEqual([]);
  });

  it("keeps a shared credential from reclaiming a finding held by a published case", () => {
    const shared = { ...two, evidence: one.evidence };
    const sameCaller = storeOf([one, shared]);
    const was = [one.fingerprint, shared.fingerprint];
    const seeds = missedSeeds(sameCaller, [], was, [one.fingerprint]);
    expect(seeds.map((s) => s.seed_findings)).toEqual([[shared.finding_id]]);
  });

  it("does not bring back a finding that has closed since", () => {
    const closed = { ...fnd(1, "RESOLVED"), resolved_at: T(60) } as Finding;
    expect(missedSeeds(storeOf([closed]), [], [closed.fingerprint], [])).toEqual([]);
  });
});
