import { describe, expect, it } from "vitest";
import { ACCOUNT, event, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import { beforeWatch, buildCaseSeeds } from "./cases.js";
import { buildEvidenceStore, type EvidenceStore } from "./store.js";

// History is decided once, by time, as each finding leaves its rule (rules/engine.ts historyOf): the cases read that
// fact for every rule and decide nothing from what a finding happens to cite. History seeds no case, GuardDuty's
// included.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();
const WATCH = T(0);

// One call, made twenty minutes before the watch start.
function ev(n: number): EventRecord {
  const base = event();
  return { ...base, tid: tid(n), time: T(-20), event_name: "CreateAccessEntry", read_only: false } as EventRecord;
}

function fnd(n: number, rule: string, state: Finding["state"], facts: Finding["facts"], tids = [tid(1)]): Finding {
  const base = finding();
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`seed-${n}`]);
  return {
    ...base,
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule as Finding["rule_id"],
    mode: rule.startsWith("V-019") ? "state" : "log",
    state,
    severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
    first_seen: T(60),
    last_seen: T(60),
    resources: [{ handle: "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: tids.map((ref) => ({ ref, fields: ["event_name"], ahash_at_eval: "a".repeat(64) })),
    facts,
  } as Finding;
}

function storeOf(findings: Finding[], events: EventRecord[]): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: [],
    events,
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
    watching_since: WATCH,
  });
}

const triggers = (findings: Finding[], events: EventRecord[] = [ev(1)]) =>
  buildCaseSeeds(storeOf(findings, events), []).cases.map((c) => c.trigger);

describe("history and the cases", () => {
  it("seeds no GuardDuty case from a severe finding whose last activity was before the watch start", () => {
    const before = { before_install: true, last_call_at: T(-30), gd_severity: 8 };
    expect(triggers([fnd(1, "V-019", "BASELINE", { check: "GD_SEVERE", ...before })])).toEqual([]);
    expect(triggers([fnd(2, "V-019a", "BASELINE", before)])).toEqual([]);
    // The same finding active after the watch start seeds its case, as every open severe one does.
    const after = { last_call_at: T(30), gd_severity: 8 };
    expect(triggers([fnd(1, "V-019", "BASELINE", { check: "GD_SEVERE", ...after })])).toEqual(["guardduty"]);
    expect(triggers([fnd(2, "V-019a", "BASELINE", after)])).toEqual(["guardduty"]);
  });

  it("judges a finding that cites only calls from before the watch start when an uncited call it grouped is later", () => {
    // Its rule grouped a call after the watch start that its capped citations leave out: not history.
    const judged = fnd(3, "V-012", "NEW", { last_call_at: T(45) });
    expect(beforeWatch(judged)).toBe(false);
    expect(triggers([judged])).toEqual(["new_finding"]);
    const history = fnd(3, "V-012", "NEW", { last_call_at: T(-10), before_install: true });
    expect(beforeWatch(history)).toBe(true);
    expect(triggers([history])).toEqual([]);
  });
});
