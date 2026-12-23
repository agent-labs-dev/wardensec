import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { ControlResult, EvidenceRecord, Finding } from "../../model/index.js";
import { ACCOUNT, control, OTHER_ACCOUNT, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import {
  cmkUseEvent,
  detectorRecord,
  healthyEvidence,
  orgAccountRecord,
  organizationRecord,
  passwordPolicyRecord,
  TRAIL_OWNER_ACCOUNT,
  type TrailOpts,
  trailRecord,
  twoRegionInput,
} from "../__fixtures__/V-002.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import type { RunInfo } from "../types.js";
import { type CHECKS, ELSEWHERE_TITLES, V002 } from "./V-002.js";

// One trail read in every Region of a scan: DescribeTrails with shadow trails lists it once per Region, and each Region's
// GetTrailStatus is that Region's own. The rule judges the trail once and reads the copies as coverage and delivery.

type Source = RunInfo["cloudtrail_source"];

function run(input: Partial<Input>, source: Source = "auto"): Finding[] {
  const ctx0 = buildRuleCtx(RuleCtxInput.parse(twoRegionInput(input)));
  const ctx = { ...ctx0, run: { ...ctx0.run, cloudtrail_source: source } };
  const out = runEngine([V002], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  const findings = calibrateAll(out.findings, new Map(), ["core"]).findings;
  for (const f of findings) expect(V002.fingerprint(f)).toBe(f.fingerprint);
  return findings;
}

const by = (findings: readonly Finding[], check: keyof typeof CHECKS): Finding[] =>
  findings.filter((f) => f.facts.check === check);
const trailChecks = (findings: readonly Finding[]): string[] =>
  findings
    .map((f) => String(f.facts.check))
    .filter((c) => c.startsWith("trail_"))
    .sort();

// A member account: its only trail is the organization trail the management account owns, seen as a shadow in both
// Regions; no CloudWatch Logs group is visible from here. The home Region delivered 5 minutes ago, the other Region's
// last delivery is 430 minutes old (an idle Region), with no error.
function memberTrail(region: string, opts: TrailOpts = {}): EvidenceRecord {
  return trailRecord("org-trail", {
    region,
    home_region: REGION,
    owner_account: TRAIL_OWNER_ACCOUNT,
    bucket_h: null,
    cmk_h: null,
    ...opts,
  });
}

function memberEstate(home: TrailOpts = {}, other: TrailOpts = { delivered_minutes_ago: 430 }): EvidenceRecord[] {
  return [
    memberTrail(REGION, home),
    memberTrail(REGION2, other),
    detectorRecord(),
    detectorRecord({ region: REGION2 }),
    organizationRecord(),
    orgAccountRecord(ACCOUNT),
    orgAccountRecord(OTHER_ACCOUNT),
    passwordPolicyRecord(),
  ];
}

// The account's own multi-region trail, home in REGION, its replication in REGION2.
function ownEstate(home: TrailOpts, other: TrailOpts): EvidenceRecord[] {
  const [, ...rest] = healthyEvidence();
  return [
    trailRecord("org-trail", { log_group: true, cwlogs_delivered_minutes_ago: 3, ...home }),
    trailRecord("org-trail", {
      region: REGION2,
      home_region: REGION,
      log_group: true,
      cwlogs_delivered_minutes_ago: 3,
      ...other,
    }),
    ...rest,
    detectorRecord({ region: REGION2 }),
  ];
}

describe("V-002 judges a trail read in many Regions once", () => {
  it("an account under an organization trail: no stale-delivery or CloudWatch Logs Critical, one statement", () => {
    const findings = run({ evidence: memberEstate(), events: [cmkUseEvent()] });
    expect(by(findings, "trail_delivery")).toEqual([]);
    expect(by(findings, "trail_cwlogs")).toEqual([]);
    expect(by(findings, "trail_logging")).toEqual([]);
    expect(by(findings, "trail_coverage")).toEqual([]);
    expect(trailChecks(findings)).toEqual(["trail_cwlogs_unobserved"]);
    const [cw] = by(findings, "trail_cwlogs_unobserved");
    expect(cw).toMatchObject({
      state: "UNOBSERVED",
      region: REGION,
      severity: { floor: "info", assigned: "info" },
      facts: { owner_account: TRAIL_OWNER_ACCOUNT, unobserved_collector: "cloudtrail-posture" },
    });
    expect(cw?.title).toBe(ELSEWHERE_TITLES.trail_cwlogs_unobserved);
    expect(cw?.coverage_note).toBe(
      `This organization trail belongs to account ${TRAIL_OWNER_ACCOUNT}. Its delivery to CloudWatch Logs is configured in that account and is not visible from this one.`,
    );
    expect(findings.filter((f) => f.severity.assigned === "critical")).toEqual([]);
  });

  it("an idle Region is context on the trail, never a finding; the home Region stale is", () => {
    const stale = run({ evidence: memberEstate({ delivered_minutes_ago: 95 }), events: [cmkUseEvent()] });
    const [delivery, ...more] = by(stale, "trail_delivery");
    expect(more).toEqual([]);
    expect(delivery).toMatchObject({
      region: REGION,
      facts: { delivery_lag_minutes: 95, delivered: true, quiet_regions: 1 },
    });
  });

  it("a Region that recorded a delivery error or a failed last attempt is a finding on the trail's one subject", () => {
    for (const fault of [{ delivery_error: true }, { attempt_failed: true }]) {
      const findings = run({
        evidence: memberEstate({}, { delivered_minutes_ago: 430, ...fault }),
        events: [cmkUseEvent()],
      });
      const [delivery, ...more] = by(findings, "trail_delivery");
      expect(more).toEqual([]);
      expect(delivery).toMatchObject({
        region: REGION,
        facts: { delivery_lag_minutes: 430, fault_regions: 1 },
      });
      expect(delivery?.evidence.map((c) => c.ref)).toContain(memberEstate()[1]?.eid);
    }
    // A fault on a Region that is delivering is not staleness.
    const fresh = run({
      evidence: memberEstate({}, { delivered_minutes_ago: 5, delivery_error: true }),
      events: [cmkUseEvent()],
    });
    expect(by(fresh, "trail_delivery")).toEqual([]);
  });

  it("keeps the own trail's true findings once, keyed as the home record alone keyed them", () => {
    const homeOnly = (home: TrailOpts) => {
      const [first, ...rest] = ownEstate(home, {});
      return [first as EvidenceRecord, ...rest.filter((r) => r.kind !== "cloudtrail.trail")];
    };
    // Stopped logging.
    const stopped = run({ evidence: ownEstate({ logging: false }, { logging: false }), events: [cmkUseEvent()] });
    expect(by(stopped, "trail_logging")).toHaveLength(1);
    expect(by(stopped, "trail_logging")[0]?.fingerprint).toBe(
      by(run({ evidence: homeOnly({ logging: false }), events: [cmkUseEvent()] }), "trail_logging")[0]?.fingerprint,
    );
    // The home Region stale, the replication Region idle.
    const stale = run({
      evidence: ownEstate({ delivered_minutes_ago: 120 }, { delivered_minutes_ago: 400 }),
      events: [cmkUseEvent()],
    });
    expect(by(stale, "trail_delivery")).toHaveLength(1);
    expect(by(stale, "trail_delivery")[0]).toMatchObject({
      region: REGION,
      fingerprint: by(
        run({ evidence: homeOnly({ delivered_minutes_ago: 120 }), events: [cmkUseEvent()] }),
        "trail_delivery",
      )[0]?.fingerprint,
      facts: { delivery_lag_minutes: 120, delivered: true },
    });
    // Own CloudWatch Logs delivery stale: one finding, from the home record.
    const cw = run({
      evidence: ownEstate({ cwlogs_delivered_minutes_ago: 95 }, { cwlogs_delivered_minutes_ago: 95 }),
      events: [cmkUseEvent()],
    });
    expect(by(cw, "trail_cwlogs")).toHaveLength(1);
    expect(by(cw, "trail_cwlogs")[0]).toMatchObject({
      region: REGION,
      facts: { log_group: true, cwlogs_lag_minutes: 95 },
    });
    // An own trail without a log group has one streaming configuration finding.
    const none = run({ evidence: ownEstate({ log_group: false }, { log_group: false }), events: [cmkUseEvent()] });
    expect(by(none, "trail_cwlogs")).toHaveLength(1);
    expect(by(none, "trail_cwlogs")[0]?.severity.assigned).toBe("medium");
    // An own trail with a delivery error where it is stale.
    const fault = run({
      evidence: ownEstate({}, { delivered_minutes_ago: 300, delivery_error: true }),
      events: [cmkUseEvent()],
    });
    expect(by(fault, "trail_delivery")).toHaveLength(1);
    // A clean own trail with an idle replication Region raises nothing.
    expect(run({ evidence: ownEstate({}, { delivered_minutes_ago: 400 }), events: [cmkUseEvent()] })).toEqual([]);
  });

  it("an account with no trail at all keeps its Critical", () => {
    const evidence = [organizationRecord(), orgAccountRecord(ACCOUNT), passwordPolicyRecord(), detectorRecord()];
    const findings = run({ evidence: [...evidence, detectorRecord({ region: REGION2 })], events: [cmkUseEvent()] });
    expect(by(findings, "trail_coverage")).toHaveLength(1);
    expect(by(findings, "trail_coverage")[0]?.severity.assigned).toBe("critical");
  });

  it("GuardDuty absence is blocked only where the delivery control failed, and decided where it did not", () => {
    const evidence = memberEstate().filter((r) => !(r.kind === "guardduty.detector" && r.source.region === REGION2));
    const controls = (c9: ControlResult["status"]): ControlResult[] => [
      control("C6", "NA"),
      control("C9", "PASS", { account: ACCOUNT, region: REGION }),
      control("C9", c9, { account: ACCOUNT, region: REGION2 }),
    ];
    // The collector before this change: an idle Region's failed delivery control held the GuardDuty read back.
    const held = run({ evidence, controls: controls("FAIL"), events: [cmkUseEvent()] });
    expect(by(held, "gd_detector_unobserved")).toMatchObject([
      { region: REGION2, coverage_note: "absence claim blocked: control C9 FAIL" },
    ]);
    // Now: an idle Region is NA, and the guardduty read OK there decides.
    const decided = run({ evidence, controls: controls("NA"), events: [cmkUseEvent()] });
    expect(by(decided, "gd_detector_unobserved")).toEqual([]);
    expect(by(decided, "gd_detector_absent")).toMatchObject([
      { facts: { absence_based: true, absent_region_1: REGION2 } },
    ]);
  });
});

// What was not read is said to be not read: a trail whose home Region this scan did not judge is UNOBSERVED, never
// clean, and a trail whose owning account is in scope but unread is said so there.
describe("V-002 says when a trail's home Region or owning account went unread", () => {
  const ELSEWHERE = "eu-west-1";
  // The grade the rule gives an unread input of the same trail: its event selectors.
  const unreadInput = () =>
    by(
      run({ evidence: memberEstate({ selectors: "absent" }), events: [cmkUseEvent()] }),
      "trail_selectors_unobserved",
    )[0]?.severity.assigned;

  it("a home Region outside the scan's Regions: delivery UNOBSERVED at the trail's floor, naming it", () => {
    const evidence = memberEstate(
      { home_region: ELSEWHERE, delivered_minutes_ago: 430 },
      {
        home_region: ELSEWHERE,
        delivered_minutes_ago: 430,
      },
    );
    const findings = run({ evidence, events: [cmkUseEvent()] });
    expect(by(findings, "trail_delivery")).toEqual([]);
    const [unobserved, ...more] = by(findings, "trail_delivery_unobserved");
    expect(more).toEqual([]);
    expect(unobserved).toMatchObject({
      state: "UNOBSERVED",
      title: "CloudTrail delivery unobserved",
      severity: { floor: "high", assigned: unreadInput() },
      facts: {
        home_region: ELSEWHERE,
        home_read: "outside_scan",
        quiet_regions: 2,
        unobserved_collector: "cloudtrail-posture",
      },
      coverage_note: `This trail has its home in ${ELSEWHERE}, outside the Regions this scan reads, and its delivery is judged only there.`,
    });
    // No claim that anything is stale or missing: what is graded is only what was not read.
    expect(findings.filter((f) => f.severity.assigned === "critical" && f.state !== "UNOBSERVED")).toEqual([]);
  });

  it("a home Region scanned only in another account is still outside this trail's scan", () => {
    const evidence = memberEstate(
      { home_region: ELSEWHERE, delivered_minutes_ago: 430 },
      { home_region: ELSEWHERE, delivered_minutes_ago: 430 },
    );
    const receipts = [
      ...(twoRegionInput().receipts ?? []),
      receipt("cloudtrail-posture", { account: OTHER_ACCOUNT, region: ELSEWHERE }),
    ];
    const findings = run({ evidence, events: [cmkUseEvent()], receipts });
    expect(by(findings, "trail_delivery_unobserved")).toMatchObject([
      {
        facts: { home_region: ELSEWHERE, home_read: "outside_scan" },
        coverage_note: `This trail has its home in ${ELSEWHERE}, outside the Regions this scan reads, and its delivery is judged only there.`,
      },
    ]);
  });

  it("a home Region read but the trail's status there unanswered: delivery UNOBSERVED, saying so", () => {
    const findings = run({ evidence: memberEstate({ status_read: false }), events: [cmkUseEvent()] });
    expect(by(findings, "trail_delivery")).toEqual([]);
    expect(by(findings, "trail_delivery_unobserved")).toMatchObject([
      {
        state: "UNOBSERVED",
        region: REGION2,
        severity: { floor: "high", assigned: unreadInput() },
        facts: { home_region: REGION, home_read: "unread", quiet_regions: 1 },
        coverage_note: `The status of this trail could not be read in its home Region ${REGION}, where its delivery is judged.`,
      },
    ]);
  });

  it("a fault recorded elsewhere is still a finding, not unobserved, when the home Region went unread", () => {
    const findings = run({
      evidence: memberEstate({ status_read: false }, { delivered_minutes_ago: 430, delivery_error: true }),
      events: [cmkUseEvent()],
    });
    expect(by(findings, "trail_delivery")).toHaveLength(1);
    expect(by(findings, "trail_delivery_unobserved")).toEqual([]);
  });

  // The management account owns the organization trail and is in this scan; its own GetTrailStatus did not answer,
  // while the member's copies were read.
  const ownerInScope = (ownerReceipt: "PARTIAL" | "FAILED") => {
    const ownerCopy = trailRecord("org-trail", {
      account: TRAIL_OWNER_ACCOUNT,
      region: REGION,
      owner_account: TRAIL_OWNER_ACCOUNT,
      bucket_h: null,
      cmk_h: null,
      status_read: false,
    });
    return {
      evidence: [...memberEstate(), ...(ownerReceipt === "PARTIAL" ? [ownerCopy] : [])],
      events: [cmkUseEvent()],
      receipts: [
        ...(twoRegionInput().receipts ?? []),
        receipt("cloudtrail-posture", { account: TRAIL_OWNER_ACCOUNT, status: ownerReceipt }),
      ],
      regions_by_account: { [ACCOUNT]: [REGION, REGION2], [TRAIL_OWNER_ACCOUNT]: [REGION] },
    };
  };

  it("an owning account in scope whose trail status went unread gets the unobserved statement; the member none", () => {
    const findings = run(ownerInScope("PARTIAL"));
    const cw = by(findings, "trail_cwlogs_unobserved");
    expect(cw).toMatchObject([
      {
        account: TRAIL_OWNER_ACCOUNT,
        state: "UNOBSERVED",
        title: "Trail CloudWatch Logs delivery decision unobserved",
        severity: { floor: "high", assigned: unreadInput() },
        facts: { owner_account: TRAIL_OWNER_ACCOUNT, unobserved_collector: "cloudtrail-posture" },
        coverage_note:
          "The status of this trail could not be read in its own account, so its delivery to CloudWatch Logs is undecided.",
      },
    ]);
    expect(findings.filter((f) => f.title === ELSEWHERE_TITLES.trail_cwlogs_unobserved)).toEqual([]);
    // The member read the trail at home, fresh: its delivery is judged, and nothing else is said about it.
    expect(by(findings, "trail_delivery_unobserved")).toEqual([]);
    expect(by(findings, "trail_delivery")).toEqual([]);
  });

  it("an owning account in scope that listed no trail at all: the member is told so, not that it is judged there", () => {
    const findings = run(ownerInScope("FAILED"));
    const [cw, ...more] = by(findings, "trail_cwlogs_unobserved");
    expect(more).toEqual([]);
    expect(cw).toMatchObject({ account: ACCOUNT, severity: { assigned: "info" } });
    expect(cw?.title).toBe(ELSEWHERE_TITLES.trail_cwlogs_unobserved);
    expect(cw?.coverage_note).toBe(
      `This organization trail belongs to account ${TRAIL_OWNER_ACCOUNT}, which is in this scan but whose trails were not read this run. Its delivery to CloudWatch Logs is configured there.`,
    );
  });
});
