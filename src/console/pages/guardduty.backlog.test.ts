import { expect, it } from "vitest";
import { guardDutyHeldOutOfCases, heldBack } from "../../intel/cases.js";
import { buildEvidenceStore } from "../../intel/store.js";
import type { Finding, IsoDateTime } from "../../model/index.js";
import { ACCOUNT, NOW, RUN_ID } from "../../rules/__fixtures__/estate.js";
import type { EvidenceView } from "../../rules/evidence-view.js";
import { GUARD_DUTY_WORDS as GW } from "../words/guardduty.js";
import { guardDutyDetail } from "./guardduty.js";

const view = (facts: Record<string, string>): EvidenceView => ({
  scope: null,
  facts: Object.entries({
    check: "GD_SEVERE",
    native_provider: "guardduty",
    native_open: "true",
    gd_severity: "8",
    ...facts,
  }).map(([field, value]) => ({ field, value })),
  records: [],
  notes: [],
  sessions: [],
});

const gdFinding = (facts: Record<string, string | boolean | number>): Finding =>
  ({
    finding_id: "f-0001",
    fingerprint: "a".repeat(64),
    rule_id: "V-019",
    rule_version: "1.0",
    title: "GuardDuty severe finding open",
    mode: "state",
    pack: "core",
    severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
    state: "NEW",
    first_seen: NOW,
    last_seen: NOW,
    age_days: 0,
    account: ACCOUNT,
    resources: [],
    evidence: [],
    facts: { check: "GD_SEVERE", native_provider: "guardduty", native_open: true, gd_severity: 8, ...facts },
    attack: { attck: [], sources: [] },
    exposure: { internet: false, external_principal: false },
    remediation_template: "R-11",
  }) as unknown as Finding;

const emptyStore = () =>
  buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: NOW,
    horizon: NOW,
    evidence: [],
    events: [],
    findings: [],
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
    watching_since: "2026-01-01T00:00:00.000Z" as IsoDateTime,
    deployment: [],
  });

it("agrees with case seeding: post-install backlog still opens a case, while before-install and unknown-time activity do not", () => {
  const store = emptyStore();

  // Scenario 1: older than the read window (native_backlog) but activity was after watching began -> NOT held out of cases.
  const backlogAfterInstall = { native_backlog: true, native_activity_unknown: false };
  expect(guardDutyHeldOutOfCases({ check: "GD_SEVERE", ...backlogAfterInstall })).toBeNull();
  expect(heldBack(gdFinding(backlogAfterInstall), store)).toBe(false);
  const backlogHtml = guardDutyDetail(view({ native_backlog: "true", native_activity_unknown: "false" }), false);
  expect(backlogHtml).toContain("Backlog");
  expect(backlogHtml).not.toContain("opens no case");
  expect(backlogHtml).not.toContain(GW.before_install_review);
  expect(backlogHtml).not.toContain(GW.activity_unknown_review);

  // Scenario 2: activity ended before watching began (before_install) -> held out of cases, gets before-install review guidance.
  const beforeInstall = { before_install: true, native_activity_unknown: false };
  expect(guardDutyHeldOutOfCases({ check: "GD_SEVERE", ...beforeInstall })).toBe("before_install");
  expect(heldBack(gdFinding(beforeInstall), store)).toBe(true);
  const beforeHtml = guardDutyDetail(view({ before_install: "true", native_activity_unknown: "false" }), false);
  expect(beforeHtml).toContain(GW.before_install_review);
  expect(beforeHtml).toContain("Provider severity</dt><dd>8");

  // Scenario 3: GuardDuty gave no activity time (native_activity_unknown) -> held out of cases, gets unknown-time guidance.
  const unknownTime = { native_activity_unknown: true };
  expect(guardDutyHeldOutOfCases({ check: "GD_SEVERE", ...unknownTime })).toBe("activity_unknown");
  expect(heldBack(gdFinding(unknownTime), store)).toBe(true);
  const unknownHtml = guardDutyDetail(view({ native_activity_unknown: "true" }), false);
  expect(unknownHtml).toContain(GW.activity_unknown_review);

  // Archived record gets neither no-case review guidance.
  const archivedHtml = guardDutyDetail(view({ before_install: "true", native_open: "false" }), false);
  expect(archivedHtml).not.toContain(GW.before_install_review);
  expect(archivedHtml).not.toContain(GW.activity_unknown_review);
});
