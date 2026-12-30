import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { copyFor } from "../../render/templates.js";
import { ACCOUNT, baseInput, healthyReceipts, OTHER_ACCOUNT, REGION, receipt } from "../__fixtures__/estate.js";
import { detectorRecord } from "../__fixtures__/V-002.js";
import {
  archiveCall,
  gdFinding,
  minutesAgo,
  OPERATOR_H,
  quietEstate,
  triageEstate,
  V019_FIXTURES,
} from "../__fixtures__/V-019.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V019 } from "./V-019.js";

function run(over: Partial<Input>): Finding[] {
  const out = runEngine([V019], buildRuleCtx(RuleCtxInput.parse(baseInput(over))), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}
const byCheck = (fs: readonly Finding[], check: string): Finding[] => fs.filter((f) => f.facts.check === check);

describe("V-019 GD_SEVERE", () => {
  it("one row per open finding of severity 7 or more: HIGH, CRITICAL from 9, typed fields only", () => {
    const fs = byCheck(run(triageEstate()), "GD_SEVERE");
    expect(fs).toHaveLength(2);
    const [crit, high] = [...fs].sort((a, b) => Number(b.facts.gd_severity) - Number(a.facts.gd_severity));
    expect(crit?.severity.floor).toBe("critical");
    expect(high?.severity.floor).toBe("high");
    expect(crit?.title).toBe(TITLES.GD_SEVERE);
    expect(crit?.evidence[0]?.fields).not.toContain("volatile.Service.DetectorId_h");
    expect(crit?.facts).toMatchObject({
      gd_severity: 9.2,
      gd_type: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
      gd_family: "UnauthorizedAccess",
      resource_type: "AccessKey",
      gd_count: 3,
    });
    // The title and description stay handles: no fact carries their text.
    expect(JSON.stringify(crit?.facts)).not.toContain("STR#");
  });

  it("leaves a finding below the floor and an archived one to their own checks", () => {
    expect(byCheck(run(quietEstate()), "GD_SEVERE")).toEqual([]);
  });

  it("keys the fingerprint on the GuardDuty finding, never on its counts", () => {
    const a = run({ evidence: [detectorRecord(), gdFinding("x")] })[0];
    const b = run({ evidence: [detectorRecord(), { ...gdFinding("x"), volatile: { UpdatedAt: minutesAgo(5) } }] })[0];
    expect(a?.fingerprint).toBe(b?.fingerprint);
    expect(V019.fingerprint(a as Finding)).toBe(a?.fingerprint);
  });
});

describe("V-019 GD_ARCHIVED", () => {
  it("leaves an archive unattributed without matching detector and finding evidence", () => {
    const detector = detectorRecord();
    const archived = gdFinding("archived-by-call", { archived: true });
    const call = archiveCall(minutesAgo(5));
    for (const events of [
      [],
      [{ ...call, request: { "findingIds.count": 1 } }],
      [{ ...call, request: { ...call.request, detectorId_h: "b".repeat(32) } }],
      [{ ...call, request: { ...call.request, "findingIds_h.0": "a".repeat(32) } }],
      [{ ...call, error_code: "AccessDenied" }],
    ]) {
      const [f] = run({ evidence: [detector, archived], events });
      expect(f?.title).toMatch(/archived/i);
      expect(f?.title).not.toMatch(/by hand/i);
      if (!f) throw new Error("missing archive status");
      expect(copyFor(f).what).toMatch(/unknown/);
      expect(f?.facts).toMatchObject({ archive_calls: 0, last_call_at: minutesAgo(40) });
      expect(f?.facts.principal_h).toBeUndefined();
      expect(f?.evidence.map((e) => e.ref)).not.toContain(call.tid);
    }
  });

  it.each([8, 9.5])("keeps filtered archives at severity %s quiet unless a manual call targets them", (severity) => {
    const detector = detectorRecord({ archive_filter: true });
    const archived = gdFinding("filtered", { archived: true, severity });
    const call = archiveCall(minutesAgo(20), { target: "filtered" });
    const unrelated = archiveCall(minutesAgo(5), { target: "other", principal_h: "f".repeat(32) });
    const evidence = [detector, archived];
    expect(run({ evidence, events: [] })).toEqual([]);
    expect(
      run({
        evidence,
        events: [
          unrelated,
          { ...call, request: { ...call.request, detectorId_h: "b".repeat(32) } },
          {
            ...archiveCall(minutesAgo(12), { target: "filtered" }),
            principal: { ...call.principal, type: "AWSService" },
          },
          { ...archiveCall(minutesAgo(10), { target: "filtered" }), principal: { ...call.principal, slr: true } },
        ],
      }),
    ).toEqual([]);

    const fs = run({ evidence, events: [unrelated, call] });
    expect(fs).toHaveLength(1);
    expect(fs[0]?.severity.floor).toBe(severity >= 9 ? "critical" : "high");
    expect(fs[0]?.facts).toMatchObject({
      archive_filter: true,
      archive_calls: 1,
      principal_h: OPERATOR_H,
      last_call_at: call.time,
    });
    expect(fs[0]?.evidence.map((e) => e.ref)).toEqual([archived.eid, detector.eid, call.tid]);
  });

  it("keeps unexplained archives high for inactive rules and rules on a different detector or scope", () => {
    const archived = gdFinding("unexplained", { archived: true });
    const detector = detectorRecord({ archive_filter: true });
    for (const other of [
      detectorRecord({ archive_filter: true, id: "other-detector" }),
      detectorRecord({ archive_filter: true, account: OTHER_ACCOUNT }),
      detectorRecord({ archive_filter: true, region: "us-west-2" }),
      detectorRecord({ archive_filter: true, status: "DISABLED" }),
      { ...detector, material: { ...detector.material, Filters: [{ Action: "NOOP" }] } },
      { ...detector, material: { Filters: [{ Action: "ARCHIVE" }] } },
    ]) {
      const [f] = run({ evidence: [other, archived], events: [] });
      expect(f?.severity.floor).toBe("high");
      expect(f?.facts.archive_calls).toBe(0);
      expect(f?.facts.principal_h).toBeUndefined();
    }
  });

  describe("a member account whose suppression rules live in the administrator account", () => {
    const NOTE = "The GuardDuty administrator account was not read, so its suppression rules could not be checked.";
    const archived = gdFinding("member", { archived: true });
    const member = detectorRecord();
    const admin = (over: Parameters<typeof detectorRecord>[0] = {}) =>
      detectorRecord({
        account: OTHER_ACCOUNT,
        id: "admin-detector",
        archive_filter: true,
        administrator: null,
        ...over,
      });
    const judged = (evidence: Input["evidence"], events: Input["events"] = []) =>
      byCheck(run({ evidence: [archived, ...(evidence ?? [])], events }), "GD_ARCHIVED").map((f) => [
        f.severity.floor,
        f.coverage_note,
      ]);

    it("an enabled administrator filter in the same Region explains the archive", () => {
      expect(judged([member, admin()])).toEqual([]);
    });

    it("a filter that cannot act on this member explains nothing", () => {
      expect(judged([member, admin({ status: "DISABLED" })])).toEqual([["high", undefined]]);
      expect(judged([member, admin({ archive_filter: false })])).toEqual([["high", undefined]]);
      // The filter is in another Region, so the administrator's detector here was not read.
      expect(judged([member, admin({ region: "us-west-2" })])).toEqual([["high", NOTE]]);
      expect(judged([detectorRecord({ status: "DISABLED" }), admin()])).toEqual([["high", undefined]]);
    });

    it("only an enabled relationship with another account names an administrator", () => {
      for (const administrator of [
        null,
        { account: OTHER_ACCOUNT, status: "Disabled" },
        { account: OTHER_ACCOUNT, status: "Invited" },
        { account: ACCOUNT, status: "Enabled" },
      ]) {
        expect(judged([detectorRecord({ administrator }), admin()])).toEqual([["high", undefined]]);
      }
    });

    it("an unread administrator keeps the finding and says what was not checked", () => {
      expect(judged([member])).toEqual([["high", NOTE]]);
    });

    it("a manual call on the finding is reported whatever the administrator filters", () => {
      const call = archiveCall(minutesAgo(20), { target: "member" });
      const fs = run({ evidence: [archived, member, admin()], events: [call] });
      expect(fs).toHaveLength(1);
      expect(fs[0]?.severity.floor).toBe("high");
      expect(fs[0]?.facts).toMatchObject({ archive_calls: 1, principal_h: OPERATOR_H });
      // The call stands on its own, so an unread administrator leaves nothing open.
      expect(judged([member], [call])).toEqual([["high", undefined]]);
    });
  });

  it("matches any target in an archive request and ignores later calls for other targets", () => {
    const a = gdFinding("archived-by-call", { archived: true });
    const b = gdFinding("second", { archived: true });
    const matching = archiveCall(minutesAgo(25));
    const other = archiveCall(minutesAgo(1), { principal_h: "a".repeat(32) });
    const fs = run({
      evidence: [detectorRecord(), a, b],
      events: [
        {
          ...matching,
          request: {
            ...matching.request,
            "findingIds.count": 2,
            "findingIds_h.count": 2,
            "findingIds_h.1": b.resource.stable_id_h,
          },
        },
        { ...other, request: { ...other.request, "findingIds_h.0": "f".repeat(32) } },
      ],
    });
    expect(fs).toHaveLength(2);
    for (const f of fs) {
      expect(f.facts).toMatchObject({ archive_calls: 1, principal_h: OPERATOR_H, last_call_at: matching.time });
      expect(f.evidence.map((e) => e.ref)).not.toContain(other.tid);
    }
  });

  it("reports the matching archive call and leaves the other archive unattributed", () => {
    const fs = byCheck(run(triageEstate()), "GD_ARCHIVED");
    expect(fs).toHaveLength(2);
    const east = fs.find((f) => f.region === REGION);
    expect(east?.title).toBe(TITLES.GD_ARCHIVED);
    expect(east?.facts).toMatchObject({ archive_calls: 1, archive_filter: true, principal_h: OPERATOR_H });
    expect(east?.evidence).toHaveLength(3);
    expect(east?.evidence[0]?.fields).toContain("volatile.Service.DetectorId_h");
    const west = fs.find((f) => f.region === "us-west-2");
    expect(west?.facts).toMatchObject({ archive_calls: 0, archive_filter: false });
    expect(west?.facts.principal_h).toBeUndefined();
  });

  it("a refused archive request does not override a suppression rule for a severe finding", () => {
    const { input: estate } = loadRuleFixture("fixtures/rules/V-019/neg/below-floor-and-filter-archived.json");
    const archived = estate.evidence.find((e) => e.kind === "guardduty.finding" && e.material.Severity === 8);
    if (!archived) throw new Error("Expected a severe finding in the suppression fixture");
    expect(archived.material.Service).toMatchObject({ Archived: true });
    expect(estate.events[0]).toMatchObject({
      error_code: "AccessDenied",
      request: { "findingIds_h.0": archived.resource.stable_id_h },
    });
    expect(byCheck(run(estate), "GD_ARCHIVED")).toEqual([]);
  });

  it("names no principal when several people archived in the scope, and is CRITICAL for a critical finding", () => {
    const fs = run({
      evidence: [detectorRecord({ archive_filter: true }), gdFinding("a", { archived: true, severity: 9.5 })],
      events: [
        archiveCall(minutesAgo(30), { target: "a" }),
        archiveCall(minutesAgo(20), { target: "a", principal_h: "f".repeat(32) }),
      ],
    });
    expect(fs).toHaveLength(1);
    expect(fs[0]?.facts.archive_calls).toBe(2);
    expect(fs[0]?.facts.principal_h).toBeUndefined();
    expect(fs[0]?.severity.floor).toBe("critical");
  });

  it("reports archive status without inferring an actor or filter when detector details are missing", () => {
    const out = runEngine(
      [V019],
      buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({
            evidence: [gdFinding("open"), gdFinding("gone", { archived: true })],
            receipts: [...healthyReceipts()],
          }),
        ),
      ),
      "detect",
    );
    expect(byCheck(out.findings, "GD_SEVERE")).toHaveLength(1);
    // The detector receipt is the guardduty receipt itself; with no detector record a call is the only attribution.
    const archived = byCheck(out.findings, "GD_ARCHIVED");
    expect(archived).toHaveLength(1);
    expect(archived[0]?.facts.principal_h).toBeUndefined();
    expect(archived[0]?.facts.archive_filter).toBeUndefined();
  });
});

describe("V-019 coverage", () => {
  it("raises nothing and holds every check UNOBSERVED when the guardduty receipt failed", () => {
    const out = runEngine(
      [V019],
      buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({
            ...triageEstate(),
            receipts: [
              ...healthyReceipts().filter((r) => r.collector !== "guardduty"),
              receipt("guardduty", { status: "FAILED", reason: "AccessDenied" }),
            ],
          }),
        ),
      ),
      "detect",
    );
    expect(out.findings).toEqual([]);
    expect(new Set(out.unobserved.map((u) => u.check))).toEqual(new Set(["GD_SEVERE", "GD_ARCHIVED"]));
  });
});

describe("V-019 contract", () => {
  it("is registered, introduced by this build and matches its catalog row", () => {
    expect(RULES.map((r) => r.id)).toContain("V-019");
    expect(RULES_INTRODUCED_HERE).toContain("V-019");
    expect(ruleContractViolations(V019)).toEqual([]);
    expect(catalogMismatches(V019, catalogEntry(loadCatalog(), "V-019"))).toEqual([]);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V019.fixtures.positive, ...V019.fixtures.negative, ...V019.fixtures.empty].sort();
    expect(V019_FIXTURES.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of V019_FIXTURES) {
      const loaded = loadRuleFixture(path);
      expect(loaded.name).toBe(fixture.name);
      expect(runFixture(V019, loaded).failures).toEqual([]);
    }
  });
});
