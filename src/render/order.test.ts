import { describe, expect, it } from "vitest";
import { cmkDeletion, finding, imdsGrowth, keyBurst, oidcProvider, reminderItem } from "./__fixtures__/digest.js";
import { compareItems, isUncapped, orderItems, partitionItems } from "./order.js";
import type { DigestItem, DigestSettings } from "./types.js";

const CTX = { packs: ["core" as const] };
const SETTINGS: DigestSettings = {
  max_items: 2,
  min_severity: "high",
  critical_reminder_days: 7,
  high_reminder_days: 30,
  board_weekday: "mon",
};

function changedHigh(key: string, lastSeen: string): DigestItem {
  const base = imdsGrowth();
  return {
    ...base,
    finding: finding("V-013a", key, {
      ...base.finding,
      finding_id: undefined,
      fingerprint: undefined,
      last_seen: lastSeen,
    }),
  };
}

describe("ordering", () => {
  it("puts coverage/self first, then REOPENED, then severity, NEW before CHANGED, then exposure", () => {
    const self = {
      ...oidcProvider(),
      finding: finding("V-025", "self", {
        mode: "meta",
        severity: { floor: "info", ceiling: "critical", assigned: "medium", reasons: [] },
        resources: [],
        evidence: [],
        attack: { attck: [], sources: ["H4"] },
        remediation_template: "R-01",
      }),
    };
    const reopened = {
      ...oidcProvider(),
      finding: finding("V-009", "re", {
        state: "REOPENED",
        severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
      }),
      resolved_days_ago: 3,
    };
    const ordered = orderItems([imdsGrowth(), oidcProvider(), keyBurst(), reopened, self, cmkDeletion()], CTX);
    expect(ordered.map((i) => i.finding.rule_id)).toEqual(["V-025", "V-009", "V-002", "V-004", "V-009", "V-013a"]);
  });

  it("breaks ties by asset class, then freshest event, then rule order; signing_key first only with the pack", () => {
    const audit = cmkDeletion();
    const burst = keyBurst();
    expect(compareItems(audit, burst, CTX)).toBeLessThan(0);
    const signing = {
      ...burst,
      finding: {
        ...burst.finding,
        resources: [{ handle: "res-1" as const, type: "AWS::KMS::Key", asset_class: "signing_key" as const }],
      },
    };
    expect(compareItems(signing, audit, CTX)).toBeGreaterThan(0);
    expect(compareItems(signing, audit, { packs: ["core", "crypto-signing"] })).toBeLessThan(0);
    const older = changedHigh("a", "2026-09-07T00:00:00Z");
    const newer = changedHigh("b", "2026-09-08T00:00:00Z");
    expect(compareItems(newer, older, CTX)).toBeLessThan(0);
  });

  it("uses the verified T2 rank before the deterministic tiebreak", () => {
    const a = { ...changedHigh("a", "2026-09-07T00:00:00Z"), rank: 1 };
    const b = { ...changedHigh("b", "2026-09-08T00:00:00Z"), rank: 2 };
    expect(compareItems(a, b, CTX)).toBeLessThan(0);
  });

  it("threads rules.packs into the tiebreak: signing_key first only when the pack is enabled", () => {
    const audit = cmkDeletion();
    const signing = {
      ...keyBurst(),
      finding: {
        ...keyBurst().finding,
        resources: [{ handle: "res-1" as const, type: "AWS::KMS::Key", asset_class: "signing_key" as const }],
      },
    };
    expect(orderItems([audit, signing], { packs: ["core"] })[0]?.finding.rule_id).toBe("V-002");
    expect(orderItems([audit, signing], { packs: ["core", "crypto-signing"] })[0]?.finding.rule_id).toBe("V-004");
  });

  it("never caps a NEW MEDIUM under min_severity: medium (caps are for CHANGED items and reminders)", () => {
    const medium = {
      ...oidcProvider(),
      finding: finding("V-022", "med-new", {
        severity: { floor: "medium", ceiling: "high", assigned: "medium", reasons: [] },
      }),
    };
    expect(isUncapped(medium)).toBe(true);
    const changed = ["c1", "c2", "c3"].map((k) => changedHigh(k, "2026-09-08T00:00:00Z"));
    const p = partitionItems([...changed, medium], { ...SETTINGS, min_severity: "medium" }, CTX);
    expect(p.rendered.map((i) => i.finding.rule_id)).toContain("V-022");
    expect(p.overflow).toHaveLength(1);
    expect(p.below).toEqual([]);
  });

  it("never caps CRITICAL or NEW HIGH; caps CHANGED and reminders at max_items; drops below-threshold items", () => {
    expect(isUncapped(keyBurst())).toBe(true);
    expect(isUncapped(oidcProvider())).toBe(true);
    expect(isUncapped(imdsGrowth())).toBe(false);
    // A CRITICAL reminder is never capped; a HIGH reminder shares the cap with CHANGED items.
    expect(isUncapped(reminderItem())).toBe(true);
    const highReminder = reminderItem();
    highReminder.finding.severity = { floor: "high", ceiling: "critical", assigned: "high", reasons: [] };
    expect(isUncapped(highReminder)).toBe(false);
    const changed = ["c1", "c2", "c3", "c4"].map((k) => changedHigh(k, "2026-09-08T00:00:00Z"));
    const medium = {
      ...oidcProvider(),
      finding: finding("V-022", "med", {
        severity: { floor: "medium", ceiling: "high", assigned: "medium", reasons: [] },
      }),
    };
    const crits = [keyBurst(), cmkDeletion(), { ...keyBurst(), finding: finding("V-004", "burst-2") }];
    const p = partitionItems(
      [...changed, ...crits, oidcProvider(), reminderItem(), highReminder, medium],
      SETTINGS,
      CTX,
    );
    expect(p.rendered.filter((i) => i.finding.severity.assigned === "critical")).toHaveLength(4);
    expect(p.rendered.some((i) => i.finding.rule_id === "V-009")).toBe(true);
    expect(p.rendered.filter((i) => !isUncapped(i))).toHaveLength(2);
    expect(p.overflow).toHaveLength(3);
    expect(p.below.map((i) => i.finding.rule_id)).toEqual(["V-022"]);
  });

  it("a self finding orders first but still obeys min_severity: an INFO V-025 item is board-only", () => {
    const info = {
      ...oidcProvider(),
      finding: finding("V-025", "crd-info", {
        mode: "meta",
        severity: { floor: "info", ceiling: "info", assigned: "info", reasons: [] },
      }),
    };
    const high = {
      ...oidcProvider(),
      finding: finding("V-025", "gap-high", {
        mode: "meta",
        severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
      }),
    };
    const p = partitionItems([keyBurst(), info, high], SETTINGS, CTX);
    expect(p.rendered.map((i) => i.finding.rule_id)).toEqual(["V-025", "V-004"]);
    expect(p.below.map((i) => i.finding.finding_id)).toEqual([info.finding.finding_id]);
  });
});
