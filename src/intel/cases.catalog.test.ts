import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Finding } from "../model/finding.js";
import { loadRuleFixture, runFixture } from "../rules/fixtures.js";
import { RULES } from "../rules/index.js";
import type { Rule } from "../rules/types.js";
import { seedingTable } from "./__fixtures__/case-seeding.js";
import { restsOnAct, triggerOfForTest } from "./cases.js";

// Whether each rule's findings seed a case, per code and mode, over every rule's positive fixtures: a finding about an
// act or an observation of activity does; a condition that is simply so does not. A new rule or code fails here until
// its side is decided in the table.

const TABLE = "src/intel/__fixtures__/case-seeding.json";

describe("which findings seed a case", () => {
  it("is decided for every code of every rule, as the table records it", () => {
    const pinned = JSON.parse(readFileSync(TABLE, "utf8")) as Record<string, boolean>;
    expect(seedingTable()).toEqual(pinned);
  });

  it("puts every diff code on exactly one side: it seeds unless its rule declares it a condition", () => {
    const rules = new Map(RULES.map((r) => [r.id, r]));
    const t = seedingTable();
    for (const [key, seeds] of Object.entries(t)) {
      const [rule, code, mode] = key.split(" ");
      if (mode !== "diff") continue;
      const condition = rules.get(rule as Rule["id"])?.conditions?.includes(code ?? "") === true;
      expect({ key, seeds }).toEqual({ key, seeds: !condition });
    }
    expect([
      t["V-013 growth diff"],
      t["V-013a growth diff"],
      t["V-002 gd_detector_unobserved state"],
      t["V-002 bucket_slice state"],
    ]).toEqual([false, false, false, false]);
    expect(t["V-002 gd_detector_absent state"]).toBe(true);
    const grew = { mode: "diff", facts: { subject: "growth" }, evidence: [] } as unknown as Finding;
    expect([restsOnAct(grew), restsOnAct({ ...grew, facts: { ...grew.facts, condition: true } })]).toEqual([
      true,
      false,
    ]);
  });

  it("seeds an old access key used after its successor was minted, and not one merely still Active", () => {
    const rule = RULES.find((r) => r.id === "V-004") as Rule;
    const phases = new Map<string, boolean>();
    for (const path of rule.fixtures.positive) {
      for (const f of runFixture(rule, loadRuleFixture(path)).findings) {
        if (f.facts.code !== "multi_active") continue;
        // As read, and with no mint call cited, as when the mint fell out of the read's window.
        const fresh = { ...f, state: "NEW" } as Finding;
        const alone = { ...fresh, evidence: f.evidence.filter((c) => !c.ref.startsWith("t/")) };
        phases.set(String(f.facts.phase), triggerOfForTest(fresh) !== undefined);
        expect({ phase: f.facts.phase, alone: triggerOfForTest(alone) !== undefined }).toEqual({
          phase: f.facts.phase,
          alone: triggerOfForTest(fresh) !== undefined,
        });
      }
    }
    expect(Object.fromEntries(phases)).toEqual({ used: true, overdue: false, rotation: false, standing: false });
  });

  it("puts acts on one side and conditions on the other", () => {
    const t = seedingTable();
    for (const act of [
      "V-017 EGRESS_LISTED_PEER log",
      "V-027 EGRESS_VOLUME log",
      "V-017a BRUTE_FORCE log",
      "V-041 dormant_by_design_used state",
      "V-041 quarantined_role_assumed state",
      "V-003 PRINCIPAL_UNWITNESSED diff",
      "V-004 mint diff",
      "V-006 SIGNING_KEY_ADDED diff",
      "V-012 aws_auth_drift diff",
      "V-024 RECORDER_OFF state",
    ])
      expect({ act, seeds: t[act] }).toEqual({ act, seeds: true });
    for (const condition of [
      "V-015 public_read state",
      "V-051 sg_admin_world state",
      "V-010 ADMIN_MANAGED state",
      "V-022 CONSOLE_USER_NO_MFA state",
      "V-041 role_idle state",
    ])
      expect({ condition, seeds: t[condition] }).toEqual({ condition, seeds: false });
  });
});
