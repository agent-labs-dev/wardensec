import { describe, expect, it } from "vitest";
import type { Sev, Tid } from "../model/primitives.js";
import { caseJewelReach } from "../rules/facts/reach.js";
import { property } from "../testing/rng.js";
import type { CaseStatement } from "./casefile.js";
import { CLAIM_STATUSES, type Claim } from "./claims.js";
import { renderSentence } from "./sentences.js";
import { CONFIDENCE_RANK, caseConfidence, caseSeverity, SEV_ORDER, type SeverityInput } from "./severity.js";
import type { StatusResult } from "./status.js";

// Case severity follows the severity table, never below the case's worst finding, and its reason names the row
// or the finding; confidence is code from a closed basis. Both rise only as statements are added.

const S = (status: StatusResult["status"], open: StatusResult["open_status"]): StatusResult => ({
  status,
  open_status: open,
  basis: "suspected",
  quiet_since: null,
});
const ACTIVE = S("active_attack", "active_attack");
const SUSPECTED = S("suspected", "suspected");
const TAMPER = { at: "2026-10-01T00:00:00.000Z", kind: "tamper" as const, iac: false };

function sev(over: Partial<SeverityInput>): ReturnType<typeof caseSeverity> {
  return caseSeverity({ status: SUSPECTED, phase: "quiet", signals: [], reach: false, findings: [], ...over });
}

describe("caseSeverity: severity table", () => {
  it.each([
    ["allowed", "critical", "high"],
    ["possible", "high", "medium"],
    ["denied", "high", "medium"],
  ])("grades a jewel with %s reach from verified evidence", (certainty, active, suspected) => {
    const reach = caseJewelReach({ jewels: [{ certainty }] }, "2026-10-01T00:00:00.000Z");
    expect(sev({ status: ACTIVE, reach }).severity).toBe(active);
    expect(sev({ status: SUSPECTED, reach }).severity).toBe(suspected);
  });

  it("caps an uncorroborated suspected case below critical", () => {
    const findings = [{ rule_id: "V-018", severity: "critical" as const }];
    expect(sev({ findings, confidence: "weak" })).toMatchObject({
      severity: "high",
      because: { id: "severity.uncorroborated" },
    });
    expect(sev({ findings, confidence: "weak", signals: [TAMPER] }).severity).toBe("critical");
    expect(sev({ findings, confidence: "weak", reach: true }).severity).toBe("critical");
    expect(sev({ findings, confidence: "weak", origins: 1 }).severity).toBe("critical");
    expect(sev({ findings, confidence: "weak", shown: "critical" }).severity).toBe("critical");
  });

  it("DRILL-G02 keeps a suspected case critical when a second rule corroborates the first", () => {
    const findings = [
      { rule_id: "V-018", severity: "high" as const },
      { rule_id: "V-017a", severity: "critical" as const },
    ];
    expect(sev({ findings, confidence: "weak" })).toMatchObject({
      severity: "critical",
      because: { id: "severity.finding", slots: { rule: "V-017a" } },
    });
  });

  it("each row, with the sentence that names it", () => {
    expect(sev({ signals: [TAMPER] })).toEqual({ severity: "critical", because: { id: "severity.signal", slots: {} } });
    expect(sev({ status: ACTIVE, phase: "blind" }).because.id).toBe("severity.blind");
    expect(sev({ status: ACTIVE, phase: "blind" }).severity).toBe("critical");
    expect(sev({ status: ACTIVE, reach: true })).toMatchObject({
      severity: "critical",
      because: { id: "severity.active_reach" },
    });
    expect(sev({ status: ACTIVE })).toMatchObject({ severity: "high", because: { id: "severity.active" } });
    expect(sev({ reach: true })).toMatchObject({ severity: "high", because: { id: "severity.suspected_reach" } });
    expect(sev({})).toMatchObject({ severity: "medium", because: { id: "severity.suspected" } });
  });

  it("an iac-proven signal is not the tamper row, and blind counts only on an active case", () => {
    expect(sev({ signals: [{ ...TAMPER, iac: true }] }).severity).toBe("medium");
    expect(sev({ phase: "blind" }).severity).toBe("medium");
  });

  it("contained keeps the severity it had; a signed close of an active case keeps it too", () => {
    expect(sev({ status: S("contained", "active_attack"), reach: true }).severity).toBe("critical");
    expect(sev({ status: S("contained", "active_attack") }).severity).toBe("high");
    expect(sev({ status: S("closed", "active_attack") }).severity).toBe("high");
    expect(sev({ status: S("closed", "suspected") }).severity).toBe("medium");
  });

  it("is never below the worst finding, and then names that finding", () => {
    const findings = [
      { rule_id: "V-014", severity: "low" as Sev },
      { rule_id: "V-031", severity: "critical" as Sev },
      { rule_id: "V-007", severity: "critical" as Sev },
    ];
    expect(sev({ findings })).toEqual({
      severity: "critical",
      because: { id: "severity.finding", slots: { rule: "V-007" } },
    });
    // A tie keeps the row's reason.
    expect(sev({ status: ACTIVE, findings: [{ rule_id: "V-031", severity: "high" }] }).because.id).toBe(
      "severity.active",
    );
    property({ seed: 1010, runs: 300 }, (r) => {
      const fs = Array.from({ length: r.int(0, 5) }, () => ({
        rule_id: `V-0${r.int(10, 99)}`,
        severity: r.pick(SEV_ORDER),
      }));
      const got = sev({
        status: r.pick([ACTIVE, SUSPECTED, S("contained", "active_attack")]),
        phase: r.pick(["live", "quiet", "blind"] as const),
        reach: r.chance(0.5),
        signals: r.chance(0.3) ? [TAMPER] : [],
        findings: fs,
      });
      for (const f of fs) expect(SEV_ORDER.indexOf(got.severity)).toBeGreaterThanOrEqual(SEV_ORDER.indexOf(f.severity));
      expect(() => renderSentence(got.because.id, got.because.slots)).not.toThrow();
    });
  });

  it("rises with the status and with statements: never lower for a louder input", () => {
    property({ seed: 1011, runs: 300 }, (r) => {
      const quiet: SeverityInput = {
        status: SUSPECTED,
        phase: r.pick(["live", "quiet", "blind"] as const),
        reach: r.chance(0.5),
        signals: [],
        findings: [],
      };
      const louder: SeverityInput = {
        ...quiet,
        status: r.pick([SUSPECTED, ACTIVE]),
        reach: quiet.reach || r.chance(0.5),
        signals: r.chance(0.3) ? [TAMPER] : [],
      };
      expect(SEV_ORDER.indexOf(caseSeverity(louder).severity)).toBeGreaterThanOrEqual(
        SEV_ORDER.indexOf(caseSeverity(quiet).severity),
      );
    });
  });
});

describe("caseConfidence: code only, from a closed basis", () => {
  const tid = (n: number): Tid => `t/${String(n).padStart(8, "0")}-0000-4000-8000-000000000000` as Tid;
  const st = (
    claim: Claim,
    refs: readonly string[],
    status: CaseStatement["status"] = "confirmed",
    by: "code" | "t4" = "code",
  ): CaseStatement => ({
    claim,
    status,
    proposed_by: by,
    cites: refs.map((ref) => ({ ref: ref as Tid, fields: [], ahash_at_eval: "0".repeat(64) as never })),
  });
  const escalates = (n: number) => st({ t: "escalates", principal: tid(n), via: tid(n + 1) }, [tid(n), tid(n + 1)]);
  const outside = (n: number) => st({ t: "from_outside", tid: tid(n) }, [tid(n)]);
  const sources: Record<string, string> = Object.fromEntries(
    Array.from({ length: 60 }, (_, i) => [tid(i), i === 11 ? "inventory" : "cloudtrail"]),
  );

  it("proven needs the headline pattern confirmed and activity seen", () => {
    expect(caseConfidence({ statements: [escalates(1)], activity_seen: true }).level).toBe("proven");
    expect(caseConfidence({ statements: [escalates(1)], activity_seen: false }).level).toBe("weak");
    // A model's statement never makes a headline pattern.
    const t4 = st({ t: "escalates", principal: tid(1), via: tid(2) }, [tid(1)], "confirmed", "t4");
    expect(caseConfidence({ statements: [t4], activity_seen: true }).level).toBe("weak");
  });

  it("strong, partial and weak, with the basis counted", () => {
    const three = [outside(10), outside(20), escalates(30)];
    expect(caseConfidence({ statements: three, activity_seen: false, sources })).toEqual({
      level: "partial",
      basis: { statements_confirmed: 3, claim_kinds: 2, evidence_records: 4, independent_sources: 1, undecidable: 0 },
    });
    const twoSources = [outside(11), outside(20), escalates(30)];
    expect(caseConfidence({ statements: twoSources, activity_seen: false, sources }).level).toBe("strong");
    expect(caseConfidence({ statements: [outside(10)], activity_seen: false }).level).toBe("weak");
    const und = st({ t: "from_outside", tid: tid(4) }, [], "undecidable");
    expect(caseConfidence({ statements: [outside(10), und], activity_seen: false }).basis.undecidable).toBe(1);
  });

  it("adding any statement never lowers it; a refuted or undecidable one never raises it", () => {
    property({ seed: 1012, runs: 300 }, (r) => {
      const make = (): CaseStatement =>
        r.chance(0.5)
          ? st(
              { t: "escalates", principal: tid(r.int(1, 50)), via: tid(r.int(1, 50)) },
              [tid(r.int(1, 50))],
              r.pick(CLAIM_STATUSES),
              r.pick(["code", "t4"] as const),
            )
          : st(
              { t: "from_outside", tid: tid(r.int(1, 50)) },
              [tid(r.int(1, 50))],
              r.pick(CLAIM_STATUSES),
              r.pick(["code", "t4"] as const),
            );
      const base = Array.from({ length: r.int(0, 5) }, make);
      const seen = r.chance(0.5);
      const before = caseConfidence({ statements: base, activity_seen: seen, sources });
      const extra = make();
      const after = caseConfidence({ statements: [...base, extra], activity_seen: seen, sources });
      expect(CONFIDENCE_RANK[after.level]).toBeGreaterThanOrEqual(CONFIDENCE_RANK[before.level]);
      if (extra.status !== "confirmed") expect(after.level).toBe(before.level);
    });
  });
});
