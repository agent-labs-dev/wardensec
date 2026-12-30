import { describe, expect, it } from "vitest";
import { diffEvidence } from "../../diff/evidence.js";
import { computeLifecycle } from "../../diff/lifecycle.js";
import type { EvidenceRecord, Finding, IsoDateTime } from "../../model/index.js";
import { inventoryScopes } from "../../vulns/view.js";
import { healthyReceipts } from "../__fixtures__/estate.js";
import { postureInput } from "../__fixtures__/V-024.js";
import { cellsWith, inspectorStatusRecord, okCells } from "../__fixtures__/vulns.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V024, V024_CHECKS } from "./V-024.js";

// V-024 INSPECTOR_OFF: Inspector turned off where it was on, read from insp.status across two runs through the real
// normaliser and the real differ. is in M4 and cannot depend on (M6), so the check is built here; "never turned on"
// stays V-050's. The run's clock is 2026-09-08T06:00:00Z.

const NOW = "2026-09-08T06:00:00Z" as IsoDateTime;
const off = (fs: readonly Finding[]) => fs.filter((f) => f.facts.check === V024_CHECKS.inspector);

function run(current: EvidenceRecord[], baseline: EvidenceRecord[] | null, open: readonly Finding[] = []) {
  const diff = diffEvidence({
    current,
    baseline: baseline ?? [],
    receipts: healthyReceipts(),
    baselineReceipts: healthyReceipts(),
    now: Date.parse(NOW),
    hubAccount: "123456789012",
  });
  const posture = postureInput([...current]);
  const input: Input = {
    ...posture,
    history: { ...posture.history, baseline: [...open] },
    changes: baseline === null ? [] : diff.changes,
    vulns: { items: [], code: [], cells: okCells() },
  };
  const out = runEngine([V024], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

const on = () =>
  inspectorStatusRecord({
    state: "ENABLED",
    ec2: "ENABLED",
    ecr: "ENABLED",
    lambda: "ENABLED",
    lambda_code: "DISABLED",
  });

describe("V-024 INSPECTOR_OFF", () => {
  it("is a state check on insp.status that names no event", () => {
    const decl = V024.checks?.find((c) => c.id === V024_CHECKS.inspector);
    expect(decl).toMatchObject({ mode: "state", needs: ["insp.status"], titles: [TITLES.INSPECTOR_OFF] });
    expect(V024.needs).toContain("insp.status");
  });

  it("files a medium finding when a service that was ENABLED now reads DISABLED, and names which", () => {
    const before = on();
    const after = inspectorStatusRecord({
      state: "ENABLED",
      ec2: "DISABLED",
      ecr: "ENABLED",
      lambda: "ENABLED",
      lambda_code: "DISABLED",
    });
    const fs = off(run([after], [before]).findings);
    expect(fs).toHaveLength(1);
    const f = fs[0] as Finding;
    expect(f.title).toBe(TITLES.INSPECTOR_OFF);
    expect(f.mode).toBe("state");
    expect(f.severity.assigned).toBe("medium");
    expect(f.facts).toMatchObject({
      check: "INSPECTOR_OFF",
      off_ec2: true,
      off_ecr: false,
      off_lambda: false,
      off_account: false,
      services: 1,
    });
    expect(f.evidence[0]?.ref).toBe(after.eid);
    expect(f.evidence[0]?.ahash_at_eval).toBe(after.ahash);
  });

  it("an account turned off wholesale is one finding with every service named", () => {
    const after = inspectorStatusRecord({
      state: "DISABLED",
      ec2: "DISABLED",
      ecr: "DISABLED",
      lambda: "DISABLED",
      lambda_code: "DISABLED",
    });
    const f = off(run([after], [on()]).findings)[0] as Finding;
    // Code scanning was never on, so it is not "turned off".
    expect(f.facts).toMatchObject({
      off_account: true,
      off_ec2: true,
      off_ecr: true,
      off_lambda: true,
      off_lambda_code: false,
      services: 3,
    });
  });

  it("is silent when it was never on, when it stays on, and on the first run, which has no yesterday", () => {
    const never = inspectorStatusRecord({
      state: "DISABLED",
      ec2: "DISABLED",
      ecr: "DISABLED",
      lambda: "DISABLED",
      lambda_code: "DISABLED",
    });
    expect(off(run([never], [never]).findings)).toEqual([]);
    expect(off(run([on()], [on()]).findings)).toEqual([]);
    expect(off(run([never], null).findings)).toEqual([]);
    // Enabling a service is not turning one off.
    const more = inspectorStatusRecord({
      state: "ENABLED",
      ec2: "ENABLED",
      ecr: "ENABLED",
      lambda: "ENABLED",
      lambda_code: "ENABLED",
    });
    expect(off(run([more], [on()]).findings)).toEqual([]);
  });

  it("an unknown state is not off", () => {
    const after = inspectorStatusRecord({
      state: "ENABLED",
      ec2: "UNKNOWN",
      ecr: "ENABLED",
      lambda: "ENABLED",
      lambda_code: "DISABLED",
    });
    expect(off(run([after], [on()]).findings)).toEqual([]);
  });

  it("is held unobserved with no scanner result, never read as clean", () => {
    const after = inspectorStatusRecord({
      state: "ENABLED",
      ec2: "DISABLED",
      ecr: "ENABLED",
      lambda: "ENABLED",
      lambda_code: "DISABLED",
    });
    const input = { ...postureInput([after]), vulns: undefined } as unknown as Input;
    const out = runEngine([V024], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
    expect(off(out.findings)).toEqual([]);
    expect(out.skipped.map((s) => s.check)).toContain(V024_CHECKS.inspector);
  });

  it("keeps one fingerprint per account and region across runs", () => {
    const after = inspectorStatusRecord({
      state: "ENABLED",
      ec2: "DISABLED",
      ecr: "ENABLED",
      lambda: "ENABLED",
      lambda_code: "DISABLED",
    });
    const a = off(run([after], [on()]).findings)[0] as Finding;
    const b = off(run([after], [on()]).findings)[0] as Finding;
    expect(V024.fingerprint(a)).toBe(V024.fingerprint(b));
  });

  describe("on the runs after the change", () => {
    const half = { state: "ENABLED", ec2: "DISABLED", ecr: "DISABLED", lambda: "ENABLED", lambda_code: "DISABLED" };
    const opened = () => off(run([inspectorStatusRecord(half)], [on()]).findings);

    it("stands while a service it named is still off, under the same fingerprint", () => {
      const still = inspectorStatusRecord(half);
      const next = off(run([still], [still], opened()).findings);
      expect(next).toHaveLength(1);
      expect(next[0]?.fingerprint).toBe(opened()[0]?.fingerprint);
      expect(next[0]?.facts).toMatchObject({ off_ec2: true, off_ecr: true, off_lambda: false, services: 2 });
    });

    it("names only what is still off, and is not raised once everything is on again", () => {
      const still = inspectorStatusRecord(half);
      const partly = inspectorStatusRecord({ ...half, ec2: "ENABLED" });
      expect(off(run([partly], [still], opened()).findings)[0]?.facts).toMatchObject({
        off_ec2: false,
        off_ecr: true,
        services: 1,
      });
      expect(off(run([on()], [still], opened()).findings)).toEqual([]);
    });

    it.each(["UNKNOWN", "ENABLING", "DISABLING", "SUSPENDED"])("stands while a service it named reads %s", (now) => {
      const still = inspectorStatusRecord(half);
      const between = inspectorStatusRecord({ ...half, ec2: now, ecr: "ENABLED" });
      const next = off(run([between], [still], opened()).findings);
      expect(next).toHaveLength(1);
      expect(next[0]?.fingerprint).toBe(opened()[0]?.fingerprint);
      expect(next[0]?.facts).toMatchObject({ off_ec2: true, off_ecr: false, services: 1 });
      // And on the run after it, when nothing changed again.
      expect(off(run([between], [between], next).findings)).toHaveLength(1);
      expect(off(run([on()], [between], next).findings)).toEqual([]);
    });

    it("adds no service it never named because that one's state is not known", () => {
      const still = inspectorStatusRecord(half);
      const between = inspectorStatusRecord({ ...half, lambda: "UNKNOWN" });
      expect(off(run([between], [still], opened()).findings)[0]?.facts).toMatchObject({ off_lambda: false });
    });

    it("does not come back from a row already resolved", () => {
      const still = inspectorStatusRecord(half);
      const resolved = opened().map((f) => ({ ...f, state: "RESOLVED" as const, resolved_at: NOW }));
      expect(off(run([still], [still], resolved).findings)).toEqual([]);
    });

    it("resolves on the Inspector read alone, and is held while that was not read", () => {
      const row = opened()[0] as Finding;
      expect(inventoryScopes(row, okCells())).toEqual([`vuln.inspector|${row.account}|${row.region}`]);
      expect(inventoryScopes(row, cellsWith("DENIED", ["inspector"]))).toBeNull();
      expect(inventoryScopes(row, cellsWith("DENIED", ["images"]))).toEqual([
        `vuln.inspector|${row.account}|${row.region}`,
      ]);
      // The rule's other checks rest on their collectors' receipts.
      expect(inventoryScopes({ ...row, facts: { check: "RECORDER_OFF" } }, okCells())).toBeUndefined();
      const state = (cells: ReturnType<typeof okCells>) =>
        computeLifecycle({
          current: [],
          baseline: [row],
          now: NOW,
          receipts: healthyReceipts(),
          diff: diffEvidence({ current: [on()], baseline: [on()], receipts: healthyReceipts() }),
          needsOf: () => V024.needs,
          checkNeeds: () => ["insp.status"],
          vulnCells: cells,
        }).findings.map((f) => f.state);
      expect(state(okCells())).toEqual(["RESOLVED"]);
      expect(state(cellsWith("DENIED", ["inspector"]))).toEqual(["UNOBSERVED"]);
    });
  });

  it("carries no estate text", () => {
    const after = inspectorStatusRecord({
      state: "ENABLED",
      ec2: "DISABLED",
      ecr: "ENABLED",
      lambda: "ENABLED",
      lambda_code: "DISABLED",
    });
    expect(JSON.stringify(off(run([after], [on()]).findings))).not.toMatch(/arn:aws/);
  });
});
