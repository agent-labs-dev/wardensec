import { describe, expect, it } from "vitest";
import { diffEvidence } from "../../diff/evidence.js";
import { computeLifecycle } from "../../diff/lifecycle.js";
import { buildCaseSeeds } from "../../intel/cases.js";
import { signalsOf } from "../../intel/status.js";
import { buildEvidenceStore } from "../../intel/store.js";
import type { Finding } from "../../model/index.js";
import { baseInput } from "../__fixtures__/estate.js";
import { detectorRecord } from "../__fixtures__/V-002.js";
import { archiveCall, gdFinding, minutesAgo } from "../__fixtures__/V-019.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V019 } from "./V-019.js";

// A GuardDuty finding is timed by the activity GuardDuty last saw, never by when AWS last rewrote the finding; an
// archive is timed by the latest of that activity and the calls that archived it.

function run(over: Partial<Input>, watching: string): Finding[] {
  const input = RuleCtxInput.parse(baseInput(over));
  const out = runEngine([V019], buildRuleCtx({ ...input, run: { ...input.run, watching_since: watching } }), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}
const rows = (fs: readonly Finding[]) => fs.map((f) => [f.facts.check, f.severity.assigned, f.facts.before_install]);

describe("V-019 history by GuardDuty's last activity", () => {
  it("is history when the activity is before the watch start, though AWS updated the finding after it", () => {
    const old = gdFinding("old");
    const stale = {
      ...old,
      volatile: {
        UpdatedAt: minutesAgo(5),
        Service: { Count: 3, EventFirstSeen: minutesAgo(400), EventLastSeen: minutesAgo(300) },
      },
    };
    expect(rows(run({ evidence: [detectorRecord(), stale] }, minutesAgo(60)))).toEqual([["GD_SEVERE", "high", true]]);
    // Activity after the watch start is judged.
    expect(rows(run({ evidence: [detectorRecord(), stale] }, minutesAgo(350)))).toEqual([
      ["GD_SEVERE", "high", undefined],
    ]);
  });

  it.each([8, 9, "unknown"] as const)(
    "keeps native priority %s on an old open import without creating a fresh case or attack",
    (severity) => {
      const oldAt = minutesAgo(14 * 24 * 60);
      const old = gdFinding("old-open", { severity: severity === "unknown" ? 9 : severity, updated: oldAt });
      const stale = {
        ...old,
        volatile:
          severity === "unknown"
            ? { UpdatedAt: minutesAgo(1) }
            : { UpdatedAt: oldAt, Service: { Count: 3, EventFirstSeen: oldAt, EventLastSeen: oldAt } },
      };
      const watching = minutesAgo(60);
      const input = RuleCtxInput.parse(baseInput({ evidence: [detectorRecord(), stale] }));
      const current = run({ evidence: input.evidence }, watching);
      const priority = severity === "unknown" || severity >= 9 ? "critical" : "high";
      expect(current[0]).toMatchObject({
        severity: { floor: priority, assigned: priority },
        facts: {
          native_provider: "guardduty",
          native_open: true,
          native_priority: priority,
          gd_severity: severity === "unknown" ? 9 : severity,
          native_activity_unknown: severity === "unknown",
          ...(severity === "unknown" ? {} : { before_install: true, last_call_at: oldAt }),
        },
        evidence: [{ ref: stale.eid }],
      });
      if (severity === "unknown") {
        expect(current[0]?.facts.last_call_at).toBeUndefined();
        expect(current[0]?.facts.before_install).toBeUndefined();
      }
      const diff = diffEvidence({ current: input.evidence, baseline: [], receipts: input.receipts });
      const lifecycle = computeLifecycle({
        now: input.clock.now,
        current,
        baseline: [],
        diff,
        receipts: input.receipts,
        watching_since: watching,
      });
      expect(lifecycle.findings[0]?.state).toBe("BASELINE");
      const store = buildEvidenceStore({
        run_id: input.run.run_id,
        profile: "full",
        aws_now: input.clock.now,
        horizon: input.clock.now,
        evidence: input.evidence,
        events: [],
        findings: lifecycle.findings,
        history: { baseline: [], resolved: [] },
        aggregates: null,
        coverage: {
          receipts: input.receipts,
          controls: [],
          regions_by_account: input.regions_by_account,
          clusters: [],
        },
        watching_since: watching,
      });
      expect(buildCaseSeeds(store, []).cases).toEqual([]);
      expect(signalsOf(lifecycle.findings, store)).toEqual([]);
    },
  );

  it("judges an archive made after the watch start of a finding whose activity is before it", () => {
    const archived = gdFinding("hidden", { archived: true });
    // Activity 40 minutes ago, the archive 20 minutes ago, the watch start between them.
    const fs = run(
      {
        evidence: [detectorRecord({ archive_filter: true }), archived],
        events: [archiveCall(minutesAgo(20), { target: "hidden" })],
      },
      minutesAgo(30),
    );
    expect(rows(fs)).toEqual([["GD_ARCHIVED", "high", undefined]]);
    // Both before the watch start: history.
    const early = run(
      {
        evidence: [detectorRecord({ archive_filter: true }), archived],
        events: [archiveCall(minutesAgo(20), { target: "hidden" })],
      },
      minutesAgo(10),
    );
    expect(rows(early)).toEqual([["GD_ARCHIVED", "info", true]]);
  });
});
