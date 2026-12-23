import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { healthyReceipts, receipt } from "../__fixtures__/estate.js";
import { minutesAgo, postureInput, recorderRecord, selfInput, stopRecorder } from "../__fixtures__/V-024.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { profileEvaluatesCheck } from "../profile.js";
import { TITLES, V024, V024_CHECKS } from "./V-024.js";

// V-024's posture half: RECORDER_OFF, a Config recorder that exists and is not recording, read from the full run's
// config.recorder records. The event half is V-024.test.ts.

function run(input: Input) {
  const out = runEngine([V024], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const off = (fs: readonly Finding[]) => fs.filter((f) => f.facts.check === V024_CHECKS.recorder);

describe("V-024 RECORDER_OFF", () => {
  it("is a state check on config.recorder that the hourly run does not evaluate", () => {
    const decl = V024.checks?.find((c) => c.id === V024_CHECKS.recorder);
    expect(decl).toMatchObject({ mode: "state", needs: ["config.recorder"], titles: [TITLES.RECORDER_OFF] });
    expect(V024.mode).toEqual(["log", "state"]);
    expect(V024.needs).toContain("config.recorder");
    expect(profileEvaluatesCheck("log", V024, V024.checks?.find((c) => c.id === "ALERT_CUT_EVENT") as never)).toBe(
      true,
    );
    expect(profileEvaluatesCheck("log", V024, decl as never)).toBe(false);
  });

  it("files a MEDIUM state finding for a recorder whose status says it is not recording", () => {
    const rec = recorderRecord("default", { recording: false, lastStatus: "SUCCESS" });
    const fs = off(run(postureInput([rec])).findings);
    expect(fs).toHaveLength(1);
    const f = fs[0] as Finding;
    expect(f.title).toBe(TITLES.RECORDER_OFF);
    expect(f.mode).toBe("state");
    expect(f.severity.floor).toBe("medium");
    expect(f.facts).toEqual({
      check: "RECORDER_OFF",
      reason: "stopped",
      recorder_h: rec.resource.stable_id_h,
      acted: true,
    });
    expect(f.evidence).toEqual([
      { ref: rec.eid, fields: ["material.recording", "material.lastStatus"], ahash_at_eval: rec.ahash },
    ]);
    expect(f.attack?.attck).toEqual(["T1562.008"]);
  });

  it("files it as failing for a recorder that says it records while its last start failed", () => {
    const fs = off(run(postureInput([recorderRecord("default", { recording: true, lastStatus: "FAILURE" })])).findings);
    expect(fs.map((f) => f.facts.reason)).toEqual(["failing"]);
  });

  it("is silent for a recorder that records, and for pending or not-applicable states", () => {
    const fs = off(
      run(
        postureInput([
          recorderRecord("a", { recording: true, lastStatus: "SUCCESS" }),
          recorderRecord("b", { recording: true, lastStatus: "PENDING", region: "us-west-2" }),
          recorderRecord("c", { recording: true }),
        ]),
      ).findings,
    );
    expect(fs).toEqual([]);
  });

  it("does not judge a recorder whose status was not read, and a region with no recorder is no finding", () => {
    expect(off(run(postureInput([recorderRecord("unread")])).findings)).toEqual([]);
    const none = run(postureInput([]));
    expect(off(none.findings)).toEqual([]);
    expect(none.skipped.filter((s) => s.check === V024_CHECKS.recorder)).toEqual([]);
  });

  it("holds the check unobserved when the config read failed or never ran, and the event half still runs", () => {
    const stopped = recorderRecord("default", { recording: false });
    const events = [stopRecorder(minutesAgo(30))];
    const failed = run(
      selfInput(events, {
        evidence: [stopped],
        receipts: [...healthyReceipts(), receipt("config", { status: "FAILED", reason: "AccessDenied" })],
      }),
    );
    expect(off(failed.findings)).toEqual([]);
    expect(failed.skipped.map((s) => s.check)).toEqual([V024_CHECKS.recorder]);
    expect(failed.findings.map((f) => f.facts.check)).toEqual(["ALERT_CUT_EVENT"]);

    const never = run(selfInput(events, { evidence: [stopped], receipts: healthyReceipts() }));
    expect(off(never.findings)).toEqual([]);
    expect(never.skipped.map((s) => s.check)).toEqual([V024_CHECKS.recorder]);
  });

  it("reads a partial config receipt as usable: the recorder page it did read is judged", () => {
    const partial = run(
      selfInput([], {
        evidence: [recorderRecord("default", { recording: false })],
        receipts: [...healthyReceipts(), receipt("config", { status: "PARTIAL", reason: "AccessDenied" })],
      }),
    );
    expect(off(partial.findings)).toHaveLength(1);
  });

  it("keeps one fingerprint per recorder and region across runs, distinct between recorders", () => {
    const a = off(run(postureInput([recorderRecord("a", { recording: false })])).findings)[0] as Finding;
    const again = off(run(postureInput([recorderRecord("a", { recording: false })])).findings)[0] as Finding;
    const other = off(
      run(postureInput([recorderRecord("a", { recording: false, region: "us-west-2" })])).findings,
    )[0] as Finding;
    expect(V024.fingerprint(a)).toBe(V024.fingerprint(again));
    expect(V024.fingerprint(a)).not.toBe(V024.fingerprint(other));
  });

  it("carries no estate text: the recorder name stays a handle, never a fact", () => {
    const f = off(run(postureInput([recorderRecord("default", { recording: false })])).findings)[0] as Finding;
    expect(JSON.stringify(f)).not.toContain("default");
  });
});
