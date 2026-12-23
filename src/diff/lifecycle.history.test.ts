import { describe, expect, it } from "vitest";
import { triggerOfForTest } from "../intel/cases.js";
import { Finding, type IsoDateTime } from "../model/index.js";
import { at, deployInput, gate, OTHER_ROLE_NAME_H } from "../rules/__fixtures__/deployment.js";
import { NOW } from "../rules/__fixtures__/estate.js";
import { V043 } from "../rules/core/V-043.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { rcpt } from "./__fixtures__/records.js";
import { diffEvidence } from "./evidence.js";
import { computeLifecycle, type LifecycleInput } from "./lifecycle.js";

// A row told as history (every call it groups made before the install first watched) that later holds calls made after
// it is told again once, as a change, and seeds what a new row of its kind would; never a silent rise in severity.

const receipts = [rcpt({ collector: "cloudtrail-events", status: "OK" })];
const diff = diffEvidence({ current: [], baseline: [], receipts });
const WATCHING = at(-50);

function lifecycle(current: readonly Finding[], over: Partial<LifecycleInput> = {}) {
  const out = computeLifecycle({ now: NOW as IsoDateTime, current, baseline: [], diff, receipts, ...over });
  for (const f of out.findings) expect(Finding.safeParse(f).error?.issues ?? []).toEqual([]);
  return out.findings;
}

function v043(mins: readonly number[]): Finding[] {
  const events = mins.map((min) => gate({ name: "AttachRolePolicy", min, roleName_h: OTHER_ROLE_NAME_H }));
  return runEngine([V043], buildRuleCtx(RuleCtxInput.parse(deployInput(events, { watching: WATCHING }))), "detect")
    .findings;
}

describe("a history row that later holds calls made after the install first watched", () => {
  it("is told again as a change and seeds the case a new row would", () => {
    const [told] = lifecycle(v043([-100]));
    expect([told?.state, told?.facts.before_install, told?.severity.floor]).toEqual(["BASELINE", true, "info"]);
    const [later, ...rest] = lifecycle(v043([-100, -30]), { baseline: [told as Finding] });
    expect(rest).toEqual([]);
    expect(later?.fingerprint).toBe(told?.fingerprint);
    expect([later?.state, later?.facts.before_install, later?.severity.floor]).toEqual(["CHANGED", undefined, "high"]);
    expect(later?.change?.map((c) => [c.path, c.from, c.to])).toEqual([["facts.before_install", true, false]]);
    expect(triggerOfForTest(later as Finding)).toBe("anomaly");
    // Seen again with nothing new, it persists.
    expect(lifecycle(v043([-100, -30]), { baseline: [later as Finding] })[0]?.state).toBe("PERSISTING");
  });

  it("is told again as a change when another profile's board told it as history", () => {
    const [h] = v043([-100]);
    const log = { ...(h as Finding), mode: "log" as const };
    const [j] = v043([-100, -30]);
    const now = { ...(j as Finding), mode: "log" as const };
    const first_seen = at(-60) as IsoDateTime;
    const told = (history: boolean) =>
      lifecycle([now], { announced: new Map([[log.fingerprint, { first_seen, ...(history ? { history } : {}) }]]) });
    expect(told(true)[0]?.state).toBe("CHANGED");
    expect(told(false)[0]?.state).toBe("PERSISTING");
  });
});

describe("a row judged on a call after the install first watched, read later with only its earlier calls", () => {
  it("stays judged as the board holds it, never told as history again", () => {
    const [judged] = lifecycle(v043([-100, -30]), { watching_since: WATCHING as IsoDateTime });
    expect([judged?.state, judged?.facts.before_install, judged?.severity.floor]).toEqual(["NEW", undefined, "high"]);
    // A read that ended before the later call holds the earlier one alone: the board's judged row stands.
    const [held, ...rest] = lifecycle(v043([-100]), {
      baseline: [judged as Finding],
      watching_since: WATCHING as IsoDateTime,
    });
    expect(rest).toEqual([]);
    expect([held?.state, held?.facts.before_install, held?.severity.assigned]).toEqual([
      "PERSISTING",
      undefined,
      judged?.severity.assigned,
    ]);
    expect(held?.evidence).toEqual(judged?.evidence);
    expect(held?.last_seen).toBe(judged?.last_seen);
  });

  it("a row judged while the watch start was unknown is told as history once it is known", () => {
    // Judged before the watch start was known: its latest call is before the watch start a later run knows.
    const [unknown] = lifecycle(v043([-100]));
    expect(unknown?.facts.before_install).toBe(true);
    const { before_install: _history, ...facts } = (unknown as Finding).facts;
    const judged: Finding = { ...(unknown as Finding), facts };
    const [told] = lifecycle(v043([-100]), { baseline: [judged], watching_since: WATCHING as IsoDateTime });
    expect(told?.facts.before_install).toBe(true);
  });
});
