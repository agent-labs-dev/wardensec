import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { deleteAlarms, minutesAgo, OWN, selfInput } from "../__fixtures__/V-024.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V024 } from "./V-024.js";

// An administrator's teardown of an earlier install, wholly before this install first watched: history, shown at
// INFO and never paged. The same calls after it are judged as before.

function self(watching: string): Finding[] {
  const input = selfInput([deleteAlarms(minutesAgo(200), [OWN.alarm]), deleteAlarms(minutesAgo(190), [OWN.alarm])]);
  const ctx = buildRuleCtx(RuleCtxInput.parse({ ...input, run: { ...input.run, watching_since: watching } }));
  return runEngine([V024], ctx, "detect").findings.filter((f) => f.facts.check === "SELF_ALARM_PATH_CUT");
}

describe("V-024 and history before the install first watched", () => {
  it("shows a cut of the alarm path made wholly before the install first watched at INFO", () => {
    const out = self(minutesAgo(100));
    expect(out).toHaveLength(2);
    for (const f of out) {
      expect(f.severity).toMatchObject({ floor: "info", ceiling: "info" });
      expect(f.facts.before_install).toBe(true);
    }
  });

  it("files the same cut made after the install first watched at CRITICAL", () => {
    const out = self(minutesAgo(300));
    expect(out.map((f) => [f.severity.floor, f.facts.before_install])).toEqual([
      ["critical", undefined],
      ["critical", undefined],
    ]);
  });

  it("judges each call on its own side of the time the install first watched", () => {
    expect(
      self(minutesAgo(195))
        .map((f) => f.severity.floor)
        .sort(),
    ).toEqual(["critical", "info"]);
  });
});
