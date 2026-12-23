import { describe, expect, it } from "vitest";
import { ExitCode } from "../model/exit.js";
import { drainedGuard } from "./drained.js";
import { type LogTarget, obsLog } from "./log.js";

function capture() {
  const fatal: { obj: Record<string, unknown>; msg: string }[] = [];
  const quiet = (): void => undefined;
  const target: LogTarget = {
    debug: quiet,
    info: quiet,
    warn: quiet,
    error: quiet,
    fatal: (obj: object, msg: string) => fatal.push({ obj: obj as Record<string, unknown>, msg }),
    child: () => target,
  };
  return { log: obsLog(target), fatal };
}

// A stalled process is an uncaught failure: exit 1 with process.loop.drained in the log, never 70, which a run that
// ended carrying SELF_DRIFT alone answers.
describe("the drained-loop guard", () => {
  it("exits 1 with process.loop.drained when the loop drains before the command settles", () => {
    const { log, fatal } = capture();
    const exits: number[] = [];
    const g = drainedGuard({ log, active: () => ["Timeout", "SomethingNew"], exit: (c) => exits.push(c) });
    g.onBeforeExit();
    expect(exits).toEqual([ExitCode.FAILED]);
    expect(exits).not.toContain(ExitCode.SELF_DRIFT);
    expect(fatal.map((f) => f.msg)).toEqual(["process.loop.drained"]);
    expect(fatal[0]?.obj.active).toEqual(["Timeout", "other"]);
    // Once only: a second beforeExit is the exit already under way.
    g.onBeforeExit();
    expect(exits).toEqual([1]);
  });

  it("does nothing once the command settled", () => {
    const { log, fatal } = capture();
    const exits: number[] = [];
    const g = drainedGuard({ log, active: () => [], exit: (c) => exits.push(c) });
    g.settle();
    g.onBeforeExit();
    expect(exits).toEqual([]);
    expect(fatal).toEqual([]);
  });
});
