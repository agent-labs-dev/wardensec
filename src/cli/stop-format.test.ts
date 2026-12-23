import { expect, it } from "vitest";
import { exitCodeForStopClass, launcherStopExit, STOP_CLASSES } from "../model/exit.js";
import { formatStop, type Stop } from "./stop-format.js";

it.each([
  ["GATE_DEPLOY_WINDOW_BUSY", 75],
  ["ALERTS_UNCONFIRMED", 65],
  ["LAUNCHER_LOCK_STALE", 78],
  ["ROOT_PIN", 1],
] as const)("%s says what happened and exits %d", (code: Stop["code"], exit) => {
  const cause = "The recorded reason remains visible.";
  expect(formatStop({ code, cause, next: "warden setup plan" })).toEqual({
    exit,
    lines: [`${code}: ${cause}`, "Next:", "  warden setup plan"],
  });
});

it("drives every classified code through the printed stop to its class exit", () => {
  const cause = "The recorded reason remains visible.";
  for (const [code, stopClass] of Object.entries(STOP_CLASSES) as [
    Stop["code"],
    (typeof STOP_CLASSES)[Stop["code"]],
  ][]) {
    const exit = exitCodeForStopClass(stopClass);
    expect(formatStop({ code, cause, next: "warden setup plan" }), code).toEqual({
      exit,
      lines: [`${code}: ${cause}`, "Next:", "  warden setup plan"],
    });
    expect(launcherStopExit(code), code).toBe(exit);
  }
});
