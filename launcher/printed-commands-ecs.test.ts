import { expect, it } from "vitest";
import { INSTALL_STATES, printedCommandJourney } from "./printed-commands-journey.js";

const REQUIRED_STATES = [
  "fresh-empty-home",
  "fresh-inside-72h-floor",
  "fresh-after-72h-floor",
  "answers-saved",
  "plan-approved-mid-apply",
  "installed-closed",
  "removed",
] as const;

it("covers all 7 named install states", () => {
  expect([...INSTALL_STATES]).toEqual([...REQUIRED_STATES]);
});

printedCommandJourney("ecs", REQUIRED_STATES);
