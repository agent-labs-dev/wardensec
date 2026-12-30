import { expect, it } from "vitest";
import { LAUNCHER_HELP } from "../../cli/catalogue.js";
import { type LANE_PAUSE_WORDS, signedLanePauseSentence } from "./agents.js";

const commandByPause = {
  pending: "status",
  denied: "status",
  "invalid-schema": "status",
  unknown: "status",
  budget: "status",
  throttled: "status",
  transient: "status",
  route: "footprint --plain",
} as const satisfies Record<keyof typeof LANE_PAUSE_WORDS, string>;

it.each(Object.entries(commandByPause))("gives the catalogued next command for %s", (reason, command) => {
  const [verb, option] = command.split(" ");
  const entry = LAUNCHER_HELP.find(([name]) => name === verb);
  expect(entry).toBeDefined();
  if (option !== undefined) expect(entry?.[2]?.join(" ")).toContain(option);
  expect(signedLanePauseSentence(reason as keyof typeof LANE_PAUSE_WORDS)).toContain(`Run warden ${command} to `);
});

it("sends a paused access check to a new signature and promises no check by itself", () => {
  expect(signedLanePauseSentence("denied", true)).toBe(
    "Paused. Bedrock denied access to the signed model. Fix its access, then sign the choice again to run a new check.",
  );
  expect(signedLanePauseSentence("unknown", true)).toBe(
    "Paused. Warden could not confirm the model call's outcome. Review the access check, then sign the choice again to run a new one.",
  );
});
