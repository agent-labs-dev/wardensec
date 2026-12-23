// biome-ignore lint/style/noRestrictedImports: the test starts the capture entry as a separate process.
import { spawnSync } from "node:child_process";
import { expect, it } from "vitest";
import { buildTrialHelpers, ROOT } from "./trial-helper.js";

it("keeps the container entry and the Docker checkout path out of the host helper", () => {
  const { host } = buildTrialHelpers();
  expect(host.bytes.includes("/app/")).toBe(false);
  expect(host.inputs).not.toContain("src/trial/capture-process.ts");
});

it("dispatches the capture entry when the engine supplies a relative script path", () => {
  const run = spawnSync(process.execPath, ["--import", "tsx", "./src/trial/capture-process.ts"], {
    cwd: ROOT,
    encoding: "utf8",
    env: {},
    timeout: 10_000,
  });
  expect(run.error).toBeUndefined();
  expect(run.status).toBe(1);
  expect(run.stdout).toBe("");
  expect(run.stderr).toBe("The trial container could not finish.\n");
});
