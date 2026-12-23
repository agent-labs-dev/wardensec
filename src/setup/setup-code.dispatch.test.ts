import { describe, expect, it } from "vitest";
import { pinned } from "../../tools/pinned.js";
import { BOOTSTRAP_CLOSED_WORDS } from "../gate/mode.js";
import { memoryIo } from "./__fixtures__/acts.js";
import { SDK_ACCOUNT, SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { setupDispatch } from "./dispatch.js";
import { drawSetupCode } from "./genesis.js";

const counting = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 255);
const INSTALL = "abcdefgh";
const NOW = new Date("2026-11-07T04:00:00Z").getTime();
const HOUR = 3_600_000;

function estate(gateBootstrap: "yes" | "no", signed: boolean, createdHoursAgo = 2) {
  const stacks: Record<string, { ParameterKey: string; ParameterValue: string }[]> = {
    "wardensec-gate": [{ ParameterKey: "GateBootstrap", ParameterValue: gateBootstrap }],
    "wardensec-hub": [
      { ParameterKey: "InstallId", ParameterValue: INSTALL },
      { ParameterKey: "AuthorityGeneration", ParameterValue: "01" },
    ],
  };
  return sdkLoader({
    "cloudformation:DescribeStacks": (input) => {
      const parameters = stacks[String(input.StackName)];
      if (parameters === undefined) throw new SdkError("ValidationError", 400);
      const CreationTime = new Date(NOW - createdHoursAgo * HOUR);
      return {
        Stacks: [{ StackName: input.StackName, StackStatus: "UPDATE_COMPLETE", Parameters: parameters, CreationTime }],
      };
    },
    "s3:GetObject": (input) => {
      expect(input.Bucket).toBe(`wardensec-authority-${SDK_ACCOUNT}-${INSTALL}-g01`);
      if (!signed) throw new SdkError("NoSuchKey", 404);
      return { Body: {} };
    },
  });
}

const OWNER = "you@example.test";

async function code(
  loader: ReturnType<typeof sdkLoader>["loader"],
  terminal = { isTTY: true, stdoutIsTTY: true },
  watchScope: "this-account" | "missing" = "this-account",
) {
  const files = memoryIo();
  files.write(
    "/journal/answers.json",
    JSON.stringify({
      v: 2,
      region: "us-east-1",
      cluster: "demo-cluster",
      zone: "warden.example.test",
      firstOperatorEmail: OWNER,
      stateRetentionDays: "30",
      whereDnsLives: "elsewhere",
      ...(watchScope === "missing" ? {} : { watchScope }),
    }),
  );
  const out: string[] = [];
  const err: string[] = [];
  const exit = await setupDispatch(["setup", "code", "--journal", "/journal"], {
    files,
    env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
    stdout: (t) => void out.push(t),
    stderr: (t) => void err.push(t),
    exists: () => false,
    ...terminal,
    drawBytes: counting,
    now: () => NOW,
    loader,
  });
  return { exit, text: out.join(""), errors: err.join(""), files };
}

describe("`warden setup code` against the install's own window", () => {
  const drawn = drawSetupCode(counting, OWNER);

  it("draws no words once A11 has closed the window and nothing is signed, and says to start again", async () => {
    const r = await code(estate("no", false).loader);
    expect(r.exit).toBe(65);
    expect(r.text).toBe("");
    expect(r.errors).toContain("no words were drawn");
    expect(r.errors).toContain("GATE_BOOTSTRAP_CLOSED");
    expect(r.errors).toContain(BOOTSTRAP_CLOSED_WORDS);
    expect(r.errors).toContain("run warden uninstall and start again from A02 before the first signature");
    expect(r.errors).not.toContain(drawn.commitment);
  });

  it("draws no words once the 72-hour window has passed, though GateBootstrap still says yes", async () => {
    const r = await code(estate("yes", false, 73).loader);
    expect(r.exit).toBe(65);
    expect(r.text).toBe("");
    expect(r.errors).toContain("no words were drawn");
    expect(r.errors).toContain("the bootstrap window ended 72 hours after A02");
  });

  it("draws as before while the window is open", async () => {
    const r = await code(estate("yes", false).loader);
    expect(r.exit).toBe(0);
    expect(r.errors).toBe("");
    expect(r.text).toContain(drawn.commitment);
  });

  it("draws as before after a first signature", async () => {
    const r = await code(estate("no", true).loader);
    expect(r.exit).toBe(0);
    expect(r.text).toContain(drawn.commitment);
  });

  it("keeps the saved owner and draws nothing until an old file has a Watch scope answer", async () => {
    const sdk = estate("yes", false);
    const r = await code(sdk.loader, undefined, "missing");
    expect(r.exit).toBe(65);
    expect(r.errors).toMatch(pinned("setup answers", " --watch-scope"));
    expect(r.text).toBe("");
    expect(sdk.calls).toEqual([]);
  });

  it("draws as before when no install is there yet", async () => {
    const none = sdkLoader({
      "cloudformation:DescribeStacks": () => {
        throw new SdkError("ValidationError", 400);
      },
    });
    const r = await code(none.loader);
    expect(r.exit).toBe(0);
    expect(r.text).toContain(drawn.commitment);
    expect(r.text).not.toContain("was not read");
  });

  it("draws, and says the window was not read, when the install service's stack could not be read", async () => {
    const r = await code(sdkLoader({}).loader);
    expect(r.exit).toBe(0);
    expect(r.text).toContain(drawn.commitment);
    expect(r.text).toContain("was not read");
  });
});

describe("`warden setup code` delivers the words only to the private file, with or without a terminal", () => {
  const drawn = drawSetupCode(counting, OWNER);

  for (const [name, terminal] of [
    ["standard input", { isTTY: false, stdoutIsTTY: true }],
    ["standard output", { isTTY: true, stdoutIsTTY: false }],
    ["either", { isTTY: false, stdoutIsTTY: false }],
    ["both", { isTTY: true, stdoutIsTTY: true }],
  ] as const) {
    it(`draws to the private file and prints no word when ${name} is not a terminal`, async () => {
      const r = await code(estate("yes", false).loader, terminal);
      expect(r.exit, r.errors).toBe(0);
      expect(r.text).toContain("Your setup words are saved privately at ");
      expect(r.text).toContain(drawn.commitment);
      for (const w of drawn.words) expect(r.text + r.errors).not.toMatch(new RegExp(`\\b${w}\\b`));
      const saved = [...r.files.files.entries()].find(([name]) => name.includes("setup-words-"));
      expect(saved?.[1]).toContain(drawn.words.join(" "));
    });
  }
});
