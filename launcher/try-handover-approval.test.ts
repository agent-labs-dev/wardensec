import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { goAccount } from "../src/setup/bootstrap/__fixtures__/go-account.js";
import { installHandoverCommand } from "../src/trial/handover.js";
import { harvestCommandsFromText } from "../tools/printed-commands.js";
import { ago, DAY, ROOT1, run, SHELLS, sha } from "./fixture.js";
import { setupWorld } from "./setup-world.js";

it("replays the printed handover through the launcher and reaches setup's one approval", async () => {
  const setup = goAccount(false);
  const release = setup.release.dir.release.verified.text.release;
  const scope = {
    account: "111122223333",
    partition: "aws",
    region: "eu-central-1",
    release: release.startsWith("v") ? release : `v${release}`,
    root: sha(ROOT1),
  } as const;
  const caller = `arn:aws:sts::${scope.account}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/you@example.com`;
  const world = setupWorld({ name: scope.release, seq: 2, date: ago(10 * DAY), channel: "stable" }, {}, true);
  try {
    const shell = SHELLS[0];
    expect(shell).toBeDefined();
    if (shell === undefined) throw new Error("Missing launcher test shell");
    const command = harvestCommandsFromText(installHandoverCommand(scope)).concrete[0];
    expect(command).toBeDefined();
    if (command === undefined) throw new Error("No command was printed for replay");
    run(world, shell, command.slice(1), {
      env: { WD_SETUP_PROMPT: "ecs", WD_ACCOUNT: scope.account, WD_ARN: caller },
    });
    // The fake engine records the argv that would reach the signed setup entry. The
    // install fixture takes those same options through real setup with a fake AWS estate.
    const dispatched = readFileSync(join(world.dir, "engine/setup-argv"), "utf8").trim().split("\n").at(-1);
    const argv: string[] = JSON.parse(dispatched ?? "[]");
    expect(argv).toEqual(["setup", "--region", scope.region, "--to", scope.release]);
    let rereads = 0;
    setup.executionIdentity(() => {
      rereads += 1;
      return { Account: scope.account, Arn: caller };
    });
    const plan = await setup.run({
      firstRun: ["wardensec.example.com", "you@example.com"],
      tty: true,
      runId: "1a".repeat(12),
      parameters: argv.slice(1),
    });
    expect(rereads).toBeGreaterThan(0);
    expect(plan.asked.filter((line) => line.startsWith("Approve: type "))).toHaveLength(1);
    expect(plan.text).toContain("Plan left unapproved. Nothing was applied.");
    expect(setup.applied).toEqual([]);
  } finally {
    setup.restore();
    rmSync(world.dir, { recursive: true, force: true });
  }
}, 120_000);
