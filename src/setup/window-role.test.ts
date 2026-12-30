import { describe, expect, it } from "vitest";
import { serialEstateFixture } from "../install/__fixtures__/serial-estate.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { DEPLOY_ROLE_NAME, SERIAL_DEPLOY_ROLE_NAME, type WindowRefusal } from "../install/deploy-window.js";
import { WindowCleanupError } from "../install/deploy-window-caller.js";
import { leftWindowSettled, leftWindowWords, windowNotOpened } from "../install/left-window-words.js";
import { readRetire } from "../install/uninstall-ports-model.js";
import { type A02Input, type BootstrapDeps, runA02, windowRecovery } from "./bootstrap/index.js";
import { windowRefusalLines } from "./window.js";
import { judgeWindow, readWindowStatus, windowCommandDoor } from "./window-status.js";

// The live defect (a release candidate's A02 stop on a fresh install, ECS and EKS alike): the window was on
// Wardensec-DeployV2, and the stop and its by-hand procedure named Wardensec-Deploy, a role the install does not have.
// Every window stop and by-hand command names the role that holds the window; the policies keep their names.

const LEGACY_ROLE_NAME =
  / --role-name Wardensec-Deploy(?!V2)\b|role\/Wardensec-Deploy(?!V2)\b|role Wardensec-Deploy(?!V2)\b/;

describe("the deploy role a window stop names", () => {
  it("names Wardensec-DeployV2 in the A02 stop's by-hand recovery on a fresh serial install", () => {
    const words = windowRecovery(SERIAL_DEPLOY_ROLE_NAME).join(" ");
    expect(words).toContain("iam list-attached-role-policies --role-name Wardensec-DeployV2");
    expect(words).toContain("iam list-role-policies --role-name Wardensec-DeployV2");
    expect(words).toContain("iam tag-role --role-name Wardensec-DeployV2");
    expect(words).toContain("Inspect role/Wardensec-DeployV2");
    expect(words).not.toMatch(LEGACY_ROLE_NAME);
    // The policy names are the same on both roles.
    expect(words).toContain("all six non-fuse Wardensec-Deploy grant policies first");
    expect(words).toContain("Wardensec-Deploy-Fuse or Wardensec-Deploy-Ecs-Fuse");
    expect(words).toContain("warden setup recover --window");
    // A legacy install keeps its own role.
    expect(windowRecovery(DEPLOY_ROLE_NAME).join(" ")).toContain("--role-name Wardensec-Deploy ");
    expect(windowRecovery(DEPLOY_ROLE_NAME).join(" ")).not.toContain("Wardensec-DeployV2");
  });

  it("names the role that holds the window when A02's cleanup could not be verified", async () => {
    const stop = (role: string) =>
      runA02(
        { window: {} } as unknown as BootstrapDeps,
        {
          get release(): never {
            throw new WindowCleanupError(
              "this run's lease is still present; temporary policies still attached",
              role,
              new Error("the lease ran out"),
            );
          },
        } as unknown as A02Input,
      );
    const fresh = await stop(SERIAL_DEPLOY_ROLE_NAME);
    expect(fresh).toMatchObject({ state: "refused" });
    if (fresh.state !== "refused") throw new Error("unreachable");
    expect(fresh.detail).toContain("Deploy-window cleanup on role/Wardensec-DeployV2 could not be verified");
    expect(fresh.detail).not.toMatch(LEGACY_ROLE_NAME);
    expect(fresh.next?.join(" ")).toContain("--role-name Wardensec-DeployV2");
    expect(fresh.next?.join(" ")).not.toMatch(LEGACY_ROLE_NAME);
    const legacy = await stop("Wardensec-Deploy");
    if (legacy.state !== "refused") throw new Error("unreachable");
    expect(legacy.detail).toContain("Deploy-window cleanup on role/Wardensec-Deploy could not be verified");
  });

  it("names the window's role in a window refusal, an uninstall's held window and the install service's busy answer", () => {
    const refusal = windowRefusalLines(
      { ok: false, code: "GATE_DEPLOY_WINDOW_REFUSED", detail: "IAM refused TagRole" },
      "warden setup go",
      SERIAL_DEPLOY_ROLE_NAME,
    ).join(" ");
    expect(refusal).toContain("The deploy window on role/Wardensec-DeployV2 did not open");
    expect(refusal).toContain("may tag role/Wardensec-DeployV2 and attach its Wardensec-Deploy policies");
    expect(refusal).not.toMatch(LEGACY_ROLE_NAME);

    const marker = leftWindowWords(
      { state: "held", by: "marker", stacks: [] } as unknown as Parameters<typeof leftWindowWords>[0],
      "earlier",
      SERIAL_DEPLOY_ROLE_NAME,
    );
    expect(marker).toContain("The deploy window of role Wardensec-DeployV2");
    expect(marker).toContain("aws iam list-role-tags --role-name Wardensec-DeployV2");
    expect(marker).not.toMatch(LEGACY_ROLE_NAME);
    const grant = leftWindowWords(
      { state: "held", by: "grant", count: 1 } as unknown as Parameters<typeof leftWindowWords>[0],
      "earlier",
      SERIAL_DEPLOY_ROLE_NAME,
    );
    expect(grant).toContain("Role Wardensec-DeployV2 holds 1 grant");
    expect(grant).toContain("a policy other than Wardensec-Deploy-1..6");
    expect(grant).toContain("--role-name Wardensec-DeployV2");
    expect(
      leftWindowSettled(
        { state: "settled", expired: 1, stacks: [], detached: 6 } as unknown as Parameters<typeof leftWindowSettled>[0],
        SERIAL_DEPLOY_ROLE_NAME,
      ),
    ).toContain("deploy window of role Wardensec-DeployV2");
    expect(windowNotOpened("held", SERIAL_DEPLOY_ROLE_NAME)).toContain("role Wardensec-DeployV2");
    expect(windowNotOpened("held", SERIAL_DEPLOY_ROLE_NAME)).toContain("`warden setup window-status` shows what holds");
    expect(windowNotOpened("held", SERIAL_DEPLOY_ROLE_NAME, Date.parse("2026-12-23T20:50:13Z"))).toContain(
      "Run `warden uninstall` again at or after 2026-12-23T20:50:13.000Z.",
    );

    const busy = readRetire({ ok: false, code: "RETIRE_DEPLOY_WINDOW_BUSY", detail: "x" }, SERIAL_DEPLOY_ROLE_NAME);
    expect(busy).toMatchObject({ ok: false });
    expect(busy && !busy.ok ? busy.detail : "").toContain("deploy window of role Wardensec-DeployV2");
    expect(busy && !busy.ok ? busy.detail : "").toContain("`warden setup window-status` shows what holds the window");
    // A legacy install's words stay as they were.
    const legacy = readRetire({ ok: false, code: "RETIRE_DEPLOY_WINDOW_BUSY", detail: "x" }, DEPLOY_ROLE_NAME);
    expect(legacy && !legacy.ok ? legacy.detail : "").toContain("deploy window of role Wardensec-Deploy held");
    expect(legacy && !legacy.ok ? legacy.detail : "").not.toContain("window-status");
  });

  // Live: a stop on the window said only "try again", with no time and no command.
  it("says when to run again and which command shows the hold, and never blames permissions for an AWS fault", () => {
    const until = Date.parse("2026-12-23T20:50:13Z");
    const lines = (over: Partial<WindowRefusal>) =>
      windowRefusalLines(
        { ok: false, code: "GATE_DEPLOY_WINDOW_REFUSED", detail: "the journal write failed", ...over },
        "warden setup go",
        SERIAL_DEPLOY_ROLE_NAME,
      ).join(" ");
    const again = "Run `warden setup go` again at or after that time.";
    for (const said of [
      lines({ code: "GATE_DEPLOY_WINDOW_BUSY", heldUntilMs: until }),
      lines({ code: "GATE_DEPLOY_NOT_SETTLED", heldUntilMs: until }),
      lines({ serviceFault: true, heldUntilMs: until }),
    ]) {
      expect(said).toContain("can last until 2026-12-23T20:50:13.000Z.");
      expect(said).toContain(again);
      expect(said).toContain("`warden setup window-status` shows what holds the window, until when");
    }
    expect(lines({ code: "GATE_DEPLOY_WINDOW_BUSY" })).toContain("`warden setup window-status` shows");
    const fault = lines({ serviceFault: true });
    expect(fault).toContain("AWS did not complete the call. No permission was refused.");
    expect(fault).not.toContain("may tag role/");
    expect(lines({})).toContain("may tag role/");
  });
});

// The window commands an A02 stop prints (recover --window, window-status) read the window where it is: on a fresh
// serial install that is Wardensec-DeployV2 and its protocol-3 journal, not the legacy role and reader.
describe("the window commands' door", () => {
  const scope = { account: "111122223333", partition: "aws", region: "us-east-1", install: "abcd2345" };

  async function serial(extraTags: readonly { Key: string; Value: string }[] = []) {
    const f = await serialEstateFixture(scope);
    const roles: unknown[] = [];
    const fallback: AwsCaller = {
      call: (_service, action, input, output) => {
        if (action === "DescribeStacks" && input.StackName !== "wardensec-base")
          throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
        if (action === "ListChangeSets") return Promise.resolve(output.parse({ Summaries: [] }));
        if (action === "DescribeStacks") {
          // The live base carries its hosting, which the window's policy scope reads.
          const stack = f.baseStack();
          const Parameters = [...stack.Parameters, { ParameterKey: "Hosting", ParameterValue: "ecs" }];
          return Promise.resolve(output.parse({ Stacks: [{ ...stack, Parameters }] }));
        }
        if (action === "ListRoleTags" || action === "ListAttachedRolePolicies" || action === "ListRolePolicies") {
          roles.push(input.RoleName);
          return Promise.resolve(
            output.parse(
              action === "ListRoleTags"
                ? {
                    Tags: [
                      { Key: "product", Value: "wardensec" },
                      { Key: "wardensec:install", Value: scope.install },
                      { Key: "wardensec:hosting", Value: "ecs" },
                      ...extraTags,
                    ],
                    IsTruncated: false,
                  }
                : action === "ListAttachedRolePolicies"
                  ? { AttachedPolicies: [], IsTruncated: false }
                  : { PolicyNames: [], IsTruncated: false },
            ),
          );
        }
        return Promise.reject(new Error(`unexpected ${action}`));
      },
    };
    return { f, aws: f.door(fallback), roles };
  }

  it("reads Wardensec-DeployV2 and its verified serial journal when wardensec-base admits the fresh role", async () => {
    const { f, aws, roles } = await serial();
    const base = {
      id: f.state.baseId,
      name: "wardensec-base",
      status: "CREATE_COMPLETE",
      createdAt: new Date(0),
      lastUpdatedAt: null,
      parameters: { InstallId: scope.install, DeployJournalVersion: f.state.version, Hosting: "ecs" },
      outputs: { DeployRoleArn: f.state.baseRoleArn },
    };
    const door = await windowCommandDoor({ aws, ...scope, base });
    expect(door.raw.roleGeneration).toBe("2");
    const status = await readWindowStatus(door.raw, door.journal);
    expect(status.lines.join("\n")).toContain("The serial deploy-window record: admitted.");
    expect(status.lines.join("\n")).not.toContain("could not be");
    expect(status.roleGeneration).toBe("2");
    expect(roles.length).toBeGreaterThan(0);
    expect(new Set(roles)).toEqual(new Set(["Wardensec-DeployV2"]));
  });

  // The live stop's state: the serial record active under an admin lease that ran out, its tags left on the role.
  it.each(["ecs", "eks"] as const)(
    "names recover --window, not another status read, for a serial window whose lease ran out (%s)",
    async (hosting) => {
      const until = 1_797_060_308_000;
      const key = "wardensec:window:admin:67ae417fefafa7f7";
      const { f, aws } = await serial([{ Key: key, Value: String(until / 1000) }]);
      await f.journal.replace(f.bound, {
        ...f.bound.state,
        phase: "active",
        epoch: "ea61e9f0-fdfa-4692-947c-ed3f618fffdf",
        manifest: "f".repeat(64),
        lease: { key, issued: until - 1_200_000, until, firstAttach: until - 900_000, parkUntil: null },
      });
      let now = until - 11_000;
      const door = await windowCommandDoor({
        aws,
        ...scope,
        base: {
          id: f.state.baseId,
          name: "wardensec-base",
          status: "CREATE_COMPLETE",
          createdAt: new Date(0),
          lastUpdatedAt: null,
          parameters: { InstallId: scope.install, DeployJournalVersion: f.state.version },
          outputs: { DeployRoleArn: f.state.baseRoleArn },
        },
        now: () => now,
      });
      const live = await judgeWindow(door.raw, door.journal, { ...scope, hosting }, aws);
      const next = live.lines.at(-1);
      expect(next).toContain(`wait until ${new Date(until).toISOString()}`);
      expect(next).toContain("warden setup recover --window");
      expect(next).not.toContain("window-status");
      const unread = await judgeWindow(
        {
          ...door.raw,
          roleTags: () => Promise.reject(new Error("Cannot read role tags")),
        },
        door.journal,
        { ...scope, hosting },
        aws,
      );
      expect(unread.tags).toBeNull();
      expect(unread.verdict.kind).toBe("held");
      expect(unread.lines.at(-1)).toBe(next);
      expect(unread.lines.join(" ")).toContain("Not read:");
      now = until + 11_000;
      const judged = await judgeWindow(
        door.raw,
        door.journal,
        { install: scope.install, region: scope.region, hosting },
        aws,
      );
      expect(judged.verdict).toEqual({ kind: "held", next: "Run warden setup recover --window." });
      expect(judged.lines).toContain("Next: Run warden setup recover --window.");
    },
  );

  it("keeps the legacy role on a legacy base, and refuses a base that names the fresh role without verifying it", async () => {
    const { f, aws } = await serial();
    const legacy = await windowCommandDoor({
      aws,
      ...scope,
      base: {
        id: f.state.baseId,
        name: "wardensec-base",
        status: "UPDATE_COMPLETE",
        createdAt: new Date(0),
        lastUpdatedAt: null,
        parameters: { InstallId: scope.install },
        outputs: { DeployRoleArn: `arn:aws:iam::${scope.account}:role/Wardensec-Deploy` },
      },
    });
    expect(legacy.raw.roleGeneration).toBeUndefined();
    await expect(
      windowCommandDoor({
        aws,
        ...scope,
        base: {
          id: f.state.baseId,
          name: "wardensec-base",
          status: "CREATE_COMPLETE",
          createdAt: new Date(0),
          lastUpdatedAt: null,
          parameters: { InstallId: scope.install },
          outputs: { DeployRoleArn: f.state.baseRoleArn },
        },
      }),
    ).rejects.toThrow(/does not verify the fresh deploy role/);
  });
});
