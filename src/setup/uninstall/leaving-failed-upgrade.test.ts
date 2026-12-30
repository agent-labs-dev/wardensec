import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { setupAws } from "../aws.js";
import { uninstallEntry } from "../uninstall-entry.js";

// An upgrade changes the application stack, wardensec-ecs. When the change fails and AWS cannot roll it back, the stack
// stays in UPDATE_ROLLBACK_FAILED. CloudFormation accepts a delete in that state, so `warden uninstall` and the
// administrator guide in docs/operations.md must accept it too.

const ACCOUNT = "111111111111";
const REGION = "us-east-1";
const NOW = Date.parse("2026-10-23T10:00:00Z");
const ECS = "wardensec-ecs";
const HUB = "wardensec-hub";

type Loader = ReturnType<typeof uninstallEstate>["loader"];
type Command = { action: string; input: Record<string, unknown> };
type Cloudformation = {
  CloudFormationClient: new (options: { region: string }) => { send(cmd: Command): Promise<unknown> };
};

/** An ECS install after an upgrade: AWS answers `state.is` for wardensec-ecs until its delete starts. */
function afterUpgrade(is: string) {
  const e = uninstallEstate({ ecs: {} });
  const state = { is };
  const loader = (async (pkg: string) => {
    const mod = (await e.loader(pkg)) as Cloudformation;
    if (pkg !== "@aws-sdk/client-cloudformation") return mod;
    class CloudFormationClient extends mod.CloudFormationClient {
      override async send(cmd: Command) {
        const answer = (await super.send(cmd)) as { Stacks?: { StackName: string; StackStatus: string }[] };
        for (const row of answer.Stacks ?? [])
          if (row.StackName === ECS && /^(CREATE|UPDATE)_COMPLETE$/.test(row.StackStatus)) row.StackStatus = state.is;
        return answer;
      }
    }
    return new Proxy(mod, {
      get: (target, name) => (name === "CloudFormationClient" ? CloudFormationClient : Reflect.get(target, name)),
    });
  }) as Loader;
  // The computer keeps the journal between runs, so a second run continues the first.
  const files = new Map<string, { text: string; mode: number }>();
  let clock = Math.max(NOW, e.clock());
  e.clock = () => clock;
  const uninstall = async () => {
    const printed: string[] = [];
    const r = await uninstallEntry({
      aws: setupAws({ region: REGION, loader }),
      readOnly: readOnlyAws({ region: REGION, loader }),
      loader,
      transport: e.transport,
      region: REGION,
      account: ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/you`,
      ask: () => Promise.resolve(e.inventory.install_id),
      print: (lines) => void printed.push(...lines),
      now: () => clock,
      sleep: (ms: number) => {
        clock += ms;
        return Promise.resolve();
      },
      fold: e.fold,
      journalDir: "/journal",
      namesIo: withdrawnZoneJournal(memoryNamesIo(files)),
    });
    return { r, printed, left: [...e.stacks].sort() };
  };
  return { state, uninstall };
}

describe("a signed `warden uninstall` after an upgrade of wardensec-ecs", () => {
  it.each(["UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"])("finishes when AWS reports %s", async (is) => {
    const { r, printed, left } = await afterUpgrade(is).uninstall();
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(left).toEqual([]);
  });

  it("finishes when the upgrade failed and AWS could not roll it back", async () => {
    const { r, printed, left } = await afterUpgrade("UPDATE_ROLLBACK_FAILED").uninstall();
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(left).toEqual([]);
  });

  it("does not remove the hub and then leave the application stack running", async () => {
    const { left } = await afterUpgrade("UPDATE_ROLLBACK_FAILED").uninstall();
    // Either the removal stops before its first delete, or it takes both. The hub alone must not go: after it, nobody can
    // sign anything any more, and no `warden upgrade` can repair the application stack.
    expect(left.includes(ECS) && !left.includes(HUB)).toBe(false);
  });

  it("names the state of the stack when it stops there", async () => {
    const f = afterUpgrade("UPDATE_ROLLBACK_FAILED");
    await f.uninstall();
    const again = await f.uninstall();
    if (again.r.exit !== 0) expect(again.printed.join("\n")).toContain("UPDATE_ROLLBACK_FAILED");
  });

  // This holds only when the rollback ran with Warden's own deploy role and every resource kept its ID. After a rollback
  // with another role, the next run refuses the stack for good.
  it("continues once a person has finished the rollback in CloudFormation", async () => {
    const f = afterUpgrade("UPDATE_ROLLBACK_FAILED");
    await f.uninstall();
    f.state.is = "UPDATE_ROLLBACK_COMPLETE";
    const again = await f.uninstall();
    expect(again.r, again.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(again.left).toEqual([]);
  });

  it("deletes nothing at all while an update of the stack runs, and names the state", async () => {
    const f = afterUpgrade("UPDATE_ROLLBACK_IN_PROGRESS");
    const { r, printed, left } = await f.uninstall();
    expect(r.exit).toBe(1);
    expect(left).toContain(ECS);
    expect(left).toContain(HUB);
    expect(printed.join("\n")).toContain("UPDATE_ROLLBACK_IN_PROGRESS");
    f.state.is = "UPDATE_ROLLBACK_COMPLETE";
    const again = await f.uninstall();
    expect(again.r, again.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(again.left).toEqual([]);
  });
});

it("is accepted by the administrator guide too, the way out when every passkey is lost", () => {
  const guide = readFileSync(new URL("../../../docs/operations.md", import.meta.url), "utf8");
  const states = /case "\$status" in\n {2}([A-Z_|]+)\) ;;\n {2}\*\) exit 1 ;;/.exec(guide)?.[1]?.split("|");
  expect(states).toContain("UPDATE_ROLLBACK_COMPLETE");
  expect(states).toContain("UPDATE_ROLLBACK_FAILED");
  expect(states).not.toContain("UPDATE_ROLLBACK_IN_PROGRESS");
});
