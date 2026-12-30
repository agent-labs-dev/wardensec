import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { asInstances, inventory } from "../../footprint/__fixtures__/uninstall.js";
import { WHY_SINCE_V010 } from "../../footprint/why.js";
import { stackEvidence } from "../../install/removal-evidence.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { approvalFile, journalFailure, localApproval, stoppedApproval } from "./local-approval.js";
import { nodeNamesIo } from "./names.js";

describe("stoppedApproval", () => {
  it("saves into an estate directory that has no folder for the install yet", async () => {
    const dir = makeTempDir("stopped-approval-");
    const scope = { install: "abcd1234", account: "111111111111", region: "us-east-1", partition: "aws" };
    const stack =
      "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-base/00000000-0000-0000-0000-000000000000";
    const targets = { "wardensec-base": stack };
    expect(existsSync(join(dir, scope.install))).toBe(false);
    const approval = stoppedApproval(nodeNamesIo(), dir, scope, targets);
    approval.save(new Map(), [], [], [], {
      "wardensec-base": await stackEvidence(() => Promise.resolve({ items: [], next: null })),
    });
    expect(approval.read()?.stacks).toHaveProperty("wardensec-base");
  });
});

describe("localApproval", () => {
  it("saves an inventory v0.1.0 can still read, and gives every reason back on reading", () => {
    const inv = inventory();
    const whys = (rows: readonly { why: string | null }[]) => rows.map((r) => r.why);
    expect(whys(inv.rows)).toEqual(expect.arrayContaining([...WHY_SINCE_V010]));
    const dir = makeTempDir("local-approval-");
    const scope = { install: inv.install_id, account: "111111111111", region: "us-east-1", partition: "aws" };
    // The uninstall takes its lock in this folder before it saves an approval.
    mkdirSync(join(dir, scope.install));
    const approval = localApproval(nodeNamesIo(), dir, scope, {});
    approval.save(
      { inventory: inv, defend: { on: false, live_items: 0 } },
      "01JZ0000000000000000000000",
      new Map(),
      2_000,
      { roleId: "AROAEXAMPLE1234567890", stacks: {} },
      1_000,
    );
    const file = readFileSync(approvalFile(dir, scope.install), "utf8");
    for (const id of WHY_SINCE_V010) expect(file).not.toContain(`"${id}"`);
    expect(whys(approval.read()?.inventory.rows ?? [])).toEqual(whys(inv.rows));
  });

  it.each([
    ["Watch", ["member"]],
    ["Watch and Defend", ["member", "member-defend"]],
  ] as const)("asks for the organization's policies through every later save of a removal of %s", (_name, parts) => {
    const alone = inventory({ members: false });
    const members = asInstances(inventory()).rows.filter((r) => parts.some((part) => part === r.part));
    const dir = makeTempDir("local-approval-");
    const scope = { install: alone.install_id, account: "111111111111", region: "us-east-1", partition: "aws" };
    mkdirSync(join(dir, scope.install));
    const approval = localApproval(nodeNamesIo(), dir, scope, {});
    const save = (rows: typeof members, run: string, until: number, now: number) =>
      approval.save(
        {
          inventory: { ...alone, rows: [...alone.rows, ...rows] },
          defend: { on: false, live_items: 0 },
          organization: false,
        },
        run,
        new Map(),
        until,
        { roleId: "AROAEXAMPLE1234567890", stacks: {} },
        now,
      );
    const first = "01JZ0000000000000000000000";
    const beside = join(dir, scope.install, `uninstall-${first}-organization`);
    save(members, first, 2_000, 1_000);
    expect(approval.read()?.plan.handoff).toBeDefined();
    rmSync(beside);
    save(members, first, 2_000, 1_500);
    expect(existsSync(beside)).toBe(false);
    expect(approval.read()?.plan.handoff).toBeDefined();
    // Signed afresh once the first approval ended, each time with the member stacks already deleted.
    for (const [n, run] of ["01JZ0000000000000000000001", "01JZ0000000000000000000002"].entries()) {
      save([], run, 4_000 + n * 2_000, 3_000 + n * 2_000);
      expect(approval.read()?.run).toBe(run);
      expect(approval.read()?.plan.handoff).toBeDefined();
    }
  });
});

describe("journalFailure", () => {
  it("never repeats a journal file's contents", () => {
    let parsed: unknown;
    try {
      JSON.parse('{"stacks": MARKER-FROM-FILE');
    } catch (error) {
      parsed = error;
    }
    expect(journalFailure(parsed)).toBe("a journal file could not be read or written");
    expect(journalFailure(new Error("MARKER-FROM-FILE"))).not.toContain("MARKER");
  });

  it("names Warden's own reasons and filesystem codes", () => {
    expect(journalFailure(new Error("the approved stack changed"))).toBe("the approved stack changed");
    expect(journalFailure(Object.assign(new Error("open /x/y"), { code: "ENOENT" }))).toBe("filesystem error ENOENT");
  });
});
