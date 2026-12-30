import { beforeEach, describe, expect, it, vi } from "vitest";
import { asInstances, inventory } from "../../footprint/__fixtures__/uninstall.js";
import type { InstallInventory } from "../../footprint/record.js";
import type { PlanStep } from "../../footprint/uninstall-plan.js";
import { type Progress, readProgress } from "../../footprint/uninstall-progress.js";
import { uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { SdkError } from "../__fixtures__/sdk.js";
import { setupAws } from "../aws.js";
import { uninstallEntry } from "../uninstall-entry.js";
import type { StepRun } from "./execute.js";

// A removal approved and started under v0.1.0, finished by this release from the journal and the progress it left.
// While `v010.on`, the planner numbers the member StackSets as v0.1.0 did, each by the name AWS gave its instances'
// stack, and their steps run as v0.1.0 ran them. `NUMBERED` is what v0.1.0's own planner wrote for this estate.

const v010 = vi.hoisted(() => ({ on: false, steps: [] as unknown[] }));

vi.mock("../../footprint/uninstall-plan.js", async (original) => {
  const now = await original<typeof import("../../footprint/uninstall-plan.js")>();
  return {
    ...now,
    uninstallPlan: (input: Parameters<typeof now.uninstallPlan>[0]) => {
      const plan = now.uninstallPlan(input);
      if (!v010.on) return plan;
      const steps = numberedAsV010(plan.steps, input.inventory);
      if (input.earlier_steps !== true) v010.steps = steps;
      return { ...plan, steps };
    },
  };
});

vi.mock("../../install/uninstall-ports.js", async (original) => {
  const now = await original<typeof import("../../install/uninstall-ports.js")>();
  return {
    ...now,
    uninstallPortsOf: (x: Parameters<typeof now.uninstallPortsOf>[0]) => {
      const ports = now.uninstallPortsOf(x);
      if (!v010.on) return ports;
      const lookUp = async (StackSetName: string): Promise<StepRun> => {
        try {
          await x.admin.call("cloudformation", "DescribeStackSet", { StackSetName, CallAs: "DELEGATED_ADMIN" }, ANY);
          return { failed: "ManagementAccountAct" };
        } catch (error) {
          const code = (error as { code: string }).code;
          return code === "StackSetNotFoundException" ? "absent" : { failed: code };
        }
      };
      return {
        ...ports,
        run: (step: PlanStep, ...rest: []) =>
          step.action.startsWith("delete_stackset") ? lookUp(step.target) : ports.run(step, ...rest),
      };
    },
  };
});

const NUMBERED = (target: string, accounts: number) =>
  `[{"n":5,"phase":"stacks","by":"retire","action":"delete_stackset_instances","place":null,"target":"${target}","id":null,"count":${accounts},"usd_month":0,"quarantined":false,"kind":null},{"n":6,"phase":"stacks","by":"retire","action":"delete_stackset","place":null,"target":"${target}","id":null,"count":null,"usd_month":null,"quarantined":false,"kind":null}]`;

const ANY = { parse: (v: unknown) => v } as never;

function numberedAsV010(steps: readonly PlanStep[], inv: InstallInventory): PlanStep[] {
  const own = steps.filter((s) => !s.action.startsWith("delete_stackset"));
  const stacks = new Map<string, InstallInventory["rows"][number][]>();
  for (const row of inv.rows.filter((r) => r.part === "member" || r.part === "member-defend"))
    stacks.set(row.origin.slice(6), [...(stacks.get(row.origin.slice(6)) ?? []), row]);
  const members = [...stacks.entries()].flatMap(([target, rows]) => {
    const step = {
      n: 0,
      phase: "stacks" as const,
      by: "retire" as const,
      action: "delete_stackset_instances" as const,
      place: null,
      target,
      id: null,
      count: new Set(rows.map((r) => ("account" in r.place ? r.place.account : ""))).size,
      usd_month: rows.reduce((n, r) => n + Math.round((r.usd_month ?? 0) * 100), 0) / 100,
      quarantined: rows.some((r) => r.quarantined),
      kind: null,
    };
    return [step, { ...step, action: "delete_stackset" as const, count: null, usd_month: null }];
  });
  const at = own.findIndex((s) => s.phase === "stacks");
  return [...own.slice(0, at), ...members, ...own.slice(at)].map((s, i) => ({ ...s, n: i + 1 }) as PlanStep);
}

const REGION = "us-east-1";
const HUB_ACCOUNT = "111111111111";
type Standing = { is: boolean | "unread" };
type Files = Map<string, { text: string; mode: number }>;

async function run(e: ReturnType<typeof uninstallEstate>, files: Files, waited = 0) {
  const printed: string[] = [];
  let clock = e.clock() + waited;
  e.clock = () => clock;
  const r = await uninstallEntry({
    aws: setupAws({ region: REGION, loader: e.loader }),
    readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
    loader: e.loader,
    transport: e.transport,
    region: REGION,
    account: HUB_ACCOUNT,
    partition: "aws",
    caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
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
  const last = e.progress.at(-1) ?? "";
  return { r, text: printed.join("\n"), progress: readProgress(JSON.parse(last.slice(last.indexOf("\n") + 1))) };
}

const approvalOf = (files: Files) => [...files.keys()].find((path) => path.endsWith("/uninstall-approval")) as string;
const identities = (p: Progress | null) =>
  p?.steps.map(({ n, phase, by, action, target }) => [n, phase, by, action, target]);
const memberSteps = (p: Progress | null) => p?.steps.filter((s) => s.action.startsWith("delete_stackset"));

const DAY = 86_400_000;
/** The first run, under v0.1.0. Its approval had the whole inventory, and it kept nothing beside that file. */
async function startedUnderV010(e: ReturnType<typeof uninstallEstate>, files: Files) {
  v010.on = true;
  const first = await run(e, files);
  v010.on = false;
  const file = approvalOf(files);
  for (const [path, { text }] of [...files]) {
    if (!/\/uninstall-[0-9A-Z]{26}-organization$/.test(path)) continue;
    const { whole } = JSON.parse(text) as { whole?: { inventory: InstallInventory } };
    const approval = files.get(file);
    if (whole && approval)
      files.set(file, {
        ...approval,
        text: JSON.stringify({ ...JSON.parse(approval.text), inventory: whole.inventory }),
      });
    files.delete(path);
  }
  return first;
}

beforeEach(() => {
  v010.on = false;
});

describe.each([
  ["Watch", "member", "wardensec-member", 2],
  ["Defend", "member-defend", "wardensec-member-defend", 1],
] as const)("a %s removal approved under v0.1.0", (mode, part, set, accounts) => {
  const start = (standing: Standing, cutAfterHub = false) => {
    const instances = asInstances(inventory({ chart: false })).rows.filter((r) => r.part === part);
    const target = instances[0]?.origin.slice("stack:".length) as string;
    expect(target).toMatch(new RegExp(`^StackSet-${set}-[0-9a-f-]+$`));
    const asked: unknown[] = [];
    const e = uninstallEstate({
      cutAfterHub,
      boundStorage: true,
      written: (inv) => ({ ...inv, rows: [...inv.rows, ...instances] }),
      historicalReads: {
        "cloudformation:DescribeStackSet": ({ StackSetName }) => {
          asked.push(StackSetName);
          if (standing.is === "unread") throw new SdkError("AccessDenied", 403);
          if (!standing.is) throw new SdkError("StackSetNotFoundException", 404);
          return { StackSet: { StackSetName, Status: "ACTIVE" } };
        },
      },
    });
    return { e, asked, target, files: new Map() as Files };
  };

  it("resumes before the hub is deleted, on the same steps and the same signed approval", async () => {
    const standing = { is: true };
    const { e, asked, target, files } = start(standing);
    const first = await startedUnderV010(e, files);
    expect(JSON.stringify(v010.steps.slice(4, 6))).toBe(NUMBERED(target, accounts));
    expect(first.r.code, first.text).toBe("UNINSTALL_STEP_FAILED");
    expect(memberSteps(first.progress)?.map((s) => [s.target, s.status])).toEqual([
      [target, "failed"],
      [target, "not_started"],
    ]);
    expect(e.stacks.has("wardensec-hub")).toBe(true);
    const approval = files.get(approvalOf(files))?.text;

    // The StackSet still stands: the same step stops again, now asked for by the StackSet's own name.
    asked.length = 0;
    const held = await run(e, files);
    expect(held.r.code, held.text).toBe("UNINSTALL_STEP_FAILED");
    expect(new Set(asked)).toEqual(new Set([set]));
    expect(identities(held.progress)).toEqual(identities(first.progress));
    expect(held.progress?.uninstall_id).toBe(first.progress?.uninstall_id);
    if (mode === "Defend")
      expect(held.text).toContain(`The administrator of the ${set} StackSet deletes its instances`);
    else {
      // The hub stands and wardensec-org guards it: nobody is told to take either StackSet or stack down first.
      expect(held.text).toContain(
        "Check that the StackSet wardensec-member is gone from 2 accounts. It goes with wardensec-org, which stays in place while wardensec-hub stands.",
      );
      expect(held.text).toContain("keep both in place while wardensec-hub stands");
      expect(held.text).toContain("Once this approval has ended, run warden uninstall again and approve its new plan");
      expect(held.text).not.toMatch(/by deleting wardensec-org|deletes its instances|then the StackSet/);
      for (const said of held.text.matchAll(/[^.]*delet\w+ wardensec-org[^.]*\./g))
        expect(said[0]).toMatch(
          /Once wardensec-hub is gone|as soon as wardensec-hub is gone|Deleting wardensec-org also/,
        );
    }
    expect(held.text).toContain(
      mode === "Watch"
        ? "The release this removal was approved under counted"
        : "The StackSet wardensec-member-defend still",
    );
    expect(e.stacks.has("wardensec-hub")).toBe(true);

    standing.is = false;
    const done = await run(e, files);
    expect(done.r, done.text).toEqual({ exit: 0, code: null });
    expect(identities(done.progress)).toEqual(identities(first.progress));
    expect(memberSteps(done.progress)?.map((s) => s.status)).toEqual(["absent", "absent"]);
    expect(files.get(approvalOf(files))?.text).toBe(approval);
  });

  it("resumes right after the hub is deleted, with the StackSet not found", async () => {
    const { e, target, files } = start({ is: false }, true);
    const first = await startedUnderV010(e, files);
    expect(JSON.stringify(v010.steps.slice(4, 6))).toBe(NUMBERED(target, accounts));
    expect(first.r.exit, first.text).toBe(1);
    expect(e.stacks.has("wardensec-hub")).toBe(false);
    expect(e.stacks.has("wardensec-base")).toBe(true);
    expect(memberSteps(first.progress)?.map((s) => [s.target, s.status])).toEqual([
      [target, "absent"],
      [target, "absent"],
    ]);
    const approval = files.get(approvalOf(files))?.text;

    const done = await run(e, files);
    expect(done.r, done.text).toEqual({ exit: 0, code: null });
    expect(e.stacks.has("wardensec-base")).toBe(false);
    expect(identities(done.progress)).toEqual(identities(first.progress));
    expect(files.get(approvalOf(files))?.text).toBe(approval);
  });

  it("does not take v0.1.0's word that a StackSet standing under its own name is gone", async () => {
    const standing = { is: false };
    const { e, files } = start(standing, true);
    await startedUnderV010(e, files);
    standing.is = true;
    const next = await run(e, files);
    if (mode === "Watch") {
      // It goes with wardensec-org, after this uninstall: said, and no reason to stop.
      expect(next.r, next.text).toEqual({ exit: 0, code: null });
      expect(next.text).toContain(
        "An earlier run recorded the StackSet wardensec-member as absent, and it still stands.",
      );
      return;
    }
    expect(next.r.exit, next.text).toBe(1);
    expect(next.text).toContain("The administrator of wardensec-member-defend deletes its instances");
    expect(e.stacks.has("wardensec-base")).toBe(true);
    standing.is = false;
    const done = await run(e, files);
    expect(done.r, done.text).toEqual({ exit: 0, code: null });
  });

  it.each(["stands", "cannot be read"] as const)(
    "does not finish an ended approval whose StackSet %s, whatever an earlier run recorded",
    async (state) => {
      const standing: Standing = { is: false };
      const { e, target, files } = start(standing, true);
      await startedUnderV010(e, files);
      const settled = await run(e, files);
      expect(settled.r, settled.text).toEqual({ exit: 0, code: null });
      const [writes, deletes] = [e.otherWrites.length, e.deletes.length];

      standing.is = state === "stands" ? true : "unread";
      const ended = await run(e, files, 3 * DAY);
      expect(ended.r, ended.text).toEqual({ exit: 1, code: "UNINSTALL_NOT_SIGNED" });
      expect(ended.text).not.toContain("Uninstall finished.");
      expect(ended.text).toContain(
        state === "cannot be read"
          ? `The StackSet ${set} could not be read (AccessDenied), so whether it still stands is not known.`
          : mode === "Watch"
            ? "wardensec-hub is gone, so the management account administrator now deletes wardensec-org."
            : "The StackSet wardensec-member-defend still stands in this account",
      );
      // The commands name the StackSet, never the stack AWS made for one of its instances.
      expect(ended.text).toContain(`describe-stack-set --stack-set-name ${set}\``);
      expect(ended.text).toContain(`list-stack-instances --stack-set-name ${set}\``);
      expect(ended.text).not.toContain(`--stack-set-name ${target}`);
      expect([e.otherWrites.length, e.deletes.length]).toEqual([writes, deletes]);

      standing.is = false;
      const gone = await run(e, files, 3 * DAY);
      expect(gone.r, gone.text).toEqual({ exit: 0, code: null });
    },
  );
});

it("reads the organization's policies for a resumed v0.1.0 removal, though its hub named no organization", async () => {
  let standing = true;
  const e = uninstallEstate({
    cutAfterHub: true,
    written: (inv) => ({
      ...inv,
      rows: [...inv.rows, ...asInstances(inventory({ chart: false })).rows.filter((r) => r.part === "member-defend")],
    }),
    historicalReads: {
      "cloudformation:DescribeStackSet": () => {
        if (!standing) throw new SdkError("StackSetNotFoundException", 404);
        return { StackSet: { Status: "ACTIVE" } };
      },
    },
  });
  const files: Files = new Map();
  expect((await startedUnderV010(e, files)).r.exit).toBe(1);
  standing = false;
  e.guard.unread = true;
  const cut = await run(e, files);
  expect(cut.r.exit, cut.text).toBe(1);
  expect(e.stacks.has("wardensec-hub")).toBe(false);
  // v0.1.0 kept no word of the organization, so nothing but the policies themselves can finish this one.
  const held = await run(e, files);
  expect(held.r, held.text).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
  e.guard.unread = false;
  const done = await run(e, files);
  expect(done.r, done.text).toEqual({ exit: 0, code: null });
  expect(e.calls.some((c) => c.action === "ListPoliciesForTarget")).toBe(true);
});
