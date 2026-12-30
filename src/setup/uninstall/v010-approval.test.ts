import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { asInstances, HUB, inventory } from "../../footprint/__fixtures__/uninstall.js";
import type { InstallInventory } from "../../footprint/record.js";
import { uninstallPlan } from "../../footprint/uninstall-plan.js";
import { sha256Hex } from "../../model/primitives.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { approvalFile, localApproval } from "./local-approval.js";
import { nodeNamesIo } from "./names.js";

// A customer can return to v0.1.0 while a removal this release approved is under way. v0.1.0 reads the approval with a
// strict schema and makes the approved steps again from the inventory in it, so both have to hold in the file itself.
// What v0.1.0 has no word for is beside the file, and this release still asks for it on every resume.

const RUN = "01JZ0000000000000000000000";
const NOW = 1_000;
const UNTIL = 2_000;
const EVIDENCE = { roleId: "AROAEXAMPLE1234567890", stacks: {} };
// The keys v0.1.0's schema has. It refuses a file with any other.
const V010_KEYS =
  "v window_protocol freeze_release binding approved_at_ms until_ms scope targets run inventory defend trail fence_attachments identities evidence steps state_notification validation".split(
    " ",
  );

const members = (part: "member" | "member-defend"): InstallInventory => {
  const inv = asInstances(inventory({ defend: false }));
  return { ...inv, rows: inv.rows.filter((r) => !r.part.startsWith("member") || r.part === part) };
};
/** Something in a member account that no template declares. */
const drifted = (): InstallInventory => {
  const inv = members("member-defend");
  const row = inv.rows.find((r) => r.part === "member-defend");
  if (row === undefined) throw new Error("the fixture has no member Defend row");
  return {
    ...inv,
    drift: { ...inv.drift, unexpected: [{ ...row, name: "Undeclared", why: null, quarantined: true }] },
  };
};
/** Declared in a member account, and not there. */
const missing = (): InstallInventory => {
  const inv = members("member-defend");
  const [gone, ...rows] = [...inv.rows].sort(
    (a, b) => Number(b.part === "member-defend") - Number(a.part === "member-defend"),
  );
  if (gone?.part !== "member-defend") throw new Error("the fixture has no member Defend row");
  const { id: _, state: __, quarantined: ___, ...row } = gone;
  return { ...inv, rows, drift: { ...inv.drift, missing: [row] } };
};
/** Defend's StackSet with an instance in the hub's own account and Region, and nowhere else. */
const instanceHere = (): InstallInventory => {
  const inv = members("member-defend");
  return { ...inv, rows: inv.rows.map((r) => (r.part === "member-defend" ? { ...r, place: HUB } : r)) };
};
/** Defend's own executor in the hub's account beside the member accounts' stacks. */
const besideExecutor = (): InstallInventory => {
  const inv = asInstances(inventory({ defend: false }));
  const executor = inventory({ defend: false }).rows.filter((r) => r.part === "member-defend");
  return { ...inv, rows: [...inv.rows, ...executor.map((r) => ({ ...r, place: HUB }))] };
};
const ESTATES: readonly (readonly [string, InstallInventory, boolean])[] = [
  ["a single-account install", inventory({ members: false, defend: false }), false],
  ["a single-account install with Defend's finished acts", inventory({ members: false }), false],
  ["Watch in member accounts", members("member"), true],
  ["Defend in member accounts", members("member-defend"), true],
  ["Watch and Defend in member accounts", asInstances(inventory({ defend: false })), true],
  ["Defend in member accounts, with drift there", drifted(), true],
  ["Defend in member accounts, with a resource missing there", missing(), true],
  ["Defend's StackSet in this account alone", instanceHere(), true],
  ["Watch and Defend beside wardensec-org", asInstances(inventory({ defend: false, orgStack: true })), true],
];

/** What the approval file keeps from an account other than the hub's. */
const foreign = (text: string) => {
  const { rows, drift } = (JSON.parse(text) as { inventory: InstallInventory }).inventory;
  return [...rows, ...drift.unexpected, ...drift.missing].filter(
    ({ place }) => "account" in place && place.account !== HUB.account,
  );
};

function approved(inv: InstallInventory, organization: boolean) {
  const dir = makeTempDir("v010-approval-");
  const scope = { install: inv.install_id, account: HUB.account, region: HUB.region, partition: "aws" };
  mkdirSync(join(dir, scope.install));
  const input = { inventory: inv, defend: { on: false, live_items: 0 }, organization };
  const open = () => localApproval(nodeNamesIo(), dir, scope, {});
  const save = () => open().save(input, RUN, new Map(), UNTIL, EVIDENCE, NOW);
  save();
  const file = approvalFile(dir, scope.install);
  const beside = join(dir, scope.install, `uninstall-${RUN}-organization`);
  return { dir, scope, input, open, save, beside, plan: uninstallPlan(input), text: () => readFileSync(file, "utf8") };
}

describe.each(ESTATES)("the approval of %s", (_name, inv, organization) => {
  it("has only what v0.1.0's schema has, and v0.1.0's steps under the approved hash", () => {
    const { text } = approved(inv, organization);
    const file = JSON.parse(text()) as { inventory: InstallInventory; steps: string; defend: never; trail: never };
    expect(Object.keys(file).filter((key) => !V010_KEYS.includes(key))).toEqual([]);
    const numbered = uninstallPlan({
      inventory: file.inventory,
      defend: file.defend,
      trail: file.trail,
      earlier_steps: true,
    });
    expect(sha256Hex(JSON.stringify(numbered.steps))).toBe(file.steps);
    // Its final search reads no other account, and answers "not read" for one row there.
    expect(foreign(text())).toEqual([]);
  });

  it("gives this release its whole plan back on every resume, and the organization's side of it", () => {
    const { open, save, plan, input, beside, text } = approved(inv, organization);
    const before = [text(), readFileSync(beside, "utf8")];
    for (let resume = 0; resume < 2; resume += 1) {
      const saved = open().read();
      expect(saved?.plan.steps).toEqual(plan.steps);
      expect(saved?.plan.handoff).toEqual(plan.handoff);
      expect(saved?.plan.handoff === undefined).toBe(!organization);
      expect(saved?.inventory.rows).toHaveLength(input.inventory.rows.length);
      expect(saved?.inventory.drift).toEqual(input.inventory.drift);
      save();
      expect([text(), readFileSync(beside, "utf8")]).toEqual(before);
    }
  });

  it("asks for the organization's policies when nothing beside the approval says it stands alone", () => {
    const { open, beside } = approved(inv, organization);
    rmSync(beside);
    expect(open().read()?.plan.handoff).toBeDefined();
  });
});

it("keeps other accounts out of an approval v0.1.0 cannot number, and resumes it whole from beside it", () => {
  const { open, save, plan, input, beside, text } = approved(besideExecutor(), true);
  expect(foreign(text())).toEqual([]);
  const file = JSON.parse(text()) as { inventory: InstallInventory; steps: string; defend: never };
  const numbered = uninstallPlan({ inventory: file.inventory, defend: file.defend, earlier_steps: true });
  expect(sha256Hex(JSON.stringify(numbered.steps))).not.toBe(file.steps);
  for (let resume = 0; resume < 2; resume += 1) {
    expect(open().read()?.plan.steps).toEqual(plan.steps);
    expect(open().read()?.inventory.rows).toHaveLength(input.inventory.rows.length);
    save();
  }
  rmSync(beside);
  expect(() => open().read()).toThrow("the saved plan could not be reproduced");
});

it("writes the file beside the approval first, and leaves no half of either", () => {
  const { dir, scope } = approved(members("member"), true);
  expect(readdirSync(join(dir, scope.install)).sort()).toEqual([`uninstall-${RUN}-organization`, "uninstall-approval"]);
});

it("refuses a file beside the approval that this release did not write", () => {
  const { open, beside } = approved(members("member"), true);
  for (const text of ["yes", "{}extra", JSON.stringify({ organization: "no" }), JSON.stringify({ other: true })]) {
    writeFileSync(beside, text);
    expect(() => open().read(), text).toThrow();
  }
});

// The released reader itself, where a checkout of v0.1.0 is at hand.
const V010 = process.env.WARDEN_V010_DIR;
const READER = V010 ? join(V010, "src", "setup", "uninstall", "local-approval.ts") : "";
describe.skipIf(!V010 || !existsSync(READER))("v0.1.0 itself", () => {
  it.each(ESTATES)("reads the approval of %s and resumes it", async (_name, inv, organization) => {
    const released = (await import(pathToFileURL(READER).href)) as { localApproval: typeof localApproval };
    const { dir, scope, open, text, plan } = approved(inv, organization);
    const done = plan.steps.slice(0, 3).map((step) => step.n);
    for (const n of done) open().step(RUN, n).record("removed");
    const before = text();

    const there = released.localApproval(nodeNamesIo(), dir, scope, {});
    const saved = there.read();
    if (saved === null) throw new Error("v0.1.0 found no approval");
    const same = ({ n, phase, by, action, target, id }: (typeof plan.steps)[number]) => [
      n,
      phase,
      by,
      action,
      target,
      id,
    ];
    expect(saved.plan.steps.map(same)).toEqual(plan.steps.map(same));
    expect(sha256Hex(JSON.stringify(saved.plan.steps))).toBe((JSON.parse(before) as { steps: string }).steps);
    expect([saved.run, saved.until_ms]).toEqual([RUN, UNTIL]);
    // Its receipts are kept by the same run and numbers, and approving the same run again changes nothing.
    expect(plan.steps.filter((step) => there.step(RUN, step.n).result() !== null).map((s) => s.n)).toEqual(done);
    const again = { inventory: saved.inventory, defend: { on: false, live_items: 0 } };
    there.save(again, RUN, new Map(), UNTIL, EVIDENCE, NOW);
    expect(text()).toBe(before);
    there.step(RUN, 4).record("removed");

    // Back on this release, the same removal goes on.
    expect(open().step(RUN, 4).result()).toBe("removed");
    expect(open().read()?.plan.steps).toEqual(plan.steps);
    expect(open().read()?.plan.handoff).toEqual(plan.handoff);
  });
});
