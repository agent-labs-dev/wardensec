import { describe, expect, it } from "vitest";
import type { PlanStep } from "../footprint/uninstall-plan.js";
import { SdkError } from "../setup/__fixtures__/sdk.js";
import { DEPLOY_ROLE_ARN, REGION, type StackModel, uninstallWindowEstate } from "./__fixtures__/uninstall-window.js";
import {
  CLOCK_SKEW_SECONDS,
  LEASE_TTL_SECONDS,
  markerKey,
  markerValue,
  type OperationRef,
  windowPolicySets,
} from "./deploy-window.js";
import { removalToken } from "./removal-target.js";
import type { UninstallPortsInput } from "./uninstall-ports.js";

// A signed uninstall whose administrator session ended inside the deploy window
// left on role/Wardensec-Deploy an expired admin lease, the marker of its gate delete and all six window policies. The
// gate was DELETE_COMPLETE; the install service, the only closer of a stale window, was gone with it; every rerun then
// stopped at the release stack with the bare "DeployWindowBusy". Built from that evidence, with fictional ids.

const LIVE_LEASE = "wardensec:window:admin:84d20451df2da598";

const stepOf = (target: string, n: number): PlanStep => ({
  n,
  phase: "stacks",
  action: "delete_stack",
  by: "administrator",
  place: { account: "111111111111", region: REGION },
  target,
  kind: null,
  id: null,
  count: null,
  usd_month: null,
  quarantined: false,
});
const EDGE = stepOf("wardensec-edge", 26);
const BASE = stepOf("wardensec-base", 27);

/** The stacks after the gate's delete: the last three still stand, the release and edge as Wardensec-Deploy. */
const afterGate = (gate: StackModel = { status: "DELETE_COMPLETE", role: DEPLOY_ROLE_ARN }) => ({
  "wardensec-gate": gate,
  "wardensec-release": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN },
  "wardensec-edge": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN },
  "wardensec-base": { status: "UPDATE_COMPLETE" },
});

type Estate = ReturnType<typeof uninstallWindowEstate>;
/** Every policy a window attaches, as an interrupted run leaves them: the six grants and the fuse. */
const windowSet = (e: Estate) => windowPolicySets(e.world.policyArns).eks;

const markerOf = (e: Estate, stack: string, owner = e.inventory.install_id): OperationRef => {
  const id = e.targets[stack] ?? "";
  return { region: REGION, stack, token: removalToken(id, owner), exact: { stackId: id, owner } };
};

/** What the interrupted run left: its lease (expiring at `leaseAt`), its marker for `stack`, every window policy. */
function leftBehind(e: Estate, stack: string, leaseAt: number, owner?: string): void {
  const ref = markerOf(e, stack, owner);
  e.world.tags.set(LIVE_LEASE, String(leaseAt));
  e.world.tags.set(markerKey(ref), markerValue(ref));
  for (const arn of windowSet(e)) e.world.attached.add(arn);
}

const nowS = (e: Estate) => Math.floor(e.world.nowMs / 1000);
const iamWrites = (e: Estate) => e.calls().filter((c) => /^iam:(TagRole|UntagRole|Attach|Detach)/.test(c));
/** The same approved removal, run again after the hub (its approval and journal re-proved), printing what it reports. */
const rerun = (e: Estate, lines: string[], over: Partial<UninstallPortsInput> = {}) =>
  e.ports({ afterHub: true, report: (line) => lines.push(line), ...over });
const idle = (e: Estate) => {
  expect(e.world.attached.size).toBe(0);
  expect(e.world.leases()).toEqual([]);
  expect(e.world.markers()).toEqual([]);
};

/** The one sentence a run prints where its close of its own window did not finish. */
const notClosed = (why: string) =>
  `The deploy window of role Wardensec-Deploy that the install service held for this removal's own deletions was not closed at this step, because ${why}; the next deletion that needs the window closes it first, or stops and says what holds it, and if this run stops before then, run \`warden uninstall\` again.`;

const SETTLED_GATE =
  "An earlier run of this removal left the deploy window of role Wardensec-Deploy open (its lease had expired; ‹wardensec-gate› in us-east-1 no longer ran its operation). This run closed it and read the role back closed, with 7 temporary policies detached. Going on.";
const LIVE_WORDS =
  "The deploy window of role Wardensec-Deploy is held by a lease that runs until 17:57 UTC: somebody may be changing this account through Warden now, or an earlier run of this removal stopped inside its window. Nothing was deleted at this step, and the window was left as it is. Run `warden uninstall` again after 17:57 UTC: it then closes what an earlier run of this removal left and continues from this step.";

describe("a rerun of the same removal settles the window an interrupted run left", () => {
  it.each(["wardensec-base", "wardensec-base-deploy"])(
    "refuses a service role on the administrator's %s",
    async (name) => {
      const e = uninstallWindowEstate({ ...afterGate(), [name]: { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN } });
      expect(await rerun(e, []).run(stepOf(name, 26))).toEqual({ failed: "Error" });
      expect(e.seen).toEqual([]);
      expect(iamWrites(e)).toEqual([]);
    },
  );

  it("the live case: expired own lease, own marker for the gone gate, seven policies: settles, then deletes the rest", async () => {
    const e = uninstallWindowEstate(afterGate());
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
    const lines: string[] = [];
    expect(await rerun(e, lines).run(EDGE)).toBe("removed");
    expect(lines).toEqual([SETTLED_GATE]);
    // The delete ran in this run's own fresh window, its own marker on the role, nothing of the earlier run left.
    expect(e.seen).toEqual([{ stack: "wardensec-edge", open: true, leases: [expect.any(String)], marked: true }]);
    expect(e.seen[0]?.leases).not.toContain(LIVE_LEASE);
    idle(e);
    expect(await rerun(e, lines).run(BASE)).toBe("removed");
    expect(lines).toEqual([SETTLED_GATE]);
    idle(e);
  });

  it("a LIVE lease is never settled: the step stops with a paragraph and a time, and writes nothing", async () => {
    const e = uninstallWindowEstate(afterGate());
    leftBehind(e, "wardensec-gate", nowS(e) + 600);
    const lines: string[] = [];
    expect(await rerun(e, lines).run(EDGE)).toEqual({ failed: "DeployWindowBusy", detail: LIVE_WORDS });
    expect(lines).toEqual([]);
    expect(iamWrites(e)).toEqual([]);
    expect(e.seen).toEqual([]);
    expect(e.world.open()).toBe(true);
    // After that time, running it again continues, as the paragraph says.
    e.world.nowMs += 11 * 60_000;
    expect(await rerun(e, lines).run(EDGE)).toBe("removed");
    expect(lines).toEqual([SETTLED_GATE]);
    idle(e);
  });

  it("never settles a marker of another install, even for a stack that is gone", async () => {
    const e = uninstallWindowEstate(afterGate());
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290, "abcdefgh");
    const lines: string[] = [];
    expect(await rerun(e, lines).run(EDGE)).toEqual({
      failed: "DeployWindowBusy",
      detail:
        "The deploy window of role Wardensec-Deploy is held for an operation that is not this removal's, on ‹wardensec-gate› in us-east-1. Nothing was deleted at this step, and the window was left as it is. See the role's wardensec:window:stack tags with `aws iam list-role-tags --role-name Wardensec-Deploy`; once nothing runs on the stack a tag names, whoever started that operation removes its tag. Then run `warden uninstall` again.",
    });
    expect(iamWrites(e)).toEqual([]);
    expect(e.world.open()).toBe(true);
  });

  it("never settles a marker of another operation on this removal's own stack", async () => {
    const e = uninstallWindowEstate(afterGate());
    const ref = { ...markerOf(e, "wardensec-gate"), token: "wardensec-0123456789abcdef" };
    e.world.tags.set(markerKey(ref), markerValue(ref));
    for (const arn of windowSet(e)) e.world.attached.add(arn);
    const out = await rerun(e, []).run(EDGE);
    expect(out).toEqual({ failed: "DeployWindowBusy", detail: expect.stringContaining("not this removal's") });
    expect(iamWrites(e)).toEqual([]);
  });

  it("never settles beside a grant the window never gives", async () => {
    const e = uninstallWindowEstate(afterGate());
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
    e.world.inline.add("SomebodysPolicy");
    const out = await rerun(e, []).run(EDGE);
    expect(out).toEqual({
      failed: "DeployWindowBusy",
      detail:
        "Role Wardensec-Deploy holds 1 grant the deploy window never gives: an inline policy, or a policy other than Wardensec-Deploy-1..6. Warden never removes a grant it did not give, so nothing was deleted at this step and the role was left as it is. See them with `aws iam list-role-policies --role-name Wardensec-Deploy` and `aws iam list-attached-role-policies --role-name Wardensec-Deploy`; once whoever added them has removed them, run `warden uninstall` again.",
    });
    expect(iamWrites(e)).toEqual([]);
  });

  it("settles nothing outside the signed removal: no decommission in force and not after the hub", async () => {
    const e = uninstallWindowEstate(afterGate());
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
    const out = await e.ports({ report: () => undefined }).run(EDGE);
    expect(out).toEqual({
      failed: "DeployWindowBusy",
      detail:
        "An earlier run of this removal left the deploy window of role Wardensec-Deploy open for ‹wardensec-gate› in us-east-1. A run closes it only while the signed removal is in force, and for this run it is not. Nothing was deleted at this step. Run `warden uninstall` again once the signed decommission is in force: it then closes the window and continues.",
    });
    expect(iamWrites(e)).toEqual([]);
  });

  it("an own marker whose stack is still deleting: the window stays attached until it is gone, then settles", async () => {
    let e: Estate | undefined;
    const gateStanding: boolean[] = [];
    e = uninstallWindowEstate(afterGate({ status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN, deletePolls: 6 }), {
      handlers: {
        "iam:DetachRolePolicy": (input) => {
          gateStanding.push(e?.model.has("wardensec-gate") === true);
          return e?.world.sdk()["iam:DetachRolePolicy"]?.(input);
        },
      },
    });
    const estate = e;
    // The first run's session ends while it waits for the gate's delete: its lease, marker and policies stay.
    let sleeps = 0;
    const ending = (ms: number) => {
      if (++sleeps > 1) return Promise.reject(new SdkError("ExpiredTokenException", 400));
      estate.world.nowMs += ms;
      return Promise.resolve();
    };
    const first = await estate.ports({ afterHub: true, sleep: ending }).run(stepOf("wardensec-gate", 24));
    expect(first).toEqual({ failed: expect.any(String) });
    expect(estate.world.markers()).toEqual([markerKey(markerOf(estate, "wardensec-gate"))]);
    expect(estate.world.open()).toBe(true);
    expect(estate.model.get("wardensec-gate")?.status).toBe("DELETE_IN_PROGRESS");
    gateStanding.length = 0;
    estate.world.nowMs += 30 * 60_000;
    // The rerun reaches the release while the gate still deletes (as a step that found the gate deleting would): it
    // waits, never detaching under the running delete, then settles and deletes.
    const lines: string[] = [];
    expect(await rerun(estate, lines).run(EDGE)).toBe("removed");
    expect(lines[0]).toBe(
      "Still waiting for ‹wardensec-gate› in us-east-1, which this removal started earlier, before closing the deploy window it holds.",
    );
    expect(lines[1]).toBe(SETTLED_GATE);
    expect(gateStanding.length).toBeGreaterThan(0);
    expect(gateStanding.every((standing) => !standing)).toBe(true);
    idle(estate);
  });

  it("the whole interrupted sequence: the gate's step waits it out with no window, the next delete settles and goes on", async () => {
    const e = uninstallWindowEstate(afterGate({ status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN, deletePolls: 4 }));
    let sleeps = 0;
    const ending = (ms: number) => {
      if (++sleeps > 1) return Promise.reject(new SdkError("ExpiredTokenException", 400));
      e.world.nowMs += ms;
      return Promise.resolve();
    };
    expect(await e.ports({ afterHub: true, sleep: ending }).run(stepOf("wardensec-gate", 24))).toEqual({
      failed: expect.any(String),
    });
    e.world.nowMs += 5 * 3600_000;
    const lines: string[] = [];
    expect(await rerun(e, lines).run(stepOf("wardensec-gate", 24))).toBe("removed");
    expect(e.world.open()).toBe(true);
    expect(await rerun(e, lines).run(EDGE)).toBe("removed");
    expect(await rerun(e, lines).run(BASE)).toBe("removed");
    expect(lines).toEqual([SETTLED_GATE]);
    expect(e.seen.map((s) => s.stack)).toEqual(["wardensec-gate", "wardensec-edge", "wardensec-base"]);
    idle(e);
  });

  it("interrupted between the release and the edge: the edge settles the release's window", async () => {
    const e = uninstallWindowEstate({
      ...afterGate(),
      "wardensec-release": { status: "DELETE_COMPLETE", role: DEPLOY_ROLE_ARN },
    });
    leftBehind(e, "wardensec-release", nowS(e) - 60);
    const lines: string[] = [];
    expect(await rerun(e, lines).run(EDGE)).toBe("removed");
    expect(lines).toEqual([SETTLED_GATE.replace("wardensec-gate", "wardensec-release")]);
    expect(await rerun(e, lines).run(BASE)).toBe("removed");
    idle(e);
  });

  it("a second rerun after a settled one finds the role idle and settles nothing more", async () => {
    // Here the address stack runs as Wardensec-Deploy too, so the second rerun opens a window of its own.
    const e = uninstallWindowEstate({
      ...afterGate(),
      "wardensec-address": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN },
    });
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
    const lines: string[] = [];
    expect(await rerun(e, lines).run(EDGE)).toBe("removed");
    expect(lines).toEqual([SETTLED_GATE]);
    idle(e);
    const writes = iamWrites(e).length;
    const again: string[] = [];
    expect(await rerun(e, again).run(EDGE)).toBe("removed");
    expect(await rerun(e, again).run(stepOf("wardensec-address", 27))).toBe("removed");
    expect(again).toEqual([]);
    // The plain window only: one lease and marker written and renewed, the fuse and six grants attached and the
    // same seven detached, untagged.
    const after = iamWrites(e).slice(writes);
    expect(after.filter((c) => c === "iam:AttachRolePolicy")).toHaveLength(7);
    expect(after.filter((c) => c === "iam:DetachRolePolicy")).toHaveLength(7);
    expect(e.seen.map((s) => s.stack)).toEqual(["wardensec-edge", "wardensec-address"]);
    idle(e);
  });

  it("ECS: the runtime stack's own marker left after the hub is settled the same way", async () => {
    const e = uninstallWindowEstate({
      "wardensec-ecs": { status: "DELETE_COMPLETE", role: DEPLOY_ROLE_ARN },
      ...afterGate(),
    });
    leftBehind(e, "wardensec-ecs", nowS(e) - 600);
    const lines: string[] = [];
    expect(await rerun(e, lines).run(EDGE)).toBe("removed");
    expect(lines).toEqual([SETTLED_GATE.replace("wardensec-gate", "wardensec-ecs")]);
    idle(e);
  });

  it("the release's own Retiring update marker counts as this removal's", async () => {
    const e = uninstallWindowEstate(afterGate());
    const id = e.targets["wardensec-release"] ?? "";
    const ref = {
      region: REGION,
      stack: "wardensec-release",
      token: `wd-retiring-${e.inventory.install_id}`,
      exact: { stackId: id, owner: e.inventory.install_id },
    };
    e.world.tags.set(markerKey(ref), markerValue(ref));
    for (const arn of windowSet(e)) e.world.attached.add(arn);
    const lines: string[] = [];
    expect(await rerun(e, lines).run(EDGE)).toBe("removed");
    expect(lines).toHaveLength(1);
    idle(e);
  });

  it("the install service's own busy window is said in words too, never the bare code", async () => {
    const e = uninstallWindowEstate({ "wardensec-edge": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN } });
    const retire = () =>
      Promise.resolve({
        ok: false,
        step: "stacks",
        code: "RETIRE_DEPLOY_WINDOW_BUSY",
        detail: "wardensec-edge was not deleted: 10 deploy-window leases are live; nothing was changed",
      });
    const out = await e
      .ports({ retire, decommissionRef: "a".repeat(64) })
      .run({ ...stepOf("wardensec-edge", 8), by: "retire" });
    expect(out).toEqual({
      failed: "RetireDeployWindowBusy",
      detail:
        "The install service found the deploy window of role Wardensec-Deploy held by other work (10 live leases or 30 window tags), so it deleted nothing at this step. Run `warden uninstall` again in a few minutes: it asks the install service again.",
    });
  });
});

describe("a settle that cannot finish its reads, or finds what it cannot recognise, says so and leaves the rest", () => {
  const throttled = () => {
    throw Object.assign(new Error("Throttling"), { name: "Throttling", $metadata: { httpStatusCode: 400 } });
  };

  it.each(["inline policy", "foreign attachment"])(
    "leaves the expired window alone when a grant appears during the close (%s)",
    async (grant) => {
      let reads = 0;
      const extra = "arn:aws:iam::111111111111:policy/Extra";
      const e = uninstallWindowEstate(afterGate(), {
        handlers: {
          "iam:ListRoleTags": (input) => {
            if (++reads === 3) {
              if (grant === "inline policy") e.world.inline.add("Extra");
              else e.world.attached.add(extra);
            }
            return e.world.sdk()["iam:ListRoleTags"]?.(input);
          },
        },
      });
      leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
      const tags = [...e.world.tags];
      const attached = [...e.world.attached, ...(grant === "foreign attachment" ? [extra] : [])];
      expect(await rerun(e, []).run(EDGE)).toEqual({
        failed: "DeployWindowBusy",
        detail: expect.stringContaining("holds 1 grant the deploy window never gives"),
      });
      expect(iamWrites(e)).toEqual([]);
      expect(e.seen).toEqual([]);
      expect([...e.world.tags]).toEqual(tags);
      expect([...e.world.attached]).toEqual(attached);
      if (grant === "inline policy") expect([...e.world.inline]).toEqual(["Extra"]);
    },
  );

  it("a read that fails part way through the close: stops, says what may be done, and keeps the lease and marker after detaching", async () => {
    let detached = false;
    let e: Estate | undefined;
    e = uninstallWindowEstate(afterGate(), {
      handlers: {
        "iam:DetachRolePolicy": (input) => {
          detached = true;
          return e?.world.sdk()["iam:DetachRolePolicy"]?.(input);
        },
        "iam:ListRoleTags": (input) => (detached ? throttled() : e?.world.sdk()["iam:ListRoleTags"]?.(input)),
      },
    });
    const estate = e;
    leftBehind(estate, "wardensec-gate", nowS(estate) - 16_290);
    const lines: string[] = [];
    expect(await rerun(estate, lines).run(EDGE)).toEqual({
      failed: "DeployWindowBusy",
      detail:
        "This run began closing the deploy window an earlier run of this removal left open on role Wardensec-Deploy, and a call failed part way (iam:ListRoleTags (Throttling)): some of its expired leases or temporary policies may already be removed, and the rest are as they were. No stack was deleted at this step. Run `warden uninstall` again in a few minutes: it reads the role again and finishes the close.",
    });
    expect(lines).toEqual([]);
    expect(iamWrites(estate)).toEqual(["iam:DetachRolePolicy"]);
    expect(estate.world.leases()).toHaveLength(1);
    expect(estate.world.markers()).toEqual([markerKey(markerOf(estate, "wardensec-gate"))]);
    expect([...estate.world.attached]).toEqual(windowSet(estate).slice(1));
    expect(estate.seen).toEqual([]);
    expect(estate.model.get("wardensec-edge")?.status).toBe("UPDATE_COMPLETE");
  });

  it("its first read failing is never taken for nothing there: the role is left as found and the step stops", async () => {
    let reads = 0;
    let e: Estate | undefined;
    e = uninstallWindowEstate(afterGate(), {
      handlers: {
        "iam:ListRoleTags": (input) => (++reads >= 2 ? throttled() : e?.world.sdk()["iam:ListRoleTags"]?.(input)),
      },
    });
    const estate = e;
    leftBehind(estate, "wardensec-gate", nowS(estate) - 16_290);
    expect(await rerun(estate, []).run(EDGE)).toEqual({
      failed: "DeployWindowBusy",
      detail:
        "The deploy window of role Wardensec-Deploy is held, and this run could not read what holds it (Throttling). Nothing was deleted at this step, and the role was left as it is. Run `warden uninstall` again in a few minutes.",
    });
    expect(iamWrites(estate)).toEqual([]);
    expect(estate.world.open()).toBe(true);
    expect(estate.seen).toEqual([]);
  });

  it("a marker naming a stack but no operation it recognises: refused in words, nothing written", async () => {
    const e = uninstallWindowEstate(afterGate());
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
    const legacy = { region: REGION, stack: "wardensec-release" };
    e.world.tags.set(markerKey(legacy), `${REGION} wardensec-release`);
    expect(await rerun(e, []).run(EDGE)).toEqual({
      failed: "DeployWindowBusy",
      detail: expect.stringMatching(
        /^The deploy window of role Wardensec-Deploy is held for an operation that is not this removal's, on ‹wardensec-release› in us-east-1\. Nothing was deleted at this step, and the window was left as it is\./,
      ),
    });
    expect(iamWrites(e)).toEqual([]);
  });

  it("a marker whose value names nothing: refused as one that names no stack, nothing written", async () => {
    const e = uninstallWindowEstate(afterGate());
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
    e.world.tags.set("wardensec:window:stack:0123456789abcdef", "nothing");
    expect(await rerun(e, []).run(EDGE)).toEqual({
      failed: "DeployWindowBusy",
      detail: expect.stringContaining(
        "that is not this removal's, on a marker that names no stack. Nothing was deleted",
      ),
    });
    expect(iamWrites(e)).toEqual([]);
  });

  it("detaches unowned grants on resume and keeps an unresolved receipt and its marker", async () => {
    const e = uninstallWindowEstate(afterGate());
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
    const receipt = "wardensec:window:proof:0123456789abcdef";
    e.world.tags.set(receipt, "open");
    const markers = e.world.markers();
    const leases = e.world.leases();
    expect(await rerun(e, []).run(EDGE)).toMatchObject({
      failed: "DeployWindowBusy",
      detail: expect.stringContaining("unresolved deploy-window receipt"),
    });
    expect(e.world.attached.size).toBe(0);
    expect(e.world.tags.get(receipt)).toBe("open");
    expect(e.world.markers()).toEqual(markers);
    expect(e.world.leases()).toEqual(leases);
    expect(iamWrites(e)).not.toContain("iam:AttachRolePolicy");
    expect(e.seen).toEqual([]);
  });

  it("a lease written by a clock ahead of this one is held to its time, never settled; after it, the rerun goes on", async () => {
    const e = uninstallWindowEstate(afterGate());
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
    const ahead = nowS(e) + LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS + 600;
    e.world.tags.set("wardensec:window:gate:00000000000000cc", String(ahead));
    const out = await rerun(e, []).run(EDGE);
    expect(out).toEqual({
      failed: "DeployWindowBusy",
      detail: expect.stringContaining("is held by a lease that runs until "),
    });
    expect(iamWrites(e)).toEqual([]);
    expect(e.world.open()).toBe(true);
    e.world.nowMs = (ahead + 60) * 1000;
    const lines: string[] = [];
    expect(await rerun(e, lines).run(EDGE)).toBe("removed");
    expect(lines).toHaveLength(1);
    idle(e);
  });
});

describe("the window the install service held for this run's own hub delete", () => {
  // The install service's invocation ends while the hub's delete still runs, so its marker and the six policies stay on
  // the role. The run that asked for that delete closes the window itself once it reads the hub gone, in its own words,
  // and no later delete takes it for an earlier run's.
  const estate = (handlers?: Parameters<typeof uninstallWindowEstate>[1]) => {
    const e = uninstallWindowEstate(
      {
        "wardensec-hub": { status: "DELETE_COMPLETE", role: DEPLOY_ROLE_ARN },
        ...afterGate(),
      },
      handlers,
    );
    const ref = markerOf(e, "wardensec-hub");
    e.world.tags.set(markerKey(ref), markerValue(ref));
    for (const arn of windowSet(e)) e.world.attached.add(arn);
    return e;
  };

  it("closes it when the hub is read gone, and the next delete opens its own window with nothing to explain", async () => {
    const e = estate();
    const lines: string[] = [];
    const ports = rerun(e, lines);
    expect(await ports.closeOwnWindow()).toBe(
      "The install service held the deploy window of role Wardensec-Deploy for this removal's deletion of ‹wardensec-hub› in us-east-1, which has finished. This run closed the window and read the role back closed, with 7 temporary policies detached.",
    );
    idle(e);
    expect(await ports.run(EDGE)).toBe("removed");
    expect(lines.filter((l) => l.includes("earlier run"))).toEqual([]);
    idle(e);
  });

  it("closes nothing that is not this removal's, and says so where it happens", async () => {
    const e = estate();
    e.world.inline.add("SomebodysPolicy");
    expect(await rerun(e, []).closeOwnWindow()).toBe(notClosed("something that is not this removal's holds it too"));
    expect(iamWrites(e)).toEqual([]);
    // Before the hub (no after-hub proof of the approval), it never acts.
    const before = estate();
    const lines: string[] = [];
    expect(await before.ports({ report: (line) => lines.push(line) }).closeOwnWindow()).toBeNull();
    expect(lines).toEqual([]);
    expect(iamWrites(before)).toEqual([]);
  });
});

describe("a close of this run's own window that does not finish", () => {
  // Refused, not throttled: a throttled read is retried by the client before the close ever sees it.
  const refused = () => {
    throw new SdkError("AccessDenied", 403);
  };
  /**
   * The hub gone, its marker and the six policies on the role. `tagReads` names the role's tag reads that are refused,
   * by their count; with `detach`, every detach of a window policy is refused.
   */
  const estate = (o: { readonly tagReads?: readonly number[]; readonly detach?: boolean }) => {
    let reads = 0;
    let e: Estate | undefined;
    e = uninstallWindowEstate(
      { "wardensec-hub": { status: "DELETE_COMPLETE", role: DEPLOY_ROLE_ARN }, ...afterGate() },
      {
        handlers: {
          "iam:ListRoleTags": (input) =>
            (o.tagReads ?? []).includes(++reads) ? refused() : e?.world.sdk()["iam:ListRoleTags"]?.(input),
          "iam:DetachRolePolicy": (input) =>
            o.detach === true ? refused() : e?.world.sdk()["iam:DetachRolePolicy"]?.(input),
        },
      },
    );
    const estate = e;
    const ref = markerOf(estate, "wardensec-hub");
    estate.world.tags.set(markerKey(ref), markerValue(ref));
    for (const arn of windowSet(estate)) estate.world.attached.add(arn);
    return estate;
  };

  it("is said where it happens, and the next delete closes it in this run's own words, never an earlier run's", async () => {
    const e = estate({ tagReads: [1] });
    const lines: string[] = [];
    const ports = rerun(e, lines);
    expect(await ports.closeOwnWindow()).toBe(notClosed("the role could not be read (AccessDenied)"));
    expect(iamWrites(e)).toEqual([]);
    expect(await ports.run(EDGE)).toBe("removed");
    expect(lines).toEqual([
      "The install service held the deploy window of role Wardensec-Deploy for this removal's deletion of ‹wardensec-hub› in us-east-1, which has finished. This run closed the window and read the role back closed, with 7 temporary policies detached.",
    ]);
    expect(lines.filter((l) => l.includes("earlier run"))).toEqual([]);
    idle(e);
  });

  it("failing part way twice: both are said as this run's own window, and nothing more is deleted", async () => {
    // Every detach is refused: the close leaves the window open, here and again at the next delete's close.
    const e = estate({ detach: true });
    const lines: string[] = [];
    const ports = rerun(e, lines);
    const said = await ports.closeOwnWindow();
    expect(said).toMatch(
      /^The deploy window of role Wardensec-Deploy that the install service held for this removal's own deletions was not closed at this step, because the role did not read back closed \(iam:DetachRolePolicy failed \(AccessDenied\); 1 CloudFormation operation marker\(s\); temporary policies still attached: .*\); the next deletion that needs the window closes it first, or stops and says what holds it, and if this run stops before then, run `warden uninstall` again\.$/,
    );
    const out = await ports.run(EDGE);
    expect(out).toEqual({
      failed: "DeployWindowBusy",
      detail: expect.stringMatching(
        /^This run closed the deploy window of role Wardensec-Deploy that the install service held for this removal's own deletions, but the role did not read back closed \(iam:DetachRolePolicy failed \(AccessDenied\);/,
      ),
    });
    const detail = typeof out === "object" && "detail" in out ? String(out.detail) : "";
    expect([said, detail, ...lines].filter((l) => l?.includes("earlier run"))).toEqual([]);
    expect(e.seen).toEqual([]);
    expect(e.model.get("wardensec-edge")?.status).toBe("UPDATE_COMPLETE");
  });

  it("a window it closed in full leaves the next delete's words as they were", async () => {
    const e = estate({});
    const ports = rerun(e, []);
    expect(await ports.closeOwnWindow()).toContain("This run closed the window");
    // A window an earlier run left after this one closed its own is that earlier run's, and said so.
    leftBehind(e, "wardensec-gate", nowS(e) - 16_290);
    const lines: string[] = [];
    expect(await rerun(e, lines).run(EDGE)).toBe("removed");
    expect(lines).toEqual([SETTLED_GATE]);
  });
});
