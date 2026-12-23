import { describe, expect, it } from "vitest";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import {
  CLOCK_SKEW_SECONDS,
  FUSE_GRACE_SECONDS,
  fuseDocumentText,
  fusePolicyArn,
  LEASE_TTL_SECONDS,
  type MarkedStack,
  markerKey,
  markerValue,
  type OperationRef,
  openWindow,
  settleLeftWindow,
  WINDOW_IDLE_KEY,
  type WindowClosure,
  type WindowPort,
  windowPolicySets,
} from "./deploy-window.js";

// settleLeftWindow: what a rerun of the same removal may close, and everything it must leave alone with nothing written.

const REGION = "us-east-1";
const INSTALL = "q2r3s4t5";
const stackArn = (world: WindowWorld, stack: string) =>
  `arn:aws:cloudformation:${REGION}:${world.account}:stack/${stack}/00000000-0000-0000-0000-000000000001`;
const ownRef = (world: WindowWorld, stack = "wardensec-gate", owner = INSTALL): OperationRef => ({
  region: REGION,
  stack,
  token: "wardensec-remove-2b9f2ce029aaff2d75250c6a",
  exact: { stackId: stackArn(world, stack), owner },
});
const own = (m: MarkedStack) => m.exact?.owner === INSTALL && m.token === "wardensec-remove-2b9f2ce029aaff2d75250c6a";

function left(o: { lease?: number; stack?: string | null; owner?: string } = {}) {
  const world = new WindowWorld();
  const nowS = Math.floor(world.nowMs / 1000);
  world.tags.set("wardensec:window:admin:84d20451df2da598", String(nowS + (o.lease ?? -16_290)));
  const ref = ownRef(world, "wardensec-gate", o.owner);
  world.tags.set(markerKey(ref), markerValue(ref));
  if (o.stack !== undefined && o.stack !== null) world.stack(REGION, "wardensec-gate", o.stack);
  for (const arn of windowPolicySets(world.policyArns).eks) world.attached.add(arn);
  return { world, port: world.port(), nowS };
}
const writes = (world: WindowWorld) => world.calls.filter((c) => /^(TagRole|UntagRole|Attach|Detach)/.test(c));

describe("settleLeftWindow", () => {
  it.each(["eks", "ecs"] as const)("settles a retained %s fuse as clear on the serial role", async (hosting) => {
    const world = new WindowWorld();
    const fuse = fusePolicyArn(world.policyArns, hosting);
    world.tags.set("wardensec:hosting", hosting);
    world.attached.add(fuse);
    const port = { ...world.port(), roleGeneration: "2" as const, policyScope: hosting };
    await expect(settleLeftWindow(port, own)).resolves.toEqual({ state: "clear" });
    expect(writes(world)).toEqual([]);
  });

  it("settles an expired lease, its own marker for a gone stack and the seven policies, and reads the role back idle", async () => {
    const { world, port } = left();
    world.tags.set(WINDOW_IDLE_KEY, "1");
    const out = await settleLeftWindow(port, own);
    expect(out).toEqual({
      state: "settled",
      stacks: [expect.objectContaining({ stack: "wardensec-gate" })],
      expired: 1,
      detached: 7,
    });
    expect(world.tags.size).toBe(0);
    expect(world.attached.size).toBe(0);
  });

  it.each(["live", "expired"] as const)("judges another window's %s record by its lease", async (lease) => {
    const world = new WindowWorld();
    expect((await openWindow(world.port(), "gate", null, true)).ok).toBe(true);
    if (lease === "expired") world.nowMs += (LEASE_TTL_SECONDS + 1) * 1000;
    world.calls.length = 0;
    const tags = new Map(world.tags);
    const port = { ...world.port(), removalToken: "wd-edge-unprotect-0a1b2c3d" };
    // The serial role's records are closed through its journal, never by this read of the role.
    expect(await settleLeftWindow({ ...port, roleGeneration: "2" }, own)).toMatchObject({
      state: "held",
      by: lease === "live" ? "lease" : "changed",
    });
    if (lease === "live") expect(await settleLeftWindow(port, own)).toMatchObject({ state: "held", by: "lease" });
    expect(writes(world)).toEqual([]);
    expect(world.tags).toEqual(tags);
    if (lease === "live") return;
    expect(await settleLeftWindow(port, own)).toMatchObject({ state: "settled", expired: 1, stacks: [] });
    expect(world.leases()).toEqual([]);
    expect(world.attached.size).toBe(0);
  });

  it.each([undefined, "eks", "unknown"])(
    "resumes from the durable ECS attachment record with hosting %s",
    async (hosting) => {
      const world = new WindowWorld();
      world.tags.set("wardensec:hosting", "ecs");
      const opened = await openWindow(world.port(), "admin", ownRef(world), true);
      expect(opened.ok).toBe(true);
      const expected = [...world.attached];
      expect(expected).toHaveLength(7);
      if (hosting === undefined) world.tags.delete("wardensec:hosting");
      else world.tags.set("wardensec:hosting", hosting);
      world.nowMs += (LEASE_TTL_SECONDS + 1) * 1000;
      const resumed = world.port();
      const detached: string[] = [];
      const out = await settleLeftWindow(
        {
          ...resumed,
          async detachPolicy(arn) {
            detached.push(arn);
            await resumed.detachPolicy(arn);
          },
          untagRole(keys) {
            expect(detached).toEqual([...expected.slice(1), expected[0] as string]);
            expect(world.calls.at(-1)).toBe("ListAttachedRolePolicies");
            return resumed.untagRole(keys);
          },
        },
        own,
      );
      expect(out).toMatchObject({ state: "settled", detached: 7 });
      expect(world.leases()).toEqual([]);
      expect(world.markers()).toEqual([]);
      expect([...world.attached]).toEqual([]);
    },
  );

  it("detaches the entire recorded set and every other window policy the complete list shows, despite an incomplete initial list", async () => {
    const world = new WindowWorld();
    world.tags.set("wardensec:hosting", "ecs");
    expect((await openWindow(world.port(), "admin", ownRef(world), true)).ok).toBe(true);
    const expected = [...world.attached];
    const extra = world.policyArns[0];
    if (!extra) throw new Error("missing policy fixture");
    world.attached.add(extra);
    world.tags.delete("wardensec:hosting");
    world.nowMs += (LEASE_TTL_SECONDS + 1) * 1000;
    const port = world.port();
    let reads = 0;
    const result = await settleLeftWindow(
      {
        ...port,
        attachedPolicies: async () => (++reads === 1 ? [extra] : port.attachedPolicies()),
      },
      own,
    );
    expect(result).toMatchObject({ state: "settled" });
    expect([...world.attached]).toEqual([]);
    // Grants first and the fuse last, the extra grant among them.
    expect(world.calls.filter((call) => call.startsWith("DetachRolePolicy"))).toEqual(
      [...expected.slice(1), extra, expected[0] as string].map((arn) => `DetachRolePolicy ${arn.split("/").at(-1)}`),
    );
  });

  it("answers clear on an idle role and writes nothing", async () => {
    const world = new WindowWorld();
    expect(await settleLeftWindow(world.port(), own)).toEqual({ state: "clear" });
    expect(writes(world)).toEqual([]);
  });

  it("reads only with act false", async () => {
    const { world, port } = left();
    expect(await settleLeftWindow(port, own, false)).toEqual(
      expect.objectContaining({ state: "own", expired: 1, attached: 7 }),
    );
    expect(writes(world)).toEqual([]);
  });

  it.each([
    ["a live lease", () => left({ lease: 600 }), { state: "held", by: "lease", count: 1 }],
    ["another install's marker", () => left({ owner: "abcdefgh" }), { state: "held", by: "marker", count: 1 }],
    ["an unread marked stack", () => left({ stack: "throttled" }), { state: "held", by: "unread" }],
    ["its own stack still deleting", () => left({ stack: "DELETE_IN_PROGRESS" }), { state: "waiting" }],
  ] as const)("leaves %s alone with nothing written", async (_name, make, expected) => {
    const { world, port } = make();
    expect(await settleLeftWindow(port, own)).toEqual(expect.objectContaining(expected));
    expect(writes(world)).toEqual([]);
    expect(world.open()).toBe(true);
  });

  it("names the live lease's expiry", async () => {
    const { port, nowS } = left({ lease: 600 });
    expect(await settleLeftWindow(port, own)).toEqual(expect.objectContaining({ until: nowS + 600 }));
  });

  it.each([
    [
      "an unresolved closure receipt",
      (w: WindowWorld) => w.tags.set("wardensec:window:proof:0123456789abcdef", "open"),
    ],
    ["an inline policy", (w: WindowWorld) => void w.inline.add("Extra")],
    ["a foreign attachment", (w: WindowWorld) => void w.attached.add(`arn:aws:iam::${w.account}:policy/Extra`)],
    ["a marker naming no stack", (w: WindowWorld) => w.tags.set("wardensec:window:stack:0123456789abcdef", "nothing")],
  ])("refuses beside %s", async (_name, add) => {
    const { world, port } = left();
    add(world);
    expect(await settleLeftWindow(port, own)).toEqual(expect.objectContaining({ state: "held" }));
    expect(writes(world)).toEqual([]);
  });

  it("stops before any close write when a lease appears after its first read", async () => {
    const { world, port, nowS } = left();
    let reads = 0;
    const racing: WindowPort = {
      ...port,
      roleTags: () => {
        if (++reads === 2) world.tags.set("wardensec:window:gate:00000000000000aa", String(nowS + LEASE_TTL_SECONDS));
        return port.roleTags();
      },
    };
    expect(await settleLeftWindow(racing, own)).toEqual({ state: "held", by: "changed" });
    expect(writes(world)).toEqual([]);
    expect(world.leases()).toHaveLength(2);
    expect(world.open()).toBe(true);
  });

  it("leaves all tags and attachments alone when the final marked-stack read fails", async () => {
    const { world, port } = left();
    const tags = [...world.tags];
    const attached = [...world.attached];
    let reads = 0;
    const failing: WindowPort = {
      ...port,
      stackStatus: (ref) => {
        if (++reads === 2) world.stack(REGION, ref.stack, "throttled");
        return port.stackStatus(ref);
      },
    };
    expect(await settleLeftWindow(failing, own)).toEqual({
      state: "held",
      by: "unread",
      stacks: [expect.objectContaining({ stack: "wardensec-gate" })],
    });
    expect(writes(world)).toEqual([]);
    expect([...world.tags]).toEqual(tags);
    expect([...world.attached]).toEqual(attached);
  });

  // Each case changes the role while the last marked-stack read runs, after every earlier check passed.
  const duringFinalStackRead = (port: WindowPort, change: () => void): WindowPort => {
    let reads = 0;
    return {
      ...port,
      stackStatus: (ref) => {
        if (++reads === 2) change();
        return port.stackStatus(ref);
      },
    };
  };

  it("never prunes a lease an opener renewed while the last stack read ran", async () => {
    const { world, port, nowS } = left();
    const key = "wardensec:window:admin:84d20451df2da598";
    const racing = duringFinalStackRead(port, () => world.tags.set(key, String(nowS + LEASE_TTL_SECONDS)));
    expect(await settleLeftWindow(racing, own)).toEqual({ state: "held", by: "changed" });
    expect(writes(world)).toEqual([]);
    expect(world.tags.get(key)).toBe(String(nowS + LEASE_TTL_SECONDS));
    expect(world.attached.size).toBe(7);
  });

  it("writes nothing when a foreign marker arrives while the last stack read runs, with no lease to prune", async () => {
    const { world, port } = left();
    world.tags.delete("wardensec:window:admin:84d20451df2da598");
    const other = ownRef(world, "wardensec-ecs", "z9y8x7w6");
    const racing = duringFinalStackRead(port, () => world.tags.set(markerKey(other), markerValue(other)));
    expect(await settleLeftWindow(racing, own)).toEqual({ state: "held", by: "changed" });
    expect(writes(world)).toEqual([]);
    expect(world.attached.size).toBe(7);
  });

  it("writes nothing when an inline policy arrives while the last stack read runs", async () => {
    const { world, port } = left();
    world.tags.delete("wardensec:window:admin:84d20451df2da598");
    const racing = duringFinalStackRead(port, () => world.inline.add("someone-else"));
    expect(await settleLeftWindow(racing, own)).toEqual({ state: "held", by: "changed" });
    expect(writes(world)).toEqual([]);
    expect(world.attached.size).toBe(7);
  });

  it("restores the window for an opener that wrote its lease and record during the detach, and says it changed", async () => {
    const { world, port, nowS } = left();
    world.beforeDetach = () => {
      world.fuseDocument(fuseDocumentText(nowS + FUSE_GRACE_SECONDS));
      world.tags.set("wardensec:window:gate:00000000000000bb", String(nowS + LEASE_TTL_SECONDS));
      world.tags.set(
        "wardensec:window:targets:gate:00000000000000bb",
        `arn:aws:iam::${world.account}:role/Wardensec-Deploy ${windowPolicySets(world.policyArns)
          .eks.map((a) => a.split("/")[1])
          .join(" ")}`,
      );
    };
    expect(await settleLeftWindow(port, own)).toEqual({ state: "held", by: "changed" });
    expect(world.open()).toBe(true);
  });

  it("holds without restoring or releasing when a clock-ahead opener has no attachment record", async () => {
    const { world, port, nowS } = left();
    world.beforeDetach = () =>
      world.tags.set(
        "wardensec:window:gate:00000000000000cc",
        String(nowS + LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS + 600),
      );
    const tags = [...world.tags];
    const start = world.calls.length;
    expect(await settleLeftWindow(port, own)).toEqual({
      state: "held",
      by: "changed",
      detail: "another opener's attachment record is missing or incomplete, so nothing was restored for it",
    });
    expect(world.calls.slice(start).filter((call) => /^(AttachRolePolicy|UntagRole)/.test(call))).toEqual([]);
    for (const [key, value] of tags) expect(world.tags.get(key)).toBe(value);
    expect(world.leases()).toContain("wardensec:window:gate:00000000000000cc");
  });

  it("never reports settled when a lease from a clock ahead of this one is first seen on the final read-back", async () => {
    const { world, port, nowS } = left();
    let detaches = 0;
    let readsAfter = 0;
    const late: WindowPort = {
      ...port,
      detachPolicy: async (arn) => {
        await port.detachPolicy(arn);
        detaches++;
      },
      roleTags: () => {
        if (detaches === 7 && ++readsAfter === 2)
          world.tags.set(
            "wardensec:window:gate:00000000000000dd",
            String(nowS + LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS + 600),
          );
        return port.roleTags();
      },
    };
    const out = await settleLeftWindow(late, own);
    expect(out).toMatchObject({ state: "held", by: "unclosed" });
    expect(JSON.stringify(out)).toContain("from a clock ahead of this one");
  });

  it("never reports settled beside a managed or inline grant that arrived during the detach", async () => {
    for (const grant of ["managed", "inline"] as const) {
      const { world, port } = left();
      world.beforeDetach = () =>
        grant === "managed"
          ? world.attached.add(`arn:aws:iam::${world.account}:policy/someone-else`)
          : world.inline.add("someone-else");
      const out = await settleLeftWindow(port, own);
      expect(out).toMatchObject({ state: "held", by: "unclosed" });
      expect(JSON.stringify(out)).toContain("grant(s) the window never gives");
    }
  });

  it("does not report settled when a detach fails", async () => {
    const { world, port } = left();
    world.failing.set("DetachRolePolicy", "AccessDenied");
    expect(await settleLeftWindow(port, own)).toEqual(expect.objectContaining({ state: "held", by: "unclosed" }));
  });

  it("a first read that fails throws with nothing written, so the caller says it could not read, never clear", async () => {
    const { world, port } = left();
    world.failing.set("ListRoleTags", "Throttling");
    await expect(settleLeftWindow(port, own)).rejects.toMatchObject({ name: "Throttling" });
    expect(writes(world)).toEqual([]);
    expect(world.open()).toBe(true);
  });

  it("a read that fails after the first write answers interrupted, never settled, and leaves the marker and policies", async () => {
    const { world, port } = left();
    let reads = 0;
    const failing: WindowPort = {
      ...port,
      roleTags: () =>
        // The fourth read is the one after the prune: the first three (probe, recheck, unchanged-role) only read.
        ++reads === 4
          ? Promise.reject(Object.assign(new Error("Throttling"), { name: "Throttling" }))
          : port.roleTags(),
    };
    expect(await settleLeftWindow(failing, own)).toEqual({ state: "held", by: "interrupted", detail: "Throttling" });
    expect(writes(world)).toEqual([]);
    expect(world.leases()).toHaveLength(1);
    expect(world.markers()).toHaveLength(1);
    expect(world.attached.size).toBe(7);
  });

  it("a read-back that fails after the detach answers interrupted, never settled", async () => {
    const { world, port } = left();
    const detached = () => world.calls.some((c) => c.startsWith("DetachRolePolicy"));
    const failing: WindowPort = {
      ...port,
      attachedPolicies: () =>
        detached()
          ? Promise.reject(Object.assign(new Error("ServiceFailure"), { name: "ServiceFailure" }))
          : port.attachedPolicies(),
    };
    expect(await settleLeftWindow(failing, own)).toEqual({
      state: "held",
      by: "interrupted",
      detail: "ServiceFailure",
    });
  });

  it("refuses an unresolved closure receipt the closure port reports, with nothing written", async () => {
    const { world, port } = left();
    const closure: WindowClosure = {
      pending: () => Promise.resolve("closure receipt wardensec:window:proof:0123456789abcdef is unresolved"),
      begin: () => Promise.reject(new Error("unused")),
      read: () => Promise.resolve(null),
      forget: () => undefined,
    };
    expect(await settleLeftWindow({ ...port, closure }, own)).toEqual({ state: "held", by: "receipt" });
    expect(writes(world)).toEqual([]);
  });

  it("refuses a marker whose value names a stack but no operation it can recognise, with nothing written", async () => {
    const { world, port } = left();
    const legacy = { region: REGION, stack: "wardensec-release" };
    world.tags.set(markerKey(legacy), `${REGION} wardensec-release`);
    expect(await settleLeftWindow(port, own)).toEqual(
      expect.objectContaining({ state: "held", by: "marker", count: 1, stacks: [{ ...legacy, token: null }] }),
    );
    expect(writes(world)).toEqual([]);
  });

  it("holds for a lease written by a clock ahead of this one: named with its time, nothing written", async () => {
    const { world, port, nowS } = left();
    const ahead = nowS + LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS + 600;
    world.tags.set("wardensec:window:gate:00000000000000cc", String(ahead));
    expect(await settleLeftWindow(port, own)).toEqual({ state: "held", by: "lease", until: ahead, count: 1 });
    expect(writes(world)).toEqual([]);
    expect(world.attached.size).toBe(7);
  });
});
