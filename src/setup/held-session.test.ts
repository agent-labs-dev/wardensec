import { expect, it, vi } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import * as windowChecks from "../install/deploy-window.js";
import {
  HELD_CAP_MS,
  isFusePolicy,
  MAX_WINDOW_TAGS,
  renewLease,
  WINDOW_CLOSURE_SETTLEMENT_MS,
} from "../install/deploy-window.js";
import { SetupWindowSessionEnded, WindowCleanupError } from "../install/deploy-window-caller.js";
import { SetupHeldSession } from "./held-session.js";
import { WINDOW_CLOSE_BUDGET_MS } from "./session-budget.js";

const INSTALL = "abcd2345";
const REGION = "eu-central-1";
const MINUTE = 60_000;

async function fixture() {
  const world = new WindowWorld();
  const initial = world.nowMs;
  const waits: number[] = [];
  const base = world.port();
  vi.spyOn(world, "port").mockReturnValue({
    ...base,
    async sleep(ms) {
      if (ms >= WINDOW_CLOSURE_SETTLEMENT_MS) waits.push(ms);
      await base.sleep(ms);
    },
  });
  const serial = await regionalWindow(world, INSTALL, REGION, 3 * HELD_CAP_MS);
  const session = new SetupHeldSession("a".repeat(64), INSTALL, base.now, initial + 3 * HELD_CAP_MS);
  const acquire = async () => {
    const opened = await session.acquire(serial.window, MINUTE);
    if (!opened.ok) throw new Error(opened.detail);
    return opened.value;
  };
  const operate = (n: number, ambiguous = false) => {
    const stack = `wardensec-install-${n}`;
    const token = `wardensec-00000000000000${n}`;
    const stackId = `arn:aws:cloudformation:${REGION}:${world.account}:stack/${stack}/00000000-0000-0000-0000-000000000001`;
    const ref = { stack, region: REGION, token, exact: { stackId, owner: INSTALL } };
    world.stack(REGION, stack, "CREATE_COMPLETE");
    return session.operate(
      serial.window,
      MINUTE,
      ref,
      () =>
        serial.send(
          REGION,
          "ExecuteChangeSet",
          {
            StackName: stackId,
            ChangeSetName: `wardensec-change-${n}`,
            ClientRequestToken: token,
          },
          () => {
            world.op(REGION, stack, token);
            return ambiguous ? Promise.reject(new Error("lost the execute response")) : Promise.resolve();
          },
        ),
      async () => ({ settled: true, value: n }),
      base.sleep,
    );
  };
  return { world, serial, session, acquire, operate, waits };
}

it("waits out a throttled third reopen attach, closes once and preserves the original error", async () => {
  const { world, session, acquire, operate, serial, waits } = await fixture();
  const first = await acquire();
  expect((await operate(1)).state).toBe("settled");
  await session.park();
  world.nowMs += 5 * MINUTE;
  const fault = Object.assign(new Error("Throttling"), { code: "Throttling", name: "Throttling" });
  const base = world.port();
  const attach = base.attachPolicy;
  let grants = 0;
  vi.spyOn(base, "attachPolicy").mockImplementation((arn, ...args) => {
    if (!isFusePolicy(arn) && ++grants === 3) return Promise.reject(fault);
    return attach(arn, ...args);
  });
  const finish = vi.spyOn(first, "finish");
  const before = world.nowMs;
  await expect(session.run(() => operate(2))).rejects.toBe(fault);
  expect(finish).toHaveBeenCalledTimes(2);
  expect(world.nowMs - before).toBeGreaterThanOrEqual(5 * MINUTE + WINDOW_CLOSURE_SETTLEMENT_MS);
  expect(waits).toEqual([301_000, expect.any(Number)]);
  expect(waits[1]).toBeGreaterThanOrEqual(WINDOW_CLOSURE_SETTLEMENT_MS);
  expect(world.ops.size).toBe(1);
  expect([...world.attached].filter((arn) => !isFusePolicy(arn))).toEqual([]);
  expect(world.markers()).toEqual([]);
  expect(world.leases()).toEqual([]);
  expect((await serial.journal.read())?.state).toMatchObject({ phase: "released", pending: null, lease: null });
});

it.each(["excessive wait", "lease margin", "session margin", "second delay"] as const)(
  "bounds the serial close retry and keeps the step cause on %s",
  async (reason) => {
    const { world, serial } = await fixture();
    const lifetime = reason === "session margin" ? WINDOW_CLOSE_BUDGET_MS + 5 * MINUTE : 60 * MINUTE;
    const session = new SetupHeldSession("a".repeat(64), INSTALL, () => world.nowMs, world.nowMs + lifetime);
    const opened = await session.acquire(serial.window, MINUTE);
    if (!opened.ok) throw new Error(opened.detail);
    if (reason === "lease margin") world.nowMs = opened.value.lease.expires * 1000 - 6 * MINUTE;
    const before = world.nowMs;
    const delay = reason === "excessive wait" ? 301_001 : 5 * MINUTE;
    const finish = vi
      .spyOn(opened.value, "finish")
      .mockResolvedValue({ state: "settling", settlingUntil: before + delay });
    const cause = new Error("original step error");
    await expect(session.finish(cause)).rejects.toMatchObject({ cause, cleanup: expect.stringContaining("settling") });
    expect(finish).toHaveBeenCalledTimes(reason === "second delay" ? 2 : 1);
    expect(world.nowMs - before).toBe(reason === "second delay" ? delay : 0);
  },
);

it("cap rollover keeps the first attachment across park and closes before a fresh dispatch", async () => {
  const { world, serial, session, acquire, operate, waits } = await fixture();
  const first = await acquire();
  const attach = (await serial.journal.read())?.state.lease?.firstAttach;
  await operate(0);
  for (let i = 0; i < 4; i++) {
    world.nowMs += 10 * MINUTE;
    await renewLease(serial.window, first.lease);
  }
  await session.park();
  await acquire();
  expect((await serial.journal.read())?.state.lease?.firstAttach).toBe(attach);
  world.nowMs = first.lease.openedMs + HELD_CAP_MS - WINDOW_CLOSE_BUDGET_MS + 1;
  const second = await acquire();
  expect(second.lease.key).not.toBe(first.lease.key);
  expect(waits).toHaveLength(1);
  expect((await operate(1)).state).toBe("settled");
  await session.finish();
  expect(waits).toHaveLength(2);
  expect(world.markers()).toHaveLength(0);
});

it("tag rollover preserves every exact marker and settles before exceeding the limit", async () => {
  const { world, session, acquire, operate, waits } = await fixture();
  for (let i = 0; i < MAX_WINDOW_TAGS - 2; i++) expect((await operate(i)).state).toBe("settled");
  expect(world.markers()).toHaveLength(MAX_WINDOW_TAGS - 2);
  expect(waits).toHaveLength(0);
  await acquire();
  expect(waits).toHaveLength(1);
  expect(world.markers()).toHaveLength(0);
  expect((await operate(29)).state).toBe("settled");
  expect(waits).toHaveLength(1);
  expect(world.markers()).toHaveLength(1);
  await session.finish();
  expect(waits).toHaveLength(2);
  expect(world.markers()).toHaveLength(0);
});

it("ambiguous dispatch retains its lease, marker and unreconciled claim on exit", async () => {
  const { world, serial, session, acquire, operate, waits } = await fixture();
  const held = await acquire();
  const result = await operate(1, true);
  expect(result).toMatchObject({ state: "retained", ambiguous: true });
  expect(held.retained).toBe(true);
  expect(await held.finish()).toEqual({ state: "held", own: true });
  await expect(session.finish()).rejects.toBeInstanceOf(WindowCleanupError);
  expect(world.markers()).toHaveLength(1);
  expect(world.tags.has(held.lease.key)).toBe(true);
  expect((await serial.journal.read())?.state.claims[0]?.state).toBe("submitting");
  expect(waits).toHaveLength(0);
});

it("fails the run when the last close is handed off", async () => {
  const { session, acquire } = await fixture();
  const held = await acquire();
  vi.spyOn(held, "finish").mockResolvedValue({ state: "handed_off", key: "successor", opener: "admin", expires: 10 });
  await expect(session.run(async () => "complete")).rejects.toMatchObject({
    cleanup: expect.stringContaining("successor"),
  });
});

it("closes before a thrown step escapes and refuses to start without the final reserve", async () => {
  const { world, session, acquire, waits, serial } = await fixture();
  await expect(
    session.run(async () => {
      await acquire();
      throw new Error("step failure");
    }),
  ).rejects.toThrow("step failure");
  expect(waits).toHaveLength(1);
  expect((await serial.journal.read())?.state.phase).toBe("released");
  const short = new SetupHeldSession(
    session.plan,
    INSTALL,
    world.port().now,
    world.nowMs + MINUTE + WINDOW_CLOSE_BUDGET_MS,
  );
  await expect(short.acquire(serial.window, MINUTE)).rejects.toBeInstanceOf(SetupWindowSessionEnded);
  expect(world.leases()).toHaveLength(0);
});

it("cancels at a settled boundary and will not dispatch the next stack", async () => {
  const { session, operate, waits, world } = await fixture();
  await expect(
    session.run(async () => {
      expect((await operate(1)).state).toBe("settled");
      expect(session.cancel()).toBe(true);
      await operate(2);
    }),
  ).rejects.toThrow("interrupted");
  expect(world.ops.size).toBe(1);
  expect(waits).toHaveLength(1);
  expect(world.markers()).toHaveLength(0);
});

it("closes during prolonged DNS polling before the parked lease can expire", async () => {
  const { world, session, acquire, waits, serial } = await fixture();
  await acquire();
  await session.park();
  world.nowMs += 18 * MINUTE;
  await session.park(10_000);
  expect(waits).toHaveLength(1);
  expect((await serial.journal.read())?.state.phase).toBe("released");
});

it("retains a settled stack if its serial terminal proof could not be recorded", async () => {
  const { session, acquire, operate, world, waits } = await fixture();
  const held = await acquire();
  const serial = held.lease.journalPort?.serialWindow;
  if (!serial) throw new Error("missing serial writer");
  vi.spyOn(serial, "terminal").mockRejectedValueOnce(new Error("journal write failed"));
  expect((await operate(1)).state).not.toBe("settled");
  expect(held.retained).toBe(true);
  await expect(session.finish()).rejects.toBeInstanceOf(WindowCleanupError);
  expect(world.markers()).toHaveLength(1);
  expect(world.leases()).toHaveLength(1);
  expect(waits).toHaveLength(0);
});

it.each([14.5, 15, 17, 19, 21])(
  "closes without reattaching after %s minutes parked and uses one fresh window",
  async (minutes) => {
    const { world, serial, session, acquire, operate, waits } = await fixture();
    const first = await acquire();
    expect((await operate(1)).state).toBe("settled");
    await session.park();
    const grants = () => [...world.attached].filter((arn) => !isFusePolicy(arn));
    expect(grants()).toEqual([]);
    const reopen = vi.spyOn(first, "reopen");
    const open = vi.spyOn(serial.window, "openingPort");
    world.nowMs += minutes * MINUTE;
    expect((await operate(2)).state).toBe("settled");
    expect(reopen).not.toHaveBeenCalled();
    expect(open).toHaveBeenCalledTimes(1);
    expect(world.tags.has(first.lease.key)).toBe(false);
    expect(world.markers()).toHaveLength(1);
    expect(waits).toHaveLength(1);
    await session.finish();
    expect(waits).toHaveLength(2);
    expect(grants()).toEqual([]);
    expect(world.markers()).toEqual([]);
    expect(world.leases()).toEqual([]);
    expect((await serial.journal.read())?.state.phase).toBe("released");
  },
);

it("closes a reopened lease that reaches the renewal margin before mark, without replaying a send", async () => {
  const { world, session, acquire, operate, waits } = await fixture();
  const first = await acquire();
  await operate(1);
  await session.park();
  const reopen = first.reopen.bind(first);
  vi.spyOn(first, "reopen").mockImplementationOnce(async () => {
    await reopen();
    world.nowMs = first.lease.expires * 1000 - 5 * MINUTE;
  });
  expect((await operate(2)).state).toBe("settled");
  expect(first.retained).toBe(false);
  expect(world.ops.size).toBe(2);
  await session.finish();
  expect(waits).toHaveLength(2);
  expect([...world.attached].filter((arn) => !isFusePolicy(arn))).toEqual([]);
  expect(world.markers()).toEqual([]);
  expect(world.leases()).toEqual([]);
});

it("finishes instead of parking if the work and settlement would exceed the cap", async () => {
  const { session, waits, acquire } = await fixture();
  await acquire();
  await session.park(HELD_CAP_MS - WINDOW_CLOSE_BUDGET_MS + 1);
  expect(session.active).toBe(false);
  expect(waits).toHaveLength(1);
});

it("rolls over when propagation consumes the remaining cap during reopen", async () => {
  const { world, serial, session, acquire, waits } = await fixture();
  const first = await acquire();
  for (let i = 0; i < 4; i++) {
    world.nowMs += 10 * MINUTE;
    await renewLease(serial.window, first.lease);
  }
  world.nowMs += 10 * MINUTE;
  await renewLease(serial.window, first.lease);
  await session.park();
  world.nowMs = first.lease.openedMs + HELD_CAP_MS - WINDOW_CLOSE_BUDGET_MS - MINUTE - 5000;
  const reopen = vi.spyOn(first, "reopen");
  expect((await acquire()).lease.key).not.toBe(first.lease.key);
  expect(reopen).toHaveBeenCalledOnce();
  expect(waits).toHaveLength(1);
  await session.finish();
});

it("checks sole ownership immediately before entering the start callback", async () => {
  const { serial, operate, world } = await fixture();
  const start = vi.spyOn(serial, "send");
  const ownership = vi.spyOn(windowChecks, "soleDispatchLease").mockResolvedValue(false);
  try {
    expect(await operate(1)).toMatchObject({
      error: expect.objectContaining({ message: expect.stringContaining("sole deploy lease") }),
    });
    expect(start).not.toHaveBeenCalled();
    expect(world.ops.size).toBe(0);
  } finally {
    ownership.mockRestore();
  }
});

it("preserves the step error when final cleanup also fails", async () => {
  const { session, acquire } = await fixture();
  const held = await acquire();
  vi.spyOn(held, "finish").mockResolvedValue({ state: "failed", detail: "unconfirmed detach" });
  const cause = new Error("unknown stack outcome");
  await expect(session.run(() => Promise.reject(cause))).rejects.toMatchObject({
    cause,
    cleanup: expect.stringContaining("unconfirmed detach"),
  });
});

it.each(["grant", "marker"])(
  "refuses an expired park with a changed %s before the closing renewal",
  async (changed) => {
    const { world, session, operate, waits } = await fixture();
    await operate(1);
    await session.park();
    world.nowMs += 21 * MINUTE;
    if (changed === "grant") world.attached.add(world.policyArns[0] ?? "");
    else world.tags.set(world.markers()[0] ?? "", "changed");
    const tags = [...world.tags];
    await expect(session.finish()).rejects.toBeInstanceOf(WindowCleanupError);
    expect([...world.tags]).toEqual(tags);
    expect(waits).toEqual([]);
  },
);

it("rejects an oversized IAM tag before beginning a serial window", async () => {
  const { world, serial, acquire, session } = await fixture();
  const held = await acquire();
  const port = held.lease.journalPort;
  if (!port?.serialWindow) throw new Error("missing writer");
  await session.finish();
  const before = await serial.journal.read();
  const sends = world.calls.length;
  await expect(port.serialWindow.begin(held.lease, { [held.lease.key]: "x".repeat(257) })).rejects.toThrow(
    "256-character limit",
  );
  expect((await serial.journal.read())?.version).toBe(before?.version);
  expect(world.calls).toHaveLength(sends);
});

it("rejects an oversized IAM tag before changing the serial manifest or reserving a write", async () => {
  const { world, serial, session, acquire, operate } = await fixture();
  const held = await acquire();
  const port = held.lease.journalPort;
  if (!port) throw new Error("missing writer");
  const before = await serial.journal.read();
  const region = "ap-northeast-1";
  const stack = "wardensec-member-audit-ap-northeast-1";
  const stackId = `arn:aws:cloudformation:${region}:${world.account}:stack/${stack}/00000000-0000-0000-0000-000000000001`;
  const ref = { region, stack, token: "a".repeat(64), exact: { stackId, owner: INSTALL } };
  const value = windowChecks.markerValue(ref);
  expect(value.length).toBeGreaterThan(256);
  const sends = world.calls.filter((c) => c.startsWith("TagRole")).length;
  await expect(port.tagRole({ [windowChecks.markerKey(ref)]: value })).rejects.toThrow("256-character limit");
  expect(world.calls.filter((c) => c.startsWith("TagRole"))).toHaveLength(sends);
  const after = await serial.journal.read();
  expect(after?.version).toBe(before?.version);
  expect(after?.state).toMatchObject({ manifest: before?.state.manifest, pending: null, phase: "active" });
  expect((await operate(1)).state).toBe("settled");
  await session.finish();
  expect((await serial.journal.read())?.state.phase).toBe("released");
});
