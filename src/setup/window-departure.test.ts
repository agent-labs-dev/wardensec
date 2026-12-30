import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { runtimeAwsCaller } from "../install/aws-call.js";
import { type OperationRef, WindowSettling } from "../install/deploy-window.js";
import { openHeldWindow } from "../install/deploy-window-caller.js";
import { CLOSE_SIGNED_HORIZON_MS } from "../install/window-close.js";
import { closeActiveJournal } from "../install/window-close-writer.js";
import { STACK_SEND_WINDOW_MS, serialStackRequestBytes } from "../install/window-context.js";
import { CREDS } from "../testing/__fixtures__/awslite-fake.js";
import { recoverInstallerWindow } from "./recover-window.js";

// One stack request on the real protocol-3 window: when it may be signed and sent, and when recovery may give it up.
// `world.nowMs` is the true time and AWS's. A machine asleep loses `slept` from its monotonic clock alone.

const REGION = "eu-central-1";
const INSTALL = "abcd2345";
const STACK = "wardensec-hub";
const MINUTE = 60_000;
const amzDate = (ms: number) => new Date(ms).toISOString().replace(/[:-]|\.\d{3}/g, "");

let world: WindowWorld;
let slept: number;
beforeEach(() => {
  world = new WindowWorld();
  slept = 0;
  const start = world.nowMs;
  vi.spyOn(performance, "now").mockImplementation(() => world.nowMs - slept - start + 1000);
});
afterEach(() => vi.restoreAllMocks());
const wait = (ms: number) => {
  world.nowMs += ms;
};
const suspend = (ms: number) => {
  world.nowMs += ms;
  slept += ms;
};

interface Sending {
  /** Called as the nth journal read after the request was recorded as submitting returns. */
  readonly read?: (nth: number) => void;
  /** Between the window's last check and the signature, then between the signature and the wire. */
  readonly beforeSigning?: () => void;
  readonly afterSigning?: () => void;
  /** How far this computer's clock is ahead of AWS's when it signs. */
  readonly clockAheadMs?: number;
}

/** Sends one execution whose answer is lost, and says what reached the wire. */
async function send(how: Sending = {}) {
  const serial = await regionalWindow(world, INSTALL, REGION, 3 * 3_600_000, () => world.nowMs - slept);
  const id = `arn:aws:cloudformation:${REGION}:${world.account}:stack/${STACK}/00000000-0000-4000-8000-000000000001`;
  const ref: OperationRef = {
    region: REGION,
    stack: STACK,
    token: "operation-one",
    exact: { stackId: id, owner: INSTALL },
  };
  const input = { StackName: id, ChangeSetName: "change", ClientRequestToken: ref.token };
  const request = serialStackRequestBytes(REGION, "ExecuteChangeSet", input);
  world.stack(REGION, STACK, "REVIEW_IN_PROGRESS");
  world.op(REGION, STACK, null);
  let submitting = 0;
  let reads = 0;
  let readsBeforeSend = 0;
  const { current, replace } = serial.journal;
  serial.journal.replace = async (...args) => {
    const head = await replace(...args);
    if (!submitting && head.state.claims[0]?.state === "submitting") submitting = head.modified;
    return head;
  };
  serial.journal.current = async (...args) => {
    const head = await current(...args);
    if (submitting) {
      reads++;
      how.read?.(reads);
    }
    return head;
  };
  const wire: { signed: number; at: number }[] = [];
  type Send = (args: unknown) => Promise<unknown>;
  class ExecuteChangeSetCommand {
    readonly added: ((next: Send) => Send)[] = [];
    readonly middlewareStack = { add: (step: (next: Send) => Send) => void this.added.push(step) };
  }
  class CloudFormationClient {
    send({ added }: ExecuteChangeSetCommand) {
      readsBeforeSend = reads;
      how.beforeSigning?.();
      const date = amzDate(world.nowMs + (how.clockAheadMs ?? 0));
      const signed = Math.floor((world.nowMs + (how.clockAheadMs ?? 0)) / 1000) * 1000;
      how.afterSigning?.();
      const transport: Send = () => {
        wire.push({ signed, at: world.nowMs });
        return Promise.reject(new Error("the answer was lost"));
      };
      return added.reduceRight((next, step) => step(next), transport)({ request: { headers: { "x-amz-date": date } } });
    }
  }
  const aws = runtimeAwsCaller({
    region: REGION,
    loader: () => Promise.resolve({ CloudFormationClient, ExecuteChangeSetCommand }),
    credentials: CREDS,
    allow: [["cloudformation", "ExecuteChangeSet"]],
  });
  const opened = await openHeldWindow(serial.window);
  if (!opened.ok) throw new Error(opened.detail);
  const out = await opened.held.operate(
    ref,
    async () => void (await aws.call("cloudformation", "ExecuteChangeSet", input, z.unknown())),
    () => Promise.reject(new Error("nothing was started")),
    serial.window.sleep,
    undefined,
    request,
  );
  const claim = async () => (await serial.journal.read())?.state.claims[0]?.state;
  return { serial, out, wire, ref, lease: opened.held.lease, submitting, claim, readsBeforeSend };
}

type Sent = Awaited<ReturnType<typeof send>>;

/** `warden setup recover --window`, asked again at the time it names until it gives another answer. */
async function recover({ serial }: Sent, change = () => Promise.resolve("AVAILABLE")) {
  const journal = closeActiveJournal(serial.close, true);
  const door = {
    ...serial.legacy,
    serialEstate: () =>
      Promise.resolve({
        base: {
          id: `arn:aws:cloudformation:${REGION}:${world.account}:stack/wardensec-base/base-id`,
          name: "wardensec-base",
          status: "CREATE_COMPLETE",
          createdAt: new Date(world.nowMs),
          lastUpdatedAt: null,
          parameters: {},
          outputs: {},
        },
        close: serial.close,
        journal,
        verify: () => Promise.resolve(),
      }),
  };
  const read: number[] = [];
  const port = {
    ...serial.window,
    // The fixture's transport packs the keys in order, as a sealed close does. IAM takes them in any order.
    untagRole: (keys: readonly string[]) => serial.window.untagRole([...keys].sort()),
    stackSends: {
      tokens: async (ref: OperationRef) => [await serial.window.stackOperation(ref)],
      changeSet: async () => {
        read.push(world.nowMs);
        return { status: "CREATE_COMPLETE", executionStatus: await change() };
      },
    },
  };
  for (;;)
    try {
      expect(await recoverInstallerWindow(port, door, "administrator", () => undefined)).toBe(true);
      return { read, released: world.nowMs };
    } catch (error) {
      if (!(error instanceof WindowSettling) || error.retryAt <= world.nowMs) throw error;
      world.nowMs = error.retryAt;
    }
}

const phase = async ({ serial }: Sent) => (await serial.journal.read())?.state.phase;

describe("a machine that sleeps while its stack request is on the way out", () => {
  it("sends it when nothing sleeps", async () => {
    const sent = await send();
    expect(sent.wire).toHaveLength(1);
    expect(await sent.claim()).toBe("submitting");
  });

  it("sends nothing after 21 minutes asleep as the last journal read returned, past the lease and past recovery", async () => {
    const last = (await send()).readsBeforeSend;
    expect(last).toBeGreaterThan(1);
    for (let nth = 1; nth <= last; nth++) {
      world = new WindowWorld();
      slept = 0;
      const sent = await send({ read: (n) => void (n === nth && suspend(21 * MINUTE)) });
      expect(world.nowMs, `read ${nth}`).toBeGreaterThan(sent.lease.expires * 1000);
      expect(sent.wire, `read ${nth} of ${last}`).toEqual([]);
      expect(sent.out).toMatchObject({ state: "retained", started: false });
    }
  });

  it("adds up a sleep before the last read and one as it returned", async () => {
    const last = (await send()).readsBeforeSend;
    world = new WindowWorld();
    slept = 0;
    const sent = await send({ read: (n) => void ((n === last - 1 || n === last) && suspend(4 * MINUTE)) });
    expect(sent.wire).toEqual([]);
    expect(await sent.claim()).toBe("granted");
  });

  it.each([
    ["before it is signed", "beforeSigning"],
    ["after it is signed", "afterSigning"],
  ] as const)("sends nothing after 21 minutes asleep %s", async (_, at) => {
    const sent = await send({ [at]: () => suspend(21 * MINUTE) });
    expect(sent.wire).toEqual([]);
    expect(sent.out).toMatchObject({
      error: { message: expect.stringContaining("its lease ended before the CloudFormation request was sent") },
    });
  });
});

describe("the wait for a stack request whose answer was lost", () => {
  it("never signs one ten minutes after it was recorded, and recovers the window it leaves", async () => {
    const sent = await send({ beforeSigning: () => wait(10 * MINUTE) });
    expect(world.nowMs).toBeLessThan(sent.lease.expires * 1000);
    expect(sent.wire).toEqual([]);
    expect(sent.out).toMatchObject({
      error: { message: expect.stringContaining("was not signed and sent in time") },
      started: false,
    });
    expect(await sent.claim()).toBe("granted");
    await recover(sent);
    expect(await phase(sent)).toBe("released");
  });

  it("outlasts the signature of every request that can leave, however late it was signed", async () => {
    let latest = 0;
    let stopped = 0;
    for (const clockAheadMs of [-4 * MINUTE, 0, 4 * MINUTE])
      for (let late = 0; late <= 16 * MINUTE; late += 30_000) {
        world = new WindowWorld();
        slept = 0;
        const sent = await send({ beforeSigning: () => wait(late), clockAheadMs });
        const [left] = sent.wire;
        if (!left) {
          stopped++;
          continue;
        }
        expect(left.signed - sent.submitting).toBeLessThanOrEqual(STACK_SEND_WINDOW_MS);
        latest = Math.max(latest, left.signed - sent.submitting);
        const { read, released } = await recover(sent);
        const dead = left.signed + CLOSE_SIGNED_HORIZON_MS;
        expect(read.length).toBeGreaterThanOrEqual(2);
        expect(Math.min(...read), `signed ${late} ms late`).toBeGreaterThan(dead);
        expect(released).toBeGreaterThan(dead);
        expect(await phase(sent)).toBe("released");
      }
    // The sweep reaches the last moment a request may be signed, and requests past it.
    expect(latest).toBeGreaterThanOrEqual(STACK_SEND_WINDOW_MS - 30_000);
    expect(stopped).toBeGreaterThan(0);
  });

  it("holds the signature's own date to the limit, whatever this computer's clock says", async () => {
    const sent = await send({ beforeSigning: () => wait(3 * MINUTE), clockAheadMs: 4 * MINUTE });
    expect(sent.wire).toEqual([]);
    expect(await sent.claim()).toBe("granted");
  });
});

describe("what recovery's two reads must agree on", () => {
  const never = "a change set never executed";
  const completed = "a completed operation";
  const show = (sent: Sent, outcome: string) => {
    world.stack(REGION, STACK, outcome === completed ? "CREATE_COMPLETE" : "REVIEW_IN_PROGRESS");
    world.op(REGION, STACK, outcome === completed ? sent.ref.token : null);
  };

  it.each([
    [never, completed],
    [completed, never],
  ])("keeps the window when the first shows %s and the second %s", async (first, second) => {
    const sent = await send();
    expect(sent.wire).toHaveLength(1);
    show(sent, first);
    // The recovery takes its fence between the two reads.
    const { replace } = sent.serial.journal;
    sent.serial.journal.replace = async (...args) => {
      const head = await replace(...args);
      if (head.state.phase === "recovery") show(sent, second);
      return head;
    };
    const attached = [...world.attached];
    const markers = world.markers();
    await expect(recover(sent)).rejects.toThrow(`first ${first}, then ${second}`);
    expect((await sent.serial.journal.read())?.state).toMatchObject({
      phase: "recovery",
      claims: [{ state: "submitting" }],
    });
    expect([...world.attached]).toEqual(attached);
    expect(world.markers()).toEqual(markers);

    // A later recovery that sees one outcome twice releases it.
    await recover(sent);
    expect(await phase(sent)).toBe("released");
  });

  it.each([never, completed])("releases the window when both show %s", async (outcome) => {
    const sent = await send();
    show(sent, outcome);
    await recover(sent);
    expect(await phase(sent)).toBe("released");
  });
});
