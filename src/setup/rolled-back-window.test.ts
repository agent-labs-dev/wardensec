import { randomUUID } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { announceWindowSettling, callerWindowPort } from "../install/deploy-window-caller.js";
import {
  awaitCloseGap,
  closeActiveJournal,
  closeWindowWriter,
  completeSealedClose,
  retrySettling,
} from "../install/window-close-writer.js";
import type { CloseHead } from "../install/window-journal.js";
import { ACCOUNT } from "./__fixtures__/acts.js";
import {
  failStack,
  freshSignIn,
  type RollbackWorld,
  realStackReads,
  rollbackWorld,
  screen,
  serialInstall,
  stackOf,
} from "./bootstrap/__fixtures__/rollback-world.js";
import { setupHistoryReader } from "./bootstrap/serial-window.js";
import type { SetupDeps } from "./dispatch.js";
import { recoverInstallerWindow } from "./recover-window.js";

// The other rolled-back tests use a stand-in for the deploy window. Here the window is the real one: the real writer
// of the lock record, the real claims, and the recovery of an expired lock that each new `setup go` has. The tests let AWS
// put one late update back, run `setup go` again, and then look at the lock record and at the policies on the deploy role.
// The last test is a control: AWS only needs longer than setup watches, and the update succeeds.

const INSTALL = "abcd2345";
const REGION = "eu-central-1";
const MINUTE = 60_000;
const ROOT = "AWS::CloudFormation::Stack";

let w: RollbackWorld;
afterEach(() => {
  w.h.restore();
  vi.restoreAllMocks();
});

const A10B = {
  step: "A10b",
  stack: "wardensec-edge",
  name: /\/wardensec-a10b-/,
  cause: { id: "Alb", type: "AWS::ElasticLoadBalancingV2::LoadBalancer", reason: "Rate exceeded (Throttling)" },
};
const A11E = {
  step: "A11e",
  stack: "wardensec-ecs",
  name: /\/wardensec-a11e-/,
  cause: { id: "ConsoleService", type: "AWS::ECS::Service", reason: "ECS Deployment Circuit Breaker was triggered" },
};
const CLOSE = {
  step: "the close",
  stack: "wardensec-gate",
  name: /\/wardensec-a11e-/,
  cause: { id: "GateRole", type: "AWS::IAM::Role", reason: "Rate exceeded (Service: Iam, Status Code: 400)" },
};
type Update = typeof A10B;

/** The real window of setupSerialWindow over the simulated account. Each run of setup is a process of its own. */
async function realWindow() {
  const world = new WindowWorld(ACCOUNT);
  Object.defineProperty(world, "nowMs", { get: () => w.h.now(), set: (at: number) => w.h.setNow(at) });
  const base = world.port();
  const reads = callerWindowPort({ aws: w.h.estate.aws, account: ACCOUNT, partition: "aws", roleGeneration: "2" });
  vi.spyOn(world, "port").mockReturnValue({
    ...base,
    stackStatus: reads.stackStatus,
    stackOperation: reads.stackOperation,
    stackHistory: setupHistoryReader(w.h.estate.aws, INSTALL),
  });
  const serial = await regionalWindow(world, INSTALL, REGION, 47 * 60 * MINUTE);
  // The fixture signs a tag removal with a function that wants sorted keys. The real caller sends them in any order.
  const { openingPort: _opening, ...fixture } = serial.window;
  const raw = { ...fixture, untagRole: (keys: readonly string[]) => fixture.untagRole([...keys].sort()) };
  const journal = closeActiveJournal(serial.close);
  const estate = {
    base: {
      id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-base/base-id`,
      name: "wardensec-base",
      status: "CREATE_COMPLETE",
      createdAt: new Date(w.h.now()),
      lastUpdatedAt: null,
      parameters: {},
      outputs: {},
    },
    journal,
    close: serial.close,
    verify: () => Promise.resolve(),
  };
  const process = () => {
    const execution = randomUUID();
    return {
      ...raw,
      openingPort: () =>
        closeWindowWriter(serial.close, raw, {
          execution,
          verify: serial.close.approval,
          async recoverExpired(expectedSerial) {
            const released: CloseHead[] = [];
            const door = { ...serial.legacy, expectedSerial, serialEstate: () => Promise.resolve(estate) };
            const onReleased = (head: CloseHead) => void released.push(head);
            await recoverInstallerWindow(raw, { ...door, onReleased }, "approved-setup", () => undefined);
            if (released[0] === undefined) throw new Error("the recovery released nothing");
            return journal.current(released[0]);
          },
          async afterSeal(head) {
            if (!head.state.sample) throw new Error("the first sample is missing");
            const settling = (until: number) => announceWindowSettling(raw, until);
            await awaitCloseGap(serial.journal, head.state.sample.first, raw.sleep, settling);
            const close = () => completeSealedClose(serial.close, raw, head, randomUUID());
            await retrySettling(serial.journal, raw.sleep, close);
          },
        }),
    };
  };
  const use = (deps: SetupDeps): SetupDeps => {
    const window = process();
    const next = freshSignIn(w)(deps);
    return {
      ...next,
      bootstrapSource: (...a) => {
        const made = next.bootstrapSource?.(...a) ?? null;
        return made && { ...made, window, serialReadback: raw, serialWindow: () => Promise.resolve(window) };
      },
    };
  };
  const held = async () => {
    const state = (await serial.journal.read())?.state;
    return {
      phase: state?.phase,
      claims: state?.claims.length,
      policies: [...world.attached].map((a) => a.split("/").pop()),
    };
  };
  return { use, held };
}

const CLOSED = { phase: "released", claims: 0, policies: ["Wardensec-Deploy-Ecs-Fuse"] };

async function install() {
  w = rollbackWorld();
  serialInstall(w);
  const plan = await w.run({ tty: true });
  const sha = /--plan-sha ([0-9a-f]{64})/.exec(plan.text)?.[1] as string;
  expect((await w.run({ sha })).code).toBe(75);
  realStackReads(w);
  const { use, held } = await realWindow();
  const go = (slow?: () => boolean) =>
    w.run({
      sha,
      installer: true,
      approvedBootstrap: true,
      serialDeployment: true,
      configure: (deps) => ({
        ...use(deps),
        sleep: (ms) => {
          w.h.setNow(w.h.now() + (slow?.() ? Math.max(ms, MINUTE) : ms));
          return Promise.resolve();
        },
      }),
    });
  return { go, held };
}

const root = (stack: string, status: string, token: string) => ({
  LogicalResourceId: stack,
  ResourceType: ROOT,
  ResourceStatus: status,
  ClientRequestToken: token,
});

/** The first update of the stack takes 100 minutes, longer than setup watches. Then it is done, or AWS puts it back. */
function slowUpdate(c: Update, last: "UPDATE_COMPLETE" | "UPDATE_ROLLBACK_COMPLETE") {
  const seen = { sent: 0, readyAt: 0, end: null as null | (() => void) };
  w.faults.push(async (call, next) => {
    if (seen.end !== null && w.h.now() >= seen.readyAt) {
      seen.end();
      seen.end = null;
    }
    const ours =
      call.service === "cloudformation" &&
      call.action === "ExecuteChangeSet" &&
      call.door === "approved" &&
      stackOf(call.input) === c.stack &&
      c.name.test(String(call.input.ChangeSetName));
    if (!ours || ++seen.sent > 1) return next();
    const { stacks, events } = w.h.estate;
    const before = structuredClone(stacks.get(c.stack));
    const answer = await next();
    const after = stacks.get(c.stack);
    if (before === undefined || after === undefined) throw new Error(`${c.stack} does not exist`);
    const token = String(call.input.ClientRequestToken);
    const list = events.get(c.stack) ?? [];
    list.pop();
    list.push(root(c.stack, "UPDATE_IN_PROGRESS", token));
    events.set(c.stack, list);
    stacks.set(c.stack, { ...after, outputs: before.outputs, status: "UPDATE_IN_PROGRESS" });
    seen.readyAt = w.h.now() + 100 * MINUTE;
    const complete = last === "UPDATE_COMPLETE";
    w.executed.set(String(call.input.ChangeSetName), complete ? "EXECUTE_COMPLETE" : "EXECUTE_FAILED");
    seen.end = () => {
      if (!complete) {
        const { id, type, reason } = c.cause;
        const failed = { LogicalResourceId: id, ResourceType: type, ResourceStatus: "CREATE_FAILED" };
        list.push({ ...failed, ResourceStatusReason: reason, ClientRequestToken: token });
        list.push(root(c.stack, "UPDATE_ROLLBACK_IN_PROGRESS", token));
      }
      list.push(root(c.stack, last, token));
      stacks.set(c.stack, { ...after, ...(complete ? {} : before), status: last });
    };
    return answer;
  });
  return seen;
}

/** Setup sends the update and stops watching. The lock and the policies stay, because AWS still works. */
async function stopWatching(c: Update, last: "UPDATE_COMPLETE" | "UPDATE_ROLLBACK_COMPLETE") {
  const { go, held } = await install();
  const seen = slowUpdate(c, last);
  const first = await go(() => seen.end !== null);
  expect(first.code).not.toBe(0);
  expect(screen(first)).toContain(`${c.step} is UNKNOWN, which is not the same as failed`);
  const open = await held();
  expect(open.phase).toBe("active");
  expect(open.policies).toHaveLength(7);
  w.h.setNow(seen.readyAt + MINUTE);
  return { go, held, seen };
}

describe("a late update with the real deploy window", () => {
  it.each([A10B, A11E, CLOSE])(
    "$step is put back while setup watches: the next run finishes and closes the window",
    {
      timeout: 300_000,
    },
    async (c) => {
      const { go, held } = await install();
      let failed = 0;
      failStack(w, c.stack, "UPDATE_ROLLBACK_COMPLETE", c.cause, [], (_n, input) => {
        const hit = failed === 0 && c.name.test(String(input.ChangeSetName));
        if (hit) failed += 1;
        return hit;
      });
      expect((await go()).code).not.toBe(0);
      expect(failed, "the update was sent once and rolled back").toBe(1);
      expect(await held()).toEqual(CLOSED);
      expect((await go()).code).toBe(0);
      expect(await held()).toEqual(CLOSED);
      expect(w.h.estate.stacks.get(c.stack)?.status).toBe("UPDATE_COMPLETE");
    },
  );

  it.each([A10B, A11E])(
    "$step is put back later: the next run finishes and closes the old window",
    {
      timeout: 300_000,
    },
    async (c) => {
      const { go, held, seen } = await stopWatching(c, "UPDATE_ROLLBACK_COMPLETE");
      expect((await go()).code).toBe(0);
      expect(seen.sent, "the same change is sent once more, and only once").toBe(2);
      expect(await held()).toEqual(CLOSED);
      expect(w.h.estate.stacks.get(c.stack)?.status).toBe("UPDATE_COMPLETE");
    },
  );

  it("control: A11e only takes longer than setup watches", { timeout: 300_000 }, async () => {
    const { go, held, seen } = await stopWatching(A11E, "UPDATE_COMPLETE");
    expect((await go()).code).toBe(0);
    expect(seen.sent).toBe(1);
    expect(await held()).toEqual(CLOSED);
  });
});
