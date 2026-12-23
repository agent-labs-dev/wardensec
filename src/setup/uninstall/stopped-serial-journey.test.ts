import { describe, expect, it } from "vitest";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../../install/__fixtures__/regional-window.js";
import { AwsCallError } from "../../install/aws-call.js";
import { fusePolicyArn, WindowJournalHold } from "../../install/deploy-window.js";
import {
  inOperationWindow,
  SetupWindowSessionEnded,
  WINDOW_CLOSE_BUDGET_MS,
  WindowCleanupError,
} from "../../install/deploy-window-caller.js";
import { StoppedDeletes } from "./remove-stack.js";
import { withRemovalSession } from "./session-end.js";

// Uninstall deletes by stack ARN under the same held serial window for several stacks in a row: each
// delete's marker is renewed to the next stack, and the journal claim must bind that ARN and token.

const REGION = "us-east-1";
const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const id = (stack: string) =>
  `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${stack}/00000000-0000-4000-8000-000000000001`;
const token = (stack: string) => `wardensec-remove-${stack.replace("wardensec-", "")}123456`;

describe("stopped deletes through a real V2 serial journal", () => {
  it.each(["delete", "proposal", "close failure"])("checks the session budget before the next %s", async (next) => {
    const world = new WindowWorld(ACCOUNT);
    const serial = await regionalWindow(world, INSTALL, REGION);
    const batch = new StoppedDeletes(serial.window);
    const deadline = world.nowMs + 3_600_000;
    let now = world.nowMs;
    const deleted: string[] = [];
    const remove = (stack: string) =>
      batch.run(
        { region: REGION, stack, token: token(stack), exact: { stackId: id(stack), owner: INSTALL } },
        () =>
          serial.send(REGION, "DeleteStack", { StackName: id(stack), ClientRequestToken: token(stack) }, () => {
            deleted.push(stack);
            world.stack(REGION, stack, "DELETE_COMPLETE");
            world.op(REGION, stack, token(stack));
            return Promise.resolve();
          }),
        async () => ({ value: "DELETE_COMPLETE", settled: true }),
        async () => undefined,
      );
    await withRemovalSession(
      deadline,
      () => now,
      () => {
        throw new Error("unexpected handoff");
      },
      async () => {
        for (const stack of ["wardensec-hub", "wardensec-ecs"]) expect((await remove(stack)).ok).toBe(true);
        expect(world.open()).toBe(true);
        now = deadline - WINDOW_CLOSE_BUDGET_MS - (next === "proposal" ? 60_000 : 120_000);
        if (next === "close failure")
          world.beforeDetach = () => {
            throw new Error("detach unavailable");
          };
        const attempt =
          next === "proposal" ? batch.proposal(async () => deleted.push("proposal")) : remove("wardensec-gate");
        if (next === "close failure") await expect(attempt).rejects.toBeInstanceOf(WindowCleanupError);
        else {
          await expect(attempt).rejects.toThrow("The deploy window is closed.");
          expect([...world.attached]).toEqual([fusePolicyArn(world.policyArns, "ecs")]);
          expect([...world.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
          expect(world.leases()).toEqual([]);
          expect(serial.markers()).toEqual([]);
          expect((await serial.journal.read())?.state.phase).toBe("released");
        }
        expect(deleted).toEqual(["wardensec-hub", "wardensec-ecs"]);
      },
    );
  });

  it("still verifies a settled single-operation close when a signed delete overruns its estimate", async () => {
    const world = new WindowWorld(ACCOUNT);
    const serial = await regionalWindow(world, INSTALL, REGION);
    const stack = "wardensec-ecs";
    const deadline = world.nowMs + 3_600_000;
    let now = world.nowMs;
    const result = await withRemovalSession(
      deadline,
      () => now,
      () => {
        throw new Error("unexpected handoff");
      },
      () =>
        inOperationWindow(
          serial.window,
          { region: REGION, stack, token: token(stack), exact: { stackId: id(stack), owner: INSTALL } },
          () =>
            serial.send(REGION, "DeleteStack", { StackName: id(stack), ClientRequestToken: token(stack) }, () => {
              world.stack(REGION, stack, "DELETE_COMPLETE");
              world.op(REGION, stack, token(stack));
              return Promise.resolve();
            }),
          () => {
            now = deadline - WINDOW_CLOSE_BUDGET_MS + 1;
            return Promise.resolve({ value: "DELETE_COMPLETE", settled: true });
          },
          async () => undefined,
          "verify-cleanup",
          { reconcile: false },
        ),
    );
    expect(result).toEqual({ ok: true, value: "DELETE_COMPLETE" });
    expect([...world.attached]).toEqual([fusePolicyArn(world.policyArns, "ecs")]);
    expect(world.leases()).toEqual([]);
    expect(serial.markers()).toEqual([]);
  });

  it("keeps a running operation's marker and stops before a poll can cross expiry", async () => {
    const world = new WindowWorld(ACCOUNT);
    const serial = await regionalWindow(world, INSTALL, REGION);
    const batch = new StoppedDeletes(serial.window);
    const stack = "wardensec-ecs";
    const deadline = world.nowMs + 3_600_000;
    let now = world.nowMs;
    const owed: string[] = [];
    const sleeps: number[] = [];
    await expect(
      withRemovalSession(
        deadline,
        () => now,
        (line) => owed.push(line),
        () =>
          batch.run(
            { region: REGION, stack, token: token(stack), exact: { stackId: id(stack), owner: INSTALL } },
            () =>
              serial.send(REGION, "DeleteStack", { StackName: id(stack), ClientRequestToken: token(stack) }, () => {
                world.stack(REGION, stack, "DELETE_IN_PROGRESS");
                world.op(REGION, stack, token(stack));
                return Promise.resolve();
              }),
            async (sleep) => {
              now = deadline - 61_000;
              await sleep(5_000);
              return { value: "DELETE_COMPLETE", settled: true };
            },
            (ms) => {
              sleeps.push(ms);
              return Promise.resolve();
            },
          ),
      ),
    ).rejects.toBeInstanceOf(SetupWindowSessionEnded);
    expect(sleeps).toEqual([]);
    expect(owed.join(" ")).toContain("still running");
    await batch.finish();
    expect(serial.markers()).toHaveLength(1);
  });

  it("closes a failed delete before a second token can supersede its evidence", async () => {
    const world = new WindowWorld(ACCOUNT);
    const stack = "wardensec-edge";
    const serial = await regionalWindow(world, INSTALL, REGION);
    const batch = new StoppedDeletes(serial.window);
    for (const status of ["DELETE_FAILED", "DELETE_COMPLETE"]) {
      const ref = {
        region: REGION,
        stack,
        token: token(stack) + status.replace("_", ""),
        exact: { stackId: id(stack), owner: INSTALL },
      };
      const ran = await batch.run(
        ref,
        () =>
          serial.send(REGION, "DeleteStack", { StackName: id(stack), ClientRequestToken: ref.token }, () => {
            world.stack(REGION, stack, status);
            world.op(REGION, stack, ref.token);
            return Promise.resolve();
          }),
        async () => ({ value: status, settled: true }),
        async () => undefined,
      );
      expect(ran).toEqual({ ok: true, value: status });
      if (status === "DELETE_COMPLETE") expect(await batch.finish()).toBeNull();
      expect((await serial.journal.read())?.state.phase).toBe("released");
      expect(serial.markers()).toEqual([]);
    }
  });

  it("deletes two stacks in one held window, renewing the marker each time", async () => {
    const world = new WindowWorld(ACCOUNT);
    const stacks = ["wardensec-hub", "wardensec-ecs"];
    for (const stack of stacks) world.stack(REGION, stack, "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    const batch = new StoppedDeletes(serial.window);
    const deleted: string[] = [];
    for (const stack of stacks) {
      const stackId = id(stack);
      const ref = { region: REGION, stack, token: token(stack), exact: { stackId, owner: INSTALL } };
      const ran = await batch.run(
        ref,
        async () => {
          await serial.send(
            REGION,
            "UpdateTerminationProtection",
            { StackName: stackId, EnableTerminationProtection: false },
            () => Promise.resolve(),
          );
          await serial.send(REGION, "DeleteStack", { StackName: stackId, ClientRequestToken: token(stack) }, () => {
            deleted.push(stack);
            world.op(REGION, stack, token(stack));
            return Promise.resolve();
          });
        },
        () => Promise.resolve({ value: "DELETE_COMPLETE", settled: true }),
        () => Promise.resolve(),
      );
      expect(ran).toEqual({ ok: true, value: "DELETE_COMPLETE" });
    }
    expect(deleted).toEqual(stacks);
    await expect(batch.finish()).resolves.toBeNull();
    expect(serial.markers()).toEqual([]);
    expect((await serial.journal.read())?.state.phase).toBe("released");
  });

  it("hands off to a fresh window instead of stranding when a delete is refused before dispatch", async () => {
    const world = new WindowWorld(ACCOUNT);
    const stacks = ["wardensec-hub", "wardensec-ecs"];
    for (const stack of stacks) world.stack(REGION, stack, "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    const batch = new StoppedDeletes(serial.window);
    const deleted: string[] = [];
    let ecsAttempts = 0;
    for (const stack of stacks) {
      const stackId = id(stack);
      const ref = { region: REGION, stack, token: token(stack), exact: { stackId, owner: INSTALL } };
      const ran = await batch.run(
        ref,
        async () => {
          await serial.send(
            REGION,
            "UpdateTerminationProtection",
            { StackName: stackId, EnableTerminationProtection: false },
            () => Promise.resolve(),
          );
          const sentToken =
            stack === "wardensec-ecs" && ecsAttempts++ === 0 ? "wardensec-remove-wrongtoken000000" : token(stack);
          await serial.send(REGION, "DeleteStack", { StackName: stackId, ClientRequestToken: sentToken }, () => {
            deleted.push(stack);
            world.op(REGION, stack, token(stack));
            return Promise.resolve();
          });
        },
        () => Promise.resolve({ value: "DELETE_COMPLETE", settled: true }),
        () => Promise.resolve(),
      );
      expect(ran).toEqual({ ok: true, value: "DELETE_COMPLETE" });
    }
    expect(deleted).toEqual(stacks);
    expect(ecsAttempts).toBe(2);
    await expect(batch.finish()).resolves.toBeNull();
    expect((await serial.journal.read())?.state.phase).toBe("released");
  });

  it("never retries a delete whose write was already dispatched, whatever the callback does next", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, "wardensec-ecs", "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    const batch = new StoppedDeletes(serial.window);
    const stackId = id("wardensec-ecs");
    const ref = {
      region: REGION,
      stack: "wardensec-ecs",
      token: token("wardensec-ecs"),
      exact: { stackId, owner: INSTALL },
    };
    let sends = 0;
    await expect(
      batch.run(
        ref,
        async () => {
          await serial.send(REGION, "DeleteStack", { StackName: stackId, ClientRequestToken: ref.token }, () => {
            sends++;
            world.op(REGION, "wardensec-ecs", ref.token);
            return Promise.resolve();
          });
          throw new WindowJournalHold("a hold surfaced after the dispatch was acknowledged");
        },
        () => Promise.resolve({ value: "DELETE_COMPLETE", settled: true }),
        () => Promise.resolve(),
      ),
    ).rejects.toThrow("could not be verified closed");
    expect(sends).toBe(1);
  });

  it("retries a pre-dispatch refusal once only, never a second time", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, "wardensec-ecs", "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    const batch = new StoppedDeletes(serial.window);
    const stackId = id("wardensec-ecs");
    const ref = {
      region: REGION,
      stack: "wardensec-ecs",
      token: token("wardensec-ecs"),
      exact: { stackId, owner: INSTALL },
    };
    let starts = 0;
    await expect(
      batch.run(
        ref,
        () => {
          starts++;
          return Promise.reject(new WindowJournalHold("the window cannot fit this operation"));
        },
        () => Promise.resolve({ value: "", settled: false }),
        () => Promise.resolve(),
      ),
    ).rejects.toThrow("could not be verified closed");
    expect(starts).toBe(2);
  });

  it("never sends a second delete when the first read still shows the previous operation token", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, "wardensec-ecs", "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    // The first operation read after the acknowledged dispatch still shows the previous token, and
    // later reads show the acknowledged one: that stale first read is not proof of a pre-transport refusal.
    const realGet = world.ops.get.bind(world.ops);
    let stalePending = true;
    world.ops.get = ((key: string) => {
      if (stalePending && realGet(key) === "wardensec-remove-ecs123456") {
        stalePending = false;
        return "wardensec-remove-previous00001";
      }
      return realGet(key);
    }) as typeof world.ops.get;
    const batch = new StoppedDeletes(serial.window);
    const stackId = id("wardensec-ecs");
    const ref = {
      region: REGION,
      stack: "wardensec-ecs",
      token: token("wardensec-ecs"),
      exact: { stackId, owner: INSTALL },
    };
    let sends = 0;
    await expect(
      batch.run(
        ref,
        async () => {
          await serial.send(REGION, "DeleteStack", { StackName: stackId, ClientRequestToken: ref.token }, () => {
            sends++;
            world.op(REGION, "wardensec-ecs", ref.token);
            return Promise.resolve();
          });
          throw new WindowJournalHold("a hold surfaced after the dispatch was acknowledged");
        },
        () => Promise.resolve({ value: "DELETE_COMPLETE", settled: true }),
        () => Promise.resolve(),
      ),
    ).rejects.toThrow("could not be verified closed");
    expect(sends).toBe(1);
  });

  it("closes over a same-named marker in another region that was never dispatched", async () => {
    const world = new WindowWorld(ACCOUNT);
    const other = "eu-west-1";
    world.stack(REGION, "wardensec-ecs", "CREATE_COMPLETE");
    world.stack(other, "wardensec-ecs", "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    const batch = new StoppedDeletes(serial.window);
    const firstId = id("wardensec-ecs");
    const first = {
      region: REGION,
      stack: "wardensec-ecs",
      token: token("wardensec-ecs"),
      exact: { stackId: firstId, owner: INSTALL },
    };
    await batch.run(
      first,
      () =>
        serial.send(REGION, "DeleteStack", { StackName: firstId, ClientRequestToken: first.token }, () => {
          world.op(REGION, "wardensec-ecs", first.token);
          return Promise.resolve();
        }),
      () => Promise.resolve({ value: "DELETE_COMPLETE", settled: true }),
      () => Promise.resolve(),
    );
    const secondId = `arn:aws:cloudformation:${other}:${ACCOUNT}:stack/wardensec-ecs/00000000-0000-4000-8000-000000000001`;
    const second = {
      region: other,
      stack: "wardensec-ecs",
      token: "wardensec-remove-otherregion00001",
      exact: { stackId: secondId, owner: INSTALL },
    };
    await expect(
      batch.run(
        second,
        () => Promise.reject(new AwsCallError("cloudformation", "DeleteStack", "AccessDenied", 403)),
        () => Promise.resolve({ value: "", settled: false }),
        () => Promise.resolve(),
      ),
    ).rejects.toThrow("AccessDenied");
    await expect(batch.finish()).resolves.toBeNull();
  });
});
