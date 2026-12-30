import { afterEach, describe, expect, it } from "vitest";
import {
  freshSignIn,
  type RollbackWorld,
  realStackReads,
  rollbackWorld,
  screen,
  serialInstall,
  stackOf,
} from "./bootstrap/__fixtures__/rollback-world.js";

// As rolled-back-update.test.ts, but AWS needs 100 minutes before it puts the update back: a task that never becomes healthy
// can take that long. Setup stops watching earlier, so its journal ends at the execute. The proof is then in AWS: the
// newest event of the stack carries the token of setup's own request. Each test then does what a customer does: run
// `setup go` again. The last two tests are controls: a rollback of somebody else's change stays refused.

let w: RollbackWorld;
afterEach(() => w.h.restore());

const MINUTE = 60_000;
const ROOT = "AWS::CloudFormation::Stack";
const updates = [
  {
    step: "A10b",
    stack: "wardensec-edge",
    name: /\/wardensec-a10b-/,
    cause: { id: "Alb", type: "AWS::ElasticLoadBalancingV2::LoadBalancer", reason: "Rate exceeded (Throttling)" },
  },
  {
    step: "A11e",
    stack: "wardensec-ecs",
    name: /\/wardensec-a11e-/,
    cause: { id: "ConsoleService", type: "AWS::ECS::Service", reason: "ECS Deployment Circuit Breaker was triggered" },
  },
] as const;
type Update = (typeof updates)[number];

const root = (stack: string, status: string, token: string) => ({
  LogicalResourceId: stack,
  ResourceType: ROOT,
  ResourceStatus: status,
  ClientRequestToken: token,
});

/** The first update of the stack takes `ms` and is then put back. Every later one works. */
function slowRollback(c: Update, ms: number) {
  const seen = { sent: 0, readyAt: 0, end: null as null | (() => void) };
  w.faults.push(async (call, next) => {
    if (seen.end !== null && w.h.now() >= seen.readyAt) {
      seen.end();
      seen.end = null;
    }
    if (
      call.service !== "cloudformation" ||
      call.action !== "ExecuteChangeSet" ||
      call.door !== "approved" ||
      stackOf(call.input) !== c.stack ||
      !c.name.test(String(call.input.ChangeSetName))
    )
      return next();
    seen.sent += 1;
    if (seen.sent > 1) return next();
    const { stacks, events } = w.h.estate;
    const before = structuredClone(stacks.get(c.stack));
    const answer = await next();
    const token = String(call.input.ClientRequestToken);
    w.executed.set(String(call.input.ChangeSetName), "EXECUTE_FAILED");
    const list = events.get(c.stack) ?? [];
    list.pop();
    list.push(root(c.stack, "UPDATE_IN_PROGRESS", token));
    events.set(c.stack, list);
    const running = stacks.get(c.stack);
    if (before === undefined || running === undefined) throw new Error(`${c.stack} does not exist`);
    stacks.set(c.stack, { ...running, outputs: before.outputs, status: "UPDATE_IN_PROGRESS" });
    seen.readyAt = w.h.now() + ms;
    seen.end = () => {
      list.push(
        {
          LogicalResourceId: c.cause.id,
          ResourceType: c.cause.type,
          ResourceStatus: "CREATE_FAILED",
          ResourceStatusReason: c.cause.reason,
          ClientRequestToken: token,
        },
        root(c.stack, "UPDATE_ROLLBACK_IN_PROGRESS", token),
        root(c.stack, "UPDATE_ROLLBACK_COMPLETE", token),
      );
      stacks.set(c.stack, { ...running, ...before, status: "UPDATE_ROLLBACK_COMPLETE" });
    };
    return answer;
  });
  return seen;
}

async function install() {
  w = rollbackWorld();
  serialInstall(w);
  const plan = await w.run({ tty: true });
  const sha = /--plan-sha ([0-9a-f]{64})/.exec(plan.text)?.[1] as string;
  expect((await w.run({ sha })).code).toBe(75);
  realStackReads(w);
  const pass = (ms: number) => {
    w.h.setNow(w.h.now() + ms);
    w.h.window.nowMs += ms;
  };
  const fresh = freshSignIn(w);
  // Waiting takes time here. The shared fixture answers every wait at once and leaves its clocks where they are.
  const go = (whileWaiting?: () => boolean) =>
    w.run({
      sha,
      installer: true,
      approvedBootstrap: true,
      serialDeployment: true,
      configure: (deps) => ({
        ...fresh(deps),
        sleep: (ms) => {
          pass(whileWaiting?.() ? Math.max(ms, MINUTE) : ms);
          return Promise.resolve();
        },
      }),
    });
  return { go, pass };
}

/** Setup sends the update and stops watching. AWS puts the update back later, while setup is not running. */
async function leaveBeforeTheRollback(c: Update) {
  const { go, pass } = await install();
  const seen = slowRollback(c, 100 * MINUTE);
  const first = await go(() => seen.end !== null);
  expect(first.code).not.toBe(0);
  expect(screen(first)).toContain(`${c.step} is UNKNOWN, which is not the same as failed`);
  expect(w.h.estate.stacks.get(c.stack)?.status).toBe("UPDATE_IN_PROGRESS");
  pass(seen.readyAt - w.h.now() + MINUTE);
  return { go, seen };
}

describe("an update that AWS puts back after setup stopped watching", () => {
  it.each(updates)("$step: the next `setup go` finishes the install", { timeout: 300_000 }, async (c) => {
    const { go, seen } = await leaveBeforeTheRollback(c);
    const next = await go();
    expect(next.errors).not.toContain("UPDATE_ROLLBACK_COMPLETE");
    expect(next.code).toBe(0);
    expect(seen.sent, "the same change is sent once more, and only once").toBe(2);
    expect(w.h.estate.stacks.get(c.stack)?.status).toBe("UPDATE_COMPLETE");
  });

  it("control: setup still refuses when the newest event of the stack carries another token", {
    timeout: 300_000,
  }, async () => {
    const c = updates[1];
    const { go, seen } = await leaveBeforeTheRollback(c);
    const end = seen.end;
    seen.end = () => {
      end?.();
      w.h.estate.events
        .get(c.stack)
        ?.push(
          root(c.stack, "UPDATE_IN_PROGRESS", "somebody-else"),
          root(c.stack, "UPDATE_ROLLBACK_IN_PROGRESS", "somebody-else"),
          root(c.stack, "UPDATE_ROLLBACK_COMPLETE", "somebody-else"),
        );
    };
    const next = await go();
    expect(next.code).not.toBe(0);
    expect(screen(next)).toContain("UPDATE_ROLLBACK_COMPLETE");
    expect(seen.sent, "nothing more was sent").toBe(1);
  });

  it("control: setup still refuses a rolled back update that it never sent", { timeout: 300_000 }, async () => {
    const c = updates[1];
    const { go } = await install();
    // The first run stops at A10, because the signing job is refused. The network stack is complete by then.
    w.h.denySigning(true);
    expect((await go()).code).not.toBe(0);
    w.h.denySigning(false);
    const { stacks, events } = w.h.estate;
    const held = stacks.get(c.stack);
    if (held === undefined) throw new Error("the network stack does not exist");
    expect(held.status).toBe("CREATE_COMPLETE");
    stacks.set(c.stack, { ...held, status: "UPDATE_ROLLBACK_COMPLETE" });
    events
      .get(c.stack)
      ?.push(
        root(c.stack, "UPDATE_IN_PROGRESS", "somebody-else"),
        root(c.stack, "UPDATE_ROLLBACK_COMPLETE", "somebody-else"),
      );
    let sent = 0;
    w.faults.push((call, next) => {
      if (call.service === "cloudformation" && call.action === "ExecuteChangeSet" && stackOf(call.input) === c.stack)
        sent += 1;
      return next();
    });
    const next = await go();
    expect(next.code).not.toBe(0);
    expect(screen(next)).toContain("UPDATE_ROLLBACK_COMPLETE");
    expect(sent).toBe(0);
  });
});
