import { afterEach, describe, expect, it } from "vitest";
import {
  failStack,
  type RollbackWorld,
  realStackReads,
  rollbackWorld,
  screen,
  serialInstall,
} from "./bootstrap/__fixtures__/rollback-world.js";

// The last three changes of an ECS install are updates of stacks that already work: A10b (load balancer protection), A11e
// (start the tasks) and the close of the install window. If AWS refuses one, CloudFormation puts the stack back and
// reports UPDATE_ROLLBACK_COMPLETE. The stack is then healthy, and AWS accepts a new update on it at once. Each test lets
// AWS refuse that one update once, for a passing reason, and then does what a customer does: run `setup go` again.

let w: RollbackWorld;
afterEach(() => w.h.restore());

const pull = {
  id: "ConsoleService",
  type: "AWS::ECS::Service",
  reason: "Error occurred during operation 'ECS Deployment Circuit Breaker was triggered'.",
};
const updates = [
  {
    step: "A10b",
    stack: "wardensec-edge",
    name: /\/wardensec-a10b-/,
    cause: { id: "Alb", type: "AWS::ElasticLoadBalancingV2::LoadBalancer", reason: "Rate exceeded (Throttling)" },
  },
  { step: "A11e", stack: "wardensec-ecs", name: /\/wardensec-a11e-/, cause: pull },
  {
    step: "the close",
    stack: "wardensec-gate",
    name: /\/wardensec-a11e-/,
    cause: { id: "GateRole", type: "AWS::IAM::Role", reason: "Rate exceeded (Service: Iam, Status Code: 400)" },
  },
];

async function stopOnce(c: (typeof updates)[number]) {
  w = rollbackWorld();
  serialInstall(w);
  const plan = await w.run({ tty: true });
  const sha = /--plan-sha ([0-9a-f]{64})/.exec(plan.text)?.[1] as string;
  expect((await w.run({ sha })).code).toBe(75);
  realStackReads(w);
  let failed = 0;
  failStack(w, c.stack, "UPDATE_ROLLBACK_COMPLETE", c.cause, [], (_n, input) => {
    const hit = failed === 0 && c.name.test(String(input.ChangeSetName));
    if (hit) failed += 1;
    return hit;
  });
  const go = () => w.run({ sha, installer: true, approvedBootstrap: true, serialDeployment: true });
  const first = await go();
  expect(failed, "the update was sent once and rolled back").toBe(1);
  expect(first.code).not.toBe(0);
  expect(w.h.estate.stacks.get(c.stack)?.status).toBe("UPDATE_ROLLBACK_COMPLETE");
  return { sha, go, first };
}

describe("an update that AWS rolls back once", () => {
  it.each(updates)("$step: the next `setup go` finishes the install", { timeout: 300_000 }, async (c) => {
    const { go } = await stopOnce(c);
    const next = await go();
    expect(next.errors).not.toContain("could not verify wardensec-edge");
    expect(next.errors).not.toContain("R9 has not verified this step");
    expect(next.errors).not.toContain("a settled wardensec-gate stack could not be verified");
    expect(screen(next)).not.toContain("CFN_OUTCOME_UNKNOWN");
    expect(next.code).toBe(0);
    expect(w.h.estate.stacks.get(c.stack)?.status).toBe("UPDATE_COMPLETE");
    expect(w.h.estate.stacks.get("wardensec-gate")?.parameters.GateBootstrap).toBe("no");
  });

  it("A11e: the screen does not tell the customer to delete the network stack, which still works", {
    timeout: 300_000,
  }, async () => {
    const { first } = await stopOnce(updates[1] as (typeof updates)[number]);
    expect(screen(first)).toContain("UPDATE_ROLLBACK_COMPLETE");
    expect(screen(first)).not.toContain("This stack name cannot be reused");
    expect(screen(first)).not.toMatch(/aws cloudformation delete-stack .*wardensec-ecs/);
    expect(screen(first)).not.toContain("Run `warden uninstall`");
  });
});
