import { describe, expect, it } from "vitest";
import { startingValues } from "../gate/__fixtures__/head-world.js";
import { FACT_PARAMETERS } from "../gate/api.js";
import { STACK_NAMES } from "../install/contract.js";
import { BootstrapEstate } from "../testing/__fixtures__/fake-estate.js";
import { headGateClient, transportFor } from "./gate-client.js";

const CREATED = Date.parse("2026-11-01T10:00:00Z");
const at = CREATED + 3_600_000;

function heldHub() {
  const e = new BootstrapEstate(CREATED);
  e.world.stack("hub", startingValues("hub"));
  const route = transportFor("pre_genesis", { aws: e.aws, gate: headGateClient(e.invokeAt(() => at)) });
  if (route.kind !== "gate") throw new Error("missing setup transport");
  const plan = {
    op: "plan",
    release_sha256: e.releaseSha256,
    index_chain: [],
    stack: STACK_NAMES.hub,
    keeper_params: Object.fromEntries(
      Object.entries(e.world.live("hub")).filter(([key]) => !FACT_PARAMETERS.includes(key)),
    ),
  } as const;
  return { world: e.world, client: route.client, plan };
}

describe("change set ownership during the initial setup", () => {
  it("reads pre-founding plans and never proposes, applies or deletes a change set", async () => {
    const { world, client, plan } = heldHub();
    await expect(client.send({ ...plan, preview: true })).resolves.toMatchObject({
      ok: true,
      op: "plan",
      plan: { change_set_arn: "" },
    });
    const read = await client.send(plan);
    expect(read).toMatchObject({ ok: true, op: "plan", plan: { change_set_arn: "" } });
    if (!read.ok || read.op !== "plan") throw new Error("the plan could not be read");
    await expect(client.send({ op: "apply", plan_sha256: read.plan.plan_sha256 })).resolves.toMatchObject({
      ok: false,
    });
    await expect(client.send({ op: "discard", plan_sha256: read.plan.plan_sha256 })).resolves.toEqual({
      ok: true,
      op: "discard",
      deleted: false,
    });
    for (const action of ["CreateChangeSet", "ExecuteChangeSet", "DeleteChangeSet"])
      expect(world.operations()).not.toContain(action);
    expect(world.changeSets.size).toBe(0);
    expect(world.executed).toEqual([]);
    expect(world.deleted).toEqual([]);
  });

  it("leaves the administrator's held proposal in place when asked to discard an unrecognized plan", async () => {
    const { world, client } = heldHub();
    const stack = world.stacks.get(STACK_NAMES.hub);
    if (stack === undefined) throw new Error("missing fixture hub");
    const proposal =
      "arn:aws:cloudformation:eu-west-1:111122223333:changeSet/wardensec-a06-1-0123456789ab/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    world.changeSets.set(proposal, {
      arn: proposal,
      name: "wardensec-a06-1-0123456789ab",
      stack: STACK_NAMES.hub,
      stackId: stack.id,
      params: { ...stack.params },
      tags: [],
      capabilities: [],
      description: "approved initial proposal",
      template: stack.template ?? "",
      executed: false,
    });
    await expect(client.send({ op: "discard", plan_sha256: "f".repeat(64) })).resolves.toMatchObject({ ok: false });
    expect(world.changeSets.get(proposal)).toMatchObject({ executed: false });
    expect(world.deleted).toEqual([]);
    expect(world.deletedStacks).toEqual([]);
  });
});
