import { assert, expect, it } from "vitest";
import { afterGo, DEPLOY, ID, REGION, run, stoppedAfterA02 } from "../../../fixtures/setup/stopped-estate.js";
import { pendingEcs, stoppedEcsTransport } from "../../install/__fixtures__/pending-ecs.js";
import { WINDOW_CLOSE_BUDGET_MS } from "../../install/deploy-window-caller.js";
import { ECS_TASK_FAMILIES } from "../../model/ecs-task-families.js";
import { jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { ESTATE_ACCOUNT, ESTATE_NOW } from "../__fixtures__/bootstrap-estate.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import type { StoppedDeps } from "./stopped.js";

it("reserves a deploy window close and asks for a fresh sign-in before another stopped stack", async () => {
  const { e, world } = await stoppedAfterA02();
  const session = { expires: ESTATE_NOW + WINDOW_CLOSE_BUDGET_MS + 120_001 };
  let deleting = false;
  const result = await run(e, world, ID, {
    serialSession: session,
    aws: {
      async call(service, action, input, output, opts) {
        const out = await e.aws.call(service, action, input, output, opts);
        if (String(input.StackName).includes("/wardensec-cluster/")) {
          if (action === "DeleteStack") deleting = true;
          if (deleting && action === "DescribeStacks") {
            deleting = false;
            const answer = out as { Stacks: object[] };
            return output.parse({ Stacks: [{ ...answer.Stacks[0], StackStatus: "DELETE_IN_PROGRESS" }] });
          }
        }
        return out;
      },
    },
  });
  expect(result.r, result.text).toMatchObject({ state: "stopped", at: "wardensec-gate" });
  expect(result.text).toContain("The deploy window is closed.");
  expect(result.text).toContain("Refresh your AWS sign-in");
  expect(result.text).toContain("Run `warden uninstall` again");
  expect(e.stacks.has("wardensec-gate")).toBe(true);
  expect(world.attached.size).toBe(0);
  expect(world.leases()).toEqual([]);
  expect(world.markers()).toEqual([]);
});

it("asks for a fresh sign-in before a release rollback that cannot fit the session", async () => {
  const { e, world } = await stoppedAfterA02();
  e.stacks.delete("wardensec-cluster");
  e.stacks.delete("wardensec-gate");
  const store = e.stacks.get("wardensec-release");
  assert(store);
  store.status = "UPDATE_ROLLBACK_FAILED";
  const start = e.aws.calls.length;
  const { r, text } = await run(e, world, ID, {
    serialSession: { expires: ESTATE_NOW + WINDOW_CLOSE_BUDGET_MS + 60_000 },
  });
  expect(r, text).toMatchObject({ state: "stopped", at: "wardensec-release" });
  expect(text).toContain("Refresh your AWS sign-in");
  expect(text).toContain("Run `warden uninstall` again");
  expect(text).not.toContain("the release rollback could not be verified");
  expect(e.aws.calls.slice(start).some(({ action }) => action === "ContinueUpdateRollback")).toBe(false);
  expect(world.attached.size).toBe(0);
  expect(world.leases()).toEqual([]);
  expect(world.markers()).toEqual([]);
});

it("reuses a stopped writer fence only for unchanged zero-concurrency Lambda versions", async () => {
  const { e, world } = await stoppedAfterA02();
  const gate = e.stacks.get("wardensec-gate");
  assert(gate);
  gate.resources = { GateFunction: { type: "AWS::Lambda::Function", physical: "wardensec-gate" } };
  const names = memoryNamesIo();
  const arn = `arn:aws:lambda:${REGION}:${ESTATE_ACCOUNT}:function:wardensec-gate`;
  let concurrency = 4;
  let revision = "first";
  const aws: StoppedDeps["aws"] = {
    call(service, action, input, output, opts) {
      if (service !== "lambda") return e.aws.call(service, action, input, output, opts);
      if (action === "PutFunctionConcurrency") concurrency = 0;
      if (action === "ListVersionsByFunction")
        return Promise.resolve(
          output.parse({
            Versions: [
              { FunctionArn: arn, Version: "$LATEST", Timeout: 600, RevisionId: "latest" },
              { FunctionArn: `${arn}:2`, Version: "2", Timeout: 900, RevisionId: revision },
            ],
          }),
        );
      return Promise.resolve(output.parse({ ReservedConcurrentExecutions: concurrency }));
    },
  };
  let now = ESTATE_NOW;
  const drain = async (removeCluster = false) => {
    const waits: number[] = [];
    await expect(
      run(e, world, ID, {
        names,
        aws,
        now,
        sleep: (ms) => {
          now += ms;
          waits.push(ms);
          return Promise.resolve();
        },
        onLine(line) {
          if (removeCluster ? line === "wardensec-cluster: removed." : line.startsWith("Starting removal of"))
            throw new Error("stop after freeze");
        },
      }),
    ).rejects.toThrow("stop after freeze");
    return waits.filter((ms) => ms >= 60_000);
  };
  expect(await drain(true)).toEqual([900_000]);
  expect(e.stacks.has("wardensec-cluster")).toBe(false);
  expect(await drain()).toEqual([]);
  revision = "second";
  expect(await drain()).toEqual([900_000]);
  concurrency = 1;
  expect(await drain()).toEqual([900_000]);
});

it.each(["gone", "new", "stuck", "refused"] as const)(
  "submits all stopped families before the shared verification wait (%s)",
  async (outcome) => {
    const { e, world, w } = await afterGo({}, "us-east-1");
    e.stacks.delete("wardensec-cluster");
    const revisions = new Map<string, string>();
    const definitions = Object.entries(ECS_TASK_FAMILIES).map(([logical, family]) => {
      const physical = `arn:aws:ecs:us-east-1:${ESTATE_ACCOUNT}:task-definition/${family}:1`;
      revisions.set(physical, "ACTIVE");
      return [logical, { type: "AWS::ECS::TaskDefinition", physical }];
    });
    e.stacks.set("wardensec-ecs", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: ID },
      role: DEPLOY,
      outputs: {},
      resources: { Cluster: { type: "AWS::ECS::Cluster", physical: "wardensec" }, ...Object.fromEntries(definitions) },
    });
    const approved = [...revisions.keys()].sort();
    expect(approved).toEqual(
      ["console", "egress", "lane", "preview", "scanner"].map(
        (name) => `arn:aws:ecs:us-east-1:${ESTATE_ACCOUNT}:task-definition/wardensec-${name}:1`,
      ),
    );
    const pending = pendingEcs(
      revisions,
      stoppedEcsTransport(w.transport, revisions, ID),
      e.stacks,
      () => !world.attached.size && !world.leases().length && !world.markers().length,
      outcome === "refused" ? "gone" : outcome,
    );
    const { r, text } = await run(e, world, ID, {
      world: w,
      region: "us-east-1",
      transport: (request) =>
        outcome === "refused" && request.headers["x-amz-target"]?.endsWith(".DeleteTaskDefinitions")
          ? Promise.resolve(jsonAnswer({ __type: "AccessDeniedException" }, 403))
          : pending.transport(request),
      sleep: async (ms) => pending.sleep(ms),
    });
    if (outcome === "refused") {
      expect(r.state).toBe("stopped");
      expect(text).toContain("Run warden uninstall to resume the approved removal.");
      expect(text).not.toContain("--wait");
      return;
    }
    expect(pending.deregistered.sort(), text.slice(-1100)).toEqual(approved);
    expect(pending.submits.sort()).toEqual(approved);
    expect(pending.waits[0], text.slice(-1100)).toEqual({ submitted: approved.length, stacks: 0, closed: true });
    expect(pending.parallel()).toBe(approved.length);
    expect(text).not.toContain("--wait");
    if (outcome === "gone") {
      expect(pending.waits).toHaveLength(1);
      expect(r.state, text.slice(-1100)).toBe("removed");
      expect(revisions.size).toBe(0);
    } else {
      expect(r.state).toBe("stopped");
      expect(text).toContain(outcome === "new" ? "TaskDefinitionNotApproved" : "Run warden uninstall to continue");
      expect(revisions.size).toBe(outcome === "new" ? 1 : approved.length);
      if (outcome === "stuck") expect([...revisions.keys()].sort()).toEqual(approved);
    }
  },
);
