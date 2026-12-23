import type { Transport } from "../../awslite/http.js";
import { jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";

/** Deletion is accepted immediately. Revisions survive until a shared poll after the last stack. */
export function pendingEcs(
  revisions: Map<string, string>,
  transport: Transport,
  stacks: { readonly size: number },
  closed: () => boolean,
  outcome: "gone" | "new" | "stuck",
) {
  const submits: string[] = [];
  const deregistered: string[] = [];
  const waits: { submitted: number; stacks: number; closed: boolean }[] = [];
  let reading = 0;
  let parallel = 0;
  const handle: Transport = async (req) => {
    const action = req.headers["x-amz-target"]?.split(".").at(-1);
    if (action === "ListTaskDefinitions" && !stacks.size) {
      reading++;
      parallel = Math.max(parallel, reading);
      await new Promise<void>((resolve) => setImmediate(resolve));
      reading--;
    }
    const reply = await transport(req);
    if (action === "DeregisterTaskDefinition") deregistered.push(JSON.parse(req.body.toString()).taskDefinition);
    if (action === "DeleteTaskDefinitions") {
      const arns = JSON.parse(req.body.toString()).taskDefinitions as string[];
      submits.push(...arns);
      for (const arn of arns) revisions.set(arn, "DELETE_IN_PROGRESS");
    }
    return reply;
  };
  return {
    transport: handle,
    submits,
    deregistered,
    waits,
    parallel: () => parallel,
    sleep(ms: number) {
      if (ms !== 30_000 || !submits.length) return;
      waits.push({ submitted: submits.length, stacks: stacks.size, closed: closed() });
      if (outcome === "stuck") return;
      for (const [arn, status] of revisions) if (status === "DELETE_IN_PROGRESS") revisions.delete(arn);
      if (outcome === "new") revisions.set((submits[0] ?? "").replace(/:\d+$/, ":9"), "ACTIVE");
    },
  };
}

export function stoppedEcsTransport(transport: Transport, revisions: Map<string, string>, install: string): Transport {
  return async (request) => {
    await Promise.resolve();
    const action = request.headers["x-amz-target"]?.split(".").at(-1);
    if (action === "ListTasks") return jsonAnswer({ taskArns: [] });
    if (
      !["ListTaskDefinitions", "DeregisterTaskDefinition", "DeleteTaskDefinitions", "GetResources"].includes(
        action ?? "",
      )
    )
      return transport(request);
    const body = JSON.parse(request.body.toString());
    if (action === "ListTaskDefinitions")
      return jsonAnswer({
        taskDefinitionArns: [...revisions].filter(([, status]) => status === body.status).map(([arn]) => arn),
      });
    if (action === "GetResources") {
      if (
        !body.ResourceTypeFilters?.includes("ecs:task-definition") &&
        !body.ResourceARNList?.[0]?.includes(":task-definition/")
      )
        return transport(request);
      return jsonAnswer({
        ResourceTagMappingList: [...revisions.keys()]
          .filter((arn) => !body.ResourceARNList || body.ResourceARNList.includes(arn))
          .map((ResourceARN) => ({ ResourceARN, Tags: [{ Key: "wardensec:install", Value: install }] })),
      });
    }
    if (action === "DeregisterTaskDefinition") {
      revisions.set(body.taskDefinition, "INACTIVE");
      return jsonAnswer({ taskDefinition: { taskDefinitionArn: body.taskDefinition, status: "INACTIVE" } });
    }
    return jsonAnswer({
      taskDefinitions: body.taskDefinitions.map((taskDefinitionArn: string) => ({ taskDefinitionArn })),
    });
  };
}
