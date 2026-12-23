import { jsonClient } from "../json.js";
import { list, opt, req, str, struct } from "../shape.js";
import { clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

const text = str({ maxLength: 512 });
const pair = struct({ name: req(text), value: req(text) });
const attachment = struct({ type: req(text), status: req(text), details: req(list(pair, { maxItems: 32 })) });
const tag = struct({ key: req(text), value: opt(text) });
const task = struct({
  taskArn: req(text),
  clusterArn: req(text),
  taskDefinitionArn: req(text),
  group: req(text),
  lastStatus: req(text),
  desiredStatus: req(text),
  tags: opt(list(tag, { maxItems: 64 })),
  attachments: req(list(attachment, { maxItems: 8 })),
});

export function taskAttachmentReader(opts: ServiceOptions) {
  const ecs = jsonClient({
    ...clientOptions("ecs", opts),
    version: "1.1",
    targetPrefix: "AmazonEC2ContainerServiceV20141113",
  });
  return {
    async describeTask(cluster: string, arn: string) {
      const r = await ecs.call(
        "DescribeTasks",
        { cluster, tasks: [arn], include: ["TAGS"] },
        struct({
          tasks: req(list(task, { maxItems: 1 })),
          failures: req(list(struct({ arn: opt(text), reason: opt(text) }), { maxItems: 1 })),
        }),
      );
      const [failure] = r.value.failures;
      if (!r.value.tasks.length && failure?.arn === arn && failure.reason === "MISSING") return null;
      if (r.value.failures.length || r.value.tasks.length !== 1 || r.value.tasks[0]?.taskArn !== arn)
        throw malformedAnswer("ecs", "DescribeTasks", r);
      const found = r.value.tasks[0];
      return { ...found, tags: found.tags ?? [] };
    },
  };
}
