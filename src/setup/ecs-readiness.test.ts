import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { EcsReadFailure } from "../install/ecs-ready.js";
import { CREDS, Fake, jsonAnswer, REGION } from "../testing/__fixtures__/awslite-fake.js";
import { ecsReadiness } from "./ecs-readiness.js";
import type { DescribesStackResources } from "./stack-reads.js";

// Setup's read of ECS for the three checklist rows: what it asks, and that a failure is only ever a closed reason.

const TD = (family: string, n: number): string => `arn:aws:ecs:${REGION}:111122223333:task-definition/${family}:${n}`;

function stackWith(table: Readonly<Record<string, string>>): DescribesStackResources & { asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    call: ((
      _service: string,
      _action: string,
      input: Readonly<Record<string, unknown>>,
      output: { parse(v: unknown): unknown },
    ) => {
      const id = String(input.LogicalResourceId);
      asked.push(`${String(input.StackName)}/${id}`);
      const arn = table[id];
      return Promise.resolve(
        output.parse({
          StackResources:
            arn === undefined ? [] : [{ ResourceType: "AWS::ECS::TaskDefinition", PhysicalResourceId: arn }],
        }),
      );
    }) as DescribesStackResources["call"],
  };
}

describe("setup's read of ECS", () => {
  it("lists the stack's five task definitions one logical id at a time, by family", async () => {
    const aws = stackWith({
      ConsoleTaskDefinition: TD("wardensec-console", 7),
      EgressTaskDefinition: TD("wardensec-egress", 7),
      LaneTaskDefinition: TD("wardensec-lane", 7),
      PreviewTaskDefinition: TD("wardensec-preview", 7),
      ScannerTaskDefinition: TD("wardensec-scanner", 7),
    });
    const ecs = ecsReadiness({ region: REGION, credentials: CREDS, aws });
    const found = await ecs.stackTaskDefinitions();
    expect([...found.entries()]).toEqual([
      ["wardensec-console", TD("wardensec-console", 7)],
      ["wardensec-egress", TD("wardensec-egress", 7)],
      ["wardensec-lane", TD("wardensec-lane", 7)],
      ["wardensec-preview", TD("wardensec-preview", 7)],
      ["wardensec-scanner", TD("wardensec-scanner", 7)],
    ]);
    expect(aws.asked).toEqual([
      "wardensec-ecs/ConsoleTaskDefinition",
      "wardensec-ecs/EgressTaskDefinition",
      "wardensec-ecs/LaneTaskDefinition",
      "wardensec-ecs/PreviewTaskDefinition",
      "wardensec-ecs/ScannerTaskDefinition",
    ]);
  });

  it("holds nothing for a stack that has no such resource, and a failed read is a closed reason", async () => {
    const ecs = ecsReadiness({ region: REGION, credentials: CREDS, aws: stackWith({}) });
    expect((await ecs.stackTaskDefinitions()).size).toBe(0);
    const broken: DescribesStackResources = {
      call: () => Promise.reject(new AwsCallError("cloudformation", "DescribeStackResources", "Throttling", 400)),
    };
    const failed = ecsReadiness({ region: REGION, credentials: CREDS, aws: broken });
    await expect(failed.stackTaskDefinitions()).rejects.toEqual(
      new EcsReadFailure("CloudFormation did not list the stack's task definitions"),
    );
  });

  it("reads the cluster with the session's own credentials", async () => {
    const fake = new Fake(() => jsonAnswer({ clusters: [{ clusterName: "wardensec", status: "ACTIVE" }] }));
    const ecs = ecsReadiness({ region: REGION, credentials: CREDS, aws: stackWith({}), transport: fake.transport });
    expect(await ecs.describeCluster("wardensec")).toMatchObject({ name: "wardensec", status: "ACTIVE" });
    expect(fake.requests[0]?.headers.authorization).toContain(CREDS.accessKeyId);
  });

  it("says a refusal and an unexpected answer in words of its own, never ECS's", async () => {
    const refused = new Fake(() => jsonAnswer({ __type: "AccessDeniedException", message: "arn:secret-detail" }, 400));
    const a = ecsReadiness({ region: REGION, credentials: CREDS, aws: stackWith({}), transport: refused.transport });
    const denied = await a.describeServices("wardensec", ["wardensec-console"]).catch((e: unknown) => e);
    expect(denied).toEqual(new EcsReadFailure("your session may not read ECS"));
    const odd = new Fake(() => jsonAnswer({ clusters: [{ clusterName: "other" }] }));
    const b = ecsReadiness({ region: REGION, credentials: CREDS, aws: stackWith({}), transport: odd.transport });
    const bad = await b.describeCluster("wardensec").catch((e: unknown) => e);
    expect(bad).toEqual(new EcsReadFailure("ECS did not answer the read as expected"));
  });
});
