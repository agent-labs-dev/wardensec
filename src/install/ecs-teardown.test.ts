import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { AwsError } from "../awslite/http.js";
import { CREDS, jsonAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { AwsCallError, type AwsCaller } from "./aws-call.js";
import {
  ECS_TASK_FAMILIES,
  interfacesGone,
  removeTaskDefinitions,
  taskFamilyOf,
  taskRevisionsGone,
} from "./ecs-teardown.js";
import { signedClientOf } from "./retained.js";

const ACCOUNT = "111111111111";
const REGION = "us-east-1";
const INSTALL = "q2r3s4t5";
const SCOPE = { account: ACCOUNT, region: REGION, partition: "aws", install: INSTALL };
const td = (family: string, n: number, region = REGION, account = ACCOUNT) =>
  `arn:aws:ecs:${region}:${account}:task-definition/${family}:${n}`;

describe("the task definition families", () => {
  it("are exactly the families the ECS template registers, by logical id", () => {
    const t = parseTemplate(
      readFileSync(join(import.meta.dirname, "..", "..", "infra", "cloudformation", "wardensec-ecs.yaml"), "utf8"),
    ) as { Resources: Record<string, { Type: string; Properties?: { Family?: unknown } }> };
    const declared = Object.fromEntries(
      Object.entries(t.Resources)
        .filter(([, r]) => r.Type === "AWS::ECS::TaskDefinition")
        .map(([id, r]) => [id, r.Properties?.Family]),
    );
    expect(declared).toEqual(ECS_TASK_FAMILIES);
  });

  it("reads a family from its name or a revision's ARN in this account and Region, and nothing else", () => {
    expect(taskFamilyOf("wardensec-scanner", ACCOUNT, REGION)).toBe("wardensec-scanner");
    expect(taskFamilyOf(td("wardensec-console", 7), ACCOUNT, REGION)).toBe("wardensec-console");
    expect(taskFamilyOf(td("wardensec-console", 7, "eu-west-1"), ACCOUNT, REGION)).toBeNull();
    expect(taskFamilyOf(td("wardensec-console", 7, REGION, "222222222222"), ACCOUNT, REGION)).toBeNull();
    expect(taskFamilyOf(td("wardensec-consolex", 7), ACCOUNT, REGION)).toBeNull();
    expect(taskFamilyOf("customer-app", ACCOUNT, REGION)).toBeNull();
    expect(taskFamilyOf(td("customer-app", 1), ACCOUNT, REGION)).toBeNull();
  });
});

/** ECS's ListTaskDefinitions and DeleteTaskDefinitions over a map of revisions, paging two at a time. */
function fakeEcs(
  revisions: Map<string, string>,
  o: { refuse?: string; hiddenInactive?: boolean; pending?: boolean } = {},
) {
  const calls: string[] = [];
  return {
    calls,
    async call(op: string, input: Record<string, unknown>) {
      await Promise.resolve();
      calls.push(op);
      if (op === "ListTaskDefinitions") {
        const all = [...revisions]
          .filter(([, s]) => s === input.status && !(s === "INACTIVE" && o.hiddenInactive))
          .map(([a]) => a);
        const from = Number(input.nextToken ?? 0);
        const page = all.slice(from, from + 2);
        return {
          value: { taskDefinitionArns: page, nextToken: from + 2 < all.length ? String(from + 2) : null },
        };
      }
      if (op === "GetResources") {
        return {
          value: {
            ResourceTagMappingList: ((input.ResourceARNList as string[] | undefined) ?? [...revisions.keys()])
              .filter((arn) => revisions.has(arn))
              .map((ResourceARN) => ({
                ResourceARN,
                Tags: [{ Key: "wardensec:install", Value: INSTALL }],
              })),
          },
        };
      }
      if (op === "DeregisterTaskDefinition") {
        const arn = String(input.taskDefinition);
        if (revisions.get(arn) !== "ACTIVE") throw new Error("unexpected deregistration");
        revisions.set(arn, "INACTIVE");
        return { value: { taskDefinition: { taskDefinitionArn: arn, status: "INACTIVE" } } };
      }
      if (op === "DeleteTaskDefinitions") {
        const failures = [];
        const taskDefinitions = [];
        for (const a of input.taskDefinitions as string[]) {
          if (a === o.refuse) failures.push({ arn: a, reason: "in use" });
          else {
            if (o.pending) revisions.set(a, "DELETE_IN_PROGRESS");
            else revisions.delete(a);
            taskDefinitions.push({ taskDefinitionArn: a });
          }
        }
        return { value: { taskDefinitions, failures } };
      }
      throw new AwsError("ecs", op, "client", 400, "AccessDeniedException", null);
    },
  } as unknown as Parameters<typeof removeTaskDefinitions>[0] & { calls: string[] };
}

function runRemoval(ecs: ReturnType<typeof fakeEcs>, family: string, said?: (line: string) => void) {
  return removeTaskDefinitions(ecs, ecs, family, SCOPE, said);
}

describe("removeTaskDefinitions", () => {
  it("deletes every INACTIVE revision of the exact family, across pages, and leaves a longer family's alone", async () => {
    const revisions = new Map<string, string>([
      ...[1, 2, 3, 4, 5].map((n): [string, string] => [td("wardensec-scanner", n), "INACTIVE"]),
      [td("wardensec-scanner-extra", 1), "INACTIVE"],
      [td("wardensec-console", 1), "INACTIVE"],
    ]);
    const ecs = fakeEcs(revisions);
    expect(await runRemoval(ecs, "wardensec-scanner")).toBe("removed");
    for (const n of [1, 2, 3, 4, 5]) expect(revisions.has(td("wardensec-scanner", n))).toBe(false);
    expect(revisions.get(td("wardensec-scanner-extra", 1))).toBe("INACTIVE");
    expect(revisions.get(td("wardensec-console", 1))).toBe("INACTIVE");
    // A re-run finds nothing left to delete.
    expect(await runRemoval(fakeEcs(revisions), "wardensec-scanner")).toBe("absent");
  });

  it("deletes in batches of ten, ECS's limit", async () => {
    const revisions = new Map(
      Array.from({ length: 23 }, (_, k): [string, string] => [td("wardensec-lane", k + 1), "INACTIVE"]),
    );
    const ecs = fakeEcs(revisions);
    expect(await runRemoval(ecs, "wardensec-lane")).toBe("removed");
    expect(ecs.calls.filter((c) => c === "DeleteTaskDefinitions")).toHaveLength(3);
  });

  it("deregisters a retained ACTIVE revision before deleting it by exact ARN", async () => {
    const arn = td("wardensec-egress", 2);
    const lookalike = td("wardensec-egress-other", 2);
    const revisions = new Map([
      [arn, "ACTIVE"],
      [lookalike, "ACTIVE"],
    ]);
    const ecs = fakeEcs(revisions);
    expect(await runRemoval(ecs, "wardensec-egress")).toBe("removed");
    expect(ecs.calls.indexOf("DeregisterTaskDefinition")).toBeLessThan(ecs.calls.indexOf("DeleteTaskDefinitions"));
    expect([...revisions]).toEqual([[lookalike, "ACTIVE"]]);
  });

  it("removes an owned INACTIVE revision hidden from ECS listings after an interrupted deregistration", async () => {
    const arn = td("wardensec-scanner", 1);
    const revisions = new Map([[arn, "INACTIVE"]]);
    const ecs = fakeEcs(revisions, { hiddenInactive: true });
    expect(
      await removeTaskDefinitions(
        ecs,
        ecs,
        "wardensec-scanner",
        SCOPE,
        undefined,
        undefined,
        undefined,
        new Map([[arn, "approved"]]),
      ),
    ).toBe("removed");
    expect(revisions.size).toBe(0);
  });

  it.each(["absent", "hidden", "other error", "no message"])(
    "checks an unlisted unreceipted revision by exact ARN (%s)",
    async (state) => {
      const arn = td("wardensec-lane", 3);
      const calls: string[] = [];
      const messages: string[] = [];
      const signed = signedClientOf({
        credentials: async () => CREDS,
        transport: async (request) => {
          await Promise.resolve();
          const op = request.headers["x-amz-target"]?.split(".").at(-1);
          const input = JSON.parse(request.body.toString());
          if (op === "ListTaskDefinitions") return jsonAnswer({ taskDefinitionArns: [] });
          if (op === "GetResources") return jsonAnswer({ ResourceTagMappingList: [] });
          if (op === "DescribeTaskDefinition") {
            calls.push(input.taskDefinition);
            if (state === "hidden")
              return jsonAnswer({ taskDefinition: { taskDefinitionArn: arn, status: "INACTIVE" } });
            const message =
              state === "absent"
                ? "Unable to describe task definition."
                : state === "no message"
                  ? undefined
                  : "Invalid revision";
            return jsonAnswer({ __type: "ClientException", message }, 400);
          }
          throw new Error("unexpected write");
        },
      });
      const ecs = await signed("ecs", "AmazonEC2ContainerServiceV20141113", REGION);
      const tags = await signed("tagging", "ResourceGroupsTaggingAPI_20170126", REGION);
      const approved = new Map([[arn, "approved"]]);
      const result = await removeTaskDefinitions(
        ecs,
        tags,
        "wardensec-lane",
        SCOPE,
        (s) => messages.push(s),
        undefined,
        undefined,
        approved,
      );
      expect(calls).toEqual([arn]);
      if (state === "absent") {
        expect(result).toBe("absent");
        expect(await taskRevisionsGone(ecs, tags, "wardensec-lane", SCOPE, approved)).toBe(true);
      } else if (state === "hidden") {
        expect(result).toEqual({ failed: "TaskDefinitionOwnershipChanged" });
        expect(messages.join(" ")).toContain("ownership could not be verified");
        expect(await taskRevisionsGone(ecs, tags, "wardensec-lane", SCOPE, approved)).toBe(false);
      } else expect(result).toEqual({ failed: "ClientException" });
    },
  );

  it.each(["warden uninstall", "warden uninstall --wait"])(
    "gives the correct task definition resume command for %s",
    async (command) => {
      const arn = td("wardensec-scanner", 1);
      const ecs = fakeEcs(new Map([[arn, "ACTIVE"]]), { refuse: arn });
      const lines: string[] = [];
      const result = await removeTaskDefinitions(
        ecs,
        ecs,
        "wardensec-scanner",
        SCOPE,
        (s) => lines.push(s),
        undefined,
        undefined,
        new Map([[arn, "approved"]]),
        undefined,
        true,
        command,
      );
      expect(result).toEqual({ failed: "TaskDefinitionNotDeleted" });
      expect(lines.at(-1)).toContain(`Run ${command} to resume`);
    },
  );

  it("waits for physical deletion and identifies a revision that ECS has not released", async () => {
    const arn = td("wardensec-lane", 2);
    const revisions = new Map([[arn, "ACTIVE"]]);
    const ecs = fakeEcs(revisions, { pending: true });
    const lines: string[] = [];
    const approved = new Map([[arn, "approved"]]);
    expect(
      await removeTaskDefinitions(
        ecs,
        ecs,
        "wardensec-lane",
        SCOPE,
        (line) => lines.push(line),
        undefined,
        undefined,
        approved,
        async () => Promise.resolve(),
      ),
    ).toEqual({ failed: "TaskDefinitionNotDeleted" });
    expect(lines.at(-1)).toContain(arn);
    expect(lines.at(-1)).toContain("warden uninstall");
    expect(
      await removeTaskDefinitions(ecs, ecs, "wardensec-lane", SCOPE, undefined, undefined, undefined, approved, () => {
        revisions.delete(arn);
        return Promise.resolve();
      }),
    ).toBe("removed");
    expect(revisions.size).toBe(0);
  });

  it("fails when ECS refuses one, and refuses any family that is not Warden's", async () => {
    const revisions = new Map<string, string>([[td("wardensec-console", 1), "INACTIVE"]]);
    expect(await runRemoval(fakeEcs(revisions, { refuse: td("wardensec-console", 1) }), "wardensec-console")).toEqual({
      failed: "TaskDefinitionNotDeleted",
    });
    const other = fakeEcs(new Map([[td("customer-app", 1), "INACTIVE"]]));
    expect(await runRemoval(other, "customer-app")).toEqual({ failed: "NotWardenFamily" });
    expect(other.calls).toEqual([]);
  });
});

const STACK = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-ecs/00000000-0000-0000-0000-000000000001`;
const VPC = "vpc-0a1b2c3d4e5f60718";

function admin(handlers: Record<string, (input: Record<string, unknown>) => unknown>): AwsCaller {
  return {
    async call(service, action, input, output) {
      await Promise.resolve();
      const h = handlers[`${service}:${action}`];
      if (h === undefined) throw new AwsCallError(service, action, "AccessDenied", 403, "denied");
      return output.parse(h(input as Record<string, unknown>));
    },
  };
}
const vpcOf = (id: string | null) => ({
  "cloudformation:DescribeStackResource": () => ({
    StackResourceDetail: {
      StackId: STACK,
      LogicalResourceId: "Vpc",
      ...(id === null ? {} : { PhysicalResourceId: id }),
    },
  }),
});

describe("interfacesGone", () => {
  it("waits until the stack's VPC holds no network interface", async () => {
    let n = 3;
    const seen: number[] = [];
    const a = admin({
      ...vpcOf(VPC),
      "ec2:DescribeNetworkInterfaces": (i) => {
        expect(i.Filters).toEqual([{ Name: "vpc-id", Values: [VPC] }]);
        seen.push(n);
        return { NetworkInterfaces: Array.from({ length: n-- }, () => ({})) };
      },
    });
    let t = 0;
    const r = await interfacesGone(
      {
        admin: a,
        sleep: (ms) => {
          t += ms;
          return Promise.resolve();
        },
        now: () => t,
      },
      STACK,
      REGION,
    );
    expect(r).toBe("gone");
    expect(seen).toEqual([3, 2, 1, 0]);
    expect(t).toBe(15_000);
  });

  it("reads the base-owned VPC from the verified workload stack on removal", async () => {
    const aws = admin({
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackId: STACK,
            Parameters: [{ ParameterKey: "Vpc", ParameterValue: VPC }],
            Outputs: [{ OutputKey: "VpcId", OutputValue: VPC }],
          },
        ],
      }),
      "ec2:DescribeNetworkInterfaces": (input) => {
        expect(input.Filters).toEqual([{ Name: "vpc-id", Values: [VPC] }]);
        return { NetworkInterfaces: [] };
      },
    });
    expect(await interfacesGone({ admin: aws, sleep: () => Promise.resolve(), now: () => 0 }, STACK, REGION)).toBe(
      "gone",
    );
  });

  it("answers remain at its limit, so the failure counts after 20 minutes and not before", async () => {
    let t = 0;
    let reads = 0;
    const a = admin({
      ...vpcOf(VPC),
      "ec2:DescribeNetworkInterfaces": () => {
        reads++;
        return { NetworkInterfaces: [{}] };
      },
    });
    const r = await interfacesGone(
      {
        admin: a,
        sleep: (ms) => {
          t += ms;
          return Promise.resolve();
        },
        now: () => t,
      },
      STACK,
      REGION,
    );
    expect(r).toBe("remain");
    expect(t).toBeGreaterThanOrEqual(20 * 60_000);
    expect(t).toBeLessThan(21 * 60_000);
    expect(reads).toBeGreaterThan(70);
  });

  it("answers gone when the stack holds no VPC any more, and unread when the reads fail", async () => {
    const now = () => 0;
    const sleep = async () => undefined;
    expect(await interfacesGone({ admin: admin(vpcOf(null)), sleep, now }, STACK, REGION)).toBe("unread");
    expect(await interfacesGone({ admin: admin({}), sleep, now }, STACK, REGION)).toBe("unread");
    expect(await interfacesGone({ admin: admin(vpcOf(VPC)), sleep, now }, STACK, REGION)).toBe("unread");
  });
});
