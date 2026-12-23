import { describe, expect, it } from "vitest";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { embeddedNetworkStack } from "../eks-network-stack.js";
import {
  createAdministratorNetwork,
  readAdministratorNetwork,
  removeAdministratorNetwork,
  verifiedNetworkReceipt,
} from "../network/administrator.js";
import { bootstrapChangeSetReceipts } from "./change-set-receipts.js";

const scope = {
  clusterArn: "arn:aws:eks:eu-west-1:123456789012:cluster/estate",
  installId: "abcdefgh",
  release: "a".repeat(64),
  vpcId: "vpc-00000000000000001",
  apiGroup: "sg-00000000000000001",
  s3PrefixList: "pl-00000000000000001",
  verifier: false,
};
const reviewed = embeddedNetworkStack(scope);
const stack = `arn:aws:cloudformation:eu-west-1:123456789012:stack/${reviewed.name}/id`;
const groups = {
  NodeSecurityGroupId: "sg-00000000000000002",
  HandsSecurityGroupId: "sg-00000000000000003",
  ConsoleSecurityGroupId: "sg-00000000000000004",
  AlbSecurityGroupId: "sg-00000000000000005",
  ChecksSecurityGroupId: "sg-00000000000000006",
};
const rules = [groups.NodeSecurityGroupId, groups.HandsSecurityGroupId].map((source, index) => ({
  caller: index === 0 ? "node" : "hands",
  source,
  destination: scope.apiGroup,
  owner: "123456789012",
  ruleId: `sgr-${String(index + 1).padStart(17, "0")}`,
  direction: "ingress",
  protocol: "tcp",
  port: 443,
}));
const subnet = "subnet-00000000000000001";
const receipt = {
  ...scope,
  stack,
  rules_verified_at: "2026-11-27T21:00:00.000Z",
  network_sha256: reviewed.sha256,
  groups,
  rules,
  subnets: [subnet],
  endpoints: [{ interface: "eni-00000000000000001", address: "10.0.2.84", subnet }],
};

describe("administrator network stack receipt", () => {
  it("recovers the exact creation from its token and refuses replaced or mismatched stacks", async () => {
    const events: Record<string, string>[] = [];
    let template = reviewed.template;
    const call: AwsCaller["call"] = (_service, action, input, schema) => {
      if (action === "CreateStack") {
        expect(input).not.toHaveProperty("RoleARN");
        events.push({
          PhysicalResourceId: stack,
          ResourceType: "AWS::CloudFormation::Stack",
          ResourceStatus: "CREATE_IN_PROGRESS",
          ClientRequestToken: String(input.ClientRequestToken),
        });
      }
      const responses: Record<string, unknown> = {
        CreateStack: { StackId: stack },
        DescribeStackEvents: { StackEvents: events },
        GetTemplate: { TemplateBody: template },
        DescribeStacks: {
          Stacks: [
            {
              StackName: reviewed.name,
              StackId: stack,
              StackStatus: "CREATE_COMPLETE",
              CreationTime: new Date(),
              Outputs: Object.entries(groups).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
            },
          ],
        },
      };
      return Promise.resolve(schema.parse(responses[action]));
    };
    const admin = { call };
    await expect(readAdministratorNetwork(admin, reviewed, null)).rejects.toThrow("no matching creation receipt");
    await expect(createAdministratorNetwork(admin, reviewed)).resolves.toEqual({ StackId: stack });
    await expect(readAdministratorNetwork(admin, reviewed, null)).resolves.toEqual({
      state: "created",
      id: stack,
      groups,
    });
    await expect(readAdministratorNetwork(admin, reviewed, `${stack}-old`)).rejects.toThrow("was replaced");
    template = embeddedNetworkStack({ ...scope, installId: "bcdefghi" }).template;
    await expect(readAdministratorNetwork(admin, reviewed, stack)).rejects.toThrow(
      "differs from the reviewed template",
    );
  });

  it.each(["before send", "after send", "after reply"] as const)(
    "recovers the same approved network CREATE in a fresh session after a crash %s",
    async (cutoff) => {
      // Only CloudFormation and the approved template survive the original administrator session.
      let token: string | undefined;
      let sends = 0;
      const client = (session: "first" | "restart"): AwsCaller => ({
        call(_service, action, input, schema) {
          if (action === "CreateStack") {
            sends++;
            token = String(input.ClientRequestToken);
            if (session === "first" && cutoff === "after send") return Promise.reject(new Error("Process exited"));
          }
          if (action === "DescribeStacks" && token === undefined)
            return Promise.reject(
              new AwsCallError("cloudformation", action, "ValidationError", 400, "Stack does not exist"),
            );
          const replies: Record<string, unknown> = {
            CreateStack: { StackId: stack },
            DescribeStackEvents: {
              StackEvents: [
                {
                  PhysicalResourceId: stack,
                  ClientRequestToken: token,
                  ResourceType: "AWS::CloudFormation::Stack",
                  ResourceStatus: "CREATE_IN_PROGRESS",
                },
              ],
            },
            GetTemplate: { TemplateBody: reviewed.template },
            DescribeStacks: {
              Stacks:
                token === undefined
                  ? []
                  : [
                      {
                        StackName: reviewed.name,
                        StackId: stack,
                        StackStatus: "CREATE_COMPLETE",
                        CreationTime: new Date(0),
                        Outputs: Object.entries(groups).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
                      },
                    ],
            },
          };
          return Promise.resolve(schema.parse(replies[action]));
        },
      });
      if (cutoff === "after send")
        await expect(createAdministratorNetwork(client("first"), reviewed)).rejects.toThrow("Process exited");
      if (cutoff === "after reply")
        await expect(
          createAdministratorNetwork(client("first"), reviewed, undefined, (stackId) => {
            expect(stackId).toBe(stack);
            throw new Error("Process exited before recording the stack");
          }),
        ).rejects.toMatchObject({
          code: "CFN_OUTCOME_UNKNOWN",
          cause: expect.objectContaining({ message: "Process exited before recording the stack" }),
        });

      const restarted = client("restart");
      const observation = await readAdministratorNetwork(restarted, reviewed, null);
      if (cutoff === "before send") {
        expect(observation).toEqual({ state: "absent" });
        await expect(createAdministratorNetwork(restarted, reviewed)).resolves.toEqual({ StackId: stack });
      } else {
        expect(observation).toEqual({ state: "created", id: stack, groups });
      }
      expect(sends).toBe(1);
      expect(token).toBe(`wardensec-network-${reviewed.sha256}`);
    },
  );

  it("claims the approved network before dispatch and reconciles a saved request without a second send", async () => {
    const dir = makeTempDir("network-create-intent-");
    const journal = bootstrapChangeSetReceipts(dir);
    let request: Readonly<Record<string, unknown>> | undefined;
    let sends = 0;
    const interrupted: AwsCaller = {
      call(_service, action, input) {
        if (action !== "CreateStack") return Promise.reject(new Error("unexpected read"));
        expect(journal.hasIntent?.(input)).toBe(true);
        request = input;
        sends += 1;
        return Promise.reject(new Error("process exited after send"));
      },
    };
    await expect(
      createAdministratorNetwork(interrupted, reviewed, undefined, undefined, journal.recordIntent),
    ).rejects.toThrow("process exited after send");
    const restarted: AwsCaller = {
      call(_service, action, _input, schema) {
        if (action === "CreateStack") {
          sends++;
          return Promise.reject(new Error("sent again"));
        }
        const replies: Record<string, unknown> = {
          DescribeStacks: {
            Stacks: [
              {
                StackId: stack,
                StackName: reviewed.name,
                StackStatus: "CREATE_IN_PROGRESS",
                CreationTime: new Date(0),
              },
            ],
          },
          DescribeStackEvents: {
            StackEvents: [
              {
                PhysicalResourceId: stack,
                ClientRequestToken: request?.ClientRequestToken,
                ResourceType: "AWS::CloudFormation::Stack",
                ResourceStatus: "CREATE_IN_PROGRESS",
              },
            ],
          },
          GetTemplate: { TemplateBody: reviewed.template },
        };
        return Promise.resolve(schema.parse(replies[action]));
      },
    };
    await expect(
      createAdministratorNetwork(
        restarted,
        reviewed,
        async () => undefined,
        undefined,
        bootstrapChangeSetReceipts(dir).recordIntent,
      ),
    ).resolves.toEqual({ StackId: stack });
    expect(sends).toBe(1);
  });

  it("requires a different exact rule for each approved caller", () => {
    const verify = (data: object) =>
      verifiedNetworkReceipt(JSON.stringify(data), scope.clusterArn, scope.installId, scope.release);
    expect(verify(receipt)).toEqual(receipt);
    expect(verify({ ...receipt, rules: [rules[0]] })).toBeNull();
    expect(verify({ ...receipt, rules: [rules[0], { ...rules[1], source: groups.NodeSecurityGroupId }] })).toBeNull();
    expect(verify({ ...receipt, release: "b".repeat(64) })).toBeNull();
  });
});

it("refuses the recorded service role before deleting the exact network stack", async () => {
  const role = "arn:aws:iam::123456789012:role/Wardensec-Deploy";
  const calls: string[] = [];
  const admin: AwsCaller = {
    call(_service, action, input, schema) {
      calls.push(action);
      expect(input).toEqual({ StackName: reviewed.name });
      return Promise.resolve(
        schema.parse({
          Stacks: [
            {
              StackName: reviewed.name,
              StackId: stack,
              StackStatus: "CREATE_COMPLETE",
              CreationTime: new Date(),
              RoleARN: role,
            },
          ],
        }),
      );
    },
  };
  await expect(removeAdministratorNetwork(admin, reviewed, stack)).rejects.toThrow(
    `CloudFormation records service role ${role} on the administrator network stack. Nothing was deleted. Review the role and stack in CloudFormation and have an account administrator remove the stack there.`,
  );
  expect(calls).toEqual(["DescribeStacks"]);
});
