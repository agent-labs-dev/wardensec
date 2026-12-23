import { describe, expect, it } from "vitest";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { wardenGroupsReader } from "./s3-path.js";

// DescribeStackResources answers the first 100 resources of a stack and has no next page. The hub holds 208, and its
// two security groups are not among the first hundred: a reader that asked for the stack's resources would find none
// of Warden's groups and judge every interface in the node subnets foreign. It asks for each group by its logical id.

const SG = (n: number) => `sg-${n.toString(16).padStart(17, "0")}`;
const HUB_GROUPS = { ChecksSecurityGroup: SG(0xc), EndpointSecurityGroup: SG(0xe) } as const;
const GATE_GROUPS = { HandsSecurityGroup: SG(0x4) } as const;

/** CloudFormation's DescribeStackResources over a hub of 208 resources: 100 at most unless one is named. */
function cloudFormation(): { aws: AwsCaller; asked: Record<string, unknown>[] } {
  const asked: Record<string, unknown>[] = [];
  const hub = [
    ...Array.from({ length: 206 }, (_, i) => ({ LogicalResourceId: `Resource${i}`, PhysicalResourceId: `p${i}` })),
    ...Object.entries(HUB_GROUPS).map(([LogicalResourceId, PhysicalResourceId]) => ({
      LogicalResourceId,
      PhysicalResourceId,
    })),
  ];
  const gate = Object.entries(GATE_GROUPS).map(([LogicalResourceId, PhysicalResourceId]) => ({
    LogicalResourceId,
    PhysicalResourceId,
  }));
  const aws: AwsCaller = {
    call: (service, action, input, output) => {
      asked.push({ ...input });
      if (action !== "DescribeStackResources")
        return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
      const all = input.StackName === STACK_NAMES.hub ? hub : input.StackName === STACK_NAMES.gate ? gate : null;
      if (all === null)
        return Promise.reject(new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist"));
      const named = all.filter((r) => r.LogicalResourceId === input.LogicalResourceId);
      if (input.LogicalResourceId !== undefined && named.length === 0) {
        return Promise.reject(
          new AwsCallError(service, action, "ValidationError", 400, "Stack resource does not exist"),
        );
      }
      const answer = input.LogicalResourceId === undefined ? all.slice(0, 100) : named;
      return Promise.resolve(output.parse({ StackResources: answer }));
    },
  };
  return { aws, asked };
}

describe("Warden's own security groups, read from stacks of more than a hundred resources", () => {
  it("finds the groups past the hundredth resource by asking for each by its logical id", async () => {
    const f = cloudFormation();
    const read = await wardenGroupsReader(f.aws)();
    expect(read).toEqual({
      ok: true,
      ids: new Set([...Object.values(HUB_GROUPS), ...Object.values(GATE_GROUPS)]),
    });
    // Every question named one resource: none could have been answered from a cut first hundred.
    expect(f.asked.every((i) => typeof i.LogicalResourceId === "string")).toBe(true);
    expect(f.asked).toHaveLength(3);
  });

  it("reads a stack that does not exist, or lacks a group, as holding none, and a failed read as failed", async () => {
    const f = cloudFormation();
    const absent: AwsCaller = {
      call: (service, action, input, output) =>
        input.StackName === STACK_NAMES.hub
          ? Promise.reject(new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist"))
          : f.aws.call(service, action, input, output),
    };
    expect(await wardenGroupsReader(absent)()).toEqual({ ok: true, ids: new Set(Object.values(GATE_GROUPS)) });
    for (const detail of [undefined, "Stack [other] does not exist", "Invalid parameter"]) {
      const invalid: AwsCaller = {
        call: (service, action) => Promise.reject(new AwsCallError(service, action, "ValidationError", 400, detail)),
      };
      expect(await wardenGroupsReader(invalid)()).toMatchObject({ ok: false });
    }
    const denied: AwsCaller = {
      call: (service, action) => Promise.reject(new AwsCallError(service, action, "AccessDenied", 403)),
    };
    expect(await wardenGroupsReader(denied)()).toMatchObject({ ok: false });
  });
});
