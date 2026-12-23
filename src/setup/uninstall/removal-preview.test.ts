import { describe, expect, it } from "vitest";
import { DEPLOY, REGION, run, stoppedAfterA02 } from "../../../fixtures/setup/stopped-estate.js";
import { inventory } from "../../footprint/__fixtures__/uninstall.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { bootstrapEstate, ESTATE_ACCOUNT } from "../__fixtures__/bootstrap-estate.js";
import { earlierFenceLines, independentInventory, readSurvivors, stackRemovalInventory } from "./read-report.js";
import { previewStack, StoppedDeletes } from "./remove-stack.js";

const scope = { account: ESTATE_ACCOUNT, install: "abcd2345", region: REGION, partition: "aws" };
const region = "ap-northeast-1";
const name = `wardensec-member-audit-${region}`;
const id = (stack: string, place: string) =>
  `arn:aws:cloudformation:${place}:${scope.account}:stack/${stack}/00000000-0000-0000-0000-000000000001`;
const shell = id(name, region);
const proposal = shell.replace(`stack/${name}`, "changeSet/regional");
function reader(fault = "", record = shell): AwsCaller {
  return {
    async call(service, action, input, output, options) {
      await Promise.resolve();
      if (action === "DescribeStacks") {
        const stack = input.StackName;
        if (stack === STACK_NAMES.hub || stack === id(STACK_NAMES.hub, REGION))
          return output.parse({
            Stacks: [
              {
                StackName: STACK_NAMES.hub,
                StackId: id(STACK_NAMES.hub, REGION),
                StackStatus: "CREATE_COMPLETE",
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: scope.install },
                  { ParameterKey: "RegionalAuditRegions", ParameterValue: region },
                ],
              },
            ],
          });
        if (stack !== name && stack !== shell)
          throw new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist");
        return output.parse({
          Stacks: [
            {
              StackId: shell,
              StackName: name,
              StackStatus: fault === "changed" && stack === shell ? "CREATE_COMPLETE" : "REVIEW_IN_PROGRESS",
              ...(fault === "foreign stack" ? { Tags: [{ Key: "wardensec:install", Value: "zzzz2345" }] } : {}),
            },
          ],
        });
      }
      if (action === "ListStackResources" && fault === "missing list") return output.parse({});
      if (action === "ListStackResources")
        return output.parse({
          StackResourceSummaries:
            fault === "populated"
              ? [{ LogicalResourceId: "Rule", ResourceType: "AWS::Events::Rule", ResourceStatus: "CREATE_COMPLETE" }]
              : [],
        });
      if (options?.region !== region || action === fault) throw new Error("unread");
      const row = {
        StackId: record,
        ChangeSetId: proposal,
        ExecutionStatus: fault === "executing" ? "EXECUTE_IN_PROGRESS" : "AVAILABLE",
      };
      const later = { ...row, ChangeSetId: proposal.replace("/regional/", "/another/") };
      if (action === "ListChangeSets") {
        if (fault === "later in list") return output.parse({ Summaries: [row, later] });
        if (fault === "later page")
          return output.parse(input.NextToken ? { Summaries: [later] } : { Summaries: [row], NextToken: "more" });
        return output.parse({ Summaries: fault === "none" ? [] : [row] });
      }
      if (action === "DescribeChangeSet")
        return output.parse({
          ...row,
          ChangeSetId: input.ChangeSetName,
          Tags: [
            {
              Key: "wardensec:install",
              Value:
                fault === "foreign" || input.NextToken || input.ChangeSetName === later.ChangeSetId
                  ? "zzzz2345"
                  : scope.install,
            },
          ],
          ...(fault === "second page" && !input.NextToken ? { NextToken: "next" } : {}),
        });
      throw new Error("unexpected call");
    },
  };
}
describe("regional removal preview", () => {
  it.each([REGION, region])("rechecks the hub's scanned Defend stack in %s and pins its ARN", async (place) => {
    const cluster = "wardensec-defend-cluster-blue";
    const stackId = id(cluster, place);
    const source = reader();
    const aws: AwsCaller = {
      async call(service, action, input, output, options) {
        await Promise.resolve();
        if (input.StackName !== cluster && input.StackName !== stackId)
          return source.call(service, action, input, output, options);
        expect(options?.region).toBe(place);
        if (action === "ListStackResources")
          return output.parse({
            StackResourceSummaries: [
              {
                LogicalResourceId: "DefendAccessEntry",
                ResourceType: "AWS::EKS::AccessEntry",
                ResourceStatus: "CREATE_COMPLETE",
              },
            ],
          });
        expect(action).toBe("DescribeStacks");
        return output.parse({
          Stacks: [
            {
              StackName: cluster,
              StackId: stackId,
              StackStatus: "CREATE_COMPLETE",
              RoleARN: DEPLOY,
              Tags: [{ Key: "wardensec:install", Value: scope.install }],
            },
          ],
        });
      },
    };
    const found = await independentInventory(aws, scope, false, undefined, previewStack, {
      clusters: [
        `arn:aws:eks:${place}:${scope.account}:cluster/blue`,
        `arn:aws:eks:${place}:222222222222:cluster/foreign`,
      ],
    });
    expect(found.targets?.[cluster], found.lines.join("\n")).toBe(stackId);
    expect(found.targets).not.toHaveProperty("wardensec-defend-cluster-foreign");
    const scan = await stackRemovalInventory(aws, scope, { [cluster]: stackId }, "0.1.0", Date.now());
    expect(scan.rows[0]).toMatchObject({
      part: "defend-cluster",
      origin: "stack:" + cluster,
      place: { region: place },
    });
    const preview = await independentInventory(aws, scope, false, undefined, previewStack, { inventory: scan });
    expect(preview.targets?.[cluster]).toBe(stackId);
    const resumed = await independentInventory(aws, scope, false, found.targets ?? undefined, previewStack);
    expect(resumed.targets?.[cluster]).toBe(stackId);
    const ambiguous = await independentInventory(aws, scope, false, found.targets ?? undefined, previewStack, {
      clusters: [`arn:aws:eks:us-west-2:${scope.account}:cluster/blue`],
    });
    expect(ambiguous.targets).toBeNull();
    const denied: AwsCaller = {
      call(service, action, input, output, options) {
        if (input.StackName === cluster) return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        return source.call(service, action, input, output, options);
      },
    };
    const unread = await independentInventory(denied, scope, false, undefined, previewStack, { inventory: scan });
    expect(unread.targets).toBeNull();
    expect(unread.lines.join("\n")).toContain(`Region ${place}`);
  });

  it("binds an empty regional shell on the signed path and the fallback inventory", async () => {
    const aws = reader();
    const live = await independentInventory(aws, scope, true, undefined, previewStack);
    expect(live.targets?.[name], live.lines.join("\n")).toBe(shell);
    expect(live.lines.join("\n")).toContain(shell);
    expect(live.regionalReviews).toEqual([shell]);
    expect(
      (await stackRemovalInventory(aws, scope, { [name]: shell }, "0.1.0", Date.now(), previewStack)).totals.stacks,
    ).toBe(1);
  });
  it.each([
    "none",
    "foreign",
    "foreign stack",
    "executing",
    "changed",
    "populated",
    "missing list",
    "ListChangeSets",
    "DescribeChangeSet",
    "second page",
  ])("holds on %s", async (fault) => {
    expect((await independentInventory(reader(fault), scope, false, undefined, previewStack)).targets).toBeNull();
  });
  async function stoppedRegional(fault = "", approve = false) {
    const { e, world } = await stoppedAfterA02();
    e.stacks.set(STACK_NAMES.hub, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: scope.install, RegionalAuditRegions: region },
      outputs: {},
      resources: {},
      role: DEPLOY,
    });
    const ap = bootstrapEstate();
    ap.home(region);
    ap.stacks.set(name, { status: "REVIEW_IN_PROGRESS", parameters: {}, outputs: {}, resources: {} });
    let approved = false;
    const writes: string[] = [];
    const reads: string[] = [];
    const aws: AwsCaller = {
      call(service, action, input, output, options) {
        if (action === "DeleteChangeSet" || action === "DeleteStack") writes.push(action);
        if (action === "DescribeChangeSet") reads.push(approved ? "late" : "early");
        if (action === "ListChangeSets" || action === "DescribeChangeSet")
          return reader(approve && !approved ? "" : fault, ap.stackIdOf(name)).call(
            service,
            action,
            input,
            output,
            options,
          );
        return ap.aws.call(service, action, input, output, options);
      },
    };
    const result = await run(e, world, approve ? scope.install : "cancel", {
      regionalAws: () => aws,
      atPrompt: () => {
        approved = approve;
      },
    });
    return { result, ap, writes, reads };
  }
  it.each(["later in list", "later page"])("rejects a foreign proposal %s in both previews", async (fault) => {
    const live = await independentInventory(reader(fault), scope, false, undefined, previewStack);
    expect(live.targets).toBeNull();
    const { result, reads } = await stoppedRegional(fault);
    expect(reads).toEqual(["early", "early"]);
    expect(result.beforeAsk).toContain("Left as they are");
    expect(result.beforeAsk).not.toContain("(an empty stack record");
  });
  it("checks a new foreign proposal after approval before deleting any proposal", async () => {
    const { result, ap, writes, reads } = await stoppedRegional("later page", true);
    expect(result.beforeAsk, result.text).toContain(`  ${name} (in ap-northeast-1) (an empty stack record`);
    expect(writes).toEqual([]);
    expect(reads).toEqual(["early", "late", "late"]);
    expect(ap.stacks.has(name)).toBe(true);
    expect(result.text).toContain("ownership of its proposals could not be verified");
  });
  it("includes the empty regional shell in the stopped card", async () => {
    const { result } = await stoppedRegional();
    expect(result.beforeAsk, result.text).toContain(`  ${name} (in ap-northeast-1) (an empty stack record`);
    expect(result.beforeAsk).not.toContain("Left as they are");
  });
});

const arn = (install: string) => `arn:aws:iam::${scope.account}:policy/wardensec/Wardensec-Defend-Fence-${install}`;
function fences(fault = ""): AwsCaller {
  return {
    async call(_service, action, input, output) {
      await Promise.resolve();
      if (action === "ListPolicies") {
        if (input.Marker && fault === "page") throw new Error("unread");
        return output.parse({
          Policies: (input.Marker ? ["ffff2345"] : ["eeee2345", scope.install]).map((i) => ({ Arn: arn(i) })),
          IsTruncated: !input.Marker,
          ...(!input.Marker ? { Marker: "more" } : {}),
        });
      }
      if (action === "GetPolicy" && input.PolicyArn === arn(scope.install))
        throw new AwsCallError("iam", "GetPolicy", "NoSuchEntity", 404);
      if (action === "GetPolicy")
        return output.parse({
          Policy: {
            Arn: input.PolicyArn,
            PolicyId: "ANPA12345678901234567",
            AttachmentCount: 1,
            PermissionsBoundaryUsageCount: 1,
          },
        });
      if (action === "ListEntitiesForPolicy")
        return output.parse({ PolicyRoles: [{ RoleName: "Held" }], IsTruncated: false });
      throw new Error("unexpected action");
    },
  };
}
it("reports earlier fences across pages with one command per attachment and a checked boundary", async () => {
  const lines = await earlierFenceLines(fences(), scope);
  const text = lines.join("\n");
  for (const install of ["eeee2345", "ffff2345"]) expect(text).toContain(arn(install));
  expect(text).not.toContain(arn(scope.install));
  expect(text.match(/aws iam detach-role-policy/g)).toHaveLength(2);
  expect(text.match(/aws iam delete-role-permissions-boundary/g)).toHaveLength(2);
  expect(text.match(/aws iam get-role/g)).toHaveLength(2);
  expect((await earlierFenceLines(fences("page"), scope)).join("\n")).toContain("could not");
});

it.each(["expiry", "missing grant", "unread after send"] as const)(
  "never dispatches the next deletion after %s",
  async (fault) => {
    const world = new WindowWorld(scope.account);
    const port = world.port();
    const batch = new StoppedDeletes(port);
    const ref = (stack: string) => ({
      stack,
      region: REGION,
      token: "wd-remove",
      exact: { stackId: id(stack, REGION), owner: scope.install },
    });
    let sent = 0;
    const begin = () => {
      sent++;
      return Promise.resolve();
    };
    const complete = () => Promise.resolve({ settled: true, value: "DELETE_COMPLETE" });
    if (fault === "unread after send") {
      expect(await batch.run(ref(STACK_NAMES.address), () => Promise.resolve(), complete, port.sleep)).toMatchObject({
        ok: true,
      });
    }
    const first = batch.run(
      ref(STACK_NAMES.hub),
      begin,
      () => {
        if (fault === "unread after send")
          throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
        return complete();
      },
      port.sleep,
    );
    if (fault === "unread after send") {
      await expect(first).rejects.toThrow("could not be verified closed");
      world.stack(REGION, STACK_NAMES.hub, "DELETE_IN_PROGRESS");
      const markers = world.markers();
      const leases = world.leases();
      expect(markers).toHaveLength(2);
      expect(leases).toHaveLength(1);
      expect(await batch.finish()).toBeNull();
      expect(world.markers()).toEqual(markers);
      expect(world.leases()).toEqual(leases);
      expect(world.open()).toBe(true);
      expect(await batch.run(ref(STACK_NAMES.gate), begin, complete, port.sleep)).toMatchObject({
        ok: false,
        code: "GATE_DEPLOY_WINDOW_BUSY",
      });
      expect(world.markers()).toEqual(markers);
      expect(world.open()).toBe(true);
    } else {
      expect(await first).toMatchObject({ ok: true });
      if (fault === "expiry") world.nowMs += 60 * 60_000;
      else world.attached.clear();
      await expect(batch.run(ref(STACK_NAMES.gate), begin, complete, port.sleep)).rejects.toThrow();
    }
    expect(sent).toBe(1);
  },
);

it.each([true, false])("includes older fences in the removal report (terminal=%s)", async (terminal) => {
  const text = (await readSurvivors(fences(), { now: () => Date.now() }, scope, inventory(), null, terminal)).join(
    "\n",
  );
  for (const install of ["eeee2345", "ffff2345"])
    expect(text).toContain(`aws iam detach-role-policy --role-name 'Held' --policy-arn '${arn(install)}'`);
  expect(text.match(/aws iam delete-role-permissions-boundary/g)).toHaveLength(2);
});
