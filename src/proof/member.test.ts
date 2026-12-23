import { describe, expect, it } from "vitest";
import { HUB, order, PARTIAL, RUN } from "./__fixtures__/scope.js";
import { arenaTemplate, runSessionFor } from "./arena.js";
import { memberPack } from "./member.js";
import { ProofRenderError } from "./names.js";

const TARGETS = { hub: HUB, rootId: "r-ab12", callAs: "DELEGATED_ADMIN" as const };

describe("the member pack (the arena to member accounts by StackSet)", () => {
  it("launches the order's own arena template by URL, service-managed, never auto-deployed, tagged with the run", () => {
    const o = order(3);
    const p = memberPack(o, TARGETS);
    expect(p.createStackSet).toEqual({
      StackSetName: `wdp-${RUN}-arena`,
      Description: `Proof arena ${RUN} for member accounts; deleted at teardown`,
      TemplateURL: arenaTemplate(o).templateUrl,
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      PermissionModel: "SERVICE_MANAGED",
      AutoDeployment: { Enabled: false },
      ManagedExecution: { Active: true },
      CallAs: "DELEGATED_ADMIN",
      Tags: [{ Key: "wardensec-proof", Value: RUN }],
    });
    // The run session lets CloudFormation take exactly this URL and no other.
    expect(JSON.stringify(runSessionFor(o))).toContain(
      `"cloudformation:TemplateUrl":"${p.createStackSet.TemplateURL}"`,
    );
  });

  it("targets only the member accounts the order plants in, in the arena's one Region, stopping on the first failure", () => {
    const o = order(3);
    const p = memberPack(o, TARGETS);
    expect(p.members).toEqual(["000000000001", "000000000002"]);
    expect(p.createStackInstances).toEqual({
      StackSetName: `wdp-${RUN}-arena`,
      CallAs: "DELEGATED_ADMIN",
      DeploymentTargets: {
        OrganizationalUnitIds: ["r-ab12"],
        Accounts: ["000000000001", "000000000002"],
        AccountFilterType: "INTERSECTION",
      },
      Regions: [o.bucketRegion],
      OperationPreferences: {
        RegionConcurrencyType: "SEQUENTIAL",
        FailureToleranceCount: 0,
        MaxConcurrentPercentage: 100,
        ConcurrencyMode: "SOFT_FAILURE_TOLERANCE",
      },
    });
    expect(p.deleteStackInstances).toEqual({
      StackSetName: `wdp-${RUN}-arena`,
      CallAs: "DELEGATED_ADMIN",
      DeploymentTargets: p.createStackInstances?.DeploymentTargets,
      Regions: [o.bucketRegion],
      RetainStacks: false,
      OperationPreferences: p.createStackInstances?.OperationPreferences,
    });
    expect(p.deleteStackSet).toEqual({ StackSetName: `wdp-${RUN}-arena`, CallAs: "DELEGATED_ADMIN" });
  });

  it("intersects with the order's OUs for a partial scope", () => {
    const o = order(3, PARTIAL);
    const ous = memberPack(o, TARGETS).createStackInstances?.DeploymentTargets.OrganizationalUnitIds;
    expect(ous).toEqual(PARTIAL.orgPaths.map((p) => p.split("/").at(-2)));
  });

  it("has no instances to make when the order plants only in the hub", () => {
    const o = order(1);
    expect(memberPack(o, TARGETS)).toMatchObject({
      members: [],
      createStackInstances: null,
      deleteStackInstances: null,
    });
  });

  it("refuses targets it cannot name exactly", () => {
    expect(() => memberPack(order(3), { ...TARGETS, rootId: "root" })).toThrow(ProofRenderError);
    expect(() => memberPack(order(3), { ...TARGETS, hub: "1" })).toThrow(ProofRenderError);
  });
});
