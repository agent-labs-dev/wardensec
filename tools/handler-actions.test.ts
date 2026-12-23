import { describe, expect, it } from "vitest";
import { RESPONDER_ACTIONS } from "../src/install/checks/types.js";
import { HELPER_ACTIONS, LAMBDA_ENTRIES } from "../src/install/contract.js";
import { CUSTOM_RESOURCE_TYPES } from "../src/install/custom-resources.js";
import { seam } from "./handler-actions.js";

// What tools/lambda-grants.ts rule 3 now rests on. The lists below are not a second copy of HELPER_ACTIONS: they are
// what the call graph says each custom resource can reach, written out so a change in the code shows up here as a
// change in the check rather than as a launch that fails in somebody's account.

// A TypeScript program over src/: seconds, not milliseconds, and built once for the whole file.
const SEAM = 120_000;
const s = seam();
const helper = LAMBDA_ENTRIES.helper.entry;
const responder = LAMBDA_ENTRIES.responder.entry;
const forType = (type: string): string[] => s.actionsForEntry(helper, [type]).actions;

describe("the AWS seam, read from the code", () => {
  it("reads every call site: none is hidden behind a value this cannot follow", { timeout: SEAM }, () => {
    expect(s.issues).toEqual([]);
    // The only call whose pair is not two literals is memoizedAws, which forwards its caller's pair and names no
    // action of its own; it is tolerated because it returns a caller, not because it is on a list.
    expect(s.calls.length).toBeGreaterThan(40);
    expect(s.calls).toContainEqual(
      expect.objectContaining({ file: "src/run/lane-checks.ts", service: "cloudtrail", action: "LookupEvents" }),
    );
  });

  it("gives each custom resource what its own code calls, not the union of the zip", { timeout: SEAM }, () => {
    expect(forType(CUSTOM_RESOURCE_TYPES.addressCheck)).toEqual([
      "ec2:DescribeInternetGateways",
      "ec2:DescribeNatGateways",
      "ec2:DescribeRouteTables",
      "ec2:DescribeSubnets",
      "ec2:DescribeVpcs",
      "eks:DescribeCluster",
      "eks:ListPodIdentityAssociations",
      "iam:ListRoles",
      "route53:GetHostedZone",
      "route53:ListHostedZones",
      "route53:ListResourceRecordSets",
      "sns:ListTopics",
    ]);
    expect(forType(CUSTOM_RESOURCE_TYPES.edgeChecks)).toEqual([
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "ec2:DescribeInstances",
      "ec2:DescribeInternetGateways",
      "ec2:DescribeNatGateways",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeRouteTables",
      "ec2:DescribeSubnets",
      "ec2:DescribeVpcs",
      "eks:DescribeCluster",
      "route53:GetHostedZone",
    ]);
    expect(forType(CUSTOM_RESOURCE_TYPES.bootstrapOperator)).toEqual([
      "cognito-idp:AdminCreateUser",
      "cognito-idp:AdminDeleteUser",
      "cognito-idp:AdminGetUser",
      "secretsmanager:PutSecretValue",
    ]);
    // The address stack's role must never have to allow what only the edge stack's resources reach.
    expect(forType(CUSTOM_RESOURCE_TYPES.addressCheck)).not.toContain("secretsmanager:PutSecretValue");
  });

  it("reads the responder from its exported handler, since no custom resource points at it", { timeout: SEAM }, () => {
    const { actions, issues } = s.actionsForEntry(responder, []);
    expect(issues).toEqual([]);
    expect(actions.length).toBeGreaterThanOrEqual(30);
    expect(actions).toContain("cloudformation:DescribeStacks");
    expect(actions).toContain("secretsmanager:DescribeSecret");
    expect(actions).not.toContain("secretsmanager:GetSecretValue");
  });

  it("names only actions the run-time caller would let through", { timeout: SEAM }, () => {
    const helperAllows = new Set<string>([
      ...HELPER_ACTIONS.address,
      ...HELPER_ACTIONS.edgeRead,
      ...HELPER_ACTIONS.edgeSetupOnly,
    ]);
    for (const type of Object.values(CUSTOM_RESOURCE_TYPES)) {
      for (const action of forType(type)) expect(helperAllows, `${type} ${action}`).toContain(action);
    }
    const responderAllows = new Set(RESPONDER_ACTIONS.map(([service, action]) => `${service}:${action}`));
    for (const action of s.actionsForEntry(responder, []).actions) {
      expect(responderAllows, action).toContain(action);
    }
  });

  it("says so when it is asked about code it cannot read", { timeout: SEAM }, () => {
    expect(s.actionsForEntry("src/launch/nothing.ts", []).issues).toEqual([
      "src/launch/nothing.ts: not a source file of this program",
    ]);
    expect(s.actionsForEntry(helper, ["Custom::WardensecSomethingElse"]).issues).toEqual([
      `${helper}: its dispatch names nothing for Custom::WardensecSomethingElse`,
    ]);
  });
});
