import { z } from "zod";
import {
  DEFEND_STACKSETS,
  deploymentPath,
  PLANNED_ID,
  signedDeploymentPath,
  signingProfileArn,
  targetArns,
} from "../defend/who-can-change.js";
import { AwsCallError, callAllListed } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readStack } from "../install/context.js";
import { BOUNDARIES_STACK, STACK_NAMES } from "../install/contract.js";
import type { SetupAws } from "./aws.js";
import { describeEachResource } from "./stack-reads.js";

const entries = z.array(z.object({ Arn: z.string() }));
const setResult = z.object({
  StackSet: z.object({ StackSetARN: z.string(), StackSetName: z.string(), Status: z.literal("ACTIVE") }),
});

/** Discover target IDs with the installer's session. Only confirmed absence permits a planned ID. */
export async function discoverDeploymentPath(
  aws: SetupAws,
  reads: ReadOnlyAws,
  at: { partition: string; region: string; account: string },
) {
  const [hub, defend, org, roles, users, groups, policies] = await Promise.all([
    readStack(reads, STACK_NAMES.hub, undefined, { conclusive: true }),
    readStack(reads, STACK_NAMES.defend, undefined, { conclusive: true }),
    readStack(reads, STACK_NAMES.org, undefined, { conclusive: true }),
    callAllListed(aws, "iam", "ListRoles", {}, z.object({ Roles: entries }), "Roles"),
    callAllListed(aws, "iam", "ListUsers", {}, z.object({ Users: entries }), "Users"),
    callAllListed(aws, "iam", "ListGroups", {}, z.object({ Groups: entries }), "Groups"),
    callAllListed(aws, "iam", "ListPolicies", { Scope: "Local" }, z.object({ Policies: entries }), "Policies"),
  ]);
  const name = hub?.outputs.CodeSigningProfileName;
  const config = hub?.outputs.CodeSigningConfigArn;
  if (!name || !config) throw new Error("The signing resources could not be read");
  const signing = { profile: signingProfileArn(at, name), config };
  const stacksets = await Promise.all(
    DEFEND_STACKSETS.map(async (setName) => {
      const callAs =
        setName === "wardensec-member" && org?.parameters.CallAs === "DELEGATED_ADMIN" ? "DELEGATED_ADMIN" : "SELF";
      try {
        const { StackSet } = await reads.call(
          "cloudformation",
          "DescribeStackSet",
          { StackSetName: setName, CallAs: callAs },
          setResult,
        );
        if (
          StackSet.StackSetName !== setName ||
          (callAs === "SELF" &&
            !StackSet.StackSetARN.startsWith(
              `arn:${at.partition}:cloudformation:${at.region}:${at.account}:stackset/${setName}:`,
            ))
        )
          throw new Error("Unexpected StackSet");
        return StackSet.StackSetARN;
      } catch (e) {
        if (!(e instanceof AwsCallError) || e.code !== "StackSetNotFoundException") throw e;
        return `arn:${at.partition}:cloudformation:${at.region}:${at.account}:stackset/${setName}:${PLANNED_ID}`;
      }
    }),
  );
  let key = PLANNED_ID;
  if (defend !== null) {
    const [data] = await describeEachResource(
      aws,
      [{ stack: BOUNDARIES_STACK, logicalId: "ConfirmKey" }],
      z.object({
        StackResources: z
          .array(
            z.object({
              LogicalResourceId: z.literal("ConfirmKey"),
              ResourceType: z.literal("AWS::KMS::Key"),
              PhysicalResourceId: z.string(),
              ResourceStatus: z.enum(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"]),
            }),
          )
          .length(1),
      }),
    );
    const physical = data?.StackResources[0]?.PhysicalResourceId;
    if (!physical || physical === PLANNED_ID || physical.endsWith(`:key/${PLANNED_ID}`))
      throw new Error("Defend confirmation key is unread");
    key = physical;
  }
  const iamTargets = [...roles.Roles, ...users.Users, ...groups.Groups, ...policies.Policies].map((r) => r.Arn);
  const suffix = hub?.parameters.DeployRoleSuffix ?? "";
  if (suffix !== "" && suffix !== "V2") throw new Error("The hub deploy role generation is unreadable");
  const scope = { ...at, install: hub?.parameters.InstallId, ...(suffix ? { deployRoleSuffix: suffix as "V2" } : {}) };
  const path = deploymentPath(scope, signing, {
    stacksets,
    confirmKey: key.startsWith("arn:") ? key : `arn:${at.partition}:kms:${at.region}:${at.account}:key/${key}`,
    iamTargets,
  });
  return signedDeploymentPath(scope, signing, targetArns(path));
}
