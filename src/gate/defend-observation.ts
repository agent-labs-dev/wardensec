import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import { StackDoesNotExist } from "../awslite/query.js";
import type { CloudFormationClient, Stack } from "../awslite/svc/cloudformation.js";
import type { LambdaClient } from "../awslite/svc/lambda.js";
import { STACK_NAMES } from "../install/contract.js";
import type { RemovalScope } from "../install/removal-target.js";
import { deployRoleArnOf } from "../install/serial-window-authority.js";
import { DEFEND_CREATE_STACKS } from "./defend-create-failure.js";
import type { DefendDeployment } from "./defend-deployment.js";
import { checkOutputStack } from "./stack-outputs.js";

/** Read the live verifier and check the installed resources by exact CloudFormation stack ID. */
export async function observeDefendDeployment(
  cfn: Pick<CloudFormationClient, "describeStacks" | "describeStackResources">,
  lambda: Pick<LambdaClient, "getFunctionConfiguration">,
  scope: RemovalScope,
  hosting: "ecs" | "eks",
  authorityBucket: string,
  genesis: string | null,
  previousStackId: (name: string) => Promise<string | null>,
): Promise<Pick<DefendDeployment, "stacks" | "since_ms" | "release" | "stack_ids">> {
  const { partition, account, region } = scope;
  const names = [STACK_NAMES.hub, ...DEFEND_CREATE_STACKS] as const;
  const rows = await Promise.all(
    names.map(async (name) => {
      const items = await collectPages((token) => cfn.describeStacks(name, token), {
        maxPages: 1,
        maxItems: 1,
      }).catch((error: unknown) => {
        if (error instanceof StackDoesNotExist) return null;
        throw error;
      });
      if (items === null) return null;
      const stack = items[0];
      if (stack === undefined) throw new Error("Named stack read returned no stack");
      return { name, stack, page: { items, next: null } };
    }),
  );
  const [hub, defend, executor] = rows;
  if (hub == null) return { stacks: "unread", since_ms: null };
  const partial = { stacks: "partial" as const, since_ms: null };
  const complete = (status: string) =>
    status === "CREATE_COMPLETE" || status === "UPDATE_COMPLETE" || status === "IMPORT_COMPLETE";
  for (const row of rows) {
    if (row === null) continue;
    if (!complete(row.stack.stackStatus)) return partial;
    checkOutputStack(row.page, row.name, scope, hosting);
    if (row.stack.roleArn !== deployRoleArnOf(scope)) return partial;
  }
  if (defend == null && executor == null) return { stacks: "absent", since_ms: null };
  const enabled = (stack: Stack) =>
    stack.parameters
      .filter((param) => param.key === "DefendEnabled")
      .map((p) => p.value)
      .join(",") === "yes";
  if (defend == null || executor == null || !enabled(hub.stack) || !enabled(executor.stack)) return partial;
  const params = Object.fromEntries(executor.stack.parameters.map((p) => [p.key, p.value]));
  if (params.HubAccountId !== account || params.HubRegion !== region || params.GlobalRegion !== region) return partial;
  for (const row of [hub, defend, executor]) {
    const expected = await previousStackId(row.name);
    if (expected !== null && expected !== row.stack.stackId) return partial;
  }
  const matches = async (stack: Stack, logical: string, type: string, physical: string) => {
    const found = await cfn.describeStackResources(stack.stackId, logical);
    return (
      found.length === 1 &&
      found.some(
        (resource) =>
          resource.resourceType === type &&
          resource.physicalResourceId === physical &&
          complete(resource.resourceStatus),
      )
    );
  };
  const verified = await Promise.all([
    matches(defend.stack, "VerifierRole", "AWS::IAM::Role", "Wardensec-Defend-Verifier"),
    matches(defend.stack, "VerifierFunction", "AWS::Lambda::Function", "wardensec-defend"),
    matches(defend.stack, "IntakeFunction", "AWS::Lambda::Function", "wardensec-defend-intake"),
    matches(defend.stack, "PlanFunction", "AWS::Lambda::Function", "wardensec-defend-plan"),
    matches(defend.stack, "OrdersFunction", "AWS::Lambda::Function", "wardensec-defend-orders"),
    matches(executor.stack, "FenceWriterFunction", "AWS::Lambda::Function", "wardensec-fence-writer"),
    matches(executor.stack, "ActRole", "AWS::IAM::Role", "Wardensec-Defend-Act"),
    matches(executor.stack, "FenceWriterRole", "AWS::IAM::Role", "Wardensec-Defend-FenceWriter"),
    ...(hosting === "eks" ? [matches(executor.stack, "K8sRole", "AWS::IAM::Role", "Wardensec-Defend-K8s")] : []),
  ]);
  if (!verified.every(Boolean)) return partial;
  const live = await lambda.getFunctionConfiguration("wardensec-defend").catch((error: unknown) => {
    if (error instanceof AwsError && error.code === "ResourceNotFoundException") return null;
    throw error;
  });
  const release = live?.environment.WD_RELEASE;
  if (
    live === null ||
    release === undefined ||
    live.state !== "Active" ||
    live.lastUpdateStatus !== "Successful" ||
    live.functionArn !== `arn:${partition}:lambda:${region}:${account}:function:wardensec-defend` ||
    live.role !== `arn:${partition}:iam::${account}:role/Wardensec-Defend-Verifier` ||
    genesis === null ||
    live.environment.WD_INSTALL_ID !== scope.install ||
    live.environment.WD_GENESIS_SHA256 !== genesis ||
    live.environment.WD_STATE_BUCKET !== `wardensec-state-${account}-${scope.install}` ||
    live.environment.WD_AUTHORITY_BUCKET !== authorityBucket ||
    (live.environment.WD_HOSTING ?? "eks") !== hosting ||
    !defend.stack.parameters.some((p) => p.key === "Release" && p.value === release)
  )
    return partial;
  return {
    stacks: "confirmed",
    stack_ids: [hub.stack.stackId, defend.stack.stackId, executor.stack.stackId],
    release,
    since_ms: Math.max(
      ...[hub, defend, executor].map(({ stack }) => (stack.lastUpdatedTime ?? stack.creationTime).getTime()),
    ),
  };
}
