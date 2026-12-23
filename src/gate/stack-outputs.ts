import { AwsError } from "../awslite/http.js";
import type { CloudFormationClient, Stack } from "../awslite/svc/cloudformation.js";
import { BOUNDARIES_STACK, SIGN_IN_STACK, STACK_NAMES, stackUuidOf } from "../install/contract.js";
import { checkEdgeValues } from "../install/edge-values.js";
import { authorityGenerationOf } from "../install/hub-names.js";
import { type RemovalScope, removalArn, removalOwned } from "../install/removal-target.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { installImageRepositoryUri } from "../release/image-source.js";
import type { GateIssue } from "./api.js";
import { cacheRepositoryUri } from "./pullthrough.js";
import { SETTLED_STATUSES } from "./stack-status.js";

export class StackOutputError extends Error {
  readonly code = "GATE_PARAM_NOT_READ";
}

function claim(values: string[]): string {
  if (!values.length) return "missing";
  if (values.length !== 1) return "duplicated";
  const value = values[0] ?? "";
  return INSTALL_ID_PATTERN.test(value) ? value : "malformed";
}

export function outputIssue(e: unknown): GateIssue {
  if (!(e instanceof StackOutputError)) throw e;
  return { code: e.code, detail: e.message };
}

/** Only for named output reads. Planning and polling status must still see in-progress stacks. */
export function outputStackClient(
  cfn: CloudFormationClient,
  scope: RemovalScope,
  hosting: "ecs" | "eks",
): CloudFormationClient {
  return {
    ...cfn,
    async describeStacks(name, token) {
      if (name === null || token !== null) throw new StackOutputError("Expected one named install stack");
      const page = await cfn.describeStacks(name, null).catch((e: unknown) => {
        if (e instanceof AwsError && e.code === "ValidationError") throw e;
        throw new StackOutputError(`${name}: expected one settled install stack; its identity could not be read`);
      });
      checkOutputStack(page, name, scope, hosting);
      return page;
    },
  };
}

export function settledParameter(stack: Stack | null | undefined, key: string, value: string): boolean {
  const values = stack?.parameters.filter((p) => p.key === key);
  return (
    !!stack &&
    /^(CREATE|UPDATE)_COMPLETE$/.test(stack.stackStatus) &&
    values?.length === 1 &&
    values[0]?.value === value
  );
}

/** Preparation provisions the network alone. Active outputs contradict a prepare parameter. */
export function preparedDefendStack(stack: Stack | null | undefined): boolean {
  return (
    settledParameter(stack, "DeploymentStage", "prepare") &&
    !stack?.outputs.some((o) => ["VerifierAliasArn", "VerifierRoleArn", "TrailQueueArn"].includes(o.key))
  );
}

export function checkOutputStack(
  page: Awaited<ReturnType<CloudFormationClient["describeStacks"]>>,
  name: string,
  scope: RemovalScope,
  hosting: "ecs" | "eks",
) {
  const fail = (detail: string): never => {
    throw new StackOutputError(`${name}: ${detail}`);
  };
  const stack = page.items[0];
  if (stack === undefined || page.next !== null || page.items.length !== 1)
    return fail("expected exactly one stack; the response was missing or ambiguous");
  if (stack.stackName !== name)
    return fail(
      `expected StackName ${name}; read ${Object.values(STACK_NAMES).some((n) => n === stack.stackName) ? stack.stackName : "another stack name"}`,
    );
  if (!removalArn(stack.stackId, name, scope))
    return fail(
      `expected a stack ARN for ${name} in ${scope.account}/${scope.region}; read ${stackUuidOf(stack.stackId) ? stack.stackId : "an invalid stack identity"}`,
    );
  const params = stack.parameters.filter((p) => p.key === "InstallId").map((p) => p.value ?? "");
  const tags = stack.tags.filter((t) => t.key === "wardensec:install").map((t) => t.value);
  const madeByGate =
    name !== STACK_NAMES.base && name !== BOUNDARIES_STACK && name !== SIGN_IN_STACK && name !== STACK_NAMES.gate;
  if ((name === BOUNDARIES_STACK || name === SIGN_IN_STACK) && stack.roleArn)
    return fail("expected the administrator-owned foundation");
  if (params.length !== 1 || (madeByGate && tags.length !== 1) || !removalOwned(scope, params, tags))
    return fail(`expected install ${scope.install}; read InstallId ${claim(params)}, wardensec:install ${claim(tags)}`);
  if (!SETTLED_STATUSES.has(stack.stackStatus))
    return fail(
      `expected a settled stack; read ${/^[A-Z_]{1,64}$/.test(stack.stackStatus) ? stack.stackStatus : "an invalid status"}`,
    );

  const named = (key: string, expected: string, value: string | null) => {
    if (value === expected) return;
    const read =
      value &&
      (value === stack.stackId ||
        stackUuidOf(value) ||
        /^wardensec-(?:state|release|signed|authority)-[0-9]{12}-[a-z2-7]{8}(?:-g[0-9]{2})?$/.test(value) ||
        /^\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?\/wardensec\/[a-z2-7]{8}\/(?:charts\/)?wardensec$/.test(
          value,
        ) ||
        INSTALL_ID_PATTERN.test(value))
        ? value
        : value
          ? "an unexpected value"
          : "no value";
    fail(`${key}: expected ${expected}; read ${read}`);
  };
  const suffix = `${scope.account}-${scope.install}`;
  const keys = new Set<string>();
  for (const { key, value } of stack.outputs) {
    if (keys.has(key)) return fail("expected each output once; read duplicate outputs");
    keys.add(key);
    switch (key) {
      case "InstallId":
        named(key, scope.install, value);
        break;
      case "ReleaseBucketName":
        named(key, `wardensec-release-${suffix}`, value);
        break;
      case "StateBucketName":
        named(key, `wardensec-state-${suffix}`, value);
        break;
      case "SignedCodeBucketName":
        named(key, `wardensec-signed-${suffix}`, value);
        break;
      case "AuthorityBucketName":
        if (!value?.startsWith(`wardensec-authority-${suffix}-g`) || !authorityGenerationOf(value))
          named(key, `wardensec-authority-${suffix}-g<generation>`, value);
        break;
      case "ImageCacheRepositoryUri":
        named(key, cacheRepositoryUri(scope.account, scope.region), value);
        break;
      case "ChartRepositoryUri":
        named(
          key,
          installImageRepositoryUri(scope.account, scope.region, scope.install).replace(
            /\/wardensec$/,
            "/charts/wardensec",
          ),
          value,
        );
        break;
      case "ImageRepositoryUri":
        named(key, installImageRepositoryUri(scope.account, scope.region, scope.install), value);
        break;
      case "ValuesForRender": {
        if (name !== STACK_NAMES.edge) break;
        const edge = checkEdgeValues(value ?? "", hosting, scope.install);
        if (typeof edge === "string") return fail(edge);
        named("ValuesForRender.stack_id", stack.stackId, edge.stack_id);
        break;
      }
    }
  }
}
