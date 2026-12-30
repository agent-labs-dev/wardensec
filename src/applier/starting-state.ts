import { createHash } from "node:crypto";
import { type ParamChange, STACK_TEMPLATES } from "../authority/kernel/kinds/install-params.js";
import { StackDoesNotExist } from "../awslite/query.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { STACK_NAMES } from "../install/contract.js";
import { type DeploymentIntent, deploymentTemplateFile } from "../install/deployment-intent.js";
import { type StartingState, startingStateSha256 } from "../install/deployment-state.js";
import { validTrailChange } from "../install/parameter-changes.js";
import { canonicalJson, parseTemplateStrict } from "../release/canon.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

export { type StartingState, startingStateSha256 } from "../install/deployment-state.js";

/** A vacant stack and an unavailable stack are distinct. Only the former can be the start of a signed create. */
export async function readStartingState(
  cfn: Pick<CloudFormationClient, "describeStacks" | "getTemplate"> & {
    readonly deployment?: { readonly installId: string; readonly roleArn: string };
  },
  intent: Pick<DeploymentIntent, "target" | "region" | "account">,
  expectedInstall?: string,
  requireSuccess = false,
): Promise<StartingState | null> {
  if (intent.target.kind !== "stack") return null;
  const name = intent.target.name;
  const held = await cfn.describeStacks(name, null).catch((error: unknown) => {
    if (error instanceof StackDoesNotExist) {
      return { items: [], next: null };
    }
    throw error;
  });
  if (held.items.length === 0 && held.next === null) {
    return { stack_id: null, name, account: intent.account, region: intent.region };
  }
  const stack = held.items[0];
  if (
    held.next !== null ||
    held.items.length !== 1 ||
    stack === undefined ||
    (requireSuccess
      ? !/^(CREATE|UPDATE|IMPORT)_COMPLETE$/.test(stack.stackStatus)
      : stack.stackStatus.endsWith("_IN_PROGRESS"))
  ) {
    return null;
  }
  if (!stack.stackId.startsWith(`arn:aws:cloudformation:${intent.region}:${intent.account}:stack/${name}/`))
    return null;
  let deployRole = `arn:aws:iam::${intent.account}:role/Wardensec-Deploy`;
  if (cfn.deployment && expectedInstall !== undefined) {
    if (
      cfn.deployment.installId !== expectedInstall ||
      (cfn.deployment.roleArn !== deployRole && cfn.deployment.roleArn !== `${deployRole}V2`)
    )
      return null;
    deployRole = cfn.deployment.roleArn;
  } else if (expectedInstall !== undefined && stack.roleArn === `${deployRole}V2`) {
    const foundation = await cfn.describeStacks("wardensec-base", null);
    const base = foundation.items[0];
    if (
      !base ||
      foundation.items.length !== 1 ||
      foundation.next !== null ||
      base.roleArn !== null ||
      base.outputs.find(({ key }) => key === "DeployRoleArn")?.value !== `${deployRole}V2` ||
      !base.parameters.some(({ key, value }) => key === "DeployJournalVersion" && !!value) ||
      !base.parameters.some(({ key, value }) => key === "InstallId" && value === expectedInstall)
    )
      return null;
    deployRole = `${deployRole}V2`;
  }
  if (expectedInstall !== undefined && stack.roleArn !== deployRole) return null;
  const parameters = new Map<string, string>();
  for (const { key, value } of stack.parameters) {
    if (value === null || parameters.has(key)) return null;
    parameters.set(key, value);
  }
  if (expectedInstall !== undefined) {
    const installTags = stack.tags.filter(({ key }) => key === "wardensec:install");
    if (name === STACK_NAMES.gate) {
      // A02 creates wardensec-gate without stack tags, bound by InstallId and ReleaseBucket under Wardensec-Deploy.
      const releaseBucket = `wardensec-release-${intent.account}-${expectedInstall}`;
      const paramInstall = parameters.get("InstallId");
      const paramBucket = parameters.get("ReleaseBucket");
      if (
        (stack.stackName !== undefined && stack.stackName !== STACK_NAMES.gate) ||
        installTags.length > 1 ||
        (installTags.length === 1 && installTags[0]?.value !== expectedInstall) ||
        (paramInstall !== undefined && paramInstall !== expectedInstall) ||
        (paramBucket !== undefined && paramBucket !== releaseBucket) ||
        (installTags.length === 0 &&
          (stack.stackName !== STACK_NAMES.gate || paramInstall !== expectedInstall || paramBucket !== releaseBucket))
      )
        return null;
    } else if (
      (stack.stackName !== undefined && stack.stackName !== name) ||
      installTags.length !== 1 ||
      installTags[0]?.value !== expectedInstall
    ) {
      return null;
    }
  }
  const template = await cfn.getTemplate(stack.stackId, { stage: "Original" });
  return {
    stack_id: stack.stackId,
    template_sha256: sha256(canonicalJson(parseTemplateStrict(Buffer.from(template.templateBody)))),
    parameters: Object.fromEntries(parameters),
  };
}

/** The kernel's setting class authorizes exactly its declared parameter changes to the current template. */
export function settingMatches(
  state: StartingState,
  intent: DeploymentIntent,
  templateCanonSha256: string,
  changes: readonly ParamChange[],
): boolean {
  if (state.stack_id === null || state.template_sha256 !== templateCanonSha256) return false;
  const file = deploymentTemplateFile(intent.target, intent.region);
  const allowed = new Map(changes.filter((change) => STACK_TEMPLATES[change.stack] === file).map((c) => [c.name, c]));
  if (allowed.size === 0 || Object.keys(state.parameters).length !== Object.keys(intent.parameters).length)
    return false;
  // Every changed value, including a change in trail location, must have its own signed before and after hash.
  if (!validTrailChange(changes, state.parameters.TrailLogGroupInAccount)) return false;
  for (const [name, before] of Object.entries(state.parameters)) {
    const after = intent.parameters[name];
    if (after === undefined) return false;
    const change = allowed.get(name);
    if (!change) {
      if (after !== before) return false;
      continue;
    }
    if (change.shown !== null && change.shown !== after) return false;
    if (sha256(before) !== change.before_sha256 || sha256(after) !== change.after_sha256) return false;
    allowed.delete(name);
  }
  return allowed.size === 0;
}

/** A policy's derived edit changes only its enumerated values on the release template it reviewed. */
export function policySettingMatches(
  state: StartingState,
  intent: DeploymentIntent,
  templateCanonSha256: string,
  expected: Readonly<Record<string, string>>,
): boolean {
  return (
    state.stack_id !== null &&
    state.template_sha256 === templateCanonSha256 &&
    startingStateSha256(state) === intent.before_sha256 &&
    canonicalJson({ ...state.parameters, ...expected }) === canonicalJson(intent.parameters)
  );
}
