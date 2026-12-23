import { createHash } from "node:crypto";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { canonicalJson, parseTemplateStrict } from "../release/canon.js";
import { STACK_NAMES } from "./contract.js";
import type { DeploymentIntent } from "./deployment-intent.js";

const digest = (value: string) => createHash("sha256").update(value).digest("hex");

type Parameters = Readonly<Record<string, string>>;
export function memberStartingState(
  id: string,
  region: string,
  template_sha256: string,
  parameters: Parameters,
  instances: readonly { account: string; status: string; overrides: Parameters; parameters: Parameters }[],
): string {
  return digest(canonicalJson({ id, region, template_sha256, parameters, instances: [...instances] }));
}

/** Bind the operation to the admitted StackSet ID, its template, and every existing instance's effective inputs. */
export async function readMemberState(
  cfn: Pick<CloudFormationClient, "describeStackSet" | "describeStackInstance">,
  intent: DeploymentIntent,
  canonSha256: string,
  scopeOnly = false,
): Promise<{ readonly before: string; readonly id: string; readonly current: boolean } | null> {
  const target = intent.target;
  if (
    target.kind !== "member-instances" ||
    target.name !== STACK_NAMES.memberDefend ||
    target.accounts.length > 100 ||
    target.accounts.includes(intent.account)
  )
    return null;
  const held = await cfn.describeStackSet(target.name);
  const { account, region, install_id: installId } = intent;
  const adm = held.tags.filter(({ key }) => key === "wardensec:member-executor");
  if (
    held.name !== target.name ||
    held.id !== target.stackset_id ||
    held.arn !== `arn:aws:cloudformation:${region}:${account}:stackset/${held.id}` ||
    held.status !== "ACTIVE" ||
    held.permissionModel !== "SELF_MANAGED" ||
    adm.length !== 1 ||
    adm[0]?.value !== installId ||
    held.administrationRole !== `arn:aws:iam::${account}:role/Wardensec-MemberAdmin` ||
    held.executionRole !== "Wardensec-MemberExec" ||
    digest(canonicalJson(parseTemplateStrict(Buffer.from(held.template)))) !== canonSha256
  )
    return null;
  const parameters: Record<string, string> = {};
  for (const { key, value } of held.parameters) {
    if (value === null || Object.hasOwn(parameters, key)) return null;
    parameters[key] = value;
  }
  if (
    Object.keys(parameters).length !== Object.keys(intent.parameters).length ||
    Object.keys(parameters).some((key) => !Object.hasOwn(intent.parameters, key))
  )
    return null;
  const instanceRegion = target.instance_region ?? region;
  if (![region, "us-east-1"].includes(instanceRegion)) return null;
  const instances = [];
  for (const member of target.accounts) {
    const instance = await cfn.describeStackInstance(held.id, member, instanceRegion);
    if (!instance.status || !["CURRENT", "OUTDATED"].includes(instance.status)) return null;
    if (Object.keys(instance.overrides).some((key) => !Object.hasOwn(parameters, key))) return null;
    instances.push({
      account: member,
      status: instance.status,
      overrides: instance.overrides,
      parameters: { ...parameters, ...instance.overrides },
    });
  }
  if (
    scopeOnly &&
    instances.some(({ parameters }) =>
      Object.entries(parameters).some(([key, value]) => key !== "DefendEnabled" && intent.parameters[key] !== value),
    )
  )
    return null;
  return {
    id: held.id,
    before: memberStartingState(held.id, instanceRegion, canonSha256, parameters, instances),
    current: instances.every(
      ({ parameters, status }) =>
        status === "CURRENT" && canonicalJson(parameters) === canonicalJson(intent.parameters),
    ),
  };
}
