import { z } from "zod";
import type { AwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { canonicalJson, canonTemplate, parseTemplateStrict } from "../release/canon.js";
import { type CfnObject, type CfnValue, conditionReads, evaluateConditions, normalise } from "../release/cfn-values.js";
import { listStackSummaries } from "./a02.js";
import {
  describeEachResource,
  describeOneStack,
  type PaceOptions,
  type ResourceReader,
  StackResourceSummary,
} from "./stack-reads.js";
import { templateParameterDefaults, templateResources } from "./template-intent.js";

type Scope = Parameters<typeof templateResources>[2];
type Values = Readonly<Record<string, string>>;

const object = (value: CfnValue | undefined): CfnObject =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};

function uncertain(logicalId: string, why: string): never {
  throw new Error(`${logicalId}: ${why}`);
}

function checkRetainedExpression(
  value: CfnValue,
  logicalId: string,
  pendingCondition: (name: string) => boolean,
): void {
  if (Array.isArray(value)) {
    for (const child of value) checkRetainedExpression(child, logicalId, pendingCondition);
    return;
  }
  if (typeof value === "string" && value.includes("{{resolve:")) uncertain(logicalId, "it uses a dynamic reference");
  for (const [key, child] of Object.entries(object(value))) {
    if (key === "Fn::If" && Array.isArray(child) && typeof child[0] === "string" && pendingCondition(child[0]))
      uncertain(logicalId, "its existing properties depend on a value generated after approval");
    if (key.startsWith("Fn::") && !["Fn::If", "Fn::Sub", "Fn::GetAtt"].includes(key))
      uncertain(logicalId, "it uses an unclassified expression in an existing resource");
    checkRetainedExpression(child, logicalId, pendingCondition);
  }
}

/** A11e may add workloads to the reviewed A05e network. Any other transition needs separate review. */
export function runtimeAdditions(
  bytes: Uint8Array,
  before: Values,
  after: Values,
  scope: Scope,
  pending: ReadonlySet<string> = new Set(),
) {
  const template = object(parseTemplateStrict(bytes));
  const resources = object(template.Resources);
  const pseudo = {
    "AWS::Partition": scope.partition,
    "AWS::Region": scope.region,
    "AWS::AccountId": scope.account,
  };
  const defaults = templateParameterDefaults(bytes);
  const values = (parameters: Values) => ({ ...defaults, ...parameters });
  const pendingCondition = (name: string) => [...conditionReads(template, name).refs].some((ref) => pending.has(ref));
  for (const [id, resource] of Object.entries(resources)) {
    const condition = object(resource).Condition;
    if (typeof condition === "string" && pendingCondition(condition))
      uncertain(id, "its presence depends on a value generated after approval");
  }
  const held = templateResources(bytes, before, scope);
  const next = templateResources(bytes, after, scope);
  const nextIds = new Set(next.map(({ logicalId }) => logicalId));
  const heldIds = new Set(held.map(({ logicalId }) => logicalId));
  const mappings = object(template.Mappings) as Record<string, Record<string, CfnObject>>;
  const render = (parameters: Values, ids: ReadonlySet<string>) => {
    const refs: Record<string, string | string[]> = Object.fromEntries([...ids].map((id) => [id, `<resource:${id}>`]));
    for (const [name, value] of Object.entries(values(parameters))) {
      const type = String(object(object(template.Parameters)[name]).Type);
      refs[name] =
        type === "CommaDelimitedList" || type.startsWith("List<") ? value.split(",").map((v) => v.trim()) : value;
    }
    const getAtts = new Proxy<Record<string, string>>(
      {},
      {
        get: (_, key) =>
          typeof key === "string" && ids.has(key.split(".")[0] ?? "") ? `<resource:${key}>` : undefined,
      },
    );
    const map = { refs, pseudo, getAtts, mappings };
    return { ...map, conditions: evaluateConditions(template, map) };
  };
  const previous = render(before, heldIds);
  const desired = render(after, nextIds);
  for (const { logicalId } of held) {
    if (!nextIds.has(logicalId)) uncertain(logicalId, "the workload update would remove an existing resource");
    const resource = resources[logicalId] as CfnValue;
    checkRetainedExpression(resource, logicalId, pendingCondition);
    let equal: boolean;
    try {
      equal = canonicalJson(normalise(resource, previous)) === canonicalJson(normalise(resource, desired));
    } catch {
      uncertain(logicalId, "its existing properties could not be compared");
    }
    if (!equal) uncertain(logicalId, "its existing properties change and replacement cannot be ruled out");
  }
  const added = next.filter(({ logicalId }) => !heldIds.has(logicalId));
  for (const { logicalId } of added) {
    const resource = resources[logicalId];
    if (resource !== undefined && canonicalJson(resource).includes("{{resolve:"))
      uncertain(logicalId, "it uses a dynamic reference");
  }
  return added;
}

const Template = z.object({ TemplateBody: z.string() });
const Resources = z.object({ StackResources: z.array(StackResourceSummary) });

export async function readRuntimeInventory(
  aws: AwsCaller,
  bytes: Uint8Array,
  scope: Scope,
  { resourceReader, ...pace }: PaceOptions & { resourceReader?: ResourceReader } = {},
) {
  const held = await describeOneStack(aws, STACK_NAMES.runtime, true, true);
  if (held === null) return null;
  const stackId = held.StackId;
  if (
    !stackId?.startsWith(
      `arn:${scope.partition}:cloudformation:${scope.region}:${scope.account}:stack/${STACK_NAMES.runtime}/`,
    ) ||
    !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(held.StackStatus ?? "")
  )
    uncertain(STACK_NAMES.runtime, "the install stack is not settled");
  const entries = (held.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]);
  const verified = object(parseTemplateStrict(bytes));
  const declared = Object.keys(object(verified.Parameters));
  const parameters: Record<string, string> = {};
  for (const [name, value] of entries) {
    if (!name || typeof value !== "string" || !declared.includes(name) || Object.hasOwn(parameters, name))
      uncertain(STACK_NAMES.runtime, "its current parameters could not be verified");
    parameters[name] = value;
  }
  if (declared.length !== entries.length)
    uncertain(STACK_NAMES.runtime, "its current parameters could not be verified");
  if (!["off", "on"].includes(parameters.Workload ?? ""))
    uncertain(STACK_NAMES.runtime, "its Workload parameter could not be read");
  const template = await aws.call(
    "cloudformation",
    "GetTemplate",
    { StackName: stackId, TemplateStage: "Original" },
    Template,
  );
  if (!canonTemplate(Buffer.from(template.TemplateBody)).equals(canonTemplate(bytes)))
    uncertain(STACK_NAMES.runtime, "its current template differs from the verified template");
  const expected = new Map(templateResources(bytes, parameters, scope).map((row) => [row.logicalId, row.type]));
  const logicalIds = Object.keys(object(verified.Resources));
  const listed = await (resourceReader ? resourceReader(scope.region, stackId) : listStackSummaries(aws, stackId));
  const settled = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"]);
  function verify(logicalId: string, row: z.infer<typeof StackResourceSummary> | undefined) {
    const type = expected.get(logicalId);
    if (type === undefined && row === undefined) return;
    if (row?.LogicalResourceId !== logicalId || row.ResourceType !== type || !settled.has(row.ResourceStatus))
      uncertain(logicalId, "its settled resource could not be verified");
  }
  if (listed !== null) {
    for (const [id, row] of listed) verify(id, row);
    for (const id of expected.keys()) if (!listed.has(id)) uncertain(id, "its settled resource could not be verified");
  } else {
    const resources = await describeEachResource(
      aws,
      logicalIds.map((logicalId) => ({ stack: stackId, logicalId })),
      Resources,
      pace,
      { absent: { StackResources: [] } },
    );
    for (const [i, logicalId] of logicalIds.entries()) {
      const rows = resources[i]?.StackResources;
      if (!rows || rows.length > 1) uncertain(logicalId, "its settled resource could not be verified");
      verify(logicalId, rows[0]);
    }
  }
  return parameters;
}
