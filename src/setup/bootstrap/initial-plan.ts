import { SILENCE_COUNTS_FROM, STACK_NAMES } from "../../install/contract.js";
import { sha256Hex } from "../../model/primitives.js";
import type { Prepared } from "../execute.js";
import { changeSetNameFor, clientTokenFor, planSha256 } from "../plan.js";

/** Bind the protected template's final values before the scoped setup session can apply them. */
export async function initialDeploymentPlan(
  prepared: Prepared,
  approved: Readonly<Record<string, string>>,
  readHeld: () => Promise<Readonly<Record<string, string>> | null>,
): Promise<Prepared | null> {
  const parameters = { ...prepared.plan.parameters, ...approved };
  if (
    prepared.act.stack?.name === STACK_NAMES.hub &&
    (prepared.defaulted.has(SILENCE_COUNTS_FROM) || Object.hasOwn(parameters, SILENCE_COUNTS_FROM))
  ) {
    if (prepared.changeSetType === "CREATE") {
      if (!/^(0|[1-9][0-9]*)$/.test(parameters[SILENCE_COUNTS_FROM] ?? "")) return null;
    } else {
      const held = await readHeld();
      if (held === null) return null;
      const live = held[SILENCE_COUNTS_FROM] ?? "0";
      if (parameters[SILENCE_COUNTS_FROM] !== undefined && parameters[SILENCE_COUNTS_FROM] !== live) return null;
      parameters[SILENCE_COUNTS_FROM] = live;
    }
  }
  const plan = { ...prepared.plan, parameters };
  const hash = planSha256(plan);
  const operation = sha256Hex(`${hash}:${prepared.changeSetType}`);
  return {
    ...prepared,
    plan,
    planSha256: hash,
    changeSetName: changeSetNameFor(operation, prepared.act, prepared.attempt),
    clientToken: clientTokenFor(operation, prepared.attempt),
  };
}

export function initialStackParameters(
  parameters: Readonly<Record<string, string>>,
  defaults: Readonly<Record<string, string>>,
  suffix: "V2" | undefined,
): Readonly<Record<string, string>> {
  // Only the signed template can introduce this field. Never add it to the network or address stacks.
  if (suffix === undefined || !Object.hasOwn(defaults, "DeployRoleSuffix")) return parameters;
  return { ...parameters, DeployRoleSuffix: suffix };
}
