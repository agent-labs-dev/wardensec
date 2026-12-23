import type { CfnPlanResult } from "../gate/apply/cfn-plan.js";
import { type NarrowingChange, narrowingChanges, narrowingPins } from "../gate/mode.js";
import { STACK_NAMES } from "../install/contract.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import { parseTemplateStrict } from "../release/canon.js";
import { asObject } from "./code.js";
import type { StackArtifact } from "./stack.js";
import { type StartingState, startingStateSha256 } from "./starting-state.js";

/** The request carries no values. The authority reduction is derived from this install's settled Gate stack. */
export function bootstrapCloseIntent(
  scope: { account: string; region: string; installId: string; releaseSha256: string },
  before: StartingState,
  artifact: StackArtifact,
): DeploymentIntent | null {
  if (before.stack_id === null || before.template_sha256 !== artifact.canon.sha256) return null;
  const parameters = { ...before.parameters, GateBootstrap: "no" };
  const declared = asObject(asObject(parseTemplateStrict(artifact.bytes)).Parameters);
  if (narrowingPins(parameters, before.parameters, Object.keys(declared)).length !== 0) return null;
  const beforeSha = startingStateSha256(before);
  return {
    v: 2,
    install_id: scope.installId,
    account: scope.account,
    region: scope.region,
    target: { kind: "stack", name: STACK_NAMES.gate },
    release_sha256: scope.releaseSha256,
    template_sha256: artifact.file.sha256,
    parameters,
    code: {},
    before_sha256: beforeSha,
    nonce: beforeSha,
  };
}

export function bootstrapCloseRows(
  rows: readonly NarrowingChange[],
  evidence: Pick<CfnPlanResult, "gateRoleReduction">,
  ecs: boolean,
): boolean {
  return rows.length > 0 && narrowingChanges(rows, ecs, evidence.gateRoleReduction).length === 0;
}
