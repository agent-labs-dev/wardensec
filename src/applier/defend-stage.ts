import { canon } from "../authority/kernel/canon.js";
import { DEFEND_ALLOCATIONS, type DefendDeploymentApproval } from "../authority/kernel/kinds/defend-deployment.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { STACK_NAMES } from "../install/contract.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import type { StartingState } from "../install/deployment-state.js";

type Scope = Pick<DeploymentIntent, "account" | "region" | "install_id">;
type Output = { readonly key: string; readonly value: string | null };
type Allocations = Readonly<Record<string, string>>;
type StageStack = {
  readonly stackId: string;
  readonly stackStatus: string;
  readonly parameters: readonly Output[];
  readonly outputs: readonly Output[];
};

export function predictedDefendArns(scope: Scope) {
  return {
    VerifierAliasArn: `arn:aws:lambda:${scope.region}:${scope.account}:function:wardensec-defend:live`,
    VerifierRoleArn: `arn:aws:iam::${scope.account}:role/Wardensec-Defend-Verifier`,
  };
}

function ownsDefendStack(live: StageStack, scope: Scope) {
  const ids = live.parameters.filter(({ key }) => key === "InstallId");
  return (
    live.stackId.startsWith(`arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${STACK_NAMES.defend}/`) &&
    ids.length === 1 &&
    ids[0]?.value === scope.install_id
  );
}

export function readDefendAllocations(live: StageStack | undefined, scope: Scope): Allocations | null {
  if (!live || !ownsDefendStack(live, scope) || !/^(?:CREATE|UPDATE)_COMPLETE$/.test(live.stackStatus)) return null;
  return allocationsOf(live);
}

function allocationsOf(live: StageStack): Allocations | null {
  const allocations: Record<string, string> = {};
  for (const key of DEFEND_ALLOCATIONS) {
    const found = live.outputs.filter((row) => row.key === key);
    const value = found[0]?.value;
    if (found.length !== 1 || !value || !/^[A-Za-z0-9.-]{1,255}$/.test(value)) return null;
    allocations[key] = value;
  }
  if (
    !/^vpce-[0-9a-f]{8,17}$/.test(allocations.DefendS3Vpce ?? "") ||
    allocations.DefendS3Vpce === allocations.DefendStsVpce
  )
    return null;
  return allocations;
}

/** These names are exact and are derived from the first signed target's account and Region. */
export function actualDefendArnsMatch(live: StageStack, scope: Scope): boolean {
  return Object.entries(predictedDefendArns(scope)).every(([key, value]) => {
    const found = live.outputs.filter((row) => row.key === key);
    return found.length === 1 && found[0]?.value === value;
  });
}

export function defendPreparationKey(approval: string): string {
  return `claims/configurations/defend-preparation/${approval}.json`;
}

export function defendStackAttemptKey(approval: string, intent: string): string {
  return `claims/configurations/defend-attempt/${approval}/${intent}.json`;
}

export function exactDefendStackEvent(
  liveId: string,
  name: string,
  token: string,
  events: readonly {
    readonly stackId?: string | null;
    readonly logicalResourceId?: string | null;
    readonly resourceType?: string | null;
    readonly clientRequestToken: string | null;
    readonly resourceStatus?: string | null;
  }[],
  createOnly: boolean,
) {
  return events.some(
    (event) =>
      event.stackId === liveId &&
      event.logicalResourceId === name &&
      event.resourceType === "AWS::CloudFormation::Stack" &&
      event.clientRequestToken === token &&
      (event.resourceStatus === "CREATE_COMPLETE" || (!createOnly && event.resourceStatus === "UPDATE_COMPLETE")),
  );
}

export function defendActivationKey(preparation: string): string {
  return `claims/configurations/defend-activation/${preparation}.json`;
}

export function defendPreparationBytes(scope: Scope, planId: string, stackId: string, outputs: Allocations): Buffer {
  const { account, region, install_id } = scope;
  return Buffer.from(
    canon({ account, region, install_id, generation: 1, plan_id: planId, stack_id: stackId, outputs }),
  );
}

export function sameDefendAllocations(a: Allocations, b: Allocations): boolean {
  return canon(a) === canon(b);
}

export function defendStageTarget(intent: DeploymentIntent, stage: DefendDeploymentApproval): boolean {
  const name = intent.target.name;
  if (stage.stage === "prepare")
    return (
      name === STACK_NAMES.defend &&
      ((intent.parameters.DeploymentStage === "prepare" && Object.keys(intent.code).length === 0) ||
        (stage.retained_stack_id !== undefined && intent.parameters.DeploymentStage === "active"))
    );
  if (name === STACK_NAMES.defend) return intent.parameters.DeploymentStage === "active";
  if (name === STACK_NAMES.hub || name === STACK_NAMES.cluster) {
    if (intent.parameters.DefendEnabled !== "yes") return false;
  } else if (name !== STACK_NAMES.memberDefend && !name.startsWith("wardensec-defend-cluster-")) {
    return false;
  }
  const { parameters } = intent;
  if (name === STACK_NAMES.memberDefend) {
    return (
      parameters.DefendEnabled === "yes" &&
      parameters.HubAccountId === intent.account &&
      parameters.HubRegion === intent.region &&
      parameters.DefendEip === stage.outputs.DefendEip &&
      parameters.DefendStsVpce === stage.outputs.DefendStsVpce &&
      !!stage.outputs.DefendS3Vpce &&
      parameters.DefendS3Vpce === stage.outputs.DefendS3Vpce
    );
  }
  if (name === STACK_NAMES.cluster) {
    return parameters.VerifierSecurityGroupId === stage.outputs.VerifierSecurityGroupId;
  }
  return true;
}

export function permitsDefendStackTransition(
  before: StartingState,
  intent: DeploymentIntent,
  stage: DefendDeploymentApproval | undefined,
  /** The name of the verified release that the approval names. */
  release?: string,
): boolean {
  if (intent.target.name !== STACK_NAMES.defend) return true;
  // The network can be older than the adopted release. Its functions must carry the name of the release they come from.
  const renamed = (key: string) => key === "Release" && release !== undefined && intent.parameters[key] === release;
  if (before.stack_id === null) return stage?.stage === "prepare" && stage.retained_stack_id === undefined;
  if (stage?.retained_stack_id !== undefined) {
    if (before.stack_id !== stage.retained_stack_id) return false;
    if (stage.stage === "prepare")
      // A newer template can declare more parameters for a network that has no functions yet. No held value may change.
      return before.parameters.DeploymentStage === "prepare"
        ? Object.entries(before.parameters).every(([key, value]) => intent.parameters[key] === value)
        : canon(before.parameters) === canon(intent.parameters);
    if (before.parameters.DeploymentStage === "active") {
      const approved = new Set(["DefendAccounts", "VerifierSignedKey", "VerifierSignedVersion", "VerifierCodeSha256"]);
      return (
        intent.parameters.DeploymentStage === "active" &&
        Object.keys(before.parameters).length === Object.keys(intent.parameters).length &&
        Object.entries(before.parameters).every(
          ([key, value]) =>
            Object.hasOwn(intent.parameters, key) &&
            (approved.has(key) || renamed(key) || intent.parameters[key] === value),
        )
      );
    }
  }
  if (before.parameters.DeploymentStage === "prepare") {
    const code = new Set(["DeploymentStage", "VerifierSignedKey", "VerifierSignedVersion", "VerifierCodeSha256"]);
    return (
      stage?.stage === "activate" &&
      Object.entries(before.parameters).every(
        ([key, value]) => code.has(key) || renamed(key) || intent.parameters[key] === value,
      )
    );
  }
  return stage === undefined && intent.parameters.DeploymentStage === "active";
}

export type PrepareStage = Extract<DefendDeploymentApproval, { stage: "prepare" }>;

/**
 * A first approval that keeps an earlier network. A newer template can change only the functions, which this stage does
 * not have yet. CloudFormation then has nothing to change, and the stack keeps the earlier template until the second
 * approval turns Defend on.
 */
export const keepsPreparedNetwork = (
  held: StartingState,
  stage: DefendDeploymentApproval | undefined,
): stage is PrepareStage =>
  stage?.stage === "prepare" &&
  stage.retained_stack_id !== undefined &&
  held.stack_id === stage.retained_stack_id &&
  held.parameters.DeploymentStage === "prepare";

/** Only the executing window supplies this binding. Never use an older matching event underneath a newer operation. */
export interface DefendUpdate {
  readonly stackId: string;
  readonly token: string;
  readonly cfn: Pick<CloudFormationClient, "describeStackEvents">;
}

const MOVING_UPDATE = new Set(["UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"]);

async function ourUpdate(update: DefendUpdate) {
  let next: string | null = null;
  for (let page = 0; page < 10; page++) {
    const events = await update.cfn.describeStackEvents(update.stackId, next);
    const latest = events.items.find(
      (event) => event.resourceType === "AWS::CloudFormation::Stack" && event.logicalResourceId === STACK_NAMES.defend,
    );
    if (latest)
      return (
        latest.stackId === update.stackId &&
        latest.clientRequestToken === update.token &&
        MOVING_UPDATE.has(latest.resourceStatus ?? "")
      );
    if (!events.next || events.next === next) break;
    next = events.next;
  }
  return false;
}

/** Check the current exact outputs and the receipt of the preparation this applier applied. */
export async function verifyDefendActivation(input: {
  live: StageStack | undefined;
  scope: Scope;
  stage: Extract<DefendDeploymentApproval, { stage: "activate" }>;
  requireActive: boolean;
  update?: DefendUpdate;
  receipt: (key: string) => Promise<Buffer | null>;
}): Promise<boolean> {
  const { live, scope, stage } = input;
  if (!live || !ownsDefendStack(live, scope)) return false;
  const moving = MOVING_UPDATE.has(live.stackStatus);
  if (moving && (input.requireActive || input.update?.stackId !== live.stackId || !(await ourUpdate(input.update))))
    return false;
  // CloudFormation can hide outputs during an update. Only the signed allocation tuple and the
  // matching preparation receipt can stand in for them, and only for the current operation.
  const outputs = moving
    ? live.outputs.length === 0
      ? stage.outputs
      : allocationsOf(live)
    : readDefendAllocations(live, scope);
  if (!outputs || !sameDefendAllocations(outputs, stage.outputs)) return false;
  if (
    input.requireActive &&
    (!actualDefendArnsMatch(live, scope) ||
      !live.parameters.some(({ key, value }) => key === "DeploymentStage" && value === "active"))
  )
    return false;
  const expected = defendPreparationBytes(scope, stage.plan_id, live.stackId, outputs);
  return (await input.receipt(defendPreparationKey(stage.preparation_sha256)))?.equals(expected) === true;
}

/** One stage-two approval can consume the preparation. It may contain multiple exact target tuples. */
export async function claimDefendActivation(
  prior: string,
  approval: string,
  journal: { put: (key: string, bytes: Buffer) => Promise<void>; get: (key: string) => Promise<Buffer | null> },
): Promise<boolean> {
  const key = defendActivationKey(prior);
  const bytes = Buffer.from(approval);
  await journal.put(key, bytes);
  return (await journal.get(key))?.equals(bytes) === true;
}
